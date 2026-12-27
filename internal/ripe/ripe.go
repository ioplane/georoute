// Package ripe fetches, validates, and caches country prefix snapshots from
// the RIPE Stat country-resource-list HTTPS API.
package ripe

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
)

const (
	// MaxBodyBytes caps RIPE Stat HTTP responses and decompressed caches at 32 MiB.
	MaxBodyBytes    = 32 << 20
	limitErrorBody  = 4096
	maxRedirects    = 5
	schemeHTTPS     = "https"
	feedURLTemplate = "https://stat.ripe.net/data/country-resource-list/data.json" +
		"?resource=%s&v4_format=prefix&sourceapp=ioplane-georoute"
)

var (
	// ErrBadStatus reports a RIPE Stat JSON status field other than "ok".
	ErrBadStatus = errors.New("RIPE Stat status not ok")
	// ErrHTTP reports a RIPE Stat HTTP transport, redirect, or size error.
	ErrHTTP = errors.New("RIPE Stat HTTP error")
	// ErrEmptyFeed reports a RIPE Stat payload with zero IPv4 and IPv6 resources.
	ErrEmptyFeed = errors.New("empty RIPE Stat feed")
	// ErrInvalidResource reports a malformed, /0, or wrong-family RIPE resource.
	ErrInvalidResource = errors.New("invalid RIPE Stat resource")
	// ErrCacheMissing reports an absent gzipped RIPE cache file.
	ErrCacheMissing = errors.New("cache file does not exist")
	// ErrCacheStale reports a cache file older than the configured RIPE fallback age.
	ErrCacheStale = errors.New("cache file exceeds max age")
	// ErrCacheCorrupt reports an invalid, non-regular, or CRC-corrupted cache file.
	ErrCacheCorrupt = errors.New("cache file invalid or corrupt")
)

// Resources lists raw IPv4 and IPv6 CIDR/range strings returned by RIPE Stat.
type Resources struct {
	IPv4 []string `json:"ipv4"`
	IPv6 []string `json:"ipv6"`
}

// Data wraps Resources inside the RIPE Stat JSON envelope.
type Data struct {
	Resources Resources `json:"resources"`
}

// Response models the top-level RIPE Stat JSON payload.
type Response struct {
	Status string `json:"status"`
	Data   Data   `json:"data"`
}

// Source identifies whether a RIPE snapshot came from live HTTPS or disk cache.
type Source int

const (
	// SourceFresh indicates a live HTTPS fetch succeeded.
	SourceFresh Source = iota + 1
	// SourceCache indicates a fallback read from the verified gzip cache.
	SourceCache
)

func (s Source) String() string {
	switch s {
	case SourceFresh:
		return "fresh"
	case SourceCache:
		return "cache"
	default:
		return "unknown"
	}
}

// HTTPStatusError carries a typed HTTP status code for retry classification.
type HTTPStatusError struct {
	Status int
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("%s: status=%d", ErrHTTP.Error(), e.Status)
}

func (e *HTTPStatusError) Unwrap() error {
	return ErrHTTP
}

// FeedURL builds the default RIPE Stat country-resource-list URL for country.
func FeedURL(country string) string {
	return fmt.Sprintf(feedURLTemplate, strings.ToUpper(country))
}

// FetchOpts configures live RIPE Stat retrieval with optional gzip cache fallback.
type FetchOpts struct {
	URL            string
	CachePath      string
	UserAgent      string
	CacheMaxAge    time.Duration
	RetryBaseDelay time.Duration
	HTTPTimeout    time.Duration
	RetryAttempts  int
	ReadOnly       bool
}

func validRequestHost(u *url.URL) bool {
	host := u.Hostname()
	if host == "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if strings.HasPrefix(u.Host, "[") {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return false
		}
	} else if strings.Contains(host, ":") {
		return false
	}
	if u.Port() == "" {
		return true
	}
	const decimal, portBits = 10, 16
	port, err := strconv.ParseUint(u.Port(), decimal, portBits)

	return err == nil && port != 0
}

func hasExtraUserinfoDelimiter(src string) bool {
	_, authority, _ := strings.Cut(src, "://")
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}

	return strings.Count(authority, "@") > 1
}

func requestIdentity(src string) (string, error) {
	if hasExtraUserinfoDelimiter(src) {
		return "", fmt.Errorf("%w: invalid request userinfo", ErrHTTP)
	}
	u, err := url.Parse(src)
	if err != nil || (u.Scheme != schemeHTTPS && u.Scheme != "http") ||
		strings.ContainsAny(src, " #") || !validRequestHost(u) {
		return "", fmt.Errorf("%w: invalid request URL", ErrHTTP)
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("%w: invalid request query", ErrHTTP)
	}
	u.Host = strings.ToLower(u.Host)
	if u.Scheme == schemeHTTPS {
		u.Host = strings.TrimSuffix(u.Host, ":443")
	} else {
		u.Host = strings.TrimSuffix(u.Host, ":80")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	u.RawQuery = query.Encode()
	u.ForceQuery = false

	// Include userinfo and all query values without storing credentials on disk.
	return fsio.HashSHA256Hex(u.String()), nil
}

// FetchWithCache executes FetchWithRetry and falls back to CachePath on
// transient failures (network errors, 5xx, 408, 429).
func FetchWithCache(ctx context.Context, opts FetchOpts) (*Response, Source, time.Duration, error) {
	identity, err := requestIdentity(opts.URL)
	if err != nil {
		return nil, 0, 0, err
	}
	resp, err := FetchWithRetry(ctx, opts.URL, opts.UserAgent, opts.RetryAttempts, opts.RetryBaseDelay, opts.HTTPTimeout)
	if err == nil && opts.CachePath != "" && !opts.ReadOnly {
		if writeErr := writeCached(opts.CachePath, resp, identity); writeErr != nil {
			return nil, 0, 0, fmt.Errorf("write RIPE cache: %w", writeErr)
		}
	}
	if err == nil {
		return resp, SourceFresh, 0, nil
	}

	if IsPermanentClientError(err) || opts.CachePath == "" {
		return nil, 0, 0, err
	}

	cached, age, cacheErr := readCached(opts.CachePath, opts.CacheMaxAge, identity)
	if cacheErr != nil {
		return nil, 0, 0, fmt.Errorf("fetch failed and cache unusable: fetch=%w cache=%w", err, cacheErr)
	}
	slog.Warn("falling back to cached RIPE feed",
		slog.Duration("age", age),
		slog.String("fetch_err", err.Error()))

	return cached, SourceCache, age, nil
}

// FetchWithRetry attempts Fetch up to attempts times with linear backoff,
// aborting immediately on permanent 4xx client errors.
func FetchWithRetry(
	ctx context.Context,
	src, userAgent string,
	attempts int,
	baseDelay, httpTimeout time.Duration,
) (*Response, error) {
	if attempts <= 0 {
		attempts = 1
	}
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		if attempt > 1 {
			backoff := time.Duration(attempt-1) * baseDelay
			slog.Info("fetch retry",
				slog.Int("attempt", attempt),
				slog.Int("max", attempts),
				slog.Duration("backoff", backoff),
				slog.String("last_err", lastErr.Error()))
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()

				return nil, fmt.Errorf("retry wait: %w", ctx.Err())
			case <-timer.C:
			}
		}
		resp, err := Fetch(ctx, src, userAgent, httpTimeout)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if IsPermanentClientError(err) {
			return nil, err
		}
	}

	return nil, fmt.Errorf("retries exhausted: %w", lastErr)
}

// Fetch executes one bounded HTTPS GET against url and validates the RIPE payload.
func Fetch(ctx context.Context, src, userAgent string, timeout time.Duration) (*Response, error) {
	if hasExtraUserinfoDelimiter(src) {
		return nil, fmt.Errorf("%w: invalid request userinfo", ErrHTTP)
	}
	if userAgent == "" {
		userAgent = "georoute (+https://github.com/ioplane/georoute)"
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("%w: exceeded %d redirects", ErrHTTP, maxRedirects)
			}
			if len(via) > 0 && via[0].URL.Scheme == schemeHTTPS && req.URL.Scheme != schemeHTTPS {
				return fmt.Errorf("%w: refused HTTPS to %s downgrade redirect", ErrHTTP, req.URL.Scheme)
			}

			req.Header.Del("Referer")

			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid request URL", ErrHTTP)
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req) //nolint:bodyclose // drainAndClose closes resp.Body.
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %w", ErrHTTP, ctx.Err())
		}

		return nil, fmt.Errorf("%w: request failed", ErrHTTP)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPStatusError{Status: resp.StatusCode}
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read response", ErrHTTP)
	}
	if int64(len(raw)) > MaxBodyBytes {
		return nil, fmt.Errorf("%w: response exceeds %d bytes", ErrHTTP, MaxBodyBytes)
	}

	var parsed Response
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("%w: malformed JSON response", ErrHTTP)
	}
	if err := ValidateResponse(&parsed); err != nil {
		return nil, err
	}

	return &parsed, nil
}

// ValidateResponse ensures status=="ok", non-empty resources, and valid CIDRs/ranges.
func ValidateResponse(resp *Response) error {
	if resp == nil {
		return fmt.Errorf("%w: nil response", ErrBadStatus)
	}
	if resp.Status != "ok" {
		return ErrBadStatus
	}
	if len(resp.Data.Resources.IPv4) == 0 && len(resp.Data.Resources.IPv6) == 0 {
		return ErrEmptyFeed
	}

	return ValidateResources(resp.Data.Resources)
}

// ValidateResources checks every IPv4 and IPv6 resource string fail-closed.
func ValidateResources(r Resources) error {
	for i, raw := range [][]string{r.IPv4, r.IPv6} {
		wantV4 := i == 0
		for _, entry := range raw {
			if err := validateSingleResource(entry, wantV4); err != nil {
				return err
			}
		}
	}

	return nil
}

func validateSingleResource(raw string, wantV4 bool) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("%w: empty RIPE resource", ErrInvalidResource)
	}
	if strings.Contains(s, "-") {
		ps := cover.ParseRange(s)
		if len(ps) == 0 || ps[0].Addr().Is4() != wantV4 {
			return ErrInvalidResource
		}
		for _, p := range ps {
			if p.Bits() == 0 {
				return fmt.Errorf("%w: default route in RIPE range", cover.ErrInvalidPrefix)
			}
		}

		return nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p != p.Masked() || p.Addr().Is4In6() || p.Addr().Is4() != wantV4 {
		return ErrInvalidResource
	}
	if p.Bits() == 0 {
		return fmt.Errorf("%w: default route is forbidden", cover.ErrInvalidPrefix)
	}

	return nil
}

// ParsePrefixes converts validated RIPE CIDR and IP-range strings into netip.Prefix slices.
func ParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		clean := strings.TrimSpace(s)
		if clean == "" {
			continue
		}
		if strings.Contains(clean, "-") {
			out = append(out, cover.ParseRange(clean)...)

			continue
		}
		prefix, err := netip.ParsePrefix(clean)
		if err != nil || prefix.Addr().Is4In6() {
			slog.Warn("skipping bad prefix")

			continue
		}
		out = append(out, prefix.Masked())
	}

	return out
}

func validCachePath(path string) bool {
	u, err := url.Parse(path)

	return err == nil && u.Scheme == "" && u.Host == "" && !strings.ContainsAny(path, "?#")
}

// WriteCached validates and atomically writes resp to a gzipped JSON file at path.
func WriteCached(path string, resp *Response) error {
	return writeCached(path, resp, "")
}

func writeCached(path string, resp *Response, identity string) error {
	if !validCachePath(path) {
		return fmt.Errorf("%w: invalid cache path", ErrCacheCorrupt)
	}
	if err := ValidateResponse(resp); err != nil {
		return fmt.Errorf("refuse caching invalid RIPE payload: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, fsio.DefaultDirMode); err != nil {
		return fmt.Errorf("mkdir cache dir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp cache: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func(cause error) error {
		return errors.Join(cause, tmp.Close(), fsio.RemoveTemp(os.Remove, tmpName))
	}

	gz := gzip.NewWriter(tmp)
	gz.Comment = identity
	if err := json.NewEncoder(gz).Encode(resp); err != nil {
		return cleanup(fmt.Errorf("encode cache: %w", err))
	}
	if err := gz.Close(); err != nil {
		return cleanup(fmt.Errorf("close gzip: %w", err))
	}
	if err := tmp.Chmod(fsio.DefaultConfigMode); err != nil {
		return cleanup(fmt.Errorf("chmod cache: %w", err))
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(fmt.Errorf("sync cache: %w", err))
	}
	if err := tmp.Close(); err != nil {
		return errors.Join(fmt.Errorf("close cache: %w", err), fsio.RemoveTemp(os.Remove, tmpName))
	}
	if err := os.Rename(tmpName, path); err != nil {
		return errors.Join(fmt.Errorf("rename cache: %w", err), fsio.RemoveTemp(os.Remove, tmpName))
	}

	return nil
}

// ReadCached loads, decompresses, CRC-verifies, and validates a cached RIPE response.
func ReadCached(path string, maxAge time.Duration) (*Response, time.Duration, error) {
	return readCached(path, maxAge, "")
}

func readCached(path string, maxAge time.Duration, identity string) (*Response, time.Duration, error) {
	if !validCachePath(path) {
		return nil, 0, fmt.Errorf("%w: invalid cache path", ErrCacheCorrupt)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, 0, fmt.Errorf("%w: %s", ErrCacheMissing, path)
		}

		return nil, 0, fmt.Errorf("open cache %s: %w", path, err)
	}
	defer fsio.CloseQuietly(f)

	info, err := f.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("stat cache %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%w: %s is not a regular file", ErrCacheCorrupt, path)
	}
	age := time.Since(info.ModTime())
	if age < 0 {
		return nil, age, fmt.Errorf("%w: %s has future mtime (age=%s)", ErrCacheCorrupt, path, age)
	}
	if age > maxAge {
		return nil, age, fmt.Errorf("%w: %s age=%s max=%s", ErrCacheStale, path, age, maxAge)
	}

	raw, err := readBoundedGzip(f, path, identity)
	if err != nil {
		return nil, age, err
	}

	var resp Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, age, fmt.Errorf("decode cache %s: %w", path, err)
	}
	if err := ValidateResponse(&resp); err != nil {
		return nil, age, fmt.Errorf("%w: %s: %w", ErrCacheCorrupt, path, err)
	}

	return &resp, age, nil
}

func readBoundedGzip(r io.Reader, path, identity string) ([]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("gzip header %s: %w", path, err)
	}
	if identity != "" && gz.Comment != identity {
		fsio.CloseQuietly(gz)

		return nil, fmt.Errorf("%w: request identity mismatch", ErrCacheCorrupt)
	}
	raw, readErr := io.ReadAll(io.LimitReader(gz, MaxBodyBytes+1))
	closeErr := gz.Close()
	if readErr != nil {
		return nil, fmt.Errorf("gzip read %s: %w", path, readErr)
	}
	if int64(len(raw)) > MaxBodyBytes {
		return nil, fmt.Errorf("%w: %s decompressed size exceeds %d bytes", ErrCacheCorrupt, path, MaxBodyBytes)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("gzip close %s: %w", path, closeErr)
	}

	return raw, nil
}

// IsPermanentClientError reports whether err is a non-retryable HTTP 4xx status
// (excluding transient 408 Request Timeout and 429 Too Many Requests).
func IsPermanentClientError(err error) bool {
	if statusErr, ok := errors.AsType[*HTTPStatusError](err); ok {
		if statusErr.Status < http.StatusBadRequest || statusErr.Status >= http.StatusInternalServerError {
			return false
		}

		return statusErr.Status != http.StatusRequestTimeout && statusErr.Status != http.StatusTooManyRequests
	}

	return false
}

func drainAndClose(rc io.ReadCloser) {
	if _, err := io.Copy(io.Discard, io.LimitReader(rc, limitErrorBody)); err != nil {
		fsio.CloseQuietly(rc)

		return
	}
	fsio.CloseQuietly(rc)
}

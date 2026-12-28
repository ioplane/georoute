// Package ripe fetches, validates, and caches country prefix snapshots from
// the RIPE Stat country-resource-list HTTPS API.
package ripe

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/sourcehttp"
)

const (
	// MaxBodyBytes caps RIPE Stat HTTP responses and decompressed caches at 32 MiB.
	MaxBodyBytes    = 32 << 20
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
	RootCAs           *x509.CertPool
	PinCache          func(string, os.FileInfo, []byte) error
	OnStale           func(string)
	Now               func() time.Time
	Sleep             func(context.Context, time.Duration) error
	URL               string
	CachePath         string
	UserAgent         string
	CacheMaxAge       time.Duration
	RetryBaseDelay    time.Duration
	HTTPTimeout       time.Duration
	RetryAttempts     int
	ReadOnly          bool
	AllowTLS12Sources bool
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
	if err != nil || u.Scheme != schemeHTTPS || strings.ContainsAny(src, " #") || !validRequestHost(u) {
		return "", fmt.Errorf("%w: invalid HTTPS request URL", ErrHTTP)
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("%w: invalid request query", ErrHTTP)
	}
	u.Host = strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	if u.Path == "" {
		u.Path = "/"
	}
	u.RawQuery = query.Encode()
	u.ForceQuery = false

	// Include userinfo and all query values without storing credentials on disk.
	return fsio.HashSHA256Hex(u.String()), nil
}

// FetchWithCache always contacts RIPE. Only classified transient failures
// may use a verified snapshot of this request.
func FetchWithCache(ctx context.Context, opts FetchOpts) (*Response, Source, time.Duration, error) {
	identity, err := requestIdentity(opts.URL)
	if err != nil {
		return nil, 0, 0, err
	}
	if err = ctx.Err(); err != nil {
		return nil, 0, 0, fmt.Errorf("fetch RIPE: %w", err)
	}
	var (
		prior generation
		cache cacheFile
	)
	if opts.CachePath != "" {
		cache, err = openCache(opts.CachePath, false)
		if err != nil && !errors.Is(err, ErrCacheMissing) {
			return nil, 0, 0, err
		}
		if cache.dir != nil {
			defer fsio.CloseQuietly(cache.dir)
		}
		cached, _, cacheErr := cache.read(math.MaxInt64, identity, nil)
		if cacheErr == nil { // fail-silent-ok: an unusable cache forces an unconditional request
			prior = cached.generation()
		}
	}
	live, err := opts.fetch(ctx, prior.validators)
	if err != nil {
		return opts.fallback(ctx, cache, identity, err)
	}
	if opts.CachePath != "" && (!opts.ReadOnly || live.notModified) {
		if err := opts.commitResponse(ctx, cache, identity, prior, live); err != nil {
			return nil, 0, 0, fmt.Errorf("write RIPE cache: %w", err)
		}
	}

	return &live.Response, SourceFresh, 0, nil
}

func (opts FetchOpts) fallback(
	ctx context.Context, cache cacheFile, identity string, cause error,
) (*Response, Source, time.Duration, error) {
	if ctx.Err() != nil || !sourcehttp.Transient(cause) || opts.CachePath == "" || opts.CacheMaxAge <= 0 {
		return nil, 0, 0, cause
	}
	cached, age, err := cache.read(opts.CacheMaxAge, identity, opts.PinCache)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("fetch failed and cache unusable: fetch=%w cache=%w", cause, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, 0, fmt.Errorf("RIPE fallback: %w", err)
	}
	sourcehttp.Logger(ctx).WarnContext(ctx, "falling back to cached RIPE feed", slog.Duration("age", age))
	if opts.OnStale != nil {
		opts.OnStale("ripe")
	}

	return &cached.Response, SourceCache, age, nil
}

// FetchWithRetry retries transient failures within the parent deadline.
func FetchWithRetry(
	ctx context.Context,
	src, userAgent string,
	attempts int,
	baseDelay, httpTimeout time.Duration,
) (*Response, error) {
	resp, _, _, err := FetchWithCache(ctx, FetchOpts{
		URL: src, UserAgent: userAgent, RetryAttempts: attempts, RetryBaseDelay: baseDelay, HTTPTimeout: httpTimeout,
	})

	return resp, err
}

// Fetch executes one bounded GET and validates the RIPE payload.
func Fetch(ctx context.Context, src, userAgent string, timeout time.Duration) (*Response, error) {
	return FetchWithRetry(ctx, src, userAgent, 1, 0, timeout)
}

func (opts FetchOpts) fetch(ctx context.Context, validators sourcehttp.Validators) (*snapshot, error) {
	cfg := sourcehttp.TLSConfig(opts.AllowTLS12Sources)
	cfg.RootCAs = opts.RootCAs
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     cfg,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	client := &http.Client{Timeout: opts.HTTPTimeout, Transport: transport, CheckRedirect: checkRedirect}
	defer client.CloseIdleConnections()
	retry := sourcehttp.Retry{
		Attempts: opts.RetryAttempts, BaseDelay: opts.RetryBaseDelay, Sleep: opts.Sleep, Now: opts.Now,
	}
	var live *snapshot
	err := retry.Do(ctx, func() error {
		var fetchErr error
		live, fetchErr = opts.request(ctx, client, validators)

		return fetchErr
	})
	if err != nil {
		return nil, fmt.Errorf("fetch RIPE: %w", err)
	}

	return live, nil
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("%w: exceeded %d redirects", ErrHTTP, maxRedirects)
	}
	if req.URL.Scheme != schemeHTTPS {
		return fmt.Errorf("%w: refused HTTPS downgrade redirect", ErrHTTP)
	}
	req.Header.Del("Referer")
	sourcehttp.StripValidators(req.Header)

	return nil
}

func (opts FetchOpts) request(
	ctx context.Context, client *http.Client, validators sourcehttp.Validators,
) (*snapshot, error) {
	ctx, classify := sourcehttp.TraceHandshake(ctx, ErrHTTP)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, opts.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid request URL", ErrHTTP)
	}
	userAgent := opts.UserAgent
	if userAgent == "" {
		userAgent = "georoute (+https://github.com/ioplane/georoute)"
	}
	req.Header.Set("User-Agent", userAgent)
	validators.Apply(req.Header)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("RIPE request: %w", classify(err))
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			sourcehttp.Logger(ctx).WarnContext(ctx, "failed to close RIPE response body")
		}
	}()

	result := &snapshot{}
	switch resp.StatusCode {
	case http.StatusOK:
		if resp.ContentLength > MaxBodyBytes {
			return nil, fmt.Errorf("%w: declared body exceeds %d bytes", ErrHTTP, MaxBodyBytes)
		}
		if err := decodeResponse(resp.Body, &result.Response); err != nil {
			return nil, err
		}
	case http.StatusNotModified:
		if !validators.Matches(resp) {
			return nil, fmt.Errorf("%w: unmatched HTTP 304", ErrHTTP)
		}
		result.Validators = validators
		result.notModified = true
	default:
		cause := &HTTPStatusError{Status: resp.StatusCode}

		return nil, fmt.Errorf("RIPE response: %w", sourcehttp.Status(resp, cause))
	}
	if err := result.Validators.UpdateForRequest(resp, req.URL); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHTTP, err)
	}

	return result, nil
}

func decodeResponse(body io.Reader, parsed *Response) error {
	raw, err := io.ReadAll(io.LimitReader(body, MaxBodyBytes+1))
	if len(raw) > MaxBodyBytes {
		return fmt.Errorf("%w: response exceeds %d bytes", ErrHTTP, MaxBodyBytes)
	}
	if err != nil {
		return fmt.Errorf("read RIPE: %w", sourcehttp.Transport(err, ErrHTTP))
	}
	if err := json.Unmarshal(raw, parsed); err != nil {
		return fmt.Errorf("%w: malformed JSON response", ErrHTTP)
	}

	return ValidateResponse(parsed)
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

type cacheMetadata struct {
	Updated    time.Time             `json:"updated"`
	Validators sourcehttp.Validators `json:"validators"`
}

// Validators are inside the CRC-protected JSON, never in a sidecar.
type snapshot struct {
	cacheMetadata
	Response

	digest      [sha256.Size]byte
	notModified bool
}

type generation struct {
	validators sourcehttp.Validators
	digest     [sha256.Size]byte
}

func (s *snapshot) generation() generation {
	return generation{validators: s.Validators, digest: s.digest}
}

type cacheFile struct {
	dir  *os.File
	path string
	name string
}

func openCache(path string, create bool) (cacheFile, error) {
	if !validCachePath(path) {
		return cacheFile{}, fmt.Errorf("%w: invalid cache path", ErrCacheCorrupt)
	}
	dir, base, err := fsio.SplitParent(path)
	if err != nil {
		return cacheFile{}, fmt.Errorf("%w: %w", ErrCacheCorrupt, err)
	}
	parent, err := fsio.OpenDirectoryNoFollow(dir, create)
	if errors.Is(err, fs.ErrNotExist) {
		return cacheFile{}, fmt.Errorf("%w: %w", ErrCacheMissing, err)
	}
	if err != nil {
		return cacheFile{}, fmt.Errorf("%w: open cache directory: %w", ErrCacheCorrupt, err)
	}

	return cacheFile{dir: parent, path: path, name: base}, nil
}

func (opts FetchOpts) commitResponse(
	ctx context.Context, cache cacheFile, identity string, prior generation, live *snapshot,
) error {
	// Create a missing parent only after a successful, unconditional fetch.
	if cache.dir == nil {
		if opts.ReadOnly || live.notModified {
			return ErrCacheMissing
		}
		var err error
		cache, err = openCache(opts.CachePath, true)
		if err != nil {
			return err
		}
		defer fsio.CloseQuietly(cache.dir)
	}
	if !opts.ReadOnly {
		if err := fsio.LockWait(ctx, cache.dir); err != nil {
			return fmt.Errorf("lock cache directory: %w", err)
		}
	}
	if live.notModified {
		current, _, err := cache.read(math.MaxInt64, identity, nil)
		if err != nil {
			return err
		}
		if current.digest != prior.digest {
			return fmt.Errorf("%w: RIPE generation changed", ErrCacheCorrupt)
		}
		live.Response = current.Response
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("RIPE revalidation: %w", err)
	}
	if opts.ReadOnly {
		return nil
	}

	return cache.write(ctx, live, identity)
}

// WriteCached validates and atomically writes resp to a gzipped JSON file at path.
func WriteCached(path string, resp *Response) error {
	if !validCachePath(path) {
		return fmt.Errorf("%w: invalid cache path", ErrCacheCorrupt)
	}
	if err := ValidateResponse(resp); err != nil {
		return fmt.Errorf("refuse caching invalid RIPE payload: %w", err)
	}
	opts := FetchOpts{CachePath: path}

	return opts.commitResponse(context.Background(), cacheFile{}, "", generation{}, &snapshot{Response: *resp})
}

func (c cacheFile) checkDestination() error {
	var stat unix.Stat_t
	err := unix.Fstatat(int(c.dir.Fd()), c.name, &stat, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect cache destination: %w", err)
	}
	if err == nil && stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: expected regular cache destination", ErrCacheCorrupt)
	}

	return nil
}

func (c cacheFile) write(ctx context.Context, data *snapshot, identity string) error {
	data.Updated = time.Now().UTC()
	raw, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("encode RIPE cache: %w", err)
	}
	if len(raw) > MaxBodyBytes {
		return fmt.Errorf("%w: encoded snapshot exceeds %d bytes", ErrCacheCorrupt, MaxBodyBytes)
	}
	if err = c.checkDestination(); err != nil {
		return err
	}
	dir := int(c.dir.Fd())
	tmpName := ".ripe-" + rand.Text()
	const flags = unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(dir, tmpName, flags, uint32(fsio.SecretFileMode))
	if err != nil {
		return fmt.Errorf("create temp cache: %w", err)
	}
	tmp := os.NewFile(uintptr(fd), tmpName)
	remove := func(name string) error {
		if unlinkErr := unix.Unlinkat(dir, name, 0); unlinkErr != nil {
			return fmt.Errorf("unlink cache temp: %w", unlinkErr)
		}

		return nil
	}
	cleanup := func(cause error) error {
		return errors.Join(cause, tmp.Close(), fsio.RemoveTemp(remove, tmpName))
	}

	gz := gzip.NewWriter(tmp)
	gz.Comment = identity
	if _, err := gz.Write(raw); err != nil {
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
		return errors.Join(fmt.Errorf("close cache: %w", err), fsio.RemoveTemp(remove, tmpName))
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(fmt.Errorf("publish cache: %w", err), fsio.RemoveTemp(remove, tmpName))
	}
	if err := unix.Renameat(dir, tmpName, dir, c.name); err != nil {
		return errors.Join(fmt.Errorf("rename cache: %w", err), fsio.RemoveTemp(remove, tmpName))
	}

	return nil
}

// ReadCached loads, decompresses, CRC-verifies, and validates a cached RIPE response.
func ReadCached(path string, maxAge time.Duration) (*Response, time.Duration, error) {
	data, age, err := readCached(path, maxAge)
	if err != nil {
		return nil, age, err
	}

	return &data.Response, age, nil
}

func readCached(path string, maxAge time.Duration) (*snapshot, time.Duration, error) {
	cache, err := openCache(path, false)
	if err != nil {
		return nil, 0, err
	}
	defer fsio.CloseQuietly(cache.dir)

	return cache.read(maxAge, "", nil)
}

func (c cacheFile) open() (*os.File, error) {
	if c.dir == nil {
		return nil, ErrCacheMissing
	}
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	fd, err := unix.Openat(int(c.dir.Fd()), c.name, flags, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrCacheMissing, c.name)
		}

		return nil, fmt.Errorf("open cache %s: %w", c.name, err)
	}

	return os.NewFile(uintptr(fd), c.name), nil
}

func (c cacheFile) read(
	maxAge time.Duration, identity string, pin func(string, os.FileInfo, []byte) error,
) (*snapshot, time.Duration, error) {
	f, err := c.open()
	if err != nil {
		return nil, 0, err
	}
	defer fsio.CloseQuietly(f)

	path := c.name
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

	// Pin the compressed bytes consumed by this decoder, independently of the JSON generation.
	var input io.Reader = f
	digest := sha256.New()
	if pin != nil {
		input = io.TeeReader(f, digest)
	}
	raw, err := readBoundedGzip(input, path, identity)
	if err != nil {
		return nil, age, fmt.Errorf("%w: %w", ErrCacheCorrupt, err)
	}

	resp, err := decodeCached(raw)
	if err != nil {
		return nil, age, err
	}
	if pin != nil {
		if _, age, err = resp.checkAge(info.ModTime(), maxAge); err != nil {
			return nil, age, err
		}
		if err = pin(c.path, info, digest.Sum(nil)); err != nil {
			return nil, age, fmt.Errorf("pin RIPE cache: %w", err)
		}
	}

	return resp.checkAge(info.ModTime(), maxAge)
}

func (s *snapshot) checkAge(modified time.Time, maxAge time.Duration) (*snapshot, time.Duration, error) {
	if !s.Updated.IsZero() && s.Updated.Before(modified) {
		modified = s.Updated
	}
	age := time.Since(modified)
	if age < 0 || age > maxAge {
		return nil, age, ErrCacheStale
	}

	return s, age, nil
}

func decodeCached(raw []byte) (*snapshot, error) {
	var resp snapshot
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("%w: decode cache: %w", ErrCacheCorrupt, err)
	}
	if resp.Updated.After(time.Now()) {
		return nil, fmt.Errorf("%w: future cache timestamp", ErrCacheCorrupt)
	}
	if err := resp.Validators.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCacheCorrupt, err)
	}
	if err := ValidateResponse(&resp.Response); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCacheCorrupt, err)
	}

	resp.digest = sha256.Sum256(raw)

	return &resp, nil
}

func readBoundedGzip(r io.Reader, path, identity string) ([]byte, error) {
	buffered := bufio.NewReader(r)
	gz, err := gzip.NewReader(buffered)
	if err != nil {
		return nil, fmt.Errorf("gzip header %s: %w", path, err)
	}
	// The request identity in the header applies only to the first member.
	gz.Multistream(false)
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
	_, tailErr := buffered.ReadByte()
	if tailErr == nil {
		return nil, fmt.Errorf("%w: trailing data after gzip stream in %s", ErrCacheCorrupt, path)
	}
	if !errors.Is(tailErr, io.EOF) {
		return nil, fmt.Errorf("check gzip end %s: %w", path, tailErr)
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

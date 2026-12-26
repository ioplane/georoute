// Package providers implements streaming, fail-closed, secret-redacting data
// source adapters for RIR delegated stats, RFC 8805 geofeeds, IPinfo, IPLocate,
// DB-IP Lite, IP2Location/IP2Proxy Lite, RFC 6396 MRT RIB dumps, BGPKIT Broker,
// and ASN classification catalogs.
package providers

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ioplane/georoute/internal/ipintel"
)

const (
	defaultMaxDownloadBytes = 512 << 20
	defaultHTTPTimeout      = 2 * time.Minute
	maxRedirects            = 5
	cacheDirMode            = 0o750
	cacheFileMode           = 0o600
	errBodySnippetLimit     = 256
)

var (
	// ErrDownload indicates a transport, status, or size failure fetching a feed.
	ErrDownload = errors.New("provider download failed")
	// ErrFormat indicates malformed upstream CSV, ZIP, GZIP, JSON, or MRT content.
	ErrFormat = errors.New("invalid provider data format")
	// ErrConfig indicates invalid provider options or missing required credentials.
	ErrConfig = errors.New("invalid provider configuration")
)

// HTTPStatusError reports a non-2xx HTTP status code from an upstream provider.
type HTTPStatusError struct {
	Host       string
	StatusCode int
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("%s: HTTP %d from %s", ErrDownload, e.StatusCode, e.Host)
}

func (e *HTTPStatusError) Unwrap() error {
	return ErrDownload
}

// Fetcher downloads and caches external provider artifacts with HTTPS enforcement,
// bounded redirects, size caps, and credential redaction.
type Fetcher struct {
	Client                *http.Client
	CacheDir              string
	UserAgent             string
	MaxBytes              int64
	AllowInsecureLoopback bool
	DryRun                bool
}

// RequestSpec describes one HTTP or local-file artifact retrieval.
type RequestSpec struct {
	Headers    map[string]string
	Token      *ipintel.Token
	URLOrPath  string
	CacheKey   string
	BearerAuth bool
	CacheTTL   time.Duration
}

// NewFetcher constructs a guarded Fetcher with safe redirect and TLS defaults.
func NewFetcher(cacheDir, userAgent string, timeout time.Duration, dryRun, allowLoopback bool) *Fetcher {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	if userAgent == "" {
		userAgent = "georoute (+https://github.com/ioplane/georoute)"
	}
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return validateRedirect(req, via, allowLoopback)
		},
	}

	return &Fetcher{
		Client:                client,
		CacheDir:              cacheDir,
		UserAgent:             userAgent,
		MaxBytes:              defaultMaxDownloadBytes,
		AllowInsecureLoopback: allowLoopback,
		DryRun:                dryRun,
	}
}

func validateRedirect(req *http.Request, via []*http.Request, allowLoopback bool) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("%w: exceeded %d redirects", ErrDownload, maxRedirects)
	}
	if err := validateFetchURL(req.URL, allowLoopback); err != nil {
		return err
	}
	// Strip Referer on every redirect so query-authenticated URLs (?token=, ?apikey=)
	// never leak credentials to CDN or mirror hosts via RFC 9110 Referer headers.
	req.Header.Del("Referer")
	if len(via) > 0 && !strings.EqualFold(via[0].URL.Host, req.URL.Host) {
		req.Header.Del("Authorization")
	}

	return nil
}

func validateFetchURL(u *url.URL, allowLoopback bool) error {
	if u == nil || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("%w: invalid origin URL", ErrConfig)
	}
	if u.Scheme == "https" {
		return nil
	}
	if allowLoopback && u.Scheme == "http" {
		host := u.Hostname()
		if host == "127.0.0.1" || host == "::1" || host == "localhost" {
			return nil
		}
	}

	return fmt.Errorf("%w: HTTPS required (got scheme %q)", ErrConfig, u.Scheme)
}

// Open resolves spec.URLOrPath from a local file or remote HTTPS origin (with
// optional atomic disk caching) and returns a path on disk plus a cleanup func.
func (f *Fetcher) Open(ctx context.Context, spec RequestSpec) (string, func(), error) {
	if strings.TrimSpace(spec.URLOrPath) == "" {
		return "", nil, fmt.Errorf("%w: empty source URL or path", ErrConfig)
	}
	if !isHTTPURL(spec.URLOrPath) {
		if err := verifyRegularFile(spec.URLOrPath, f.effectiveMaxBytes()); err != nil {
			return "", nil, err
		}

		return spec.URLOrPath, func() {}, nil
	}

	if f.CacheDir != "" && spec.CacheKey != "" && spec.CacheTTL > 0 {
		cachedPath := filepath.Join(f.CacheDir, filepath.Base(spec.CacheKey))
		if isFreshCacheFile(cachedPath, spec.CacheTTL, f.effectiveMaxBytes()) {
			return cachedPath, func() {}, nil
		}
		if !f.DryRun {
			if err := f.downloadToCache(ctx, spec, cachedPath); err != nil {
				return "", nil, err
			}

			return cachedPath, func() {}, nil
		}
	}

	return f.downloadToEphemeral(ctx, spec)
}

// ProbeHEAD checks whether an HTTPS URL returns 200 OK without downloading its body.
func (f *Fetcher) ProbeHEAD(ctx context.Context, rawURL string) (bool, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false, fmt.Errorf("%w: invalid probe URL", ErrConfig)
	}
	if urlErr := validateFetchURL(parsed, f.AllowInsecureLoopback); urlErr != nil {
		return false, urlErr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return false, fmt.Errorf("%w: build HEAD request", ErrDownload)
	}
	req.Header.Set("User-Agent", f.UserAgent)

	resp, err := f.httpClient().Do(req)
	if err != nil {
		return false, sanitizeTransportError(err, nil)
	}
	defer closeQuietly(resp.Body)
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return true, nil
	}

	return false, &HTTPStatusError{Host: parsed.Host, StatusCode: resp.StatusCode}
}

func (f *Fetcher) downloadToCache(ctx context.Context, spec RequestSpec, publishPath string) error {
	if err := os.MkdirAll(filepath.Dir(publishPath), cacheDirMode); err != nil {
		return fmt.Errorf("%w: create cache dir: %w", ErrDownload, err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(publishPath), ".georoute-dl-*")
	if err != nil {
		return fmt.Errorf("%w: create staging file: %w", ErrDownload, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		closeQuietly(tmp)
		removeQuietly(tmpName)
	}

	if err := f.streamIntoFile(ctx, spec, tmp); err != nil {
		cleanup()

		return err
	}
	if err := tmp.Chmod(cacheFileMode); err != nil {
		cleanup()

		return fmt.Errorf("%w: chmod staging: %w", ErrDownload, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()

		return fmt.Errorf("%w: sync staging: %w", ErrDownload, err)
	}
	if err := tmp.Close(); err != nil {
		removeQuietly(tmpName)

		return fmt.Errorf("%w: close staging: %w", ErrDownload, err)
	}
	if err := os.Rename(tmpName, publishPath); err != nil {
		removeQuietly(tmpName)

		return fmt.Errorf("%w: publish cache: %w", ErrDownload, err)
	}

	return nil
}

func (f *Fetcher) downloadToEphemeral(ctx context.Context, spec RequestSpec) (string, func(), error) {
	tmp, err := os.CreateTemp("", "georoute-ephemeral-*")
	if err != nil {
		return "", nil, fmt.Errorf("%w: create temp file: %w", ErrDownload, err)
	}
	tmpName := tmp.Name()
	if err := f.streamIntoFile(ctx, spec, tmp); err != nil {
		closeQuietly(tmp)
		removeQuietly(tmpName)

		return "", nil, err
	}
	if err := tmp.Close(); err != nil {
		removeQuietly(tmpName)

		return "", nil, fmt.Errorf("%w: close temp file: %w", ErrDownload, err)
	}

	return tmpName, func() { removeQuietly(tmpName) }, nil
}

func (f *Fetcher) streamIntoFile(ctx context.Context, spec RequestSpec, dst *os.File) error {
	parsed, err := url.Parse(spec.URLOrPath)
	if err != nil {
		return fmt.Errorf("%w: parse URL", ErrConfig)
	}
	if urlErr := validateFetchURL(parsed, f.AllowInsecureLoopback); urlErr != nil {
		return urlErr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URLOrPath, nil)
	if err != nil {
		return fmt.Errorf("%w: create HTTP request", ErrDownload)
	}
	req.Header.Set("User-Agent", f.UserAgent)
	for k, v := range spec.Headers {
		req.Header.Set(k, v)
	}
	if spec.BearerAuth && spec.Token != nil {
		authErr := spec.Token.WithSecret(func(secret string) error {
			req.Header.Set("Authorization", "Bearer "+secret)

			return nil
		})
		if authErr != nil {
			return fmt.Errorf("%w: load bearer token: %w", ErrConfig, authErr)
		}
	}

	resp, err := f.httpClient().Do(req)
	if err != nil {
		return sanitizeTransportError(err, spec.Token)
	}
	defer closeQuietly(resp.Body)

	if resp.StatusCode != http.StatusOK {
		discardLimited(resp.Body)

		return &HTTPStatusError{Host: parsed.Host, StatusCode: resp.StatusCode}
	}

	maxB := f.effectiveMaxBytes()
	written, err := io.Copy(dst, io.LimitReader(resp.Body, maxB+1))
	if err != nil {
		return sanitizeTransportError(err, spec.Token)
	}
	if written == 0 {
		return fmt.Errorf("%w: empty body from %s", ErrFormat, parsed.Host)
	}
	if written > maxB {
		return fmt.Errorf("%w: response from %s exceeds %d bytes", ErrDownload, parsed.Host, maxB)
	}

	return nil
}

func (f *Fetcher) httpClient() *http.Client {
	if f.Client != nil {
		return f.Client
	}

	return http.DefaultClient
}

func (f *Fetcher) effectiveMaxBytes() int64 {
	if f.MaxBytes > 0 {
		return f.MaxBytes
	}

	return defaultMaxDownloadBytes
}

func sanitizeTransportError(err error, tok *ipintel.Token) error {
	if err == nil {
		return nil
	}
	if uErr, ok := errors.AsType[*url.Error](err); ok {
		safeURL := stripQuery(uErr.URL)
		innerMsg := uErr.Err.Error()
		if tok != nil {
			safeURL = tok.Redact(safeURL)
			innerMsg = tok.Redact(innerMsg)
		}
		if errors.Is(uErr.Err, context.Canceled) || errors.Is(uErr.Err, context.DeadlineExceeded) {
			return fmt.Errorf("%w: %s %s: %w", ErrDownload, uErr.Op, safeURL, uErr.Err)
		}

		return fmt.Errorf("%w: %s %s: %s", ErrDownload, uErr.Op, safeURL, innerMsg)
	}
	msg := err.Error()
	if tok != nil {
		msg = tok.Redact(msg)
	}

	return fmt.Errorf("%w: %s", ErrDownload, msg)
}

func redactProviderError(err error, tok *ipintel.Token) error {
	if err == nil || tok == nil {
		return err
	}
	orig := err.Error()
	redacted := tok.Redact(orig)
	wErr := tok.WithSecret(func(secret string) error {
		if escaped := url.QueryEscape(secret); escaped != "" && escaped != secret {
			redacted = replacePercentEncodedSecret(redacted, escaped)
		}

		return nil
	})
	if wErr != nil {
		// fail-silent-ok: zeroed token holds no active secret material to redact
		_ = wErr
	}
	if redacted == orig {
		return err
	}
	switch {
	case errors.Is(err, ErrFormat):
		return fmt.Errorf("%w: %s", ErrFormat, redacted)
	case errors.Is(err, ErrConfig):
		return fmt.Errorf("%w: %s", ErrConfig, redacted)
	case errors.Is(err, ErrDownload):
		return fmt.Errorf("%w: %s", ErrDownload, redacted)
	default:
		return errors.New(redacted) //nolint:err113 // Redacted wrapper breaks secret-bearing inner string chain.
	}
}

func replacePercentEncodedSecret(s, escaped string) string {
	n := len(escaped)
	if n == 0 || len(s) < n {
		return s
	}
	var out strings.Builder
	last := 0
	for i := 0; i <= len(s)-n; {
		if matchPercentEscaped(s[i:i+n], escaped) {
			out.WriteString(s[last:i])
			out.WriteString("[REDACTED]")
			i += n
			last = i

			continue
		}
		i++
	}
	if last == 0 {
		return s
	}
	out.WriteString(s[last:])

	return out.String()
}

func matchPercentEscaped(candidate, escaped string) bool {
	for j := 0; j < len(escaped); j++ {
		if escaped[j] == '%' && j+2 < len(escaped) {
			if candidate[j] != '%' ||
				asciiLowerByte(candidate[j+1]) != asciiLowerByte(escaped[j+1]) ||
				asciiLowerByte(candidate[j+2]) != asciiLowerByte(escaped[j+2]) {
				return false
			}
			j += 2

			continue
		}
		if candidate[j] != escaped[j] {
			return false
		}
	}

	return true
}

func asciiLowerByte(b byte) byte {
	if b >= 'A' && b <= 'F' {
		return b + ('a' - 'A')
	}

	return b
}

func stripQuery(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		if before, _, ok := strings.Cut(rawURL, "?"); ok {
			return before
		}

		return rawURL
	}
	u.RawQuery = ""
	u.User = nil
	u.Fragment = ""

	return u.String()
}

func isHTTPURL(raw string) bool {
	return strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://")
}

func verifyRegularFile(path string, maxBytes int64) error {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("%w: open %s: %w", ErrDownload, path, err)
	}
	defer closeQuietly(file)
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("%w: stat %s: %w", ErrDownload, path, err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBytes {
		return fmt.Errorf("%w: %s must be a non-empty regular file <= %d bytes", ErrFormat, path, maxBytes)
	}

	return nil
}

func isFreshCacheFile(path string, ttl time.Duration, maxBytes int64) bool {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer closeQuietly(file)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBytes {
		return false
	}
	age := time.Since(info.ModTime())

	return age >= 0 && age < ttl
}

// OpenReadNoFollow opens a regular local file without following symlinks.
func OpenReadNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %w", ErrDownload, path, err)
	}

	return f, nil
}

func discardLimited(r io.Reader) {
	if _, err := io.Copy(io.Discard, io.LimitReader(r, errBodySnippetLimit)); err != nil {
		return // fail-silent-ok: best-effort body drain after non-200 HTTP response
	}
}

func closeQuietly(c io.Closer) {
	if c != nil {
		if err := c.Close(); err != nil {
			return // fail-silent-ok: best-effort cleanup on read-only or failed stream
		}
	}
}

func removeQuietly(path string) {
	if path != "" {
		if err := os.Remove(path); err != nil {
			return // fail-silent-ok: best-effort temporary file removal
		}
	}
}

// Package providers implements streaming, fail-closed, secret-redacting data
// source adapters for RIR delegated stats, RFC 8805 geofeeds, IPinfo, IPLocate,
// DB-IP Lite, IP2Location/IP2Proxy Lite, RFC 6396 MRT RIB dumps, BGPKIT Broker,
// and ASN classification catalogs.
package providers

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/ipintel"
)

const (
	defaultMaxDownloadBytes = 512 << 20
	defaultHTTPTimeout      = 2 * time.Minute
	maxRedirects            = 5
	cacheDirMode            = 0o750
	cacheFileMode           = 0o600
	errBodySnippetLimit     = 256
	authorizationHeader     = "Authorization"
	tokenQueryParam         = "token"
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
// CacheKey identifies the adapter and database. Validate must parse the entire
// file and reject empty data. Open calls it once, before publishing or returning.
type RequestSpec struct {
	Headers    map[string]string
	Token      *ipintel.Token
	Validate   func(*io.SectionReader) error
	URLOrPath  string
	CacheKey   string
	CacheTTL   time.Duration
	BearerAuth bool
	// Check the same token's query-authenticated entry on a Bearer cache miss.
	queryAuthFallback bool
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
		req.Header.Del(authorizationHeader)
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
// optional atomic disk caching). Parse in Validate, where the verified file
// is still open. The returned path is for bookkeeping only.
// Dry runs accept only local files and fresh cache entries.
func (f *Fetcher) Open(ctx context.Context, spec RequestSpec) (string, func(), error) {
	if strings.TrimSpace(spec.URLOrPath) == "" {
		return "", nil, fmt.Errorf("%w: empty source URL or path", ErrConfig)
	}
	if !isHTTPURL(spec.URLOrPath) {
		return f.openLocal(spec)
	}

	return f.openRemote(ctx, spec)
}

func localPath(path string) bool {
	u, err := url.Parse(path)

	return err == nil && u.Scheme == "" && u.Host == "" && !strings.ContainsAny(path, "?#")
}

func (f *Fetcher) openLocal(spec RequestSpec) (string, func(), error) {
	if !localPath(spec.URLOrPath) {
		return "", nil, fmt.Errorf("%w: invalid source URL", ErrConfig)
	}
	file, err := OpenReadNoFollow(spec.URLOrPath)
	if err != nil {
		return "", nil, err
	}
	defer closeQuietly(file)
	info, err := file.Stat()
	if err != nil {
		return "", nil, fmt.Errorf("%w: stat local file: %w", ErrDownload, err)
	}
	if info.Size() <= 0 || info.Size() > f.effectiveMaxBytes() {
		return "", nil, fmt.Errorf("%w: invalid local file size", ErrFormat)
	}
	if spec.Validate != nil {
		if err := spec.Validate(io.NewSectionReader(file, 0, info.Size())); err != nil {
			return "", nil, err
		}
	}

	return spec.URLOrPath, func() {}, nil
}

func (f *Fetcher) openRemote(ctx context.Context, spec RequestSpec) (string, func(), error) {
	u, err := url.Parse(spec.URLOrPath)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid source URL", ErrConfig)
	}
	if err := validateFetchURL(u, f.AllowInsecureLoopback); err != nil {
		return "", nil, err
	}

	return f.resolveCache(ctx, spec, u)
}

func (f *Fetcher) resolveCache(ctx context.Context, spec RequestSpec, u *url.URL) (string, func(), error) {
	cacheDir, err := ResolveCacheDir(f.CacheDir)
	if err != nil {
		return "", nil, err
	}
	if spec.CacheKey == "" || spec.CacheTTL <= 0 {
		return f.download(ctx, spec, cacheDir, "")
	}
	if spec.Validate == nil {
		return "", nil, fmt.Errorf("%w: cached downloads require a parser", ErrConfig)
	}
	ref, err := requestPath(cacheDir, u, spec)
	if err != nil {
		return "", nil, err
	}
	path, err := readCache(ref, spec, f.effectiveMaxBytes())
	if err != nil {
		return "", nil, err
	}
	if path == "" {
		return f.download(ctx, spec, cacheDir, ref)
	}

	return path, func() {}, nil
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
		return false, sanitizeTransportError(err)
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

func newStagingFile(cacheDir string, createTemp func(string, string) (*os.File, error)) (*os.File, error) {
	stage, err := os.MkdirTemp(cacheDir, ".staging-*")
	if err != nil {
		return nil, fmt.Errorf("%w: create staging directory: %w", ErrDownload, err)
	}
	tmp, err := createTemp(stage, ".georoute-dl-*")
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%w: create staging file: %w", ErrDownload, err),
			fsio.RemoveTemp(os.Remove, stage))
	}

	return tmp, nil
}

func (f *Fetcher) download(
	ctx context.Context,
	spec RequestSpec,
	cacheDir, publishPath string,
) (string, func(), error) {
	if f.DryRun {
		return "", nil, fmt.Errorf("%w: dry-run requires a local file or fresh cache entry", ErrDownload)
	}
	if err := os.MkdirAll(cacheDir, cacheDirMode); err != nil {
		return "", nil, fmt.Errorf("%w: create cache dir: %w", ErrDownload, err)
	}
	tmp, err := newStagingFile(cacheDir, os.CreateTemp)
	if err != nil {
		return "", nil, err
	}
	tmpName := tmp.Name()
	stage := filepath.Dir(tmpName)
	cleanup := func() error {
		return errors.Join(fsio.RemoveTemp(os.Remove, tmpName), fsio.RemoveTemp(os.Remove, stage))
	}
	digest := sha256.New()
	if err = f.streamIntoFile(ctx, spec, io.MultiWriter(tmp, digest)); err != nil {
		return "", nil, errors.Join(err, tmp.Close(), cleanup())
	}
	if err = spec.finishDownload(tmp); err != nil {
		return "", nil, errors.Join(err, cleanup())
	}
	if publishPath == "" {
		return tmpName, func() {
			removeQuietly(tmpName)
			removeQuietly(stage)
		}, nil
	}
	if err = ctx.Err(); err != nil {
		return "", nil, errors.Join(fmt.Errorf("%w: publish canceled: %w", ErrDownload, err), cleanup())
	}
	path, done, err := publishCache(ctx, tmpName, publishPath, digest.Sum(nil))
	if err = errors.Join(err, cleanup()); err != nil {
		return "", nil, err
	}

	return path, done, nil
}

func (spec RequestSpec) finishDownload(tmp *os.File) error {
	info, err := tmp.Stat()
	if err != nil {
		return errors.Join(fmt.Errorf("%w: stat staging: %w", ErrDownload, err), tmp.Close())
	}
	if err := spec.validateRemote(io.NewSectionReader(tmp, 0, info.Size())); err != nil {
		return errors.Join(err, tmp.Close())
	}

	return syncAndClose(tmp)
}

func syncAndClose(tmp *os.File) error {
	if err := tmp.Chmod(cacheFileMode); err != nil {
		return errors.Join(fmt.Errorf("%w: chmod staging: %w", ErrDownload, err), tmp.Close())
	}
	if err := tmp.Sync(); err != nil {
		return errors.Join(fmt.Errorf("%w: sync staging: %w", ErrDownload, err), tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%w: close staging: %w", ErrDownload, err)
	}

	return nil
}

func (f *Fetcher) streamIntoFile(ctx context.Context, spec RequestSpec, dst io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URLOrPath, nil)
	if err != nil {
		return fmt.Errorf("%w: create HTTP request", ErrDownload)
	}
	parsed := req.URL
	req.Header.Set("User-Agent", f.UserAgent)
	for k, v := range spec.Headers {
		req.Header.Set(k, v)
	}
	if spec.BearerAuth && spec.Token != nil {
		authErr := spec.Token.WithSecret(func(secret string) error {
			req.Header.Set(authorizationHeader, "Bearer "+secret)

			return nil
		})
		if authErr != nil {
			return fmt.Errorf("%w: load bearer token: %w", ErrConfig, authErr)
		}
	}

	resp, err := f.httpClient().Do(req)
	if err != nil {
		return sanitizeTransportError(err)
	}
	defer closeQuietly(resp.Body)

	if resp.StatusCode != http.StatusOK {
		discardLimited(resp.Body)

		return &HTTPStatusError{Host: parsed.Host, StatusCode: resp.StatusCode}
	}

	maxB := f.effectiveMaxBytes()
	written, err := io.Copy(dst, io.LimitReader(resp.Body, maxB+1))
	if err != nil {
		return sanitizeTransportError(err)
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

func sanitizeTransportError(err error) error {
	// Transport errors can include the full request or redirect URL.
	switch {
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%w: %w", ErrDownload, context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: %w", ErrDownload, context.DeadlineExceeded)
	default:
		return fmt.Errorf("%w: HTTP transfer failed", ErrDownload)
	}
}

// Return only trusted classifications. API responses can reflect any Bearer or query value.
func sanitizeAPIError(err error) error {
	if mismatch, ok := errors.AsType[*ipinfoASNMismatchError](err); ok {
		return mismatch
	}
	if status, ok := errors.AsType[*HTTPStatusError](err); ok {
		return &HTTPStatusError{Host: "ipinfo", StatusCode: status.StatusCode}
	}
	switch {
	case errors.Is(err, ErrFormat):
		return fmt.Errorf("%w: invalid ipinfo API response", ErrFormat)
	case errors.Is(err, ErrConfig):
		return fmt.Errorf("%w: invalid ipinfo API configuration", ErrConfig)
	default:
		return sanitizeTransportError(err)
	}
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

// OpenReadNoFollow opens a regular file without following any symlink in its path.
func OpenReadNoFollow(path string) (*os.File, error) {
	dir, name := filepath.Split(path)
	parent, err := openDirectory(dir)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(parent)
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	file, err := openAt(parent, name, flags)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		closeQuietly(file)

		return nil, fmt.Errorf("%w: stat source file: %w", ErrDownload, err)
	}
	if !info.Mode().IsRegular() {
		closeQuietly(file)

		return nil, fmt.Errorf("%w: expected a regular file", ErrFormat)
	}

	return file, nil
}

func openAt(parent *os.File, name string, flags int) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, flags, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open source path: %w", ErrDownload, err)
	}

	// A successful openat returns a nonnegative descriptor. Keep source paths out of PathError.
	return os.NewFile(uintptr(fd), "source"), nil
}

func openDirectory(path string) (*os.File, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	base := "."
	if filepath.IsAbs(path) {
		base = "/"
	}
	dir, err := os.OpenFile(base, flags, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open source root: %w", ErrDownload, err)
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == "" || part == "." {
			continue
		}
		child, openErr := openAt(dir, part, flags)
		closeQuietly(dir)
		if openErr != nil {
			return nil, openErr
		}
		dir = child
	}

	return dir, nil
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

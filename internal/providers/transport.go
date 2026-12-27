// Package providers implements streaming, fail-closed, secret-redacting data
// source adapters for RIR delegated stats, RFC 8805 geofeeds, IPinfo, IPLocate,
// DB-IP Lite, IP2Location/IP2Proxy Lite, RFC 6396 MRT RIB dumps, BGPKIT Broker,
// and ASN classification catalogs.
package providers

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	"github.com/ioplane/georoute/internal/sourcehttp"
)

const (
	defaultMaxDownloadBytes = 512 << 20
	defaultHTTPTimeout      = 2 * time.Minute
	maxRedirects            = 5
	cacheDirMode            = 0o750
	cacheFileMode           = 0o600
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

	errProbeMissing = errors.New("provider archive not found")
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

// Policy controls retries, stale cache use and the TLS floor for remote sources.
type Policy struct {
	OnStale           func(string)
	Retry             sourcehttp.Retry
	MaxStaleAge       time.Duration
	AllowTLS12Sources bool
}

// Fetcher downloads and caches external provider artifacts with HTTPS enforcement,
// bounded redirects, size caps, and credential redaction.
type Fetcher struct {
	Passes                *Passes
	Client                *http.Client
	CacheDir              string
	UserAgent             string
	Policy                Policy
	MaxBytes              int64
	AllowInsecureLoopback bool
	DryRun                bool
}

// RequestSpec describes one HTTP or local-file artifact retrieval.
// CacheKey identifies the adapter and database. Validate must parse the entire
// file and reject empty data. Open calls it once, before publishing or returning.
type RequestSpec struct {
	pinned     *pinnedFile
	Headers    map[string]string
	Token      *ipintel.Token
	Validate   func(*io.SectionReader) error
	URLOrPath  string
	CacheKey   string
	CacheTTL   time.Duration
	BearerAuth bool
	// LocalOnly restricts operator files to the filesystem and permits empty lists.
	LocalOnly bool
	// Check the same token's query-authenticated entry on a Bearer cache miss.
	queryAuthFallback bool
	probe             bool
}

// NewFetcher constructs a guarded Fetcher with safe redirect and TLS defaults.
func NewFetcher(cacheDir, userAgent string, timeout time.Duration, dryRun, allowLoopback bool) *Fetcher {
	return Policy{}.NewFetcher(cacheDir, userAgent, timeout, dryRun, allowLoopback)
}

// NewFetcher applies the source policy to a dedicated HTTP transport.
func (p Policy) NewFetcher(cacheDir, userAgent string, timeout time.Duration, dryRun, allowLoopback bool) *Fetcher {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	if userAgent == "" {
		userAgent = "georoute (+https://github.com/ioplane/georoute)"
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       sourcehttp.TLSConfig(p.AllowTLS12Sources),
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
		Policy:                p,
		MaxBytes:              defaultMaxDownloadBytes,
		AllowInsecureLoopback: allowLoopback,
		DryRun:                dryRun,
	}
}

func validateRedirect(req *http.Request, via []*http.Request, allowLoopback bool) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("%w: exceeded %d redirects", ErrDownload, maxRedirects)
	}
	if len(via) > 0 && via[len(via)-1].URL.Scheme == "https" {
		allowLoopback = false
	}
	if err := validateFetchURL(req.URL, allowLoopback); err != nil {
		return err
	}
	// Strip Referer on every redirect so query-authenticated URLs (?token=, ?apikey=)
	// never leak credentials to CDN or mirror hosts via RFC 9110 Referer headers.
	req.Header.Del("Referer")
	sourcehttp.StripValidators(req.Header)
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

func keepSource() error { return nil }

// Open resolves spec.URLOrPath from a local file or remote HTTPS origin (with
// optional atomic disk caching). Parse in Validate, where the verified file
// is still open. The returned path is for bookkeeping only.
// On success, call the returned cleanup function once and check its error.
// Dry runs accept only local files and fresh cache entries.
func (f *Fetcher) Open(ctx context.Context, spec RequestSpec) (string, func() error, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, fmt.Errorf("%w: open source: %w", ErrDownload, err)
	}
	if strings.TrimSpace(spec.URLOrPath) == "" {
		return "", nil, fmt.Errorf("%w: empty source URL or path", ErrConfig)
	}
	if spec.LocalOnly || (!spec.probe && !isHTTPURL(spec.URLOrPath)) {
		return f.openLocal(spec)
	}

	return f.openRemote(ctx, spec)
}

func localPath(path string) bool {
	u, err := url.Parse(path)

	return err == nil && u.Scheme == "" && u.Host == "" && !strings.ContainsAny(path, "?#")
}

func (f *Fetcher) openLocal(spec RequestSpec) (string, func() error, error) {
	if !localPath(spec.URLOrPath) {
		return "", nil, fmt.Errorf("%w: invalid source URL", ErrConfig)
	}
	file, err := OpenReadNoFollow(spec.URLOrPath)
	if err != nil {
		return "", nil, err
	}
	defer closeQuietly(file)
	defer fsio.DropPages(file)
	info, err := file.Stat()
	if err != nil {
		return "", nil, fmt.Errorf("%w: stat local file: %w", ErrDownload, err)
	}
	if (info.Size() <= 0 && !spec.LocalOnly) || info.Size() > f.effectiveMaxBytes() {
		return "", nil, fmt.Errorf("%w: invalid local file size", ErrFormat)
	}
	if err := spec.validateFile(file, info); err != nil {
		return "", nil, err
	}

	return spec.URLOrPath, keepSource, nil
}

func (f *Fetcher) openRemote(ctx context.Context, spec RequestSpec) (string, func() error, error) {
	u, err := url.Parse(spec.URLOrPath)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid source URL", ErrConfig)
	}
	if err := validateFetchURL(u, f.AllowInsecureLoopback); err != nil {
		return "", nil, err
	}

	return f.resolveCache(ctx, spec, u)
}

func (f *Fetcher) resolveCache(ctx context.Context, spec RequestSpec, u *url.URL) (string, func() error, error) {
	cacheDir, err := ResolveCacheDir(f.CacheDir)
	if err != nil {
		return "", nil, err
	}
	if spec.CacheKey == "" || spec.CacheTTL <= 0 {
		return f.download(ctx, spec, cacheDir, "", nil)
	}
	if spec.Validate == nil {
		return "", nil, fmt.Errorf("%w: cached downloads require a parser", ErrConfig)
	}
	ref, err := requestPath(cacheDir, u, spec)
	if err != nil {
		return "", nil, err
	}
	path, prior, err := readCache(ref, spec, f.effectiveMaxBytes())
	if err != nil {
		return "", nil, err
	}
	if path != "" {
		return path, keepSource, nil
	}
	if f.DryRun && spec.probe {
		if prior != nil {
			// Verify the expired archive without adding its rows to the snapshot.
			if _, err := prior.parse(ref, RequestSpec{}, f.effectiveMaxBytes()); err != nil {
				return "", nil, err
			}
		}

		return "", nil, fmt.Errorf("%w: %w", ErrDownload, errProbeMissing)
	}

	return f.download(ctx, spec, cacheDir, ref, prior)
}

// ProbeHEAD checks whether an HTTPS URL returns 200 OK without downloading its body.
func (f *Fetcher) ProbeHEAD(ctx context.Context, rawURL string) (bool, error) {
	var exists bool
	err := f.Policy.Retry.Do(ctx, func() error {
		var probeErr error
		exists, probeErr = f.probe(ctx, rawURL)

		return probeErr
	})
	if err != nil {
		return false, fmt.Errorf("probe provider: %w", err)
	}

	return exists, nil
}

func (f *Fetcher) probe(ctx context.Context, rawURL string) (bool, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false, fmt.Errorf("%w: invalid probe URL", ErrConfig)
	}
	if urlErr := validateFetchURL(parsed, f.AllowInsecureLoopback); urlErr != nil {
		return false, urlErr
	}
	ctx, classify := sourcehttp.TraceHandshake(ctx, ErrDownload)
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return false, fmt.Errorf("%w: build HEAD request", ErrDownload)
	}
	req.Header.Set("User-Agent", f.UserAgent)

	resp, err := f.httpClient().Do(req)
	if err != nil {
		return false, fmt.Errorf("HEAD: %w", classify(err))
	}
	defer closeQuietly(resp.Body)
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return true, nil
	}

	return false, statusError(resp, parsed.Host)
}

func (f *Fetcher) requireArchive(ctx context.Context, src string) error {
	exists, err := f.probe(ctx, src)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: %w", ErrDownload, errProbeMissing)
	}

	return nil
}

type stagedDownload struct {
	file *os.File
	root *os.Root
	info os.FileInfo
}

func newStagingFile(
	cacheDir string, createTemp func(string, string) (*os.File, error),
) (*stagedDownload, error) {
	stage, err := os.MkdirTemp(cacheDir, ".staging-*")
	if err != nil {
		return nil, fmt.Errorf("%w: create staging directory: %w", ErrDownload, err)
	}
	root, err := os.OpenRoot(stage)
	if err != nil {
		return nil, fmt.Errorf("%w: pin staging directory: %w", ErrDownload, err)
	}
	tmp, err := createTemp(stage, ".georoute-dl-*")
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%w: create staging file: %w", ErrDownload, err),
			fsio.RemoveStagedDir(root), root.Close())
	}
	info, err := tmp.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%w: pin download: %w", ErrDownload, err), tmp.Close(), root.Close())
	}

	return &stagedDownload{file: tmp, root: root, info: info}, nil
}

func (s *stagedDownload) cleanup() error {
	if s.root == nil {
		return nil
	}
	err := fsio.RemoveStaged(s.root, filepath.Base(s.file.Name()), s.info)
	if err == nil {
		err = fsio.RemoveStagedDir(s.root)
	}
	if errors.Is(err, fsio.ErrArtifact) {
		err = fmt.Errorf("%w: discard download: %w", ErrFormat, err)
	}
	err = errors.Join(err, s.file.Close(), s.root.Close())
	s.root = nil

	return err
}

type transfer struct {
	prior       *cacheEntry
	validators  sourcehttp.Validators
	notModified bool
}

func (f *Fetcher) download(
	ctx context.Context, spec RequestSpec, cacheDir, ref string, prior *cacheEntry,
) (string, func() error, error) {
	if f.DryRun {
		return "", nil, fmt.Errorf("%w: dry-run requires a local file or fresh cache entry", ErrDownload)
	}
	if prior != nil && prior.validators != (sourcehttp.Validators{}) {
		// Do not run the adapter parser until we know which representation won.
		if _, err := prior.parse(ref, RequestSpec{}, f.effectiveMaxBytes()); err != nil {
			return "", nil, err
		}
	}
	if err := os.MkdirAll(cacheDir, cacheDirMode); err != nil {
		return "", nil, fmt.Errorf("%w: create cache dir: %w", ErrDownload, err)
	}
	var (
		path string
		done func() error
	)
	state := transfer{prior: prior}
	err := f.Policy.Retry.Do(ctx, func() error {
		var attemptErr error
		path, done, attemptErr = f.attempt(ctx, spec, cacheDir, ref, &state)

		return attemptErr
	})
	if cancelErr := ctx.Err(); cancelErr != nil {
		if done != nil {
			err = errors.Join(err, done())
		}

		return "", nil, errors.Join(err, fmt.Errorf("%w: download canceled: %w", ErrDownload, cancelErr))
	}
	if err == nil {
		return path, done, nil
	}
	if prior == nil || f.Policy.MaxStaleAge <= 0 || !sourcehttp.Transient(err) {
		return "", nil, fmt.Errorf("download: %w", err)
	}
	path, fallbackErr := f.useCached(ctx, spec, ref, prior, nil)
	if fallbackErr != nil {
		return "", nil, errors.Join(err, fallbackErr)
	}

	return path, keepSource, nil
}

func (f *Fetcher) attempt(
	ctx context.Context, spec RequestSpec, cacheDir, ref string, state *transfer,
) (string, func() error, error) {
	if spec.probe {
		if err := f.requireArchive(ctx, spec.URLOrPath); err != nil {
			return "", nil, err
		}
	}
	stage, err := newStagingFile(cacheDir, os.CreateTemp)
	if err != nil {
		return "", nil, err
	}
	digest := sha256.New()
	err = f.streamIntoFile(ctx, spec, io.MultiWriter(stage.file, digest), state)
	if err != nil || state.notModified {
		if cleanErr := stage.cleanup(); cleanErr != nil {
			return "", nil, fmt.Errorf("%w: discard download: %w", ErrDownload, cleanErr)
		}
		if err != nil {
			return "", nil, err
		}

		path, cacheErr := f.useCached(ctx, spec, ref, state.prior, &state.validators)
		if cacheErr != nil {
			return "", nil, cacheErr
		}

		return path, keepSource, nil
	}
	sum := digest.Sum(nil)
	if err = spec.finishDownload(stage, sum); err != nil {
		return "", nil, errors.Join(err, stage.cleanup())
	}
	if ref == "" {
		if spec.pinned != nil {
			// The staged file itself must survive replay with its original identity.
			spec.pinned.published = true
		}

		// Keep the inode allocated until cleanup even if the path is unlinked.
		return stage.file.Name(), stage.cleanup, nil
	}
	if err = ctx.Err(); err != nil {
		return "", nil, errors.Join(fmt.Errorf("%w: prepare cache publication: %w", ErrDownload, err), stage.cleanup())
	}
	path, done, err := publishCache(ctx, stage, ref, sum, state.validators)
	if err = errors.Join(err, stage.cleanup()); err != nil {
		return "", nil, err
	}

	return path, done, nil
}

func (spec RequestSpec) finishDownload(stage *stagedDownload, digest []byte) error {
	info, err := stage.file.Stat()
	if err != nil {
		return fmt.Errorf("%w: stat staging: %w", ErrDownload, err)
	}
	stage.info = info
	if err := spec.validateFile(stage.file, info); err != nil {
		return remoteValidationError(err)
	}
	if spec.pinned != nil && !bytes.Equal(spec.pinned.digest, digest) {
		return fmt.Errorf("%w: parsed snapshot SHA-256 mismatch", ErrFormat)
	}

	return syncStaged(stage.file)
}

func syncStaged(tmp *os.File) error {
	if err := tmp.Chmod(cacheFileMode); err != nil {
		return fmt.Errorf("%w: chmod staging: %w", ErrDownload, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("%w: sync staging: %w", ErrDownload, err)
	}
	fsio.DropPages(tmp)

	return nil
}

func (f *Fetcher) streamIntoFile(
	ctx context.Context, spec RequestSpec, dst io.Writer, state *transfer,
) error {
	ctx, classify := sourcehttp.TraceHandshake(ctx, ErrDownload)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.URLOrPath, nil)
	if err != nil {
		return fmt.Errorf("%w: create HTTP request", ErrDownload)
	}
	req.Header.Set("User-Agent", f.UserAgent)
	for k, v := range spec.Headers {
		req.Header.Set(k, v)
	}
	if err = spec.authorize(req); err != nil {
		return err
	}
	var validators sourcehttp.Validators
	if state.prior != nil {
		validators = state.prior.validators
	}
	validators.Apply(req.Header)

	resp, err := f.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("GET: %w", classify(err))
	}
	defer closeQuietly(resp.Body)

	if err = f.consumeResponse(resp, dst, state, validators, req.URL); err != nil {
		return err
	}

	return spec.filterETag(&state.validators)
}

func (spec RequestSpec) filterETag(v *sourcehttp.Validators) error {
	for _, header := range spec.Headers {
		for field := range strings.FieldsSeq(header) {
			v.DropReflectedETag(field)
		}
	}
	if spec.Token == nil || v.ETag == "" {
		return nil
	}
	err := spec.Token.WithSecret(func(secret string) error {
		v.DropReflectedETag(secret)

		return nil
	})
	if err != nil {
		return fmt.Errorf("%w: unavailable cache credential", ErrConfig)
	}

	return nil
}

func (spec RequestSpec) authorize(req *http.Request) error {
	if spec.BearerAuth && spec.Token != nil {
		authErr := spec.Token.WithSecret(func(secret string) error {
			req.Header.Set(authorizationHeader, "Bearer "+secret)

			return nil
		})
		if authErr != nil {
			return fmt.Errorf("%w: load bearer token: %w", ErrConfig, authErr)
		}
	}

	return nil
}

func (f *Fetcher) consumeResponse(
	resp *http.Response, dst io.Writer, state *transfer, validators sourcehttp.Validators, original *url.URL,
) error {
	switch resp.StatusCode {
	case http.StatusNotModified:
		if !validators.Matches(resp) {
			return fmt.Errorf("%w: unmatched HTTP 304", ErrDownload)
		}
		state.notModified = true
		state.validators = validators
	case http.StatusOK:
		if resp.ContentLength > f.effectiveMaxBytes() {
			return fmt.Errorf("%w: declared body exceeds download limit", ErrDownload)
		}
		state.validators = sourcehttp.Validators{}
	default:
		return statusError(resp, original.Host)
	}
	if err := state.validators.UpdateForRequest(resp, original); err != nil {
		return fmt.Errorf("%w: %w", ErrFormat, err)
	}
	if state.notModified {
		return nil
	}

	return f.copyBody(resp.Body, dst, original.Host)
}

func (f *Fetcher) copyBody(body io.Reader, dst io.Writer, host string) error {
	maxB := f.effectiveMaxBytes()
	written, err := io.Copy(dst, io.LimitReader(body, maxB+1))
	if written > maxB {
		return fmt.Errorf("%w: response from %s exceeds %d bytes", ErrDownload, host, maxB)
	}
	if err != nil {
		if _, ok := errors.AsType[*os.PathError](err); ok {
			return fmt.Errorf("%w: write staging file: %w", ErrDownload, err)
		}
		return sanitizeTransportError(err)
	}
	if written == 0 {
		return fmt.Errorf("%w: empty body from %s", ErrFormat, host)
	}

	return nil
}

func (f *Fetcher) httpClient() *http.Client {
	if f.Client != nil {
		return f.Client
	}

	return f.Policy.NewFetcher("", "", 0, f.DryRun, f.AllowInsecureLoopback).Client
}

func (f *Fetcher) effectiveMaxBytes() int64 {
	if f.MaxBytes > 0 {
		return f.MaxBytes
	}

	return defaultMaxDownloadBytes
}

func statusError(resp *http.Response, host string) error {
	cause := &HTTPStatusError{Host: host, StatusCode: resp.StatusCode}

	return fmt.Errorf("provider response: %w", sourcehttp.Status(resp, cause))
}

func sanitizeTransportError(err error) error {
	return fmt.Errorf("transfer: %w", sourcehttp.Transport(err, ErrDownload))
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

// Keep only the sanitized message so unwrapping cannot expose the original secret.
type redactedError struct {
	message string
}

func (e *redactedError) Error() string { return e.message }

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
		return &redactedError{message: redacted}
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
	dir, err := fsio.OpenDirectoryNoFollow(path, false)
	if err != nil {
		return nil, fmt.Errorf("%w: open source directory: %w", ErrDownload, err)
	}

	return dir, nil
}

func closeQuietly(c io.Closer) {
	if c != nil {
		if err := c.Close(); err != nil {
			return // fail-silent-ok: best-effort cleanup on read-only or failed stream
		}
	}
}

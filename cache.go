package main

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
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const cacheDirMode = 0o750

// Cache-related sentinel errors. errCacheMissing tells the caller to
// proceed without a cache (first run); errCacheStale tells it to fail
// loudly rather than push outdated state.
var (
	errCacheMissing = errors.New("cache file does not exist")
	errCacheStale   = errors.New("cache file exceeds max age")
	errCacheCorrupt = errors.New("cache file invalid or corrupt")
)

// feedSource lets callers branch on where the data came from for logging
// and metrics.
type feedSource int

const (
	feedSourceFresh feedSource = iota + 1
	feedSourceCache
)

func (s feedSource) String() string {
	switch s {
	case feedSourceFresh:
		return "fresh"
	case feedSourceCache:
		return "cache"
	default:
		return "unknown"
	}
}

// httpStatusError carries a typed HTTP status code so retry and cache-fallback
// classification never relies on substring scanning.
type httpStatusError struct {
	body   string
	status int
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("%s: status=%d body=%s", errHTTP.Error(), e.status, e.body)
}

func (e *httpStatusError) Unwrap() error {
	return errHTTP
}

// writeCachedFeed validates and serializes resp to a gzip-compressed JSON file
// at path. Write is atomic (CreateTemp + fsync + rename) so a crash mid-write
// cannot leave a truncated cache.
func writeCachedFeed(path string, resp *ripeResp) error {
	err := validateRIPEResponse(resp)
	if err != nil {
		return fmt.Errorf("refuse caching invalid RIPE payload: %w", err)
	}

	dir := filepath.Dir(path)
	err = os.MkdirAll(dir, cacheDirMode)
	if err != nil {
		return fmt.Errorf("mkdir cache dir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp cache: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		closeBestEffort(tmp)
		removeBestEffort(tmpName)
	}

	gz := gzip.NewWriter(tmp)
	err = json.NewEncoder(gz).Encode(resp)
	if err != nil {
		cleanup()

		return fmt.Errorf("encode cache: %w", err)
	}
	err = gz.Close()
	if err != nil {
		cleanup()

		return fmt.Errorf("close gzip: %w", err)
	}
	err = tmp.Chmod(configFileMode)
	if err != nil {
		cleanup()

		return fmt.Errorf("chmod cache: %w", err)
	}
	err = tmp.Sync()
	if err != nil {
		cleanup()

		return fmt.Errorf("sync cache: %w", err)
	}
	err = tmp.Close()
	if err != nil {
		removeBestEffort(tmpName)

		return fmt.Errorf("close cache: %w", err)
	}
	err = os.Rename(tmpName, path)
	if err != nil {
		removeBestEffort(tmpName)

		return fmt.Errorf("rename cache: %w", err)
	}

	return nil
}

// readCachedFeed loads and validates the cached RIPE response. Returns
// errCacheMissing when the file does not exist and errCacheStale when the file
// is older than maxAge. Decompression is bounded to maxBodyBytes and verifies
// the gzip CRC32 trailer before unmarshalling.
func readCachedFeed(path string, maxAge time.Duration) (*ripeResp, time.Duration, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, 0, fmt.Errorf("%w: %s", errCacheMissing, path)
		}

		return nil, 0, fmt.Errorf("open cache %s: %w", path, err)
	}
	defer closeBestEffort(f)

	info, err := f.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("stat cache %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%w: %s is not a regular file", errCacheCorrupt, path)
	}
	age := time.Since(info.ModTime())
	if age < 0 {
		return nil, age, fmt.Errorf("%w: %s has future mtime (age=%s)", errCacheCorrupt, path, age)
	}
	if age > maxAge {
		return nil, age, fmt.Errorf("%w: %s age=%s max=%s", errCacheStale, path, age, maxAge)
	}

	raw, err := readBoundedGzip(f, path)
	if err != nil {
		return nil, age, err
	}

	var resp ripeResp
	err = json.Unmarshal(raw, &resp)
	if err != nil {
		return nil, age, fmt.Errorf("decode cache %s: %w", path, err)
	}
	err = validateRIPEResponse(&resp)
	if err != nil {
		return nil, age, fmt.Errorf("%w: %s: %w", errCacheCorrupt, path, err)
	}

	return &resp, age, nil
}

func readBoundedGzip(r io.Reader, path string) ([]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("gzip header %s: %w", path, err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(gz, maxBodyBytes+1))
	closeErr := gz.Close()
	if readErr != nil {
		return nil, fmt.Errorf("gzip read %s: %w", path, readErr)
	}
	if int64(len(raw)) > maxBodyBytes {
		return nil, fmt.Errorf("%w: %s decompressed size exceeds %d bytes", errCacheCorrupt, path, maxBodyBytes)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("gzip close %s: %w", path, closeErr)
	}

	return raw, nil
}

// fetchWithCache tries the live RIPE fetch first; on retryable failures it
// falls back to the cached feed if one exists and is within cacheMaxAge.
func fetchWithCache(
	ctx context.Context,
	url, cachePath string,
	cacheMaxAge time.Duration,
	retryAttempts int,
	retryBaseDelay, httpTimeout time.Duration,
) (*ripeResp, feedSource, error) {
	resp, src, _, err := fetchWithCacheOpts(
		ctx,
		url,
		cachePath,
		cacheMaxAge,
		retryAttempts,
		retryBaseDelay,
		httpTimeout,
		false,
	)

	return resp, src, err
}

func fetchWithCacheOpts(
	ctx context.Context,
	url, cachePath string,
	cacheMaxAge time.Duration,
	retryAttempts int,
	retryBaseDelay, httpTimeout time.Duration,
	readOnly bool,
) (*ripeResp, feedSource, time.Duration, error) {
	resp, err := fetchWithRetry(ctx, url, retryAttempts, retryBaseDelay, httpTimeout)
	if err == nil {
		if cachePath != "" && !readOnly {
			writeErr := writeCachedFeed(cachePath, resp)
			if writeErr != nil {
				slog.Warn("cache write failed",
					slog.String("cache_file", cachePath),
					slog.String("err", writeErr.Error()))
			}
		}

		return resp, feedSourceFresh, 0, nil
	}

	// Non-retryable 4xx client errors signal operator misconfiguration (bad
	// URL or resource); HTTP 408 and 429 are transient and allow fallback.
	if isPermanentClientError(err) || cachePath == "" {
		return nil, 0, 0, err
	}

	cached, age, cacheErr := readCachedFeed(cachePath, cacheMaxAge)
	if cacheErr != nil {
		return nil, 0, 0, fmt.Errorf("fetch failed and cache unusable: fetch=%w cache=%w", err, cacheErr)
	}
	slog.Warn("falling back to cached RIPE feed",
		slog.String("cache_file", cachePath),
		slog.Duration("age", age),
		slog.String("fetch_err", err.Error()))

	return cached, feedSourceCache, age, nil
}

// isPermanentClientError reports whether err is a non-retryable HTTP 4xx status.
// HTTP 408 (Request Timeout) and HTTP 429 (Too Many Requests) are transient
// upstream conditions that qualify for retry and cache fallback.
func isPermanentClientError(err error) bool {
	var statusErr *httpStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	if statusErr.status < http.StatusBadRequest || statusErr.status >= http.StatusInternalServerError {
		return false
	}

	return statusErr.status != http.StatusRequestTimeout && statusErr.status != http.StatusTooManyRequests
}

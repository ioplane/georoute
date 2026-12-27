package ripe

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/ioplane/georoute/internal/cover"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

const minimalRipeBody = `{
  "status": "ok",
  "data": {
    "resources": {
      "ipv4": ["192.0.2.0/24", "198.51.100.0/24"],
      "ipv6": ["2001:db8::/32"]
    }
  }
}`

func serverRoots(srv *httptest.Server) *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	return roots
}

func TestCacheRoundTripStaleCorruptAndSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "feed-ru.json.gz")

	if _, _, err := ReadCached(path, time.Hour); !errors.Is(err, ErrCacheMissing) {
		t.Fatalf("expected ErrCacheMissing, got %v", err)
	}

	orig := &Response{Status: "ok"}
	orig.Data.Resources.IPv4 = []string{"192.0.2.0/24"}
	orig.Data.Resources.IPv6 = []string{"2001:db8::/32"}
	if err := WriteCached(path, orig); err != nil {
		t.Fatalf("WriteCached: %v", err)
	}

	got, age, err := ReadCached(path, time.Hour)
	if err != nil || len(got.Data.Resources.IPv4) != 1 || age > 5*time.Second {
		t.Fatalf("ReadCached = %+v, age=%s, err=%v", got, age, err)
	}

	// Stale refusal.
	old := time.Now().Add(-14 * 24 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCached(path, 7*24*time.Hour); !errors.Is(err, ErrCacheStale) {
		t.Fatalf("expected ErrCacheStale, got %v", err)
	}

	// Corrupt gzip CRC32 trailer must fail closed.
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write([]byte(minimalRipeBody)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	rawGz := gzBuf.Bytes()
	rawGz[len(rawGz)-5] ^= 0xff
	if err := os.WriteFile(path, rawGz, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCached(path, time.Hour); err == nil {
		t.Fatal("accepted corrupted gzip CRC32 trailer")
	}

	// Symlink cache path must fail closed.
	realCache := filepath.Join(dir, "real.json.gz")
	if err := WriteCached(realCache, orig); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "symlink.json.gz")
	if err := os.Symlink(realCache, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadCached(linkPath, time.Hour); err == nil {
		t.Fatal("accepted symlinked cache file")
	}
	if err := WriteCached(linkPath, orig); !errors.Is(err, ErrCacheCorrupt) {
		t.Fatalf("accepted symlinked cache destination: %v", err)
	}
	if target, err := os.Readlink(linkPath); err != nil || target != realCache {
		t.Fatalf("replaced symlink: %q, %v", target, err)
	}
}

func TestFetchWithCacheWriteFailure(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, minimalRipeBody); err != nil {
			t.Errorf("response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	const unsafePath = "https:/example.org/cache?token=confidential"
	if _, _, err := ReadCached(unsafePath, time.Hour); !errors.Is(err, ErrCacheCorrupt) ||
		strings.Contains(err.Error(), "confidential") {
		t.Fatal("unsafe cache read error")
	}
	if err := WriteCached(unsafePath, nil); !errors.Is(err, ErrCacheCorrupt) ||
		strings.Contains(err.Error(), "confidential") {
		t.Fatal("unsafe cache write error")
	}
	opts := FetchOpts{
		URL: srv.URL, RootCAs: serverRoots(srv), CachePath: t.TempDir(), HTTPTimeout: time.Second,
	}
	resp, src, _, err := FetchWithCache(t.Context(), opts)
	if err == nil || resp != nil || src != 0 || !strings.Contains(err.Error(), "write RIPE cache") {
		t.Fatalf("cache write: response=%v source=%v error=%v", resp, src, err)
	}
	opts.ReadOnly = true
	resp, src, _, err = FetchWithCache(t.Context(), opts)
	if err != nil || src != SourceFresh || resp == nil {
		t.Fatalf("read-only fetch: response=%v source=%v error=%v", resp, src, err)
	}
}

func TestRetryRedactsCredentials(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			http.Error(w, "confidential", http.StatusServiceUnavailable)
		case "/redirect":
			w.Header().Set("Location", "https://%zz/?key=confidential")
			w.WriteHeader(http.StatusFound)
		default:
			if _, err := io.WriteString(w, `{"status":"confidential"}`); err != nil {
				t.Errorf("response: %v", err)
			}
		}
	}))
	t.Cleanup(srv.Close)
	for _, src := range []string{
		"https://user:confidential@%zz/feed",
		"https:/example.org/feed?token=confidential",
		srv.URL + "/status?key=confidential",
		srv.URL + "/redirect?key=confidential",
		srv.URL + "/resource?token=confidential",
	} {
		opts := FetchOpts{
			RootCAs:        serverRoots(srv),
			URL:            src,
			RetryAttempts:  2,
			RetryBaseDelay: time.Millisecond,
			HTTPTimeout:    time.Second,
			Sleep:          func(context.Context, time.Duration) error { return nil },
		}
		_, _, _, err := FetchWithCache(t.Context(), opts)
		if err == nil {
			t.Fatal("expected a failed request")
		}
		for cause := err; cause != nil; cause = errors.Unwrap(cause) {
			if strings.Contains(cause.Error(), "confidential") {
				t.Fatal("credential retained by request error")
			}
		}
	}
	if !strings.Contains(logs.String(), "fetch retry") || strings.Contains(logs.String(), "confidential") {
		t.Fatal("missing or unsafe retry log")
	}
}

func TestRIPECacheRequestIdentity(t *testing.T) {
	t.Parallel()
	if _, err := requestIdentity("https://user:p@ss@example.org/feed"); !errors.Is(err, ErrHTTP) {
		t.Fatalf("unescaped userinfo accepted: %v", err)
	}
	if _, err := requestIdentity("https://user:p%40ss@example.org/@feed?key=@"); err != nil {
		t.Fatalf("escaped userinfo rejected: %v", err)
	}
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) > 1 {
			w.WriteHeader(http.StatusServiceUnavailable)

			return
		}
		if _, err := io.WriteString(w, minimalRipeBody); err != nil {
			t.Errorf("response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	base := strings.Replace(srv.URL, "://", "://user:confidential%40ss@", 1)
	const query = "?resource=UZ&token=confidential"
	opts := FetchOpts{
		RootCAs:     serverRoots(srv),
		URL:         base + "/feed" + query,
		CachePath:   filepath.Join(t.TempDir(), "feed.json.gz"),
		CacheMaxAge: time.Hour,
		HTTPTimeout: time.Second,
	}
	fresh, freshSrc, _, freshErr := FetchWithCache(t.Context(), opts)
	if freshErr != nil || freshSrc != SourceFresh {
		t.Fatalf("populate cache: %v, %v", freshSrc, freshErr)
	}
	raw, err := os.ReadFile(opts.CachePath)
	if err != nil || bytes.Contains(raw, []byte("confidential")) {
		t.Fatal("unreadable cache or plaintext credential")
	}
	opts.ReadOnly = true
	for _, changed := range []string{
		base + "/other" + query,
		base + "/feed?resource=UZ&token=changed",
		strings.Replace(base, "confidential", "changed", 1) + "/feed" + query,
	} {
		opts.URL = changed
		resp, src, _, fetchErr := FetchWithCache(t.Context(), opts)
		if !errors.Is(fetchErr, ErrCacheCorrupt) || src != 0 || resp != nil ||
			strings.Contains(fetchErr.Error(), "confidential") {
			t.Fatal("fallback accepted another request or exposed credentials")
		}
	}
	before := hits.Load()
	for _, bad := range []string{
		"://invalid", "https:/feed", "file:///feed", "https://example.org:65536/feed",
		base + ":80/feed" + query, "https://[invalid]/feed",
		strings.Replace(base, "%40", "@", 1) + "/feed" + query,
		base + "/feed?resource=UZ&token=confidential&bad=%zz",
	} {
		opts.URL = bad
		resp, src, _, fetchErr := FetchWithCache(t.Context(), opts)
		if !errors.Is(fetchErr, ErrHTTP) || src != 0 || resp != nil || hits.Load() != before ||
			strings.Contains(fetchErr.Error(), "cache") || strings.Contains(fetchErr.Error(), "confidential") {
			t.Fatal("invalid request reached transport or cache, or exposed credentials")
		}
	}
	opts.URL = base + "/feed?token=confidential&resource=UZ"
	if _, src, _, fetchErr := FetchWithCache(t.Context(), opts); fetchErr != nil || src != SourceCache {
		t.Fatalf("equivalent request: %v, %v", src, fetchErr)
	}
	if writeErr := WriteCached(opts.CachePath, fresh); writeErr != nil {
		t.Fatal(writeErr)
	}
	if _, _, fetchErr := ReadCached(opts.CachePath, time.Hour); fetchErr != nil {
		t.Fatal(fetchErr)
	}
	if _, _, _, fetchErr := FetchWithCache(t.Context(), opts); !errors.Is(fetchErr, ErrCacheCorrupt) {
		t.Fatalf("unbound cache accepted for fallback: %v", fetchErr)
	}
}

func TestFetchWithCacheFallbackAndValidation(t *testing.T) {
	t.Parallel()

	var status atomic.Int32
	okSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if code := status.Load(); code != 0 {
			w.WriteHeader(int(code))

			return
		}
		_, _ = io.WriteString(w, minimalRipeBody)
	}))
	t.Cleanup(okSrv.Close)

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "feed.json.gz")
	resp, src, _, err := FetchWithCache(t.Context(), FetchOpts{
		RootCAs:        serverRoots(okSrv),
		URL:            okSrv.URL,
		CachePath:      cachePath,
		CacheMaxAge:    time.Hour,
		RetryAttempts:  1,
		RetryBaseDelay: 5 * time.Millisecond,
		HTTPTimeout:    5 * time.Second,
	})
	if err != nil || src != SourceFresh || len(resp.Data.Resources.IPv4) != 2 {
		t.Fatalf("fresh FetchWithCache: src=%v err=%v", src, err)
	}

	// 503, 429, and 408 fall back to fresh cache.
	for _, code := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests, http.StatusRequestTimeout} {
		status.Store(int32(code))

		_, fbSrc, _, fbErr := FetchWithCache(t.Context(), FetchOpts{
			RootCAs:        serverRoots(okSrv),
			URL:            okSrv.URL,
			CachePath:      cachePath,
			CacheMaxAge:    time.Hour,
			RetryAttempts:  2,
			Sleep:          func(context.Context, time.Duration) error { return nil },
			RetryBaseDelay: 5 * time.Millisecond,
			HTTPTimeout:    2 * time.Second,
		})
		if fbErr != nil || fbSrc != SourceCache {
			t.Fatalf("HTTP %d expected SourceCache fallback, got src=%v err=%v", code, fbSrc, fbErr)
		}
	}

	// 400 permanent client error does NOT fall back to cache.
	status.Store(http.StatusBadRequest)
	_, _, _, badErr := FetchWithCache(t.Context(), FetchOpts{
		RootCAs:       serverRoots(okSrv),
		URL:           okSrv.URL,
		CachePath:     cachePath,
		CacheMaxAge:   time.Hour,
		RetryAttempts: 1,
		HTTPTimeout:   2 * time.Second,
	})
	if badErr == nil || !strings.Contains(badErr.Error(), "400") {
		t.Fatalf("expected 400 error without fallback, got %v", badErr)
	}

	// Default route and malformed resources must fail closed.
	if err := ValidateResources(Resources{IPv4: []string{"0.0.0.0/0"}}); !errors.Is(err, cover.ErrInvalidPrefix) {
		t.Fatalf("0.0.0.0/0 got %v", err)
	}
	if err := ValidateResources(Resources{IPv4: []string{"0.0.0.0-255.255.255.255"}}); !errors.Is(err, cover.ErrInvalidPrefix) {
		t.Fatalf("full range got %v", err)
	}
	for _, bad := range []string{"::/64", "192.0.2.1/24", "bad", "192.0.2.2-192.0.2.1"} {
		if err := ValidateResources(Resources{IPv4: []string{bad}}); err == nil {
			t.Fatalf("accepted bad IPv4 resource %q", bad)
		}
	}
}

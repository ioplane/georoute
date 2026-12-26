package ripe

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
	_, _ = gz.Write([]byte(minimalRipeBody))
	_ = gz.Close()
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
}

func TestFetchWithCacheFallbackAndValidation(t *testing.T) {
	t.Parallel()

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, minimalRipeBody)
	}))
	t.Cleanup(okSrv.Close)

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "feed.json.gz")
	resp, src, _, err := FetchWithCache(t.Context(), FetchOpts{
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
		failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "transient", code)
		}))
		t.Cleanup(failSrv.Close)

		_, fbSrc, _, fbErr := FetchWithCache(t.Context(), FetchOpts{
			URL:            failSrv.URL,
			CachePath:      cachePath,
			CacheMaxAge:    time.Hour,
			RetryAttempts:  2,
			RetryBaseDelay: 5 * time.Millisecond,
			HTTPTimeout:    2 * time.Second,
		})
		if fbErr != nil || fbSrc != SourceCache {
			t.Fatalf("HTTP %d expected SourceCache fallback, got src=%v err=%v", code, fbSrc, fbErr)
		}
	}

	// 400 permanent client error does NOT fall back to cache.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "bad request", http.StatusBadRequest)
	}))
	t.Cleanup(badSrv.Close)
	_, _, _, badErr := FetchWithCache(t.Context(), FetchOpts{
		URL:           badSrv.URL,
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

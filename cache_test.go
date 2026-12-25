package main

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
)

const (
	testPrefix1 = "192.0.2.0/24"
	testPrefix2 = "198.51.100.0/24"
)

// minimalRipeBody is a syntactically valid RIPE Stat response using RFC 5737 /
// RFC 3849 documentation prefixes.
const minimalRipeBody = `{
  "status": "ok",
  "data": {
    "resources": {
      "ipv4": ["192.0.2.0/24", "198.51.100.0/24"],
      "ipv6": ["2001:db8::/32"]
    }
  }
}`

func TestCache_RoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "feed-ru.json.gz")

	original := &ripeResp{Status: "ok"}
	original.Data.Resources.IPv4 = []string{testPrefix1}
	original.Data.Resources.IPv6 = []string{"2001:db8::/32"}

	err := writeCachedFeed(path, original)
	if err != nil {
		t.Fatalf("writeCachedFeed: %v", err)
	}

	got, age, err := readCachedFeed(path, time.Hour)
	if err != nil {
		t.Fatalf("readCachedFeed: %v", err)
	}
	if got.Status != "ok" || len(got.Data.Resources.IPv4) != 1 || got.Data.Resources.IPv4[0] != testPrefix1 {
		t.Errorf("roundtrip lost data: %+v", got)
	}
	if age > 5*time.Second {
		t.Errorf("age too large for fresh cache: %v", age)
	}
}

func TestCache_StaleRefusal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "feed-ru.json.gz")

	resp := &ripeResp{Status: "ok"}
	resp.Data.Resources.IPv4 = []string{testPrefix1}
	err := writeCachedFeed(path, resp)
	if err != nil {
		t.Fatalf("writeCachedFeed: %v", err)
	}

	old := time.Now().Add(-14 * 24 * time.Hour)
	err = os.Chtimes(path, old, old)
	if err != nil {
		t.Fatalf("chtimes: %v", err)
	}

	_, _, err = readCachedFeed(path, 7*24*time.Hour)
	if !errors.Is(err, errCacheStale) {
		t.Fatalf("expected errCacheStale, got %v", err)
	}
}

func TestCache_CorruptAndSymlinkRefusal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "feed-ru.json.gz")

	err := os.WriteFile(path, []byte("not a gzip stream"), 0o600)
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	_, _, err = readCachedFeed(path, time.Hour)
	if err == nil || errors.Is(err, errCacheStale) {
		t.Fatalf("expected non-stale error on corrupt cache, got %v", err)
	}

	// Corrupt gzip CRC32 trailer must fail closed.
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte(minimalRipeBody))
	_ = gz.Close()
	rawGz := gzBuf.Bytes()
	rawGz[len(rawGz)-5] ^= 0xff // flip CRC32 byte in gzip trailer
	if err := os.WriteFile(path, rawGz, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readCachedFeed(path, time.Hour); err == nil {
		t.Fatal("accepted cache file with corrupted gzip CRC32 trailer")
	}

	// Symlink cache path must be rejected (O_NOFOLLOW).
	realCache := filepath.Join(dir, "real.json.gz")
	seed := &ripeResp{Status: "ok"}
	seed.Data.Resources.IPv4 = []string{testPrefix1}
	if err := writeCachedFeed(realCache, seed); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "symlink.json.gz")
	if err := os.Symlink(realCache, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readCachedFeed(linkPath, time.Hour); err == nil {
		t.Fatal("accepted symlinked cache file")
	}
}

func TestCache_MissingFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "feed-ru.json.gz")

	_, _, err := readCachedFeed(path, time.Hour)
	if !errors.Is(err, errCacheMissing) {
		t.Fatalf("expected errCacheMissing, got %v", err)
	}
}

func TestFetchWithCache_FreshSuccess(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, minimalRipeBody)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	path := filepath.Join(dir, "feed-ru.json.gz")

	resp, source, err := fetchWithCache(t.Context(), srv.URL, path, time.Hour, 1, 10*time.Millisecond, 5*time.Second)
	if err != nil {
		t.Fatalf("fetchWithCache: %v", err)
	}
	if source != feedSourceFresh {
		t.Errorf("expected fresh source, got %v", source)
	}
	if len(resp.Data.Resources.IPv4) != 2 {
		t.Errorf("expected 2 v4 prefixes, got %d", len(resp.Data.Resources.IPv4))
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("cache not written: %v", err)
	}
}

func TestFetchWithCache_5xxAnd429FallBackToCache(t *testing.T) {
	t.Parallel()
	for _, code := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests, http.StatusRequestTimeout} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "upstream transient failure", code)
		}))
		t.Cleanup(srv.Close)

		dir := t.TempDir()
		path := filepath.Join(dir, "feed-ru.json.gz")

		seed := &ripeResp{Status: "ok"}
		seed.Data.Resources.IPv4 = []string{prefix10v24}
		if err := writeCachedFeed(path, seed); err != nil {
			t.Fatalf("seed cache: %v", err)
		}

		resp, source, err := fetchWithCache(t.Context(), srv.URL, path, time.Hour, 2, 5*time.Millisecond, 2*time.Second)
		if err != nil {
			t.Fatalf("HTTP %d fetchWithCache: %v", code, err)
		}
		if source != feedSourceCache {
			t.Errorf("HTTP %d expected cache source, got %v", code, source)
		}
		if len(resp.Data.Resources.IPv4) != 1 || resp.Data.Resources.IPv4[0] != prefix10v24 {
			t.Errorf("HTTP %d unexpected cache payload: %+v", code, resp.Data.Resources)
		}
	}
}

func TestFetchWithCache_4xxDoesNotFallBack(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "bad request", http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	path := filepath.Join(dir, "feed-ru.json.gz")

	seed := &ripeResp{Status: "ok"}
	seed.Data.Resources.IPv4 = []string{prefix10v24}
	if err := writeCachedFeed(path, seed); err != nil {
		t.Fatalf("seed cache: %v", err)
	}

	_, _, err := fetchWithCache(t.Context(), srv.URL, path, time.Hour, 1, 10*time.Millisecond, 5*time.Second)
	if err == nil {
		t.Fatal("expected error on 4xx, got nil")
	}
	if !strings.Contains(err.Error(), "400") {
		t.Errorf("expected 400 in error, got: %v", err)
	}
}

func TestFetchWithCache_5xxWithStaleCache(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream busy", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	path := filepath.Join(dir, "feed-ru.json.gz")

	seed := &ripeResp{Status: "ok"}
	seed.Data.Resources.IPv4 = []string{prefix10v24}
	if err := writeCachedFeed(path, seed); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	old := time.Now().Add(-14 * 24 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatalf("chtimes: %v", err)
	}

	_, _, err := fetchWithCache(t.Context(), srv.URL, path, 7*24*time.Hour, 1, 10*time.Millisecond, 5*time.Second)
	if err == nil {
		t.Fatal("expected error when fetch fails and cache is stale, got nil")
	}
}

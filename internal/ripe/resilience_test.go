package ripe

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/ioplane/georoute/internal/sourcehttp"
)

func requireFreshSnapshot(t *testing.T, opts FetchOpts) {
	t.Helper()
	body, src, _, err := FetchWithCache(t.Context(), opts)
	if err != nil || body == nil || src != SourceFresh || len(body.Data.Resources.IPv4) != 2 {
		t.Fatalf("snapshot: source=%v err=%v", src, err)
	}
}

func TestRIPEFailureBoundary(t *testing.T) {
	t.Parallel()
	zero := netip.PrefixFrom(netip.MustParseAddr("192.0.2.1"), 0).Masked().String()
	for _, tc := range []struct {
		name string
		body string
		code int
	}{
		{"unauthorized", "", 401},
		{"forbidden", "", 403},
		{"missing", "", 404},
		{"unsolicited", "", 304},
		{"malformed", "{", 200},
		{"empty", `{"status":"ok","data":{}}`, 200},
		{"bad resource", strings.Replace(minimalRipeBody, "192.0.2.0/24", "invalid", 1), 200},
		{"default", strings.Replace(minimalRipeBody, "192.0.2.0/24", zero, 1), 200},
		{"too large", "", 200},
		{"disabled", "", 503},
		{"expired", "", 503},
		{"canceled", "", 503},
		{"cancel retry", "", 429},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) == 1 {
					if _, err := io.WriteString(w, minimalRipeBody); err != nil {
						t.Errorf("response: %v", err)
					}

					return
				}
				w.WriteHeader(tc.code)
				if tc.name == "too large" {
					if _, err := io.CopyN(w, zeroReader{}, MaxBodyBytes+1); err != nil {
						t.Errorf("oversized response: %v", err)
					}

					return
				}
				if _, err := io.WriteString(w, tc.body); err != nil {
					t.Errorf("response: %v", err)
				}
			}))
			t.Cleanup(srv.Close)
			opts := FetchOpts{
				URL: srv.URL, RootCAs: serverRoots(srv), CachePath: filepath.Join(t.TempDir(), "ripe.gz"),
				CacheMaxAge: time.Hour,
				OnStale:     func(string) { t.Error("unexpected stale metric") },
			}
			requireFreshSnapshot(t, opts)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch tc.name {
			case "disabled":
				opts.CacheMaxAge = 0
			case "expired":
				old := time.Now().Add(-2 * time.Hour)
				if err := os.Chtimes(opts.CachePath, old, old); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				cancel()
			case "cancel retry":
				opts.RetryAttempts = 2
				opts.Sleep = func(context.Context, time.Duration) error {
					cancel()

					return context.Canceled
				}
			default:
				opts.RetryAttempts = 3
			}
			before, err := os.Stat(opts.CachePath)
			if err != nil {
				t.Fatal(err)
			}
			resp, src, _, err := FetchWithCache(ctx, opts)
			if err == nil || resp != nil || src != 0 || calls.Load() > 2 {
				t.Fatalf("result=%v requests=%d err=%v", src, calls.Load(), err)
			}
			if ctx.Err() != nil && !errors.Is(err, context.Canceled) {
				t.Fatalf("expected cancellation: %v", err)
			}
			after, err := os.Stat(opts.CachePath)
			if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
				t.Fatalf("cache replaced: %v", err)
			}
		})
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)

	return len(p), nil
}

func TestRIPECacheOmitsReflectedETag(t *testing.T) {
	t.Parallel()
	for _, auth := range []string{"query", "userinfo", "mixed query", "double query", "double query space"} {
		t.Run(auth, func(t *testing.T) {
			t.Parallel()
			secret := "fixture+credential/value"
			if auth == "double query space" {
				secret = "fixture credential"
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				value := r.URL.Query().Get("token")
				if auth == "userinfo" {
					_, value, _ = r.BasicAuth()
				}
				if value != secret {
					t.Error("missing fixture credential")
				}
				switch auth {
				case "mixed query":
					value = "fixture+credential%2Fvalue"
				case "double query", "double query space":
					value = url.QueryEscape(url.QueryEscape(value))
				}
				w.Header().Set("ETag", `"prefix-`+value+`-suffix"`)
				w.Header().Set("Last-Modified", "Sun, 06 Nov 1994 08:49:37 GMT")
				if _, err := io.WriteString(w, minimalRipeBody); err != nil {
					t.Error(err)
				}
			}))
			t.Cleanup(srv.Close)
			src := srv.URL + "?token=" + url.QueryEscape(secret)
			if auth == "userinfo" {
				src = strings.Replace(srv.URL, "://", "://user:"+url.QueryEscape(secret)+"@", 1)
			}
			opts := FetchOpts{URL: src, RootCAs: serverRoots(srv), CachePath: filepath.Join(t.TempDir(), "feed.gz")}
			requireFreshSnapshot(t, opts)
			got, _, err := readCached(opts.CachePath, time.Hour)
			if err != nil || got.Validators != (sourcehttp.Validators{}) {
				t.Fatalf("unexpected validators in RIPE cache: %v", err)
			}
		})
	}
}

func gzipCacheMember(t *testing.T, src, body string) []byte {
	t.Helper()
	identity, err := requestIdentity(src)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Comment = identity
	if _, err := gz.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func TestRIPERejectsConcatenatedCache(t *testing.T) {
	t.Parallel()
	const other = `{"validators":{"etag":"\"other\"","last_modified":"Sun, 06 Nov 1994 08:49:37 GMT"},
		"status":"ok","data":{"resources":{"ipv4":["203.0.113.0/24"]}}}`
	for _, tc := range []struct {
		name string
		code int
	}{
		{"conditional preload", http.StatusOK},
		{"stale fallback", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Values("If-None-Match") != nil || r.Header.Values("If-Modified-Since") != nil {
					t.Error("sent validators from a concatenated cache")
				}
				w.WriteHeader(tc.code)
				if tc.code == http.StatusOK {
					if _, err := io.WriteString(w, minimalRipeBody); err != nil {
						t.Error(err)
					}
				}
			}))
			t.Cleanup(srv.Close)
			opts := FetchOpts{
				URL: srv.URL, RootCAs: serverRoots(srv), CachePath: filepath.Join(t.TempDir(), "feed.gz"),
				CacheMaxAge: time.Hour, OnStale: func(string) { t.Error("unexpected stale metric") },
			}
			raw := gzipCacheMember(t, srv.URL, "")
			raw = append(raw, gzipCacheMember(t, srv.URL+"/other", other)...)
			if err := os.WriteFile(opts.CachePath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.code == http.StatusOK {
				requireFreshSnapshot(t, opts)

				return
			}
			resp, src, _, err := FetchWithCache(t.Context(), opts)
			if resp != nil || src != 0 || !errors.Is(err, ErrHTTP) || !errors.Is(err, ErrCacheCorrupt) {
				t.Fatalf("concatenated cache: source=%v err=%v", src, err)
			}
			after, err := os.ReadFile(opts.CachePath)
			if err != nil || !bytes.Equal(after, raw) {
				t.Fatalf("failed refresh changed cache: %v", err)
			}
		})
	}
}

func TestRIPERejectsGzipTail(t *testing.T) {
	t.Parallel()
	const src = "https://example.org/feed"
	member := gzipCacheMember(t, src, minimalRipeBody)
	for _, tc := range []struct {
		tail io.Reader
		want error
		name string
	}{
		{bytes.NewReader(gzipCacheMember(t, src, "")), ErrCacheCorrupt, "empty second member"},
		{strings.NewReader("x"), ErrCacheCorrupt, "trailing byte"},
		{iotest.ErrReader(io.ErrUnexpectedEOF), io.ErrUnexpectedEOF, "read error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := io.MultiReader(bytes.NewReader(member), tc.tail)
			if raw, err := readBoundedGzip(r, "feed.gz", ""); raw != nil || !errors.Is(err, tc.want) {
				t.Fatalf("unexpected gzip result: bytes=%d err=%v", len(raw), err)
			}
		})
	}
}

func TestRIPEConditionalCache(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"renew", "dry run", "missing", "corrupt", "changed", "etag"} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "feed.gz")
			const (
				date    = "Sun, 06 Nov 1994 08:49:37 GMT"
				renewed = "Sun, 06 Nov 1994 08:50:37 GMT"
			)
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					w.Header().Set("ETag", `"old"`)
					w.Header().Set("Last-Modified", date)
					if _, err := io.WriteString(w, minimalRipeBody); err != nil {
						t.Errorf("response: %v", err)
					}

					return
				}
				if r.Header.Get("If-None-Match") != `"old"` || r.Header.Get("If-Modified-Since") != date {
					t.Error("missing conditional headers")
				}
				var err error
				switch action {
				case "missing":
					err = os.Remove(path)
				case "corrupt":
					err = os.WriteFile(path, []byte("broken"), 0o600)
				case "changed":
					replacement := &Response{Status: "ok"}
					replacement.Data.Resources.IPv4 = []string{"203.0.113.0/24"}
					identity, identityErr := requestIdentity("https://" + r.Host + r.URL.RequestURI())
					if identityErr != nil {
						t.Errorf("identity: %v", identityErr)

						return
					}
					other := FetchOpts{CachePath: path}
					err = other.commitResponse(r.Context(), cacheFile{}, identity, generation{}, &snapshot{Response: *replacement})
				}
				if err != nil {
					t.Errorf("replace: %v", err)
				}
				w.Header().Set("ETag", `"old"`)
				if action == "etag" {
					w.Header().Set("ETag", `"new"`)
				}
				w.Header().Set("Last-Modified", renewed)
				w.WriteHeader(http.StatusNotModified)
			}))
			t.Cleanup(srv.Close)
			opts := FetchOpts{URL: srv.URL, RootCAs: serverRoots(srv), CachePath: path, CacheMaxAge: time.Hour}
			requireFreshSnapshot(t, opts)
			opts.ReadOnly = action == "dry run"
			if action == "renew" || opts.ReadOnly {
				requireFreshSnapshot(t, opts)
				got, _, err := readCached(path, time.Hour)
				want := renewed
				if opts.ReadOnly {
					want = date
				}
				if err != nil || got.Validators.ETag != `"old"` || got.Validators.LastModified != want {
					t.Fatalf("renewed cache: %+v err=%v", got, err)
				}

				return
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			body, src, _, err := FetchWithCache(t.Context(), opts)
			if action == "etag" {
				after, statErr := os.Stat(path)
				if !errors.Is(err, ErrHTTP) || statErr != nil || !os.SameFile(before, after) {
					t.Fatalf("mismatched strong ETag renewed cache: %v, %v", err, statErr)
				}
			}
			if err == nil || body != nil || src != 0 || calls.Load() != 2 {
				t.Fatalf("unsafe 304 result: source=%v requests=%d err=%v", src, calls.Load(), err)
			}
		})
	}
}

func TestRIPEBudgetFallback(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			if _, err := io.WriteString(w, minimalRipeBody); err != nil {
				t.Errorf("response: %v", err)
			}

			return
		}
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	count := 0
	opts := FetchOpts{
		URL: srv.URL, RootCAs: serverRoots(srv), CachePath: filepath.Join(t.TempDir(), "feed.gz"),
		CacheMaxAge: time.Hour, RetryAttempts: 3,
		OnStale: func(provider string) {
			if provider != "ripe" {
				t.Errorf("unexpected provider %q", provider)
			}
			count++
		},
		Sleep: func(context.Context, time.Duration) error {
			t.Error("sleep past budget")

			return context.Canceled
		},
	}
	requireFreshSnapshot(t, opts)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	resp, src, _, err := FetchWithCache(ctx, opts)
	if err != nil || src != SourceCache || resp == nil || count != 1 || calls.Load() != 2 {
		t.Fatalf("source=%v count=%d calls=%d err=%v", src, count, calls.Load(), err)
	}
	opts.PinCache = func(string, os.FileInfo, []byte) error { return io.ErrUnexpectedEOF }
	resp, src, _, err = FetchWithCache(ctx, opts)
	if !errors.Is(err, io.ErrUnexpectedEOF) || src != 0 || resp != nil || count != 1 {
		t.Fatalf("failed pin: source=%v count=%d err=%v", src, count, err)
	}
}

func TestRIPECacheExpiresDuringPin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "feed.gz")
		data := gzipCacheMember(t, "https://example.org/feed", minimalRipeBody)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		if err := os.Chtimes(path, now, now); err != nil {
			t.Fatal(err)
		}
		cache, err := openCache(path, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if closeErr := cache.dir.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		})
		pins, stale := 0, 0
		opts := FetchOpts{
			CachePath: path, CacheMaxAge: time.Hour,
			PinCache: func(string, os.FileInfo, []byte) error {
				pins++
				time.Sleep(time.Hour + time.Nanosecond)

				return nil
			},
			OnStale: func(string) { stale++ },
		}
		cause := sourcehttp.Transport(context.DeadlineExceeded, ErrHTTP)
		resp, src, _, err := opts.fallback(t.Context(), cache, "", cause)
		if !errors.Is(err, ErrCacheStale) || resp != nil || src != 0 || pins != 1 || stale != 0 {
			t.Fatalf("result=%v source=%v pins=%d stale=%d err=%v", resp, src, pins, stale, err)
		}
	})
}

func TestRIPETLSFloor(t *testing.T) {
	t.Parallel()
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := io.WriteString(w, minimalRipeBody); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		srv.TLS = &tls.Config{MinVersion: version, MaxVersion: version}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		roots := serverRoots(srv)
		opts := FetchOpts{
			URL: srv.URL, CachePath: filepath.Join(t.TempDir(), "feed.gz"), CacheMaxAge: time.Hour,
			AllowTLS12Sources: version == tls.VersionTLS12, RootCAs: roots,
		}
		requireFreshSnapshot(t, opts)
		opts.AllowTLS12Sources = false
		if version == tls.VersionTLS13 {
			opts.RootCAs = x509.NewCertPool()
		}
		resp, src, _, err := FetchWithCache(t.Context(), opts)
		if !errors.Is(err, ErrHTTP) || src != 0 || resp != nil {
			t.Fatalf("TLS failure returned a snapshot: %v %v", src, err)
		}
	}
}

func TestRIPERejectsHTTP(t *testing.T) {
	t.Parallel()
	// Cancellation prevents network access if URL validation regresses.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	const src = "http://192.0.2.1/feed"
	if resp, err := Fetch(ctx, src, "", time.Second); resp != nil || !errors.Is(err, ErrHTTP) {
		t.Fatalf("Fetch: %v, %v", resp, err)
	}
	if resp, err := FetchWithRetry(ctx, src, "", 2, 0, time.Second); resp != nil || !errors.Is(err, ErrHTTP) {
		t.Fatalf("FetchWithRetry: %v, %v", resp, err)
	}
	path := filepath.Join(t.TempDir(), "feed.gz")
	opts := FetchOpts{URL: src, CachePath: path, AllowTLS12Sources: true}
	resp, source, _, err := FetchWithCache(ctx, opts)
	if resp != nil || source != 0 || !errors.Is(err, ErrHTTP) {
		t.Fatalf("FetchWithCache: %v, %v", source, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected cache: %v", err)
	}
}

func TestRIPERedirectDiscardsMirrorValidators(t *testing.T) {
	t.Parallel()
	var originCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.URL.Path == "/mirror":
			w.Header().Set("ETag", `"mirror"`)
			w.Header().Set("Last-Modified", "Sun, 06 Nov 1994 08:49:37 GMT")
		case originCalls.Add(1) == 1:
			http.Redirect(w, req, "/mirror", http.StatusFound)

			return
		case req.Header.Values("If-None-Match") != nil || req.Header.Values("If-Modified-Since") != nil:
			t.Error("sent mirror validators to the original URL")
		}
		if _, err := io.WriteString(w, minimalRipeBody); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	opts := FetchOpts{URL: srv.URL, RootCAs: serverRoots(srv), CachePath: filepath.Join(t.TempDir(), "feed.gz")}
	requireFreshSnapshot(t, opts)
	cached, _, err := readCached(opts.CachePath, time.Hour)
	if err != nil || cached.Validators != (sourcehttp.Validators{}) {
		t.Fatalf("redirected snapshot=%v err=%v", cached, err)
	}
	requireFreshSnapshot(t, opts)
	if originCalls.Load() != 2 {
		t.Fatalf("origin requests=%d", originCalls.Load())
	}
}

func TestRIPERedirect(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("followed HTTPS downgrade")
	}))
	t.Cleanup(plain.Close)
	for _, downgrade := range []bool{false, true} {
		var calls atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			switch calls.Add(1) {
			case 1:
				w.Header().Set("ETag", `"one"`)
				w.Header().Set("Last-Modified", "Sun, 06 Nov 1994 08:49:37 GMT")
				if _, err := io.WriteString(w, minimalRipeBody); err != nil {
					t.Error(err)
				}
			case 2:
				if req.Header.Get("If-None-Match") != `"one"` || req.Header.Get("If-Modified-Since") == "" {
					t.Error("missing original validators")
				}
				http.Redirect(w, req, "/mirror", http.StatusFound)
			default:
				if req.Header.Get("If-None-Match") != "" || req.Header.Get("If-Modified-Since") != "" {
					t.Error("forwarded conditional headers")
				}
				if downgrade {
					http.Redirect(w, req, plain.URL, http.StatusFound)

					return
				}
				w.Header().Set("ETag", `"one"`)
				w.WriteHeader(http.StatusNotModified)
			}
		}))
		t.Cleanup(srv.Close)
		opts := FetchOpts{
			URL: srv.URL, RootCAs: serverRoots(srv), CachePath: filepath.Join(t.TempDir(), "feed.gz"),
			CacheMaxAge: time.Hour, RetryAttempts: 2,
		}
		requireFreshSnapshot(t, opts)
		before, err := os.Stat(opts.CachePath)
		if err != nil {
			t.Fatal(err)
		}
		resp, src, _, err := FetchWithCache(t.Context(), opts)
		if resp != nil || src != 0 || !errors.Is(err, ErrHTTP) || calls.Load() != 3 {
			t.Fatalf("downgrade=%t source=%v requests=%d err=%v", downgrade, src, calls.Load(), err)
		}
		after, err := os.Stat(opts.CachePath)
		if err != nil || !os.SameFile(before, after) {
			t.Fatalf("redirect renewed cache: %v", err)
		}
	}
}

type deadlineReader struct{}

func (deadlineReader) Read(p []byte) (int, error) {
	return copy(p, "x"), context.DeadlineExceeded
}

func TestRIPESizeOverridesTimeout(t *testing.T) {
	body := io.MultiReader(io.LimitReader(zeroReader{}, MaxBodyBytes), deadlineReader{})
	var resp Response
	err := decodeResponse(body, &resp)
	if !errors.Is(err, ErrHTTP) || sourcehttp.Transient(err) || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected permanent size failure: %v", err)
	}
}

func TestRIPECacheRejectsSymlinkBeforeParent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	outside := t.TempDir()
	child := filepath.Join(outside, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(outside, "feed.gz")
	data := &Response{Status: "ok"}
	data.Data.Resources.IPv4 = []string{"192.0.2.0/24"}
	if err := WriteCached(target, data); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	path := link + "/../feed.gz"
	if resp, _, readErr := ReadCached(path, time.Hour); resp != nil || !errors.Is(readErr, ErrCacheCorrupt) {
		t.Fatalf("read through symlink: %v", readErr)
	}
	if writeErr := WriteCached(path, data); !errors.Is(writeErr, ErrCacheCorrupt) {
		t.Fatalf("write through symlink: %v", writeErr)
	}
	after, err := os.Stat(target)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("overwrote target: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "feed.gz")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrote to lexical parent: %v", err)
	}
}

func TestRIPERevalidationPinsParent(t *testing.T) {
	t.Parallel()
	parent := filepath.Join(t.TempDir(), "nested", "cache")
	moved := parent + ".saved"
	path := filepath.Join(parent, "feed.gz")
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("ETag", `"one"`)
		if calls.Add(1) == 1 {
			if _, err := io.WriteString(w, minimalRipeBody); err != nil {
				t.Error(err)
			}

			return
		}
		if req.Header.Get("If-None-Match") != `"one"` {
			t.Error("missing conditional request")
		}
		if err := os.Rename(parent, moved); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(parent, 0o700); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusNotModified)
	}))
	t.Cleanup(srv.Close)
	opts := FetchOpts{URL: srv.URL, RootCAs: serverRoots(srv), CachePath: path}
	requireFreshSnapshot(t, opts)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	requireFreshSnapshot(t, opts)
	after, err := os.Stat(filepath.Join(moved, "feed.gz"))
	if err != nil || os.SameFile(before, after) {
		t.Fatalf("pinned cache was not renewed: %v", err)
	}
	if files, readErr := os.ReadDir(parent); readErr != nil || len(files) != 0 {
		t.Fatalf("replacement directory changed: %v, %v", files, readErr)
	}
}

package providers

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ioplane/georoute/internal/sourcehttp"
)

const (
	cachePayload = "192.0.2.0/24,UZ\n"
	modifiedDate = "Sun, 06 Nov 1994 08:49:37 GMT"
)

func openGeneration(t *testing.T, f *Fetcher, spec RequestSpec) string {
	t.Helper()
	path, cleanup, err := f.Open(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if cleanupErr := cleanup(); cleanupErr != nil {
		t.Fatal(cleanupErr)
	}

	return path
}

func expireReference(t *testing.T, dir string) string {
	t.Helper()
	ref := cacheRef(t, dir)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(ref, old, old); err != nil {
		t.Fatal(err)
	}

	return ref
}

func TestMissingCacheReference(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ref := filepath.Join(dir, "missing.ref")
	entry, err := readCacheEntry(ref)
	if entry != nil || !errors.Is(err, errCacheMiss) {
		t.Fatalf("missing reference: entry=%v err=%v", entry, err)
	}
	f := NewFetcher(dir, "", time.Second, false, false)
	path, err := f.useCached(t.Context(), RequestSpec{}, ref, &cacheEntry{}, nil)
	if path != "" || !errors.Is(err, ErrFormat) {
		t.Fatalf("missing generation: path=%q err=%v", path, err)
	}
}

func TestRedactedProviderErrorDropsCause(t *testing.T) {
	t.Parallel()
	const secret = "fixture+credential/value"
	token := mustToken(t, secret)
	cause := errors.New("rejected " + secret)
	err := redactProviderError(cause, token)
	if err == nil || err.Error() != token.Redact(cause.Error()) || errors.Is(err, cause) {
		t.Fatal("redacted error changed the message or retained the original cause")
	}
}

func TestCacheOmitsReflectedETag(t *testing.T) {
	t.Parallel()
	const mixed = "fixture+credential%2Fvalue"
	for _, auth := range []string{
		"bearer", "header", "query", "escaped query", "mixed query", "double query", "double query space",
	} {
		t.Run(auth, func(t *testing.T) {
			t.Parallel()
			secret := "fixture+credential/value"
			if auth == "double query space" {
				secret = "fixture credential"
			}
			double := url.QueryEscape(url.QueryEscape(secret))
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				value := strings.TrimPrefix(req.Header.Get(authorizationHeader), "Bearer ")
				if value == "" {
					value = req.URL.Query().Get(tokenQueryParam)
				}
				if value != secret {
					t.Error("missing fixture credential")
				}
				switch auth {
				case "escaped query":
					value = url.QueryEscape(value)
				case "mixed query":
					value = mixed
				case "double query", "double query space":
					value = double
				}
				w.Header().Set("ETag", `W/"prefix-`+value+`-suffix"`)
				w.Header().Set("Last-Modified", modifiedDate)
				if _, err := io.WriteString(w, cachePayload); err != nil {
					t.Error(err)
				}
			}))
			t.Cleanup(srv.Close)
			f := NewFetcher(t.TempDir(), "", time.Second, false, true)
			spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "ipinfo", CacheTTL: time.Hour, Validate: validateFixture}
			switch auth {
			case "bearer":
				spec.Token = mustToken(t, secret)
				spec.BearerAuth = true
			case "header":
				spec.Headers = map[string]string{authorizationHeader: "Bearer " + secret}
			default:
				spec.URLOrPath += "?token=" + url.QueryEscape(secret)
			}
			openGeneration(t, f, spec)
			ref := cacheRef(t, f.CacheDir)
			raw, err := os.ReadFile(ref)
			if err != nil || bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte(mixed)) ||
				bytes.Contains(raw, []byte(url.QueryEscape(secret))) || bytes.Contains(raw, []byte(double)) {
				t.Fatalf("unsafe cache reference: %v", err)
			}
			entry, err := readCacheEntry(ref)
			if err != nil || entry.validators != (sourcehttp.Validators{}) {
				t.Fatalf("unexpected cached validators: %v", err)
			}
		})
	}
}

func TestUnconditionalRefreshAfterFilteredETag(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", modifiedDate)
		if req.Header.Values("If-None-Match") != nil || req.Header.Values("If-Modified-Since") != nil {
			t.Error("unexpected conditional refresh after filtered ETag")
			w.WriteHeader(http.StatusNotModified)

			return
		}
		if _, err := io.WriteString(w, cachePayload); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	spec := RequestSpec{
		URLOrPath: srv.URL + "?version=1", CacheKey: "geofeed", CacheTTL: time.Minute, Validate: validateFixture,
	}
	openGeneration(t, f, spec)
	for range 2 {
		expireReference(t, f.CacheDir)
		openGeneration(t, f, spec)
	}
	if calls.Load() != 3 {
		t.Fatalf("requests=%d, want initial fetch and two refreshes", calls.Load())
	}
}

func TestCacheRejectsUnavailableETagCredential(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)

			return
		}
		w.Header().Set("ETag", `"fixture-credential"`)
		if _, err := io.WriteString(w, cachePayload); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "ipinfo", CacheTTL: time.Hour, Validate: validateFixture}
	spec.Token = mustToken(t, "fixture-credential")
	f.Policy.Retry.Attempts = 2
	f.Policy.Retry.Sleep = func(context.Context, time.Duration) error {
		spec.Token.Zero()

		return nil
	}
	requireOpenFailure(t, f, spec, ErrConfig)
	requireEmptyDir(t, f.CacheDir)
}

func TestConditionalCache(t *testing.T) {
	t.Parallel()
	for _, damage := range []string{
		"none", "missing", "corrupt", "reference", "changed", "invalid validator", "parser", "etag", "same inode",
		"empty 304", "weak etag", "replaced during validation", "same inode after read",
	} {
		t.Run(damage, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					w.Header().Set("ETag", `"one"`)
					w.Header().Set("Last-Modified", modifiedDate)
					if _, err := io.WriteString(w, cachePayload); err != nil {
						t.Errorf("write: %v", err)
					}

					return
				}
				if r.Header.Get("If-None-Match") != `"one"` || r.Header.Get("If-Modified-Since") != modifiedDate {
					t.Error("request lost validators")
				}
				damageGeneration(t, dir, damage)
				switch damage {
				case "empty 304":
					w.WriteHeader(http.StatusNotModified)

					return
				case "weak etag":
					w.Header().Set("ETag", `W/"one"`)
				case "etag":
					w.Header().Set("ETag", `"two"`)
				case "invalid validator":
					w.Header().Set("ETag", "*")
				default:
					w.Header().Set("ETag", `"one"`)
				}
				w.WriteHeader(http.StatusNotModified)
			}))
			t.Cleanup(srv.Close)
			f := NewFetcher(dir, "", time.Second, false, true)
			f.Policy.MaxStaleAge = 2 * time.Hour
			f.Policy.OnStale = func(string) { t.Error("304 counted as stale") }
			spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "geofeed", CacheTTL: time.Minute, Validate: validateFixture}
			blob := openGeneration(t, f, spec)
			ref := expireReference(t, dir)
			before := cacheFiles(t, dir)
			record, readErr := os.ReadFile(ref)
			if readErr != nil {
				t.Fatal(readErr)
			}
			validations := 0
			spec.Validate = func(r *io.SectionReader) error {
				validations++
				switch damage {
				case "same inode":
					if err := os.WriteFile(blob, []byte("192.0.2.0/24,DE\n"), cacheFileMode); err != nil {
						t.Fatal(err)
					}
				case "same inode after read":
					if err := validateFixture(r); err != nil {
						t.Fatal(err)
					}
					info := before[blob]
					if err := os.WriteFile(blob, []byte("192.0.2.0/24,DE\n"), cacheFileMode); err != nil {
						t.Fatal(err)
					}
					if err := os.Chtimes(blob, info.ModTime(), info.ModTime()); err != nil {
						t.Fatal(err)
					}
					after, statErr := os.Lstat(blob)
					if statErr != nil || !os.SameFile(info, after) || after.Size() != info.Size() ||
						!after.ModTime().Equal(info.ModTime()) {
						t.Fatalf("mutation changed blob metadata: %v", statErr)
					}

					return nil
				case "replaced during validation":
					if err := validateFixture(r); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(blob+".new", []byte(cachePayload), cacheFileMode); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(blob+".new", blob); err != nil {
						t.Fatal(err)
					}

					return nil
				case "parser":
					return ErrFormat
				}

				return validateFixture(r)
			}
			if damage != "none" {
				path, cleanup, err := f.Open(t.Context(), spec)
				if damage == "same inode" || damage == "same inode after read" || damage == "replaced during validation" {
					if validations != 1 || !errors.Is(err, ErrFormat) {
						t.Fatalf("mutation: validations=%d err=%v", validations, err)
					}
					if got, loadErr := os.ReadFile(ref); loadErr != nil || !bytes.Equal(got, record) {
						t.Fatalf("changed reference: %x, %v", got, loadErr)
					}
				}
				if err == nil || path != "" || cleanup != nil || calls.Load() != 2 {
					t.Fatalf("unsafe 304: path=%q err=%v requests=%d", path, err, calls.Load())
				}
				info, statErr := os.Stat(ref)
				if statErr != nil || !os.SameFile(before[ref], info) {
					t.Fatalf("renewed broken generation: %v", statErr)
				}

				return
			}
			if openGeneration(t, f, spec) != blob || validations != 1 {
				t.Fatal("304 must reuse and validate the blob exactly once")
			}
			entry, err := readCacheEntry(ref)
			if err != nil || entry == nil || entry.validators.ETag != `"one"` ||
				entry.validators.LastModified != modifiedDate || time.Since(entry.updated) >= time.Minute {
				t.Fatalf("renewal: %+v, %v", entry, err)
			}
			after := cacheFiles(t, dir)
			if !os.SameFile(before[blob], after[blob]) || os.SameFile(before[ref], after[ref]) {
				t.Fatal("expected only an atomic reference replacement")
			}
			f.DryRun = true
			openGeneration(t, f, spec)
			if calls.Load() != 2 {
				t.Fatal("renewal did not reset TTL")
			}
			assertCacheUnchanged(t, dir, after)
		})
	}
}

func TestReplayUncachedDownload(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		key    string
		ttl    time.Duration
		cancel bool
	}{
		{"empty key", "", time.Hour, false},
		{"zero TTL", "geofeed", 0, false},
		{"negative TTL", "geofeed", -time.Second, false},
		{"cancel during validation", "", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				if _, err := io.WriteString(w, cachePayload); err != nil {
					t.Error(err)
				}
			}))
			t.Cleanup(srv.Close)
			f := NewFetcher(t.TempDir(), "", time.Second, false, true)
			t.Cleanup(f.Client.CloseIdleConnections)
			f.Passes = &Passes{}
			t.Cleanup(func() { closePasses(t, f.Passes) })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			parses := 0
			spec := RequestSpec{URLOrPath: srv.URL, CacheKey: tc.key, CacheTTL: tc.ttl}
			spec.Validate = func(r *io.SectionReader) error {
				parses++
				if tc.cancel {
					cancel()
				}

				return validateFixture(r)
			}
			err := f.Parse(ctx, spec)
			if tc.cancel {
				if !errors.Is(err, context.Canceled) || parses != 1 || len(f.Passes.files) != 0 {
					t.Fatalf("canceled parse: parses=%d pins=%d err=%v", parses, len(f.Passes.files), err)
				}
				requireEmptyDir(t, f.CacheDir)

				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = f.Passes.Replay(ctx); err != nil {
				t.Fatal(err)
			}
			if err = f.Passes.Verify(ctx); err != nil || parses != 2 || requests.Load() != 1 {
				t.Fatalf("parses=%d requests=%d err=%v", parses, requests.Load(), err)
			}
			closePasses(t, f.Passes)
			requireEmptyDir(t, f.CacheDir)
		})
	}
}

func TestReplayReplacedUncachedDownload(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, cachePayload); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	t.Cleanup(f.Client.CloseIdleConnections)
	f.Passes = &Passes{}
	t.Cleanup(func() { closePasses(t, f.Passes) })
	if err := f.Parse(t.Context(), RequestSpec{URLOrPath: srv.URL, Validate: validateFixture}); err != nil {
		t.Fatal(err)
	}
	path := f.Passes.files[0].path
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(cachePayload), cacheFileMode); err != nil {
		t.Fatal(err)
	}
	if err := f.Passes.Replay(t.Context()); !errors.Is(err, ErrFormat) {
		t.Fatalf("replayed replacement: %v", err)
	}
	if err := f.Passes.Close(); err == nil {
		t.Fatal("missing cleanup error")
	}
	closePasses(t, f.Passes)
	if got, err := os.ReadFile(path); err != nil || string(got) != cachePayload {
		t.Fatalf("replacement changed: %q, %v", got, err)
	}
}

func TestReplayRevalidatedAndStaleBlobs(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusNotModified, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("ETag", `"one"`)
				if calls.Add(1) == 1 {
					if _, err := io.WriteString(w, cachePayload); err != nil {
						t.Error(err)
					}

					return
				}
				if r.Header.Get("If-None-Match") != `"one"` {
					t.Error("missing validator")
				}
				w.WriteHeader(status)
			}))
			t.Cleanup(srv.Close)
			f := NewFetcher(t.TempDir(), "", time.Second, false, true)
			f.Policy.MaxStaleAge = 2 * time.Hour
			spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "geofeed", CacheTTL: time.Minute, Validate: validateFixture}
			blob := openGeneration(t, f, spec)
			expireReference(t, f.CacheDir)
			f.Passes = &Passes{}
			t.Cleanup(func() { closePasses(t, f.Passes) })
			parses := 0
			spec.Validate = func(r *io.SectionReader) error {
				parses++

				return validateFixture(r)
			}
			if err := f.Parse(t.Context(), spec); err != nil || parses != 1 {
				t.Fatalf("discovery: parses=%d err=%v", parses, err)
			}
			if err := f.Passes.Replay(t.Context()); err != nil || parses != 2 || calls.Load() != 2 {
				t.Fatalf("replay: parses=%d requests=%d err=%v", parses, calls.Load(), err)
			}
			info, err := os.Stat(blob)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(blob, []byte("192.0.2.0/24,DE\n"), cacheFileMode); err != nil {
				t.Fatal(err)
			}
			if err = os.Chtimes(blob, info.ModTime(), info.ModTime()); err != nil {
				t.Fatal(err)
			}
			if err = f.Passes.Verify(t.Context()); !errors.Is(err, ErrFormat) {
				t.Fatalf("accepted changed blob: %v", err)
			}
		})
	}
}

func damageGeneration(t *testing.T, dir, damage string) {
	t.Helper()
	pattern := "*.blob"
	if damage == "reference" || damage == "changed" {
		pattern = "*.ref"
	}
	files, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil || len(files) != 1 {
		t.Errorf("generation: %v %v", files, err)

		return
	}
	switch damage {
	case "missing":
		err = os.Remove(files[0])
	case "changed":
		entry, readErr := readCacheEntry(files[0])
		if readErr != nil || entry == nil {
			t.Errorf("read generation: %v", readErr)

			return
		}
		record, encodeErr := encodeReference(files[0], entry.digest[:], sourcehttp.Validators{ETag: `"newer"`})
		if encodeErr != nil {
			t.Errorf("encode generation: %v", encodeErr)

			return
		}
		err = os.WriteFile(files[0], record, cacheFileMode)
	case "corrupt", "reference":
		err = os.WriteFile(files[0], []byte("changed"), cacheFileMode)
	}
	if err != nil {
		t.Errorf("damage: %v", err)
	}
}

func TestProviderStalePolicy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		maxAge time.Duration
		stale  bool
	}{
		{"timeout", 408, 2 * time.Hour, true},
		{"rate limit", 429, 2 * time.Hour, true},
		{"server error", 503, 2 * time.Hour, true},
		{"expired", 503, time.Minute, false},
		{"disabled", 503, 0, false},
		{"unauthorized", 401, 2 * time.Hour, false},
		{"forbidden", 403, 2 * time.Hour, false},
		{"missing", 404, 2 * time.Hour, false},
		{"unsolicited", 304, 2 * time.Hour, false},
		{"bad content", 200, 2 * time.Hour, false},
		{"empty", 200, 2 * time.Hour, false},
		{"oversized", 200, 2 * time.Hour, false},
		{"new token", 503, 2 * time.Hour, false},
		{"corrupt", 503, 2 * time.Hour, false},
		{"canceled", 503, 2 * time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) == 1 {
					if _, err := io.WriteString(w, cachePayload); err != nil {
						t.Errorf("write: %v", err)
					}

					return
				}
				w.Header().Set("Retry-After", "120")
				w.WriteHeader(tc.status)
				if tc.name == "bad content" || tc.name == "oversized" {
					if _, err := io.WriteString(w, strings.Repeat("x", 128)); err != nil {
						t.Errorf("write: %v", err)
					}
				}
			}))
			t.Cleanup(srv.Close)
			f := NewFetcher(t.TempDir(), "", time.Second, false, true)
			f.Policy.MaxStaleAge = tc.maxAge
			f.Policy.Retry.Attempts = 3
			f.Policy.Retry.Sleep = func(context.Context, time.Duration) error {
				t.Error("unexpected retry")

				return context.Canceled
			}
			count := 0
			f.Policy.OnStale = func(provider string) {
				if provider != "geofeed" {
					t.Errorf("unexpected provider %q", provider)
				}
				count++
			}
			spec := RequestSpec{
				URLOrPath: srv.URL + "?token=first", CacheKey: "geofeed", CacheTTL: time.Minute,
				Validate: func(r *io.SectionReader) error {
					_, err := ParseGeofeedCSV(r, "UZ")

					return err
				},
			}
			blob := openGeneration(t, f, spec)
			expireReference(t, f.CacheDir)
			switch tc.name {
			case "corrupt":
				damageGeneration(t, f.CacheDir, tc.name)
			case "new token":
				spec.URLOrPath = srv.URL + "?token=rotated"
			case "oversized":
				f.MaxBytes = 32
			}
			before := cacheFiles(t, f.CacheDir)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			if tc.name == "canceled" {
				cancel()
			}
			path, done, err := f.Open(ctx, spec)
			if tc.stale {
				if err != nil || path != blob || count != 1 {
					t.Fatalf("stale result: %q count=%d err=%v", path, count, err)
				}
				if cleanupErr := done(); cleanupErr != nil {
					t.Fatal(cleanupErr)
				}
			} else if err == nil || path != "" || done != nil || count != 0 {
				t.Fatalf("invalid fallback: %q count=%d err=%v", path, count, err)
			}
			assertCacheUnchanged(t, f.CacheDir, before)
		})
	}
}

func TestDefaultTransportProxy(t *testing.T) {
	t.Parallel()
	f := NewFetcher("", "", time.Second, false, false)
	transport, ok := f.Client.Transport.(*http.Transport)
	if !ok || reflect.ValueOf(transport.Proxy).Pointer() != reflect.ValueOf(http.ProxyFromEnvironment).Pointer() {
		t.Fatal("default source transport must use http.ProxyFromEnvironment")
	}
}

func TestProviderTLSFloor(t *testing.T) {
	t.Parallel()
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := io.WriteString(w, cachePayload); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		srv.TLS = &tls.Config{MinVersion: version, MaxVersion: version}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		dir := t.TempDir()
		spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "geofeed", CacheTTL: time.Minute, Validate: validateFixture}
		for _, legacy := range []bool{true, false} {
			p := Policy{AllowTLS12Sources: legacy, MaxStaleAge: 2 * time.Hour}
			f := p.NewFetcher(dir, "", time.Second, false, false)
			roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
			f.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
			if !legacy && version == tls.VersionTLS12 {
				before := cacheFiles(t, dir)
				requireOpenFailure(t, f, spec, ErrDownload)
				assertCacheUnchanged(t, dir, before)

				continue
			}
			openGeneration(t, f, spec)
			expireReference(t, dir)
		}
	}
}

type timeoutTransport struct{}

func (timeoutTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, context.DeadlineExceeded
}

func TestVRPRequestTimeout(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, `{"roas":[{"asn":"AS64496","prefix":"192.0.2.0/24","maxLength":25}]}`); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	if _, err := FetchVRPTable(t.Context(), f, srv.URL, 0); err != nil {
		t.Fatal(err)
	}
	expireReference(t, f.CacheDir)
	before := cacheFiles(t, f.CacheDir)
	f.Client.Transport = timeoutTransport{}
	f.Policy.MaxStaleAge = 2 * time.Hour
	var wait time.Duration
	f.Policy.Retry = sourcehttp.Retry{Attempts: 2, Sleep: func(_ context.Context, delay time.Duration) error {
		wait = delay

		return nil
	}}
	table, err := FetchVRPTable(t.Context(), f, srv.URL, 0)
	if err != nil || table.Len() != 1 || wait <= 0 {
		t.Fatalf("VRP fallback: wait=%s err=%v", wait, err)
	}
	f.Policy.MaxStaleAge = time.Minute
	if _, err := FetchVRPTable(t.Context(), f, srv.URL, 0); !errors.Is(err, ErrDownload) {
		t.Fatalf("VRP age limit: %v", err)
	}
	assertCacheUnchanged(t, f.CacheDir, before)
}

func TestMonthlyProbeRespectsRetryBudget(t *testing.T) {
	t.Parallel()
	var probes, downloads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodHead {
			if probes.Add(1) > 1 {
				w.Header().Set("Retry-After", "120")
				w.WriteHeader(http.StatusTooManyRequests)
			}

			return
		}
		downloads.Add(1)
		if _, err := io.WriteString(w, cachePayload); err != nil {
			t.Errorf("response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	f.Policy.MaxStaleAge = 2 * time.Hour
	f.Policy.Retry.Attempts = 2
	spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "dbip-country", CacheTTL: time.Minute, Validate: validateFixture}
	spec.probe = true
	blob := openGeneration(t, f, spec)
	expireReference(t, f.CacheDir)
	before := cacheFiles(t, f.CacheDir)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	got, done, err := f.Open(ctx, spec)
	if err != nil || got != blob || probes.Load() != 2 || downloads.Load() != 1 {
		t.Fatalf("result=%q probes=%d downloads=%d err=%v", got, probes.Load(), downloads.Load(), err)
	}
	if cleanupErr := done(); cleanupErr != nil {
		t.Fatal(cleanupErr)
	}
	assertCacheUnchanged(t, f.CacheDir, before)
}

func monthlyDBIPConfig(t *testing.T, baseURL string) DBIPConfig {
	t.Helper()
	asn := filepath.Join(t.TempDir(), "asn.csv")
	if err := os.WriteFile(asn, []byte("198.51.100.0,198.51.100.255,64500,Example\n"), cacheFileMode); err != nil {
		t.Fatal(err)
	}

	return DBIPConfig{
		Now: time.Date(2026, time.January, 31, 0, 0, 0, 0, time.UTC), CacheTTL: time.Minute,
		BaseURL: baseURL, ASNURL: asn, TargetCountry: "UZ",
	}
}

func TestDBIPDryRunPreviousMonth(t *testing.T) {
	t.Parallel()
	archive := gzipBytes(t, "198.51.100.0,198.51.100.255,UZ\n")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		switch {
		case req.Method == http.MethodHead && req.URL.Path == "/dbip-country-lite-2026-01.csv.gz":
			w.WriteHeader(http.StatusNotFound)
		case req.Method == http.MethodGet && req.URL.Path == "/dbip-country-lite-2025-12.csv.gz":
			if _, err := w.Write(archive); err != nil {
				t.Error(err)
			}
		default:
			t.Errorf("unexpected request: %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	cfg := monthlyDBIPConfig(t, srv.URL)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	if _, err := FetchDBIP(t.Context(), f, cfg); err != nil {
		t.Fatal(err)
	}
	before := cacheFiles(t, f.CacheDir)
	f.DryRun = true
	snap, err := FetchDBIP(t.Context(), f, cfg)
	if err != nil || snap == nil || len(snap.Observations) != 1 || snap.Observations[0].Country != "UZ" {
		t.Fatalf("dry-run snapshot=%v err=%v", snap, err)
	}
	assertCacheUnchanged(t, f.CacheDir, before)
	expireReference(t, f.CacheDir)
	before = cacheFiles(t, f.CacheDir)
	snap, err = FetchDBIP(t.Context(), f, cfg)
	if snap != nil || !errors.Is(err, ErrDownload) || calls.Load() != 2 {
		t.Fatalf("expired archive: snapshot=%v requests=%d err=%v", snap, calls.Load(), err)
	}
	assertCacheUnchanged(t, f.CacheDir, before)
}

func TestDBIPDryRunExpiredCurrentMonth(t *testing.T) {
	t.Parallel()
	current := gzipBytes(t, "192.0.2.0,192.0.2.255,UZ\n")
	previous := gzipBytes(t, "198.51.100.0,198.51.100.255,UZ\n")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotFound)

			return
		}
		data := current
		if req.URL.Path == "/dbip-country-lite-2025-12.csv.gz" {
			data = previous
		}
		if _, err := w.Write(data); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	cfg := monthlyDBIPConfig(t, srv.URL)
	spec := RequestSpec{CacheKey: "dbip-country", CacheTTL: cfg.CacheTTL, Validate: validateFixture}
	spec.URLOrPath = srv.URL + "/dbip-country-lite-2026-01.csv.gz"
	blob := openGeneration(t, f, spec)
	expireReference(t, f.CacheDir)
	if _, err := FetchDBIP(t.Context(), f, cfg); err != nil {
		t.Fatal(err)
	}
	f.DryRun = true
	calls.Store(0)
	before := cacheFilesCount(t, f.CacheDir, 5)
	snap, err := FetchDBIP(t.Context(), f, cfg)
	if err != nil || snap == nil || len(snap.Observations) != 1 ||
		snap.Observations[0].Prefix.String() != "198.51.100.0/24" || calls.Load() != 0 {
		t.Fatalf("dry-run snapshot=%v requests=%d err=%v", snap, calls.Load(), err)
	}
	assertCacheUnchanged(t, f.CacheDir, before)
	if err = os.WriteFile(blob, []byte("broken"), cacheFileMode); err != nil {
		t.Fatal(err)
	}
	before = cacheFilesCount(t, f.CacheDir, 5)
	snap, err = FetchDBIP(t.Context(), f, cfg)
	if !errors.Is(err, ErrFormat) || snap != nil || calls.Load() != 0 {
		t.Fatalf("corrupt archive: snapshot=%v requests=%d err=%v", snap, calls.Load(), err)
	}
	assertCacheUnchanged(t, f.CacheDir, before)
}

func TestRefreshReplacesValidators(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch hit := hits.Add(1); hit {
		case 1:
			w.Header().Set("ETag", `"one"`)
		case 2:
			if req.Header.Get("If-None-Match") != `"one"` {
				t.Error("missing first validator")
			}
			w.Header().Set("Last-Modified", modifiedDate)
		default:
			if req.Header.Get("If-None-Match") != "" || req.Header.Get("If-Modified-Since") != modifiedDate {
				t.Error("validators crossed generations")
			}
			w.Header().Set("Last-Modified", modifiedDate)
			if hit == 4 {
				w.Header().Set("Last-Modified", "Sun, 06 Nov 1994 08:49:38 GMT")
			}
			w.WriteHeader(http.StatusNotModified)

			return
		}
		if _, err := io.WriteString(w, cachePayload); err != nil {
			t.Errorf("response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "geofeed", CacheTTL: time.Minute, Validate: validateFixture}
	for range 3 {
		openGeneration(t, f, spec)
		expireReference(t, f.CacheDir)
	}
	before := cacheFiles(t, f.CacheDir)
	requireOpenFailure(t, f, spec, ErrDownload)
	assertCacheUnchanged(t, f.CacheDir, before)
	if hits.Load() != 4 {
		t.Fatalf("requests=%d", hits.Load())
	}
}

func TestProviderRedirectDiscardsMirrorValidators(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch calls.Add(1) {
		case 1:
			http.Redirect(w, req, "/mirror", http.StatusFound)

			return
		case 2:
			w.Header().Set("ETag", `"mirror"`)
			w.Header().Set("Last-Modified", modifiedDate)
		default:
			if req.URL.Path != "/" || req.Header.Values("If-None-Match") != nil ||
				req.Header.Values("If-Modified-Since") != nil {
				t.Error("expected an unconditional request to the original URL")
			}
		}
		if _, err := io.WriteString(w, cachePayload); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "geofeed", CacheTTL: time.Minute, Validate: validateFixture}
	openGeneration(t, f, spec)
	expireReference(t, f.CacheDir)
	openGeneration(t, f, spec)
	if calls.Load() != 3 {
		t.Fatalf("requests=%d", calls.Load())
	}
}

func TestProviderRedirectRejects304(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.Header().Set("ETag", `"one"`)
			w.Header().Set("Last-Modified", modifiedDate)
			if _, err := io.WriteString(w, cachePayload); err != nil {
				t.Error(err)
			}
		case 2:
			if req.Header.Get("If-None-Match") != `"one"` || req.Header.Get("If-Modified-Since") != modifiedDate {
				t.Error("missing original validators")
			}
			http.Redirect(w, req, "/mirror", http.StatusFound)
		default:
			if req.URL.Path != "/mirror" || req.Header.Get("If-None-Match") != "" || req.Header.Get("If-Modified-Since") != "" {
				t.Error("unexpected redirect target or forwarded validators")
			}
			w.Header().Set("ETag", `"one"`)
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	f.Policy.MaxStaleAge = 2 * time.Hour
	f.Policy.Retry.Attempts = 2
	spec := RequestSpec{URLOrPath: srv.URL, CacheKey: "geofeed", CacheTTL: time.Minute, Validate: validateFixture}
	openGeneration(t, f, spec)
	expireReference(t, f.CacheDir)
	before := cacheFiles(t, f.CacheDir)
	requireOpenFailure(t, f, spec, ErrDownload)
	if calls.Load() != 3 {
		t.Fatalf("requests=%d", calls.Load())
	}
	assertCacheUnchanged(t, f.CacheDir, before)
}

type oversizedTimeout struct{}

func (oversizedTimeout) Read(p []byte) (int, error) {
	return copy(p, "excess"), context.DeadlineExceeded
}

func TestProviderSizeOverridesTimeout(t *testing.T) {
	t.Parallel()
	f := NewFetcher(t.TempDir(), "", time.Second, false, false)
	f.MaxBytes = 5
	err := f.copyBody(oversizedTimeout{}, io.Discard, "example.org")
	if !errors.Is(err, ErrDownload) || sourcehttp.Transient(err) || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected permanent size failure: %v", err)
	}
}

type oversizedIPInfoTransport struct {
	length int64
	calls  atomic.Int32
	reads  atomic.Int32
}

func (tr *oversizedIPInfoTransport) Read([]byte) (int, error) {
	tr.reads.Add(1)

	return 0, context.DeadlineExceeded
}

func (tr *oversizedIPInfoTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.calls.Add(1)
	var body io.Reader = tr
	if tr.length < 0 {
		body = io.MultiReader(bytes.NewReader(make([]byte, ipinfoMaxAPIBodyBytes)), oversizedTimeout{})
	}

	return &http.Response{
		StatusCode: http.StatusOK, Request: req, Body: io.NopCloser(body), ContentLength: tr.length,
	}, nil
}

func TestIPInfoSizeOverridesTimeout(t *testing.T) {
	checkIPInfoSizeFailure(t, -1)
}

func TestIPInfoDeclaredSizeOverridesEarlyTimeout(t *testing.T) {
	t.Parallel()
	checkIPInfoSizeFailure(t, ipinfoMaxAPIBodyBytes+1)
}

func checkIPInfoSizeFailure(t *testing.T, length int64) {
	t.Helper()
	tr := &oversizedIPInfoTransport{length: length}
	f := NewFetcher(t.TempDir(), "", time.Second, false, false)
	f.Client.Transport = tr
	f.Policy.Retry.Attempts = 2
	f.Policy.Retry.Sleep = func(context.Context, time.Duration) error {
		t.Error("unexpected retry after oversized body")

		return context.Canceled
	}
	tok := mustToken(t, "ipinfo_fixture_token")
	body, err := doIPInfoJSONRequest(t.Context(), f, http.MethodGet, "https://example.org/AS64500/json", nil, tok)
	if body != nil || !errors.Is(err, ErrDownload) || sourcehttp.Transient(err) ||
		!strings.Contains(err.Error(), "exceeds") || tr.calls.Load() != 1 || tr.reads.Load() != 0 {
		t.Fatalf("body=%d requests=%d early reads=%d err=%v", len(body), tr.calls.Load(), tr.reads.Load(), err)
	}
}

func TestProviderRejectsHTTPSDowngrade(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("followed HTTPS downgrade")
	}))
	t.Cleanup(plain.Close)
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		http.Redirect(w, req, plain.URL, http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	f := NewFetcher(t.TempDir(), "", time.Second, false, true)
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	f.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
	requireOpenFailure(t, f, RequestSpec{URLOrPath: srv.URL}, ErrDownload)
	if calls.Load() != 1 {
		t.Fatalf("requests=%d", calls.Load())
	}
	requireEmptyDir(t, f.CacheDir)
}

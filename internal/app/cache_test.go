package app

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/ioplane/georoute/internal/providers"
	"github.com/ioplane/georoute/internal/telemetry"
)

func TestSourcesCachePathConflicts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	lock := filepath.Join(dir, providers.CacheLockName)
	fs := flag.NewFlagSet("cache", flag.ContinueOnError)
	var (
		f       Flags
		version bool
	)
	RegisterMainFlags(fs, &f, &version)
	if err := fs.Parse([]string{"--sources=rir", "--sources-cache-dir=" + dir, "--lock-file=" + lock}); err != nil {
		t.Fatal(err)
	}
	f.ApplyDefaults()
	assertPathConflict(t, f, "--sources-cache-dir", "--lock-file")
	assertMissing(t, lock)

	f.LockFile = filepath.Join(dir, "runtime.lock")
	for _, name := range []string{providers.CacheLockName, "cache.ref", "cache.blob"} {
		f.TargetOutput = filepath.Join(dir, name)
		assertPathConflict(t, f, "--sources-cache-dir", "--target-output")
	}
}

func TestCacheLockAliases(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	lock := filepath.Join(dir, providers.CacheLockName)
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "runtime.lock")
	if err := os.Link(lock, alias); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(t.TempDir(), "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "alias")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sources-cache-dir", "bgptools-cache-dir"} {
		var f Flags
		fs := flag.NewFlagSet("cache", flag.ContinueOnError)
		RegisterMainFlags(fs, &f, new(bool))
		if err := fs.Parse([]string{"--" + name + "=" + dir, "--lock-file=" + alias}); err != nil {
			t.Fatal(err)
		}
		f.ApplyDefaults()
		assertPathConflict(t, f, "--"+name, "--lock-file")

		f.LockFile = lock
		if err := fs.Set(name, link+"/.."); err != nil {
			t.Fatal(err)
		}
		if err := f.CheckArtifactPaths(); !errors.Is(err, ErrInvalidStartup) || !strings.Contains(err.Error(), "--"+name) {
			t.Fatalf("accepted cache alias for %s: %v", name, err)
		}
	}
	f := Flags{BGPToolsCache: dir, LockFile: filepath.Join(dir, "runtime.lock")}
	f.Multi.SourcesCacheDir = dir + "/."
	if err := f.CheckArtifactPaths(); err != nil {
		t.Fatalf("shared cache with separate run lock: %v", err)
	}
}

func TestCacheDurations(t *testing.T) {
	t.Parallel()
	const (
		legacy  = "GEOROUTE_CACHE_MAX_AGE"
		refresh = "GEOROUTE_CACHE_REFRESH_TTL"
		stale   = "GEOROUTE_CACHE_MAX_STALE_AGE"
	)
	for _, tc := range []struct {
		env     map[string]string
		wantErr error
		name    string
		args    []string
		ttl     time.Duration
		age     time.Duration
	}{
		{name: "defaults", age: DefaultCacheMaxAge},
		{name: "disable CLI", args: []string{"--cache-max-stale-age=0"}, env: map[string]string{stale: "1h"}},
		{name: "disable env", env: map[string]string{stale: "0s"}},
		{name: "legacy CLI", args: []string{"--cache-max-age=2h"}, ttl: 2 * time.Hour, age: 2 * time.Hour},
		{name: "legacy env", env: map[string]string{legacy: "1h"}, ttl: time.Hour, age: time.Hour},
		{name: "CLI and env", args: []string{"--cache-refresh-ttl=1m"}, env: map[string]string{
			refresh: "3m", stale: "2h",
		}, ttl: time.Minute, age: 2 * time.Hour},
		{name: "env and CLI", args: []string{"--cache-max-stale-age=2h"}, env: map[string]string{
			refresh: "3m", stale: "1h",
		}, ttl: 3 * time.Minute, age: 2 * time.Hour},
		{name: "CLI conflict", args: []string{"--cache-max-age=0", "--cache-refresh-ttl=1h"}, wantErr: ErrInvalidStartup},
		{name: "env conflict", env: map[string]string{legacy: "1h", stale: "2h"}, wantErr: ErrInvalidStartup},
		{
			name: "mixed conflict", args: []string{"--cache-max-age=1h"}, env: map[string]string{refresh: "1m"},
			wantErr: ErrInvalidStartup,
		},
		{name: "invalid env", env: map[string]string{stale: "invalid"}, wantErr: ErrInvalidEnv},
		{name: "negative refresh", args: []string{"--cache-refresh-ttl=-1m"}, wantErr: ErrInvalidStartup},
		{name: "negative fallback", env: map[string]string{stale: "-1m"}, wantErr: ErrInvalidStartup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := flag.NewFlagSet("cache", flag.ContinueOnError)
			var (
				f       Flags
				version bool
			)
			RegisterMainFlags(fs, &f, &version)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			err := ApplyEnvLookup(fs, func(key string) (string, bool) {
				value, ok := tc.env[key]

				return value, ok
			})
			if err == nil {
				f.ApplyDefaults()
				err = validateTimingAndReloadFlags(f)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
			if err == nil && (f.CacheRefreshTTL != tc.ttl || f.CacheMaxStaleAge != tc.age) {
				t.Fatalf("refresh=%s stale=%s", f.CacheRefreshTTL, f.CacheMaxStaleAge)
			}
		})
	}
}

func seedBGPFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	source := &corpusTransport{dir: t.TempDir()}
	fetcher := providers.NewFetcher(dir, "", time.Second, false, false)
	fetcher.Client.Transport = source
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(source.dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		spec := providers.RequestSpec{
			URLOrPath: "https://bgp.tools/" + name,
			CacheKey:  "bgptools",
			CacheTTL:  time.Hour,
			Validate: func(r *io.SectionReader) error {
				_, err := io.Copy(io.Discard, r)

				return err
			},
		}
		_, cleanup, err := fetcher.Open(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		if cleanupErr := cleanup(); cleanupErr != nil {
			t.Fatal(cleanupErr)
		}
	}
}

func TestMRTRefreshTTL(t *testing.T) {
	t.Parallel()
	var rib bytes.Buffer
	if err := writeRIB(&rib, 1); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if _, err := w.Write(rib.Bytes()); err != nil {
			t.Errorf("write RIB: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	fetcher := providers.NewFetcher(t.TempDir(), "", time.Second, false, true)
	var (
		flags   Flags
		version bool
	)
	fs := flag.NewFlagSet("cache", flag.ContinueOnError)
	RegisterMainFlags(fs, &flags, &version)
	if err := fs.Parse([]string{"--cache-refresh-ttl=1m"}); err != nil {
		t.Fatal(err)
	}
	flags.ApplyDefaults()
	flags.Multi.MRTSources = srv.URL
	if flags.BGPToolsConfig(nil).CacheTTL != time.Minute {
		t.Fatal("bgp.tools ignored refresh TTL")
	}
	for i, want := range []int32{1, 1, 2} {
		if i == 2 {
			refs, err := filepath.Glob(filepath.Join(fetcher.CacheDir, "*.ref"))
			if err != nil || len(refs) != 1 {
				t.Fatalf("MRT cache: %v, %v", refs, err)
			}
			stale := time.Now().Add(-2 * time.Minute)
			if err := os.Chtimes(refs[0], stale, stale); err != nil {
				t.Fatal(err)
			}
		}
		snap, _, err := ingestMRTProvider(t.Context(), flags, fetcher, "UZ", providers.NewSnapshot())
		if err != nil || len(snap.DFZRoutes) != 1 || hits.Load() != want {
			t.Fatalf("MRT request %d: hits=%d, err=%v", i, hits.Load(), err)
		}
	}
}

func testBlocklist(t *testing.T, fetcher *providers.Fetcher, src string, ttl time.Duration) ([]shardRow, error) {
	t.Helper()
	c := newMultiCycle(Flags{CacheRefreshTTL: ttl}, fetcher, discardLogger(), nil)
	c.flags.Multi.BlocklistSources = src
	c.target.full = true
	c.staging = true
	if err := c.loadBlocklists(t.Context()); err != nil {
		return nil, err
	}

	return c.store.rows, nil
}

func TestBlocklistPrevalidation(t *testing.T) {
	t.Parallel()
	defaultRoute := netip.PrefixFrom(netip.MustParseAddr("192.0.2.1"), 0).Masked()
	for _, invalid := range []string{"# empty\n", "192.0.2.1/24\n", "<html>confidential</html>", defaultRoute.String()} {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			body := "192.0.2.0/24\n"
			if hits.Add(1) > 1 {
				body = invalid
			}
			if _, err := w.Write([]byte(body)); err != nil {
				t.Errorf("write: %v", err)
			}
		}))
		t.Cleanup(srv.Close)
		dir := t.TempDir()
		f := providers.NewFetcher(dir, "", time.Second, false, true)
		src := srv.URL + "/list?key=confidential"
		initial, err := testBlocklist(t, f, src, 0)
		if err != nil || len(initial) != 1 {
			t.Fatalf("initial: %v, %v", initial, err)
		}
		got, err := testBlocklist(t, f, src, time.Nanosecond)
		if err == nil || got != nil || strings.Contains(err.Error(), "confidential") {
			t.Fatalf("invalid blocklist: %v, %v", got, err)
		}
		f.DryRun = true
		got, err = testBlocklist(t, f, src, 0)
		if err != nil || len(got) != 1 || got[0] != initial[0] || hits.Load() != 2 {
			t.Fatalf("lost previous blocklist: %v, %v", got, err)
		}
		if _, missErr := testBlocklist(t, f, srv.URL+"/other?key=confidential", 0); missErr == nil {
			t.Fatal("unexpected hit for different source")
		}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 3 || files[0].Name() != providers.CacheLockName {
			t.Fatalf("unexpected cache: %v, err=%v", files, err)
		}
	}
}

func TestSourcePolicyFlags(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		env  string
		args []string
		want bool
	}{
		{name: "strict default"},
		{name: "environment", env: "true", want: true},
		{name: "explicit false", env: "true", args: []string{"--allow-tls12-sources=false"}},
		{name: "CLI", env: "false", args: []string{"--allow-tls12-sources"}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fs := flag.NewFlagSet("sources", flag.ContinueOnError)
			var (
				f       Flags
				version bool
			)
			RegisterMainFlags(fs, &f, &version)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			err := ApplyEnvLookup(fs, func(name string) (string, bool) {
				return tc.env, name == "GEOROUTE_ALLOW_TLS12_SOURCES"
			})
			if err != nil {
				t.Fatal(err)
			}
			f.ApplyDefaults()
			reg := prometheus.NewRegistry()
			m := telemetry.NewMetrics(reg, "UZ")
			ripeOpts := f.ripeOptions("test", m)
			policy := f.sourcePolicy(m)
			bgp := f.BGPToolsConfig(m)
			if ripeOpts.AllowTLS12Sources != tc.want || policy.AllowTLS12Sources != tc.want ||
				bgp.Policy.AllowTLS12Sources != tc.want || bgp.Policy.MaxStaleAge != DefaultCacheMaxAge ||
				policy.Retry.Attempts != DefaultRetryAttempts || ripeOpts.CacheMaxAge != policy.MaxStaleAge {
				t.Fatal("inconsistent source settings")
			}
			ripeOpts.OnStale("ripe")
			policy.OnStale("geofeed")
			bgp.Policy.OnStale("bgptools")
			policy.OnStale("unexpected")
			policy.OnStale("another")
			families, err := reg.Gather()
			if err != nil || len(families) != 1 || families[0].GetName() != "georoute_provider_cache_stale_total" {
				t.Fatalf("stale metrics: %v, %v", families, err)
			}
			want := map[string]float64{"ripe": 1, "geofeed": 1, "bgptools": 1, "other": 2}
			for _, metric := range families[0].GetMetric() {
				labels := metric.GetLabel()
				if len(labels) != 1 || labels[0].GetName() != "provider" ||
					metric.GetCounter().GetValue() != want[labels[0].GetValue()] {
					t.Fatalf("unexpected stale metric: %v", metric)
				}
				delete(want, labels[0].GetValue())
			}
			if len(want) != 0 {
				t.Fatalf("missing providers: %v", want)
			}
		})
	}
}

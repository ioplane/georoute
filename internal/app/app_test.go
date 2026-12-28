package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/frr"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/gobgp"
	"github.com/ioplane/georoute/internal/iosxe"
	"github.com/ioplane/georoute/internal/telemetry"
)

func TestMain(m *testing.M) {
	switch filepath.Base(os.Args[0]) {
	case "qualification-nft", "qualification-reload":
		if err := qualificationCommand(os.Args); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	case "test-vtysh-conflict":
		if len(os.Args) == 3 && os.Args[1] == "-c" {
			if err := os.Truncate(os.Args[0]+".baseline", 0); err != nil {
				os.Exit(2)
			}
		}
		os.Exit(testVtysh(os.Args))
	case "test-vtysh":
		os.Exit(testVtysh(os.Args))
	case "test-nft":
		if err := os.WriteFile(os.Args[0]+".called", []byte("nft"), 0o600); err != nil {
			os.Exit(2)
		}
		os.Exit(1)
	}
	// CLI tests use the system roots, so trust only the shared httptest certificate.
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	srv.Close()
	if err := os.Setenv("GODEBUG", os.Getenv("GODEBUG")+",x509usefallbackroots=1"); err != nil {
		panic(err)
	}
	x509.SetFallbackRoots(roots)
	goleak.VerifyTestMain(m)
}

// Mirror the live file for read-back. The FRR package tests partial runtime updates separately.
func testVtysh(args []string) int {
	if len(args) == 4 && args[1] == "-C" && args[2] == "-f" {
		return 0
	}
	if len(args) != 3 {
		return 1
	}
	if args[1] == "-f" {
		return 0
	}
	if args[1] != "-c" || args[2] != "show running-config" {
		return 1
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(args[0]), "frr.conf"))
	if err != nil {
		return 1
	}
	if _, err := os.Stdout.Write(append(raw, "end\n"...)); err != nil {
		return 1
	}

	return 0
}

const (
	testPrefix1     = "192.0.2.0/24"
	testPrefix2     = "198.51.100.0/24"
	minimalRipeBody = `{"status":"ok","data":{"resources":{"ipv4":["` +
		testPrefix1 + `","` + testPrefix2 + `"],"ipv6":["2001:db8::/32"]}}}`

	iosxeRUDefaultPrefixList = "PL-GEOROUTE-RU-V4"
	iosxeRUDefaultRouteMap   = "RM-GEOROUTE-RU-OUT"
	iosxeRUStaticRouteMap    = "RM-GEOROUTE-RU-STATIC"
	iosxeRUStaticRouteName   = "GEOROUTE_RU"

	oldIncrementalConfig = `router bgp 64496
 address-family ipv4 unicast
  ! BEGIN-RU-FEED-V4
  network 203.0.113.0/24 route-map MARK-RU-EXIT
  ! END-RU-FEED-V4
  neighbor edge route-map RM-EDGE-OUT-DOWN out
 exit-address-family
 address-family ipv6 unicast
  ! BEGIN-RU-FEED-V6
  ! END-RU-FEED-V6
 exit-address-family
exit
`
)

func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func mustLookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("LookPath(%q): %v", name, err)
	}

	return p
}

func feedPrefixes(t *testing.T, s string) []netip.Prefix {
	t.Helper()
	parts := strings.Fields(s)
	ps := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		ps = append(ps, netip.MustParsePrefix(part))
	}

	return ps
}

func testFeedFlags(t *testing.T) Flags {
	t.Helper()
	dir := t.TempDir()
	f := Flags{Country: "uz", Target: TargetGoBGPFeed, TargetOutput: filepath.Join(dir, "feed.json")}
	fs := flag.NewFlagSet("feed", flag.ContinueOnError)
	RegisterFeedFlags(fs, &f)
	err := fs.Parse([]string{
		"--target-mode=render",
		"--gobgp-community=64512:202,64512:201",
		"--gobgp-next-hop=2001:db8::1",
		"--gobgp-local-pref=4294967295",
		"--gobgp-exclude-file=" + filepath.Join(dir, "cuts"),
	})
	if err != nil {
		t.Fatal(err)
	}

	return f
}

func TestApplyDefaults(t *testing.T) {
	t.Parallel()
	resolvedScript := frr.ResolveReloadScript()
	cases := []struct {
		name    string
		country string
		want    Flags
	}{
		{
			name:    "RU defaults match legacy names",
			country: "RU",
			want: Flags{
				Source:                  SourceRIPE,
				FRRConf:                 frr.DefaultConfPath,
				FRRReloadMode:           frr.DefaultReloadMode,
				VtyshBinary:             frr.DefaultVtyshBinary,
				RunTimeout:              DefaultRunTimeout,
				Country:                 "RU",
				RouteMap:                "MARK-RU-EXIT",
				NftSetV4:                "ru_v4",
				NftSetV6:                "ru_v6",
				MarkerPrefix:            "RU-FEED",
				FeedURL:                 "https://stat.ripe.net/data/country-resource-list/data.json?resource=RU&v4_format=prefix&sourceapp=ioplane-georoute",
				LockFile:                "/run/georoute-ru.lock",
				CacheFile:               "/var/lib/georoute/feed-ru.json.gz",
				CacheMaxStaleAge:        7 * 24 * time.Hour,
				LastSuccessFile:         "/var/lib/georoute/last-success-ru",
				ReadyMaxAge:             24 * time.Hour,
				LogFormat:               telemetry.LogFormatText,
				LogLevel:                telemetry.DefaultLogLevel,
				HTTPTimeout:             60 * time.Second,
				FRRReloadTimeout:        3 * time.Minute,
				NftTimeout:              30 * time.Second,
				IOSXESSHTimeout:         iosxe.DefaultSSHTimeout,
				RetryAttempts:           3,
				RetryBaseDelay:          2 * time.Second,
				IOSXESSHPort:            iosxe.DefaultSSHPort,
				IOSXERevertTimerMinutes: iosxe.DefaultRevertTimerMinutes,
				FRRReloadScript:         resolvedScript,
				NftBinary:               frr.DefaultNftBinary,
				Target:                  DefaultTarget,
				TargetMode:              DefaultTargetMode,
				TargetOutput:            TargetOutputStdout,
				GoBGPFamily:             gobgp.FamilyAll,
				IOSXEPrefixList:         iosxeRUDefaultPrefixList,
				IOSXERouteMap:           iosxeRUDefaultRouteMap,
				IOSXERouteMapSeq:        iosxe.DefaultRouteMapSeq,
				IOSXERouteMapDenySeq:    iosxe.DefaultDenySeq,
				IOSXEVRFLeakRouteMapSeq: iosxe.DefaultVRFLeakRouteMapSeq,
			},
		},
		{
			name:    "lowercase input normalized",
			country: "kz",
			want: Flags{
				Source:                  SourceRIPE,
				FRRConf:                 frr.DefaultConfPath,
				FRRReloadMode:           frr.DefaultReloadMode,
				VtyshBinary:             frr.DefaultVtyshBinary,
				RunTimeout:              DefaultRunTimeout,
				Country:                 "kz",
				RouteMap:                "MARK-KZ-EXIT",
				NftSetV4:                "kz_v4",
				NftSetV6:                "kz_v6",
				MarkerPrefix:            "KZ-FEED",
				FeedURL:                 "https://stat.ripe.net/data/country-resource-list/data.json?resource=KZ&v4_format=prefix&sourceapp=ioplane-georoute",
				LockFile:                "/run/georoute-kz.lock",
				CacheFile:               "/var/lib/georoute/feed-kz.json.gz",
				CacheMaxStaleAge:        7 * 24 * time.Hour,
				LastSuccessFile:         "/var/lib/georoute/last-success-kz",
				ReadyMaxAge:             24 * time.Hour,
				LogFormat:               telemetry.LogFormatText,
				LogLevel:                telemetry.DefaultLogLevel,
				HTTPTimeout:             60 * time.Second,
				FRRReloadTimeout:        3 * time.Minute,
				NftTimeout:              30 * time.Second,
				IOSXESSHTimeout:         iosxe.DefaultSSHTimeout,
				RetryAttempts:           3,
				RetryBaseDelay:          2 * time.Second,
				IOSXESSHPort:            iosxe.DefaultSSHPort,
				IOSXERevertTimerMinutes: iosxe.DefaultRevertTimerMinutes,
				FRRReloadScript:         resolvedScript,
				NftBinary:               frr.DefaultNftBinary,
				Target:                  DefaultTarget,
				TargetMode:              DefaultTargetMode,
				TargetOutput:            TargetOutputStdout,
				GoBGPFamily:             gobgp.FamilyAll,
				IOSXEPrefixList:         "PL-GEOROUTE-KZ-V4",
				IOSXERouteMap:           "RM-GEOROUTE-KZ-OUT",
				IOSXERouteMapSeq:        iosxe.DefaultRouteMapSeq,
				IOSXERouteMapDenySeq:    iosxe.DefaultDenySeq,
				IOSXEVRFLeakRouteMapSeq: iosxe.DefaultVRFLeakRouteMapSeq,
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := Flags{Country: c.country}
			f.ApplyDefaults()
			if f != c.want {
				t.Errorf("got %+v, want %+v", f, c.want)
			}
		})
	}
}

func TestApplyDefaultsIOSXETargetStaticOriginNames(t *testing.T) {
	t.Parallel()
	f := Flags{Country: "RU", Target: TargetIOSXE}
	f.ApplyDefaults()
	if f.IOSXEStaticRouteMap != iosxeRUStaticRouteMap {
		t.Fatalf("IOSXEStaticRouteMap = %q, want %q", f.IOSXEStaticRouteMap, iosxeRUStaticRouteMap)
	}
	if f.IOSXEStaticRouteName != iosxeRUStaticRouteName {
		t.Fatalf("IOSXEStaticRouteName = %q, want %q", f.IOSXEStaticRouteName, iosxeRUStaticRouteName)
	}
}

func TestApplyEnvSystemdFallbackAndCLIOverride(t *testing.T) {
	t.Parallel()
	var (
		showVersion bool
		flags       Flags
	)
	fs := flag.NewFlagSet("env-test", flag.ContinueOnError)
	RegisterMainFlags(fs, &flags, &showVersion)
	if err := fs.Parse([]string{"--retry-attempts=5"}); err != nil {
		t.Fatalf("Parse: %v", err)
	}

	env := map[string]string{
		"GEOROUTE_COUNTRY":        "UZ",
		"GEOROUTE_HTTP_TIMEOUT":   "",
		"GEOROUTE_FRR_CONF":       "   ",
		"GEOROUTE_RETRY_ATTEMPTS": "2",
	}
	err := ApplyEnvLookup(fs, func(k string) (string, bool) {
		v, ok := env[k]

		return v, ok
	})
	if err != nil {
		t.Fatalf("ApplyEnvLookup: %v", err)
	}
	flags.ApplyDefaults()
	if flags.Country != "UZ" || flags.NftSetV4 != "uz_v4" || flags.FRRConf != frr.DefaultConfPath || flags.RetryAttempts != 5 {
		t.Fatalf("unexpected resolved flags: country=%q nftSetV4=%q frrConf=%q retryAttempts=%d",
			flags.Country, flags.NftSetV4, flags.FRRConf, flags.RetryAttempts)
	}

	err = ApplyEnvLookup(fs, func(k string) (string, bool) {
		if k == "GEOROUTE_HTTP_TIMEOUT" {
			return "not-a-duration", true
		}

		return "", false
	})
	if !errors.Is(err, ErrInvalidEnv) {
		t.Fatalf("malformed GEOROUTE_HTTP_TIMEOUT got %v, want ErrInvalidEnv", err)
	}
}

func TestValidateStartupTargetMatrixAndGuards(t *testing.T) {
	t.Parallel()
	base := Flags{
		Country:          "RU",
		RunTimeout:       time.Minute,
		FRRReloadTimeout: time.Minute,
		FRRReloadMode:    frr.ReloadModeReload,
	}
	if err := ValidateStartup(base); err != nil {
		t.Fatalf("valid default startup rejected: %v", err)
	}

	fileApply := base
	fileApply.Target = TargetFile
	if err := ValidateStartup(fileApply); !errors.Is(err, ErrUnsupportedTargetMode) {
		t.Fatalf("target=file mode=apply got %v, want ErrUnsupportedTargetMode", err)
	}
	fileRender := fileApply
	fileRender.TargetMode = TargetModeRender
	if err := ValidateStartup(fileRender); err != nil {
		t.Fatalf("target=file mode=render rejected: %v", err)
	}

	dupSets := base
	dupSets.NftSetV4 = "shared_set"
	dupSets.NftSetV6 = "shared_set"
	if err := ValidateStartup(dupSets); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("duplicate nft sets got %v, want ErrInvalidStartup", err)
	}

	negTimeout := base
	negTimeout.HTTPTimeout = -time.Second
	if err := ValidateStartup(negTimeout); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("negative HTTPTimeout got %v, want ErrInvalidStartup", err)
	}
}

func TestRIPEEmptyAndDefaultRouteFailClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "empty resources rejected",
			body: `{"status":"ok","data":{"resources":{"ipv4":[],"ipv6":[]}}}`,
		},
		{
			name: "ipv4 default route rejected",
			body: `{"status":"ok","data":{"resources":{"ipv4":["0.0.0.0/0"],"ipv6":[]}}}`,
		},
		{
			name: "ipv6 default route rejected",
			body: `{"status":"ok","data":{"resources":{"ipv4":[],"ipv6":["::/0"]}}}`,
		},
		{
			name: "full ipv4 range expanding to /0 rejected",
			body: `{"status":"ok","data":{"resources":{"ipv4":["0.0.0.0-255.255.255.255"],"ipv6":[]}}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(srv.Close)

			dir := t.TempDir()
			frrPath := filepath.Join(dir, "frr.conf")
			orig := []byte("router bgp 65001\n address-family ipv4 unicast\n  ! BEGIN-RU-FEED-V4\n  network 192.0.2.0/24 route-map MARK-RU-EXIT\n  ! END-RU-FEED-V4\n exit-address-family\n address-family ipv6 unicast\n  ! BEGIN-RU-FEED-V6\n  ! END-RU-FEED-V6\n exit-address-family\nexit\n")
			if err := os.WriteFile(frrPath, orig, 0o600); err != nil {
				t.Fatal(err)
			}
			f := Flags{
				Country:       "RU",
				FeedURL:       srv.URL,
				FRRConf:       frrPath,
				CacheFile:     filepath.Join(dir, "cache.json.gz"),
				FRRReloadMode: frr.ReloadModeNone,
				ReloadOK:      false,
				UpdateNft:     false,
			}
			f.ApplyDefaults()
			if err := Run(t.Context(), f, "test", discardLogger(), nil); err == nil {
				t.Fatal("expected error on invalid RIPE payload")
			}
			gotFRR, readErr := os.ReadFile(frrPath)
			if readErr != nil || !bytes.Equal(gotFRR, orig) {
				t.Fatalf("frr.conf mutated on rejected RIPE payload")
			}
			if _, statErr := os.Stat(f.CacheFile); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("invalid RIPE payload poisoned cache: %v", statErr)
			}
		})
	}
}

func TestDryRunProducesZeroDiskSideEffects(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, minimalRipeBody)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	lockPath := filepath.Join(dir, "georoute-ru.lock")
	cachePath := filepath.Join(dir, "feed-ru.json.gz")
	lastSuccessPath := filepath.Join(dir, "last-success-ru")
	missingFRR := filepath.Join(dir, "nonexistent-frr.conf")

	code := RunCLI(t.Context(), []string{
		"--dry-run",
		"--country=RU",
		"--feed-url=" + srv.URL,
		"--lock-file=" + lockPath,
		"--cache-file=" + cachePath,
		"--last-success-file=" + lastSuccessPath,
		"--frr-conf=" + missingFRR,
	}, "test")
	if code != 0 {
		t.Fatalf("RunCLI(--dry-run) = %d, want 0", code)
	}
	for _, p := range []string{lockPath, cachePath, lastSuccessPath, missingFRR} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("--dry-run created side-effect file %s (err=%v)", p, err)
		}
	}
}

func testVtyshPath(t *testing.T, dir string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	vtysh := filepath.Join(dir, "test-vtysh")
	if err := os.Symlink(exe, vtysh); err != nil {
		t.Fatal(err)
	}

	return vtysh
}

func TestIncrementalRun(t *testing.T) {
	t.Parallel()
	falseBin := mustLookPath(t, "false")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, minimalRipeBody); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	vtysh := testVtyshPath(t, dir)
	f := Flags{
		Country:       "RU",
		FeedURL:       srv.URL,
		CacheFile:     filepath.Join(dir, "cache"),
		FRRConf:       filepath.Join(dir, "frr.conf"),
		FRRReloadMode: frr.ReloadModeIncremental,
		ReloadOK:      true,
		UpdateNft:     false,
		VtyshBinary:   vtysh,
	}
	f.ApplyDefaults()
	if err := os.WriteFile(f.FRRConf, []byte(oldIncrementalConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(
		oldIncrementalConfig,
		"203.0.113.0/24",
		testPrefix1+" route-map MARK-RU-EXIT\n  network "+testPrefix2,
		1,
	)
	want = strings.Replace(want, "  ! END-RU-FEED-V6", "  network 2001:db8::/32 route-map MARK-RU-EXIT\n  ! END-RU-FEED-V6", 1)
	got, err := os.ReadFile(f.FRRConf)
	if err != nil || string(got) != want {
		t.Fatalf("unexpected configuration: err=%v\ngot:\n%s\nwant:\n%s", err, got, want)
	}

	f.Force = false
	f.VtyshBinary = falseBin
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	f.Force = true
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err == nil {
		t.Fatal("expected forced incremental resync to invoke vtysh")
	}
	f.VtyshBinary = vtysh
	if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
}

func telemetryFlags(t *testing.T) Flags {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, minimalRipeBody); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	f := Flags{
		Country:         "RU",
		FeedURL:         srv.URL,
		Target:          TargetFile,
		TargetMode:      TargetModeRender,
		TargetOutput:    filepath.Join(dir, "feed"),
		LockFile:        filepath.Join(dir, "lock"),
		CacheFile:       filepath.Join(dir, "cache"),
		LastSuccessFile: filepath.Join(dir, "last-success"),
	}
	f.ApplyDefaults()

	return f
}

func TestRuntimeRejectsInvalidDaemonMode(t *testing.T) {
	t.Parallel()
	for _, f := range []*Flags{
		{HTTPAddr: "127.0.0.1:0"},
		{RefreshInterval: time.Minute, HTTPAddr: "192.0.2.1"},
		{RefreshInterval: time.Minute, HTTPAddr: "localhost:"},
		{RefreshInterval: time.Minute, HTTPAddr: "localhost:65536"},
		{EnablePprof: true, RefreshInterval: time.Minute},
		{EnablePprof: true, RefreshInterval: time.Minute, HTTPAddr: "192.0.2.1:9100"},
		{EnablePprof: true, RefreshInterval: time.Minute, HTTPAddr: "[2001:db8::1]:9100"},
		{EnablePprof: true, RefreshInterval: time.Minute, HTTPAddr: "localhost:65536"},
		{EnablePprof: true, RefreshInterval: time.Minute, HTTPAddr: "localhost"},
		{RefreshInterval: -time.Minute},
	} {
		f.LockFile = filepath.Join(t.TempDir(), "lock")
		if code := ExecuteRuntime(t.Context(), *f, "test", discardLogger()); code != 2 {
			t.Errorf("invalid daemon mode with address %q: exit %d, want 2", f.HTTPAddr, code)
		}
		assertMissing(t, f.LockFile)
	}
}

func TestHealthServerFailureCancelsCycles(t *testing.T) {
	t.Parallel()
	f := telemetryFlags(t)
	f.RefreshInterval = time.Hour
	f.HTTPAddr = strings.TrimPrefix(f.FeedURL, "https://")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if code := ExecuteRuntime(ctx, f, "test", discardLogger()); code != 1 || ctx.Err() != nil {
		t.Fatalf("occupied port: code=%d, parent=%v", code, ctx.Err())
	}
	assertMissing(t, f.TargetOutput)
	assertMissing(t, f.CacheFile)
	assertMissing(t, f.LastSuccessFile)

	// Skip PreBind to exercise a fatal Start error inside the serving goroutine.
	hs, err := telemetry.NewServer(f.HTTPAddr, f.LastSuccessFile, "ru", f.ReadyMaxAge)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	var drained atomic.Bool
	work := func(cycleCtx context.Context) {
		<-cycleCtx.Done()
		drained.Store(true)
	}
	err = runCycles(runCtx, stop, f.RefreshInterval, work, discardLogger(), hs, hs.Metrics())
	if !errors.Is(err, syscall.EADDRINUSE) || !errors.Is(runCtx.Err(), context.Canceled) || !drained.Load() {
		t.Fatalf("Start: err=%v, context=%v, drained=%v", err, runCtx.Err(), drained.Load())
	}
	assertMissing(t, f.LastSuccessFile)
}

func TestHealthServerNormalCancellation(t *testing.T) {
	t.Parallel()
	f := telemetryFlags(t)
	f.HTTPAddr = "127.0.0.1:0"
	f.EnablePprof = true
	f.RefreshInterval = time.Minute
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	hs, err := bindOptionalHealthServer(ctx, f, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	work := func(context.Context) { stop() }
	if err = runCycles(ctx, stop, f.RefreshInterval, work, discardLogger(), hs, hs.Metrics()); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("expected normal cancellation, got %v", ctx.Err())
	}
}

func TestCanceledCycleSkipsMarker(t *testing.T) {
	t.Parallel()
	f := Flags{LastSuccessFile: filepath.Join(t.TempDir(), "last-success")}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := finishCycle(ctx, f, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("finish canceled cycle: %v", err)
	}
	assertMissing(t, f.LastSuccessFile)
}

func TestCanceledRenderPreservesOutputs(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"plain", "signed"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := testFeedFlags(t)
			seedBGPTools(t, &f)
			f.ApplyDefaults()
			if err := os.WriteFile(f.GoBGPExcludeFile, []byte(testPrefix2), 0o600); err != nil {
				t.Fatal(err)
			}
			paths := []string{f.TargetOutput, f.BGPToolsOutput}
			if mode == "signed" {
				f.ManifestOut = f.TargetOutput + ".manifest"
				f.KeyFile = f.TargetOutput + ".key"
				if err := os.WriteFile(f.KeyFile, bytes.Repeat([]byte("12"), 32), 0o600); err != nil {
					t.Fatal(err)
				}
				paths = append(paths, f.ManifestOut)
			}
			for _, path := range paths {
				if err := os.WriteFile(path, []byte("previous"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			logger := slog.New(slog.NewTextHandler(new(bytes.Buffer), &slog.HandlerOptions{
				ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
					if attr.Key == "candidate_hash" {
						cancel()
					}

					return attr
				},
			}))
			snap := sourceSnapshot{v4: feedPrefixes(t, testPrefix1)}
			if err := runSingleSource(ctx, f, logger, nil, snap); !errors.Is(err, context.Canceled) {
				t.Fatalf("cancel after rendering: %v", err)
			}
			for _, path := range paths {
				if got, err := os.ReadFile(path); err != nil || string(got) != "previous" {
					t.Errorf("%s after cancellation: %q, err=%v", path, got, err)
				}
			}
		})
	}
}

func TestCanceledBGPToolsWrite(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "candidates")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := writeBGPToolsOutput(ctx, path, feedPrefixes(t, testPrefix1)); !errors.Is(err, context.Canceled) {
		t.Fatalf("write canceled candidates: %v", err)
	}
	assertMissing(t, path)
}

func startReadinessServer(t *testing.T, f Flags) *telemetry.Server {
	t.Helper()
	f.HTTPAddr = "localhost:0"
	f.RefreshInterval = time.Minute
	ctx := t.Context()
	hs, err := bindOptionalHealthServer(ctx, f, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- hs.Start(ctx) }()
	t.Cleanup(func() {
		if shutdownErr := shutdownHealthServer(ctx, hs); shutdownErr != nil {
			t.Error(shutdownErr)
		}
		if serveErr := <-served; serveErr != nil {
			t.Error(serveErr)
		}
	})

	return hs
}

func TestLastSuccessWriteFailure(t *testing.T) {
	t.Parallel()
	f := telemetryFlags(t)
	if err := os.WriteFile(f.LastSuccessFile, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	hs := startReadinessServer(t, f)
	hs.SetCycleFailed(false)
	assertReadyStatus(t, hs, http.StatusOK)
	previous := f.LastSuccessFile + ".previous"
	if err := os.Rename(f.LastSuccessFile, previous); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(previous, f.LastSuccessFile); err != nil {
		t.Fatal(err)
	}
	if _, err := telemetry.LastSuccessAge(f.LastSuccessFile); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("symlink accepted for readiness: %v", err)
	}
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	if code := ExecuteRuntime(t.Context(), f, "test", logger); code != 1 ||
		!strings.Contains(log.String(), "write last-success") {
		t.Fatalf("oneshot: code=%d log=%s", code, log.String())
	}
	var lastRunOK atomic.Bool
	lastRunOK.Store(true)
	work := buildCycleWork(f, "test", logger, hs, hs.Metrics(), &lastRunOK, func() {
		t.Error("unexpected rollback failure")
	})
	work(t.Context())
	if lastRunOK.Load() {
		t.Fatal("failed marker write counted as success")
	}
	if data, readErr := os.ReadFile(previous); readErr != nil || string(data) != "previous" {
		t.Fatalf("marker changed: %q, err=%v", data, readErr)
	}
	assertFailedCycleMetrics(t, hs)
	// Restore a fresh marker. A failed write must still block readiness until the next success.
	if err := os.Rename(previous, f.LastSuccessFile); err != nil {
		t.Fatal(err)
	}
	assertReadyStatus(t, hs, http.StatusServiceUnavailable)
	work(t.Context())
	if !lastRunOK.Load() {
		t.Fatalf("cycle did not recover: %s", log.String())
	}
	assertReadyStatus(t, hs, http.StatusOK)
}

func assertFailedCycleMetrics(t *testing.T, hs *telemetry.Server) {
	t.Helper()
	rec := httptest.NewRecorder()
	hs.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
	body := rec.Body.String()
	if !strings.Contains(body, `georoute_runs_total{country="ru",result="error"} 1`) ||
		strings.Contains(body, `georoute_runs_total{country="ru",result="success"}`) ||
		strings.Contains(body, "georoute_last_success_unixtime{") {
		t.Fatalf("unexpected cycle metrics: %s", body)
	}
}

func assertReadyStatus(t *testing.T, hs *telemetry.Server, want int) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	for _, path := range []string{"/ready", "/readyz"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+hs.Addr()+path, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if err = resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s = %d, want %d", path, resp.StatusCode, want)
		}
	}
}

func TestFailedRollbackExitsWithoutWritingLastSuccess(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, minimalRipeBody); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		name     string
		previous string
		interval time.Duration
	}{
		{"oneshot without marker", "", 0},
		{"daemon with marker", "2000-01-01T00:00:00Z\n", time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			f := Flags{
				Country:         "RU",
				FeedURL:         srv.URL,
				CacheFile:       filepath.Join(dir, "cache"),
				LockFile:        filepath.Join(dir, "lock"),
				FRRConf:         filepath.Join(dir, "frr.conf"),
				FRRReloadMode:   frr.ReloadModeReload,
				ReloadOK:        true,
				VtyshBinary:     testVtyshPath(t, dir),
				FRRReloadScript: mustLookPath(t, "false"),
				RefreshInterval: tc.interval,
				LastSuccessFile: filepath.Join(dir, "last-success"),
			}
			f.ApplyDefaults()
			if tc.previous != "" {
				if err := os.WriteFile(f.LastSuccessFile, []byte(tc.previous), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(f.FRRConf, []byte(oldIncrementalConfig), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			var log bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&log, nil))
			code := ExecuteRuntime(ctx, f, "test", logger)
			if code != 1 || ctx.Err() != nil || !strings.Contains(log.String(), frr.ErrRollbackFailed.Error()) {
				t.Fatalf("code=%d ctx=%v log=%s", code, ctx.Err(), log.String())
			}
			got, err := os.ReadFile(f.LastSuccessFile)
			if tc.previous == "" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected no last-success file, got %q, err=%v", got, err)
				}
			} else if err != nil || string(got) != tc.previous {
				t.Fatalf("last-success changed after rollback failure: %q, err=%v", got, err)
			}
		})
	}
}

func TestGoBGPFeedTargetAndPipeline(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	f := testFeedFlags(t)
	if err := os.WriteFile(f.GoBGPExcludeFile, []byte("# protected\n192.0.2.128/25\n::2/128\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ps := feedPrefixes(t, "::1/128 192.0.2.0/24")
	digest := sha256.Sum256([]byte("192.0.2.0/25\n::1/128"))
	want := fmt.Sprintf(`{"schema_version":1,"generated_at_utc":"1970-01-01T00:00:00Z","country":"UZ","communities":["64512:201","64512:202"],"local_pref":4294967295,"next_hop":"2001:db8::1","ipv4_prefixes":["192.0.2.0/25"],"ipv6_prefixes":["::1/128"],"counts":{"ipv4":1,"ipv6":1},"sha256":"%x"}`, digest) + "\n"
	for i := range 3 {
		if i == 2 {
			ps = feedPrefixes(t, "::2/128")
		}
		err := runTarget(t.Context(), f, discardLogger(), nil, targetCovers{v4: ps})
		if (i == 2 && !errors.Is(err, cover.ErrEmptyCover)) || (i != 2 && err != nil) {
			t.Fatalf("run %d: %v", i, err)
		}
		data, readErr := os.ReadFile(f.TargetOutput)
		if readErr != nil || string(data) != want {
			t.Fatalf("run %d: %v %s", i, readErr, data)
		}
		slices.Reverse(ps)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, minimalRipeBody)
	}))
	t.Cleanup(srv.Close)

	f2 := testFeedFlags(t)
	f2.FeedURL = srv.URL
	f2.CacheFile = filepath.Join(t.TempDir(), "cache.gz")
	f2.ApplyDefaults()
	if err := os.WriteFile(f2.GoBGPExcludeFile, []byte(testPrefix1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), f2, "test", discardLogger(), nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(f2.TargetOutput)
	if err != nil || !strings.Contains(string(data), `"ipv4_prefixes":["`+testPrefix2+`"],"ipv6_prefixes":["2001:db8::/32"]`) {
		t.Fatalf("unexpected feed: err=%v data=%s", err, data)
	}

	var explicitEmpty Flags
	fs := flag.NewFlagSet("explicit-empty", flag.ContinueOnError)
	RegisterFeedFlags(fs, &explicitEmpty)
	if err := fs.Parse([]string{"--gobgp-family="}); err != nil {
		t.Fatal(err)
	}
	if handled, code := explicitEmpty.HandleArtifacts(t.Context(), fs); !handled || code != 1 {
		t.Fatalf("explicit empty --gobgp-family: handled=%t code=%d, want true/1", handled, code)
	}
}

func seedBGPTools(t *testing.T, f *Flags) {
	t.Helper()
	f.BGPToolsCache = t.TempDir()
	f.BGPToolsASNs = "64496"
	f.BGPToolsAgent = "test ops@example.org"
	f.BGPToolsOutput = filepath.Join(t.TempDir(), "candidates")
	seedBGPFiles(t, f.BGPToolsCache, map[string]string{
		"asns.csv":    "asn,name,class\nAS64496,Test,Unknown\n",
		"table.jsonl": `{"CIDR":"203.0.113.0/24","ASN":64496}`,
	})
}

func TestBGPToolsPublishAfterTarget(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, minimalRipeBody); err != nil {
			t.Errorf("write RIPE response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		name   string
		merge  bool
		dryRun bool
		reject bool
	}{
		{name: "output only"},
		{name: "merge", merge: true},
		{name: "dry run", dryRun: true},
		{name: "invalid exclusions", reject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := testFeedFlags(t)
			f.FeedURL = srv.URL
			f.CacheFile = filepath.Join(t.TempDir(), "cache")
			f.DryRun = tc.dryRun
			f.BGPToolsMerge = tc.merge
			seedBGPTools(t, &f)
			f.ApplyDefaults()
			if err := os.WriteFile(f.BGPToolsOutput, []byte("previous"), 0o600); err != nil {
				t.Fatal(err)
			}
			exclusions := testPrefix1
			if tc.reject {
				exclusions = "invalid"
			}
			if err := os.WriteFile(f.GoBGPExcludeFile, []byte(exclusions), 0o600); err != nil {
				t.Fatal(err)
			}
			err := Run(t.Context(), f, "test", discardLogger(), nil)
			if (tc.reject && !errors.Is(err, gobgp.ErrFeed)) || (!tc.reject && err != nil) {
				t.Fatalf("Run: %v", err)
			}
			want := "203.0.113.0/24"
			if tc.reject || tc.dryRun {
				assertMissing(t, f.TargetOutput)
				want = "previous"
			} else {
				feed, readErr := os.ReadFile(f.TargetOutput)
				if readErr != nil || strings.Contains(string(feed), want) != tc.merge {
					t.Fatalf("merge=%t, feed=%s, err=%v", tc.merge, feed, readErr)
				}
			}
			if got, readErr := os.ReadFile(f.BGPToolsOutput); readErr != nil || string(got) != want {
				t.Fatalf("candidates=%q, want %q, err=%v", got, want, readErr)
			}
		})
	}
}

func TestBGPToolsPublishError(t *testing.T) {
	t.Parallel()
	f := Flags{Country: "UZ", Target: TargetFile, TargetMode: TargetModeRender}
	f.TargetOutput = filepath.Join(t.TempDir(), "feed")
	seedBGPTools(t, &f)
	f.BGPToolsOutput = filepath.Join(t.TempDir(), "missing", "candidates")
	f.ApplyDefaults()
	snap := sourceSnapshot{v4: feedPrefixes(t, testPrefix1)}
	err := runSingleSource(t.Context(), f, discardLogger(), nil, snap)
	if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "write bgptools output") {
		t.Fatalf("expected candidate write error, got %v", err)
	}
	assertMissing(t, f.BGPToolsOutput)
	if feed, readErr := os.ReadFile(f.TargetOutput); readErr != nil || string(feed) != testPrefix1+"\n" {
		t.Fatalf("expected completed main output, got %q, err=%v", feed, readErr)
	}
}

func TestRunTargetModeGuards(t *testing.T) {
	t.Parallel()
	fileFlags := Flags{
		Target:       TargetFile,
		TargetMode:   TargetModeApply,
		TargetOutput: TargetOutputStdout,
	}
	covers := targetCovers{v4: feedPrefixes(t, testPrefix1)}
	err := runTarget(t.Context(), fileFlags, discardLogger(), nil, covers)
	if !errors.Is(err, ErrUnsupportedTargetMode) {
		t.Fatalf("runTarget(file, apply) = %v, want ErrUnsupportedTargetMode", err)
	}

	iosFlags := Flags{
		Target:                TargetIOSXE,
		TargetMode:            TargetModeApply,
		TargetOutput:          TargetOutputStdout,
		IOSXEPrefixList:       iosxeRUDefaultPrefixList,
		IOSXERouteMap:         iosxeRUDefaultRouteMap,
		IOSXEApplyMaxPrefixes: 1,
	}
	iosFlags.ApplyDefaults()
	covers.v4 = feedPrefixes(t, testPrefix1+" "+testPrefix2)
	err = runTarget(t.Context(), iosFlags, discardLogger(), nil, covers)
	if !errors.Is(err, iosxe.ErrApplyPrefixLimit) {
		t.Fatalf("runTarget(iosxe, prefix limit) = %v, want ErrApplyPrefixLimit", err)
	}
}

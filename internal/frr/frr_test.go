package frr

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

var (
	errTestSyntax        = errors.New("vtysh: % Unknown command")
	errTestReloadPrimary = errors.New("frr-reload exit 1")
	errTestReloadSecond  = errors.New("frr-reload exit 2")
)

const (
	testFilePerm    os.FileMode = 0o600
	beginMarkerTest             = "  ! BEGIN-X"
	endMarkerTest               = "  ! END-X"
	oldConfig                   = `router bgp 65001
 address-family ipv4 unicast
  ! BEGIN-RU-FEED-V4
  network 10.1.2.3/8 route-map MARK-RU-EXIT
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

//nolint:govet // fieldalignment is informal for test-only stubs
type fakeFrrEnv struct {
	reloadErrs    []error
	reloadedPaths []string
	syntaxErr     error
	syntaxCalls   int
	reloadCalls   int
}

func (env *fakeFrrEnv) opts(skipReload bool) ApplyOpts {
	return ApplyOpts{
		SkipReload:    skipReload,
		ReloadScript:  DefaultReloadScript,
		VtyshBinary:   DefaultVtyshBinary,
		ReloadTimeout: time.Second,
		SyntaxCheck: func(_ context.Context, _, _ string) error {
			env.syntaxCalls++

			return env.syntaxErr
		},
		Reload: func(_ context.Context, path, _ string, _ time.Duration) error {
			env.reloadCalls++
			env.reloadedPaths = append(env.reloadedPaths, path)
			if env.reloadCalls-1 < len(env.reloadErrs) {
				return env.reloadErrs[env.reloadCalls-1]
			}

			return nil
		},
	}
}

func mustLookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("LookPath(%q): %v", name, err)
	}

	return p
}

func testRUConfig(confPath, vtyshBin string) Config {
	return Config{
		ConfPath:      confPath,
		ReloadMode:    DefaultReloadMode,
		VtyshBinary:   vtyshBin,
		ReloadScript:  DefaultReloadScript,
		NftBinary:     DefaultNftBinary,
		RouteMap:      "MARK-RU-EXIT",
		MarkerPrefix:  "RU-FEED",
		NftSetV4:      "ru_v4",
		NftSetV6:      "ru_v6",
		TargetMode:    ModeApply,
		ReloadTimeout: DefaultReloadTimeout,
		NftTimeout:    DefaultNftTimeout,
	}
}

func TestApplyConfigOptsHappyPathAndRollback(t *testing.T) {
	t.Parallel()

	t.Run("happy-path", func(t *testing.T) {
		t.Parallel()
		env := &fakeFrrEnv{}
		live := filepath.Join(t.TempDir(), "frr.conf")
		if err := os.WriteFile(live, []byte("old contents\n"), testFilePerm); err != nil {
			t.Fatal(err)
		}
		if err := ApplyConfigOpts(t.Context(), live, "new contents\n", env.opts(false)); err != nil {
			t.Fatalf("ApplyConfigOpts: %v", err)
		}
		got, err := os.ReadFile(live)
		if err != nil || string(got) != "new contents\n" {
			t.Fatalf("live config not updated: %q (%v)", got, err)
		}
		if env.syntaxCalls != 1 || env.reloadCalls != 1 {
			t.Errorf("expected 1 syntax + 1 reload, got %d / %d", env.syntaxCalls, env.reloadCalls)
		}
	})

	t.Run("syntax-failure-untouched", func(t *testing.T) {
		t.Parallel()
		env := &fakeFrrEnv{syntaxErr: errTestSyntax}
		live := filepath.Join(t.TempDir(), "frr.conf")
		if err := os.WriteFile(live, []byte("good contents\n"), testFilePerm); err != nil {
			t.Fatal(err)
		}
		err := ApplyConfigOpts(t.Context(), live, "bogus contents\n", env.opts(false))
		if !errors.Is(err, errTestSyntax) {
			t.Fatalf("expected errTestSyntax, got %v", err)
		}
		got, _ := os.ReadFile(live)
		if string(got) != "good contents\n" || env.reloadCalls != 0 {
			t.Fatalf("live mutated or reload invoked: %q calls=%d", got, env.reloadCalls)
		}
	})

	t.Run("reload-failure-restores-backup", func(t *testing.T) {
		t.Parallel()
		env := &fakeFrrEnv{reloadErrs: []error{errTestReloadPrimary, nil}}
		live := filepath.Join(t.TempDir(), "frr.conf")
		if err := os.WriteFile(live, []byte("good contents\n"), testFilePerm); err != nil {
			t.Fatal(err)
		}
		err := ApplyConfigOpts(t.Context(), live, "new contents\n", env.opts(false))
		if !errors.Is(err, errTestReloadPrimary) || !errors.Is(err, ErrRolledBack) {
			t.Fatalf("expected primary + ErrRolledBack, got %v", err)
		}
		got, _ := os.ReadFile(live)
		if string(got) != "good contents\n" || env.reloadCalls != 2 {
			t.Fatalf("backup not restored: %q calls=%d", got, env.reloadCalls)
		}
	})

	t.Run("double-reload-failure-joins-errors", func(t *testing.T) {
		t.Parallel()
		env := &fakeFrrEnv{reloadErrs: []error{errTestReloadPrimary, errTestReloadSecond}}
		live := filepath.Join(t.TempDir(), "frr.conf")
		if err := os.WriteFile(live, []byte("good contents\n"), testFilePerm); err != nil {
			t.Fatal(err)
		}
		err := ApplyConfigOpts(t.Context(), live, "new contents\n", env.opts(false))
		if !errors.Is(err, errTestReloadPrimary) || !errors.Is(err, errTestReloadSecond) {
			t.Fatalf("expected joined errors, got %v", err)
		}
	})

	t.Run("skip-reload", func(t *testing.T) {
		t.Parallel()
		env := &fakeFrrEnv{}
		live := filepath.Join(t.TempDir(), "frr.conf")
		if err := os.WriteFile(live, []byte("old\n"), testFilePerm); err != nil {
			t.Fatal(err)
		}
		if err := ApplyConfigOpts(t.Context(), live, "new\n", env.opts(true)); err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(live)
		if string(got) != "new\n" || env.syntaxCalls != 0 || env.reloadCalls != 0 {
			t.Fatalf("unexpected skipReload state: %q syntax=%d reload=%d", got, env.syntaxCalls, env.reloadCalls)
		}
	})
}

func TestIncrementalRollbackAndVRF(t *testing.T) {
	t.Parallel()
	falseBin := mustLookPath(t, "false")
	cfg := testRUConfig(filepath.Join(t.TempDir(), "frr.conf"), falseBin)
	if err := os.WriteFile(cfg.ConfPath, []byte(oldConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	batch, err := IncrementalBatch(oldConfig, cfg, nil, []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")})
	wantBatch := `router bgp 65001
 address-family ipv4 unicast
  no network 10.0.0.0/8 route-map MARK-RU-EXIT
 exit-address-family
exit
router bgp 65001
 address-family ipv6 unicast
  network 2001:db8:2::/48 route-map MARK-RU-EXIT
 exit-address-family
exit
`
	if err != nil || batch != wantBatch {
		t.Fatalf("%v:\n%s", err, batch)
	}
	if ApplyIncremental(t.Context(), cfg, []byte(oldConfig), "changed", batch) == nil {
		t.Fatal("expected incremental failure when vtysh exits non-zero")
	}
	data, err := os.ReadFile(cfg.ConfPath)
	if err != nil || string(data) != oldConfig {
		t.Fatal("rollback failed", err)
	}
	noop, err := IncrementalBatch(oldConfig, cfg, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, nil)
	if err != nil || noop != "" {
		t.Fatal("unexpected delta", err)
	}
	if err = ApplyIncremental(t.Context(), cfg, data, oldConfig, noop); err != nil {
		t.Fatal(err)
	}
	if _, err = IncrementalBatch(strings.Replace(oldConfig, "network", "neighbor", 1), cfg, nil, nil); err == nil {
		t.Fatal("accepted foreign statement")
	}

	vrfCfg := strings.Replace(oldConfig, "router bgp 65001", "router bgp 65001 vrf transit", 1)
	vrfBatch, err := IncrementalBatch(vrfCfg, cfg, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil)
	if err != nil || !strings.HasPrefix(vrfBatch, "router bgp 65001 vrf transit\n") {
		t.Fatalf("vrf IncrementalBatch failed: err=%v batch=%q", err, vrfBatch)
	}
}

func TestMarkersSpliceRenderAndValidation(t *testing.T) {
	t.Parallel()
	bV4, eV4, bV6, eV6 := Markers("UZ-FEED")
	if bV4 != "  ! BEGIN-UZ-FEED-V4" || eV4 != "  ! END-UZ-FEED-V4" ||
		bV6 != "  ! BEGIN-UZ-FEED-V6" || eV6 != "  ! END-UZ-FEED-V6" {
		t.Fatalf("unexpected markers: %q %q %q %q", bV4, eV4, bV6, eV6)
	}

	in := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	gotNet := RenderNetworks(in, "MARK-UZ-EXIT")
	wantNet := "  network 192.0.2.0/24 route-map MARK-UZ-EXIT\n  network 2001:db8::/32 route-map MARK-UZ-EXIT"
	if gotNet != wantNet || RenderNetworks(nil, "X") != "" {
		t.Fatalf("RenderNetworks mismatch: %q", gotNet)
	}

	if err := ValidateMode("render"); !errors.Is(err, ErrUnsupportedMode) {
		t.Fatalf("ValidateMode(render) = %v, want ErrUnsupportedMode", err)
	}
	dupCfg := testRUConfig("/tmp/frr.conf", DefaultVtyshBinary)
	dupCfg.NftSetV4 = "same"
	dupCfg.NftSetV6 = "same"
	if err := ValidateIdentifiers(dupCfg); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("duplicate nft sets got %v, want ErrInvalidConfig", err)
	}

	spliced, err := Splice(beginMarkerTest+"\n"+endMarkerTest+"\n", beginMarkerTest, endMarkerTest, "  network 192.0.2.0/24 route-map M")
	if err != nil || spliced != beginMarkerTest+"\n  network 192.0.2.0/24 route-map M\n"+endMarkerTest+"\n" {
		t.Fatalf("Splice insert failed: %q (%v)", spliced, err)
	}
	if _, err := Splice(endMarkerTest+"\n", beginMarkerTest, endMarkerTest, ""); !errors.Is(err, ErrBeginMissing) {
		t.Fatalf("missing begin got %v, want ErrBeginMissing", err)
	}
	if _, err := Splice(endMarkerTest+"\n"+beginMarkerTest+"\n", beginMarkerTest, endMarkerTest, ""); !errors.Is(err, ErrEndMissing) {
		t.Fatalf("misplaced end got %v, want ErrEndMissing", err)
	}
}

func TestMultiCountryConcurrentFRRConfSerialization(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	frrPath := filepath.Join(dir, "frr.conf")
	initial := strings.Join([]string{
		"router bgp 65001",
		" address-family ipv4 unicast",
		"  ! BEGIN-RU-FEED-V4",
		"  ! END-RU-FEED-V4",
		"  ! BEGIN-UZ-FEED-V4",
		"  ! END-UZ-FEED-V4",
		" exit-address-family",
		" address-family ipv6 unicast",
		"  ! BEGIN-RU-FEED-V6",
		"  ! END-RU-FEED-V6",
		"  ! BEGIN-UZ-FEED-V6",
		"  ! END-UZ-FEED-V6",
		" exit-address-family",
		"exit",
		"",
	}, "\n")
	if err := os.WriteFile(frrPath, []byte(initial), 0o640); err != nil {
		t.Fatal(err)
	}

	makeCfg := func(cc string) Config {
		lower := strings.ToLower(cc)

		return Config{
			ConfPath:     frrPath,
			ReloadMode:   ReloadModeNone,
			RouteMap:     "MARK-" + cc + "-EXIT",
			MarkerPrefix: cc + "-FEED",
			NftSetV4:     lower + "_v4",
			NftSetV6:     lower + "_v6",
			TargetMode:   ModeApply,
			ReloadOK:     false,
			UpdateNft:    false,
		}
	}

	logger := slog.New(slog.DiscardHandler)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Go(func() {
		errs <- Apply(
			t.Context(),
			makeCfg("RU"),
			logger,
			nil,
			[]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			[]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
		)
	})
	wg.Go(func() {
		errs <- Apply(
			t.Context(),
			makeCfg("UZ"),
			logger,
			nil,
			[]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
			[]netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")},
		)
	})
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Apply failed: %v", err)
		}
	}

	finalBytes, err := os.ReadFile(frrPath)
	if err != nil {
		t.Fatal(err)
	}
	final := string(finalBytes)
	for _, wantLine := range []string{
		"  network 192.0.2.0/24 route-map MARK-RU-EXIT",
		"  network 198.51.100.0/24 route-map MARK-UZ-EXIT",
		"  network 2001:db8:1::/48 route-map MARK-RU-EXIT",
		"  network 2001:db8:2::/48 route-map MARK-UZ-EXIT",
	} {
		if !strings.Contains(final, wantLine) {
			t.Errorf("concurrent frr.conf lost update %q:\n%s", wantLine, final)
		}
	}
}

func benchmarkFeed() []netip.Prefix {
	ps := make([]netip.Prefix, 10001)
	for i := range ps {
		addr := netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i & 255), 0})
		ps[i] = netip.PrefixFrom(addr, 25)
	}

	return ps
}

func BenchmarkIncremental10k(b *testing.B) {
	cfg := testRUConfig("/tmp/frr.conf", DefaultVtyshBinary)
	ps := benchmarkFeed()
	begin, end, _, _ := Markers(cfg.MarkerPrefix)
	const noopMode = "noop"
	for _, mode := range []string{"cold", noopMode} {
		b.Run(mode, func(b *testing.B) {
			var body string
			if mode == noopMode {
				body = RenderNetworks(ps, cfg.RouteMap)
			}
			spliced, err := Splice(oldConfig, begin, end, body)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			var start, stop unix.Rusage
			if err := unix.Getrusage(unix.RUSAGE_SELF, &start); err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				batch, batchErr := IncrementalBatch(spliced, cfg, ps, nil)
				if batchErr != nil || (batch == "") != (mode == noopMode) {
					b.Fatal("unexpected batch", batchErr)
				}
			}
			if err := unix.Getrusage(unix.RUSAGE_SELF, &stop); err != nil {
				b.Fatal(err)
			}
			cpu := stop.Utime.Nano() + stop.Stime.Nano() - start.Utime.Nano() - start.Stime.Nano()
			b.Logf("process CPU %d ns/op, peak RSS %d KiB on Linux", cpu/int64(b.N), stop.Maxrss)
		})
	}
}

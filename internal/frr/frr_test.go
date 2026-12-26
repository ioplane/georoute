package frr

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/fsio"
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
	oldConfig                   = `router bgp 64496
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

func testRUConfig(confPath string) Config {
	return Config{
		ConfPath:      confPath,
		ReloadMode:    DefaultReloadMode,
		VtyshBinary:   DefaultVtyshBinary,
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

func TestIncrementalBatchAndVRF(t *testing.T) {
	t.Parallel()
	cfg := testRUConfig(filepath.Join(t.TempDir(), "frr.conf"))
	batch, err := IncrementalBatch(oldConfig, cfg, nil, []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")})
	wantBatch := `router bgp 64496
 address-family ipv4 unicast
  no network 203.0.113.0/24 route-map MARK-RU-EXIT
 exit-address-family
exit
router bgp 64496
 address-family ipv6 unicast
  network 2001:db8:2::/48 route-map MARK-RU-EXIT
 exit-address-family
exit
`
	if err != nil || batch != wantBatch {
		t.Fatalf("%v:\n%s", err, batch)
	}
	noop, err := IncrementalBatch(oldConfig, cfg, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, nil)
	if err != nil || noop != "" {
		t.Fatal("unexpected delta", err)
	}
	if _, err = IncrementalBatch(strings.Replace(oldConfig, "network", "neighbor", 1), cfg, nil, nil); err == nil {
		t.Fatal("accepted foreign statement")
	}

	vrfCfg := strings.Replace(oldConfig, "router bgp 64496", "router bgp 64496 vrf transit", 1)
	vrfBatch, err := IncrementalBatch(vrfCfg, cfg, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil)
	if err != nil || !strings.HasPrefix(vrfBatch, "router bgp 64496 vrf transit\n") {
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
	dupCfg := testRUConfig("/tmp/frr.conf")
	dupCfg.NftSetV4 = "same"
	dupCfg.NftSetV6 = "same"
	if err := ValidateIdentifiers(dupCfg); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("duplicate nft sets got %v, want ErrInvalidConfig", err)
	}

	empty := beginMarkerTest + "\n" + endMarkerTest + "\n"
	spliced, err := Splice(empty, beginMarkerTest, endMarkerTest, "  network 192.0.2.0/24 route-map M")
	if err != nil || spliced != beginMarkerTest+"\n  network 192.0.2.0/24 route-map M\n"+endMarkerTest+"\n" {
		t.Fatalf("Splice insert failed: %q (%v)", spliced, err)
	}
	if _, err := Splice(endMarkerTest+"\n", beginMarkerTest, endMarkerTest, ""); !errors.Is(err, ErrBeginMissing) {
		t.Fatalf("missing begin got %v, want ErrBeginMissing", err)
	}
	reversed := endMarkerTest + "\n" + beginMarkerTest + "\n"
	if _, err := Splice(reversed, beginMarkerTest, endMarkerTest, ""); !errors.Is(err, ErrEndMissing) {
		t.Fatalf("misplaced end got %v, want ErrEndMissing", err)
	}
}

func TestMultiCountryConcurrentFRRConfSerialization(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	frrPath := filepath.Join(dir, "frr.conf")
	initial := strings.Join([]string{
		"router bgp 64496",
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
	for cc, target := range map[string]networks{
		"RU": {{netip.MustParsePrefix("192.0.2.0/24")}, {netip.MustParsePrefix("2001:db8:1::/48")}},
		"UZ": {{netip.MustParsePrefix("198.51.100.0/24")}, {netip.MustParsePrefix("2001:db8:2::/48")}},
	} {
		wg.Go(func() {
			tx := transaction{cfg: makeCfg(cc), write: fsio.AtomicWrite}
			tx.run = func(_ context.Context, _, _ string, args ...string) ([]byte, error) {
				switch args[0] {
				case "-C":
					return nil, nil
				case "-c":
					return []byte(initial + "end\n"), nil
				default:
					return nil, ErrInvalidConfig
				}
			}
			errs <- tx.apply(t.Context(), logger, nil, target)
		})
	}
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
		addr := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i >> 8), byte(i & 255)})
		ps[i] = netip.PrefixFrom(addr, 48)
	}

	return ps
}

func BenchmarkIncremental10k(b *testing.B) {
	cfg := testRUConfig("/tmp/frr.conf")
	ps := benchmarkFeed()
	v4 := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	_, _, begin, end := Markers(cfg.MarkerPrefix)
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
				batch, batchErr := IncrementalBatch(spliced, cfg, v4, ps)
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

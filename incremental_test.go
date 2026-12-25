package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func mustLookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Fatalf("LookPath(%q): %v", name, err)
	}

	return p
}

func TestPrefixDiffAlgebra(t *testing.T) {
	t.Parallel()
	universe := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.1/24"),
		netip.MustParsePrefix("10.0.0.0/25"),
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("2001:db8::1/64"),
	}
	subset := func(mask int) []netip.Prefix {
		var set []netip.Prefix
		for i, p := range universe {
			if mask&(1<<i) != 0 {
				set = append(set, p, p.Masked())
			}
		}

		return set
	}
	for a := range 16 {
		for b := range 16 {
			add, del := prefixDiff(subset(a), subset(b))
			if len(add)+len(del) > len(universe) {
				t.Fatal("duplicate delta")
			}
			for i, p := range universe {
				inserted, removed := slices.Contains(add, p.Masked()), slices.Contains(del, p.Masked())
				old, next := a&(1<<i) != 0, b&(1<<i) != 0
				if inserted && removed || ((old && !removed) || inserted) != next ||
					inserted != (next && !old) || removed != (old && !next) {
					t.Fatalf("%d -> %d: %v %v", a, b, add, del)
				}
			}
		}
	}
}

const oldConfig = `router bgp 65001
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

func TestIncrementalRollback(t *testing.T) {
	t.Parallel()
	falseBin := mustLookPath(t, "false")
	f := cliFlags{country: "RU", frrConf: filepath.Join(t.TempDir(), "frr.conf"), vtyshBinary: falseBin}
	f.applyDefaults()
	err := os.WriteFile(f.frrConf, []byte(oldConfig), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := incrementalBatch(oldConfig, f, nil, []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")})
	if err != nil || batch != `router bgp 65001
 address-family ipv4 unicast
  no network 10.0.0.0/8 route-map MARK-RU-EXIT
 exit-address-family
exit
router bgp 65001
 address-family ipv6 unicast
  network 2001:db8:2::/48 route-map MARK-RU-EXIT
 exit-address-family
exit
` {
		t.Fatalf("%v: %s", err, batch)
	}
	if applyIncremental(t.Context(), f, []byte(oldConfig), "changed", batch) == nil {
		t.Fatal("expected failure")
	}
	data, err := os.ReadFile(f.frrConf)
	if err != nil || string(data) != oldConfig {
		t.Fatal("rollback failed", err)
	}
	noop, err := incrementalBatch(oldConfig, f, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, nil)
	if err != nil || noop != "" {
		t.Fatal("unexpected delta", err)
	}
	err = applyIncremental(t.Context(), f, data, oldConfig, noop)
	if err != nil {
		t.Fatal(err)
	}
	_, err = incrementalBatch(strings.Replace(oldConfig, "network", "neighbor", 1), f, nil, nil)
	if err == nil {
		t.Fatal("accepted foreign statement")
	}

	// Verify FRR VRF router bgp header support.
	vrfCfg := strings.Replace(oldConfig, "router bgp 65001", "router bgp 65001 vrf transit", 1)
	vrfBatch, err := incrementalBatch(vrfCfg, f, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil)
	if err != nil || !strings.HasPrefix(vrfBatch, "router bgp 65001 vrf transit\n") {
		t.Fatalf("vrf incrementalBatch failed: err=%v batch=%q", err, vrfBatch)
	}
}

func TestIncrementalRun(t *testing.T) {
	t.Parallel()
	trueBin := mustLookPath(t, "true")
	falseBin := mustLookPath(t, "false")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, err := io.WriteString(w, minimalRipeBody)
		if err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	f := cliFlags{
		country:       "RU",
		feedURL:       srv.URL,
		cacheFile:     filepath.Join(dir, "cache"),
		frrConf:       filepath.Join(dir, "frr.conf"),
		frrReloadMode: "incremental",
		reloadOK:      true,
		updateNft:     false,
		vtyshBinary:   trueBin,
	}
	f.applyDefaults()
	err := os.WriteFile(f.frrConf, []byte(oldConfig), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	err = run(t.Context(), f, slogDiscard(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(
		oldConfig,
		"10.1.2.3/8",
		testPrefix1+" route-map MARK-RU-EXIT\n  network "+testPrefix2,
		1,
	)
	want = strings.Replace(want, "  ! END-RU-FEED-V6", "  network 2001:db8::/32 route-map MARK-RU-EXIT\n  ! END-RU-FEED-V6", 1)
	got, err := os.ReadFile(f.frrConf)
	if err != nil || string(got) != want {
		t.Fatalf("unexpected configuration: err=%v\ngot:\n%s\nwant:\n%s", err, got, want)
	}
	// Without --force, identical feed is a true no-op (vtysh is not invoked).
	f.force = false
	f.vtyshBinary = falseBin
	err = run(t.Context(), f, slogDiscard(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// With --force, incremental mode resyncs all prefixes through vtysh.
	f.force = true
	err = run(t.Context(), f, slogDiscard(), nil)
	if err == nil {
		t.Fatal("expected forced incremental resync to invoke vtysh")
	}
	f.vtyshBinary = trueBin
	err = run(t.Context(), f, slogDiscard(), nil)
	if err != nil {
		t.Fatal(err)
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

func BenchmarkPrefixDiff10k(b *testing.B) {
	ps := benchmarkFeed()
	b.ReportAllocs()
	for b.Loop() {
		prefixDiff(ps[:10000], ps[1:])
	}
}

func BenchmarkAggregate10k(b *testing.B) {
	ps := benchmarkFeed()
	b.ReportAllocs()
	for b.Loop() {
		aggregate(ps)
	}
}

func BenchmarkIncremental10k(b *testing.B) {
	f := cliFlags{country: "RU"}
	f.applyDefaults()
	ps := benchmarkFeed()
	begin, end, _, _ := f.markers()
	const noopMode = "noop"
	for _, mode := range []string{"cold", noopMode} {
		b.Run(mode, func(b *testing.B) {
			var body string
			if mode == noopMode {
				body = renderNetworks(ps, f.routeMap)
			}
			cfg, err := splice(oldConfig, begin, end, body)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			var start, stop unix.Rusage
			err = unix.Getrusage(unix.RUSAGE_SELF, &start)
			if err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				batch, batchErr := incrementalBatch(cfg, f, ps, nil)
				if batchErr != nil || (batch == "") != (mode == noopMode) {
					b.Fatal("unexpected batch", batchErr)
				}
			}
			err = unix.Getrusage(unix.RUSAGE_SELF, &stop)
			if err != nil {
				b.Fatal(err)
			}
			cpu := stop.Utime.Nano() + stop.Stime.Nano() - start.Utime.Nano() - start.Stime.Nano()
			b.Logf("process CPU %d ns/op, peak RSS %d KiB on Linux", cpu/int64(b.N), stop.Maxrss)
		})
	}
}

func TestAggregateMinimalCover(t *testing.T) {
	t.Parallel()
	for mask := range 256 {
		var input []netip.Prefix
		for i := range 8 {
			if mask&(1<<i) != 0 {
				input = append(input, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), 32))
			}
		}
		minimal := aggregate(input)
		if !slices.Equal(minimal, aggregate(slices.Clone(minimal))) {
			t.Fatal("aggregation changed the cover twice")
		}
		var covered int
		for i, p := range minimal {
			if p.Bits() < 29 || i > 0 && (canMerge(minimal[i-1], p) || minimal[i-1].Overlaps(p)) {
				t.Fatal("nonminimal cover", minimal)
			}
			for j := range 8 {
				if p.Contains(netip.AddrFrom4([4]byte{10, 0, 0, byte(j)})) {
					covered |= 1 << j
				}
			}
		}
		if covered != mask {
			t.Fatal("coverage changed", mask, minimal)
		}
	}
}

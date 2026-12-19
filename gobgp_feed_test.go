package main

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func feedPrefixes(t *testing.T, s string) []netip.Prefix {
	t.Helper()
	parts := strings.Fields(s)
	ps := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		ps = append(ps, mustPrefix(t, part))
	}
	return ps
}

func TestSubtractPrefixes(t *testing.T) {
	const bothRoots = "0.0.0.0/0 ::/0"
	for _, tc := range []struct{ in, cut, want string }{
		{bothRoots, "", bothRoots},
		{bothRoots, "0.0.0.0/1 8000::/1", "128.0.0.0/1 ::/1"},
		{"192.0.2.0/24", "192.0.2.64/26", "192.0.2.0/26 192.0.2.128/25"},
		{"2001:db8::/63", "2001:db8::/64", "2001:db8:0:1::/64"},
		{"::/63", "::/65 0:0:0:1:8000::/65", "::8000:0:0:0/65 0:0:0:1::/65"},
		{"255.255.255.254/31 ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127", "255.255.255.254/32 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "255.255.255.255/32 ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128"},
		{"::1/128 10.1.0.0/16 10.3.0.0/16", "10.0.0.0/8", "::1/128"},
		{"10.0.0.1/32 10.0.0.0/32 10.0.0.0/32", "", "10.0.0.0/31"},
	} {
		cuts := feedPrefixes(t, tc.cut)
		got, err := subtractPrefixes(feedPrefixes(t, tc.in), cuts)
		if err != nil || !slices.Equal(got, feedPrefixes(t, tc.want)) {
			t.Fatalf("%+v: %v %v", tc, got, err)
		}
		err = VerifyMinimalCover(got, cuts)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{"0.0.0.0/0", "::/0", "192.0.2.3/32", "::1/128", ""} {
		ps := feedPrefixes(t, s)
		_, err := subtractPrefixes(ps, ps)
		if !errors.Is(err, errEmptyFeed) {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func TestVerifyMinimalCoverRejects(t *testing.T) {
	for _, s := range []string{"", "10.0.0.1/24", "::/0 ::/0", "::1/128 10.0.0.0/8", "10.0.0.0/8 10.2.0.0/16", "::/65 ::8000:0:0:0/65", "192.0.0.0/8", "192.0.2.1/32"} {
		if VerifyMinimalCover(feedPrefixes(t, s), feedPrefixes(t, "192.0.2.0/24")) == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}

func TestSubtractMembership(t *testing.T) {
	const seed = 20261218
	t.Logf("PCG seed=(%d,1)", seed)
	rng := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // Reproducible test cases.
	for _, base := range []string{"192.0.2.0", "2001:db8::"} {
		var points [256]netip.Addr
		a := netip.MustParseAddr(base)
		for i := range points {
			points[i] = a
			a = a.Next()
		}
		sample := func() []netip.Prefix {
			ps := make([]netip.Prefix, rng.IntN(15))
			for i := range ps {
				addr := points[rng.IntN(len(points))]
				ps[i] = netip.PrefixFrom(addr, addr.BitLen()-rng.IntN(9)).Masked()
			}
			return ps
		}
		for trial := range 300 {
			in, cuts := sample(), sample()
			got, err := subtractPrefixes(in, cuts)
			if err != nil && !errors.Is(err, errEmptyFeed) {
				t.Fatal(err)
			}
			if len(got) > 0 {
				verifyErr := VerifyMinimalCover(got, cuts)
				if verifyErr != nil {
					t.Fatal(verifyErr)
				}
			} else if err == nil {
				t.Fatal("empty result accepted")
			}
			for _, p := range got {
				if p.Bits() < p.Addr().BitLen()-8 || p.Addr().Less(points[0]) || points[255].Less(p.Addr()) {
					t.Fatalf("out of domain: %s", p)
				}
			}
			for _, point := range points {
				contains := func(p netip.Prefix) bool { return p.Contains(point) }
				want := slices.ContainsFunc(in, contains) && !slices.ContainsFunc(cuts, contains)
				if slices.ContainsFunc(got, contains) != want {
					t.Fatalf("trial %d point %v in %v cuts %v got %v", trial, point, in, cuts, got)
				}
			}
		}
	}
}

func feedFlags(t *testing.T) cliFlags {
	t.Helper()
	dir := t.TempDir()
	f := cliFlags{country: "uz", target: targetGoBGPFeed, targetOutput: filepath.Join(dir, "feed.json")}
	fs := flag.NewFlagSet("feed", flag.ContinueOnError)
	registerFeedFlags(fs, &f)
	err := fs.Parse([]string{"--target-mode=render", "--gobgp-community=64512:202,64512:201", "--gobgp-next-hop=2001:db8::1", "--gobgp-local-pref=4294967295", "--gobgp-exclude-file=" + filepath.Join(dir, "cuts")})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestGoBGPFeed(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	f := feedFlags(t)
	err := os.WriteFile(f.gobgpExcludeFile, []byte("# protected\n192.0.2.128/25\n::2/128\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	ps := feedPrefixes(t, "::1/128 192.0.2.0/24")
	digest := sha256.Sum256([]byte("192.0.2.0/25\n::1/128"))
	want := fmt.Sprintf(`{"schema_version":1,"generated_at_utc":"1970-01-01T00:00:00Z","country":"UZ","communities":["64512:201","64512:202"],"local_pref":4294967295,"next_hop":"2001:db8::1","ipv4_prefixes":["192.0.2.0/25"],"ipv6_prefixes":["::1/128"],"counts":{"ipv4":1,"ipv6":1},"sha256":"%x"}`, digest) + "\n"
	logger := slog.New(slog.DiscardHandler)
	for i := range 3 {
		if i == 2 {
			ps = feedPrefixes(t, "::2/128")
		}
		err = runTarget(t.Context(), f, logger, ps)
		if (i == 2 && !errors.Is(err, errEmptyFeed)) || (i != 2 && err != nil) {
			t.Fatalf("run %d: %v", i, err)
		}
		data, readErr := os.ReadFile(f.targetOutput)
		if readErr != nil || string(data) != want {
			t.Fatalf("run %d: %v %s", i, readErr, data)
		}
		slices.Reverse(ps)
	}
}

func TestFeedPipeline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, err := w.Write([]byte(minimalRipeBody))
		if err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	f := feedFlags(t)
	f.feedURL = srv.URL
	f.cacheFile = filepath.Join(t.TempDir(), "cache.gz")
	f.applyDefaults()
	err := os.WriteFile(f.gobgpExcludeFile, []byte(testPrefix1), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	err = run(t.Context(), f, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(f.targetOutput)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"ipv4_prefixes":["1.2.4.0/24"],"ipv6_prefixes":["2001:db8::/32"]`) {
		t.Fatalf("unexpected feed: %s", data)
	}
	for _, bad := range []string{"::/64", "192.0.2.1/24", "bad", "192.0.2.2-192.0.2.1"} {
		if validateFeedResources(ripeResources{IPv4: []string{bad}}) == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestFeedValidation(t *testing.T) {
	f := feedFlags(t)
	for field, values := range map[*string][]string{
		&f.gobgpCommunity:   {"", "1", "1:", "1:2,", "1:2:3", "-1:0", "1:65536", "65536:1", "1:2, 1:3", "01:2", "1:02", "000:000", "64512:201,64512:201"},
		&f.gobgpLocalPref:   {"", "-1", "4294967296", "0xff", "1.0"},
		&f.gobgpNextHop:     {"", "::1%eth0", "1.2.3.4/32", "999.1.1.1", "::ffff:192.0.2.1", "::ffff:c000:201"},
		&f.gobgpFamily:      {"", "v4", "v6", "dual", "IPv4", "IPv6"},
		&f.targetMode:       {"", "apply", "other"},
		&f.gobgpExcludeFile: {""},
	} {
		orig := *field
		for _, v := range values {
			*field = v
			_, err := feedAttributes(f)
			if err == nil {
				t.Fatalf("accepted %q", v)
			}
		}
		*field = orig
	}
	const testFeedNextHopV4 = "192.0.2.9"
	f.gobgpNextHop = testFeedNextHopV4
	f.gobgpLocalPref = "0"
	f.gobgpCommunity = "65535:65535,0:0"
	_, err := feedAttributes(f)
	if err != nil {
		t.Fatal(err)
	}
	path := f.gobgpExcludeFile
	for _, data := range []string{"", "# empty", "192.0.2.1/24", "::/129", "10.0.0.0/8\nbad", "192.0.2.1", "::/0 extra", strings.Repeat(" ", extrasMaxFileBytes+1)} {
		err = os.WriteFile(path, []byte(data), 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = loadExcluded(path)
		if err == nil {
			t.Fatal("accepted invalid file")
		}
	}
	err = os.WriteFile(path, []byte("::/0"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	err = os.Symlink(path, path+".link")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{path + ".link", path + ".missing", filepath.Dir(path)} {
		_, err = loadExcluded(bad)
		if err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	t.Setenv("SOURCE_DATE_EPOCH", "invalid")
	_, err = renderGoBGPFeed(f, feedPrefixes(t, "0.0.0.0/0"))
	if err == nil {
		t.Fatal("accepted invalid timestamp")
	}
}

func TestGoBGPFamily(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	f := feedFlags(t)
	if f.gobgpFamily != gobgpFamilyAll {
		t.Fatalf("default gobgp-family=%q, want %q", f.gobgpFamily, gobgpFamilyAll)
	}
	err := os.WriteFile(f.gobgpExcludeFile, []byte("192.0.2.128/25\n2001:db8:1::/48\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	mixed := feedPrefixes(t, "192.0.2.0/24 2001:db8::/47")

	// Next-hop family mismatch must fail closed.
	f.gobgpFamily = gobgpFamilyIPv4
	f.gobgpNextHop = "2001:db8::1"
	_, err = feedAttributes(f)
	if !errors.Is(err, errFeed) {
		t.Fatalf("ipv4 family with ipv6 next-hop: got %v, want errFeed", err)
	}
	const testFeedNextHopV4 = "192.0.2.9"
	f.gobgpFamily = gobgpFamilyIPv6
	f.gobgpNextHop = testFeedNextHopV4
	_, err = feedAttributes(f)
	if !errors.Is(err, errFeed) {
		t.Fatalf("ipv6 family with ipv4 next-hop: got %v, want errFeed", err)
	}

	// IPv4 family filters both input ps and excluded prefixes.
	f.gobgpFamily = gobgpFamilyIPv4
	f.gobgpNextHop = testFeedNextHopV4
	gotV4, err := renderGoBGPFeed(f, mixed)
	if err != nil {
		t.Fatal(err)
	}
	wantV4Hash := fmt.Sprintf("%x", sha256.Sum256([]byte("192.0.2.0/25")))
	wantV4 := fmt.Sprintf(`{"schema_version":1,"generated_at_utc":"1970-01-01T00:00:00Z","country":"UZ","communities":["64512:201","64512:202"],"local_pref":4294967295,"next_hop":"%s","ipv4_prefixes":["192.0.2.0/25"],"ipv6_prefixes":[],"counts":{"ipv4":1,"ipv6":0},"sha256":"%s"}`, testFeedNextHopV4, wantV4Hash)
	if gotV4 != wantV4 {
		t.Fatalf("ipv4 feed:\ngot:  %s\nwant: %s", gotV4, wantV4)
	}

	// IPv6 family filters both input ps and excluded prefixes.
	f.gobgpFamily = gobgpFamilyIPv6
	f.gobgpNextHop = "2001:db8::1"
	gotV6, err := renderGoBGPFeed(f, mixed)
	if err != nil {
		t.Fatal(err)
	}
	wantV6Hash := fmt.Sprintf("%x", sha256.Sum256([]byte("2001:db8::/48")))
	wantV6 := fmt.Sprintf(`{"schema_version":1,"generated_at_utc":"1970-01-01T00:00:00Z","country":"UZ","communities":["64512:201","64512:202"],"local_pref":4294967295,"next_hop":"2001:db8::1","ipv4_prefixes":[],"ipv6_prefixes":["2001:db8::/48"],"counts":{"ipv4":0,"ipv6":1},"sha256":"%s"}`, wantV6Hash)
	if gotV6 != wantV6 {
		t.Fatalf("ipv6 feed:\ngot:  %s\nwant: %s", gotV6, wantV6)
	}

	// Invalid prefix in the OTHER family is dropped by filtering; empty after filtering fails closed.
	f.gobgpFamily = gobgpFamilyIPv4
	f.gobgpNextHop = testFeedNextHopV4
	_, err = renderGoBGPFeed(f, feedPrefixes(t, "2001:db8::/48"))
	if !errors.Is(err, errEmptyFeed) {
		t.Fatalf("ipv4 family with only ipv6 prefixes: got %v, want errEmptyFeed", err)
	}
	// Invalid (zero-value) prefix is preserved for canonicalInput rejection.
	if len(filterPrefixesByFamily([]netip.Prefix{{}}, gobgpFamilyIPv4)) != 1 {
		t.Fatal("filterPrefixesByFamily dropped invalid prefix")
	}

	// Explicit --gobgp-family="" must fail closed before applyDefaults runs.
	var explicitEmpty cliFlags
	fs := flag.NewFlagSet("explicit-empty", flag.ContinueOnError)
	registerFeedFlags(fs, &explicitEmpty)
	err = fs.Parse([]string{"--gobgp-family="})
	if err != nil {
		t.Fatal(err)
	}
	if handled, code := explicitEmpty.artifacts(fs); !handled || code != 1 {
		t.Fatalf("explicit empty --gobgp-family: handled=%t code=%d, want true/1", handled, code)
	}
}

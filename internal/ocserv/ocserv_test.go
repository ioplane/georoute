package ocserv

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ioplane/georoute/internal/cover"
)

func fixture(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "protected")
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func config(t *testing.T) Config {
	t.Helper()
	return Config{Country: "UZ", Group: "uz-split", Family: cover.FamilyAll, ExcludeFile: fixture(t, "192.0.2.128/26\n"), MaxRoutes: 3, MaxNoRoutes: 21}
}

func prefixes(values ...string) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(values))
	for _, v := range values {
		ps = append(ps, netip.MustParsePrefix(v))
	}
	return ps
}

func TestGolden(t *testing.T) {
	c := config(t)
	c.MgmtCIDRs = "203.0.113.10/32,2001:db8:ffff::10/128"
	doc, err := os.ReadFile("../../docs/en/specs/ocserv-split-tunnel.md")
	if err != nil {
		t.Fatal(err)
	}
	_, tail, ok := strings.Cut(string(doc), c.title()+"\n")
	if !ok {
		t.Fatal("missing example")
	}
	body, _, _ := strings.Cut(tail, "```")
	want := c.title() + "\n" + body
	// The architecture contract keeps provenance outside the target package.
	var special []netip.Prefix
	for line := range strings.SplitSeq(body, "\n") {
		if raw, found := strings.CutPrefix(line, noRoute); found && raw != "192.0.2.128/26" && !strings.Contains(c.MgmtCIDRs, raw) {
			special = append(special, netip.MustParsePrefix(raw))
		}
	}
	src := prefixes("2001:db8:1::/48", "198.51.100.0/24", "192.0.2.0/24")
	got, _, err := RenderProfile(c, src, special, prefixes("192.0.2.192/26"))
	const digest = "c3d06b0c894757138fcbba87c48c014139dbb7c28ff2c433b255eeecf327ab07"
	if err != nil || got != want || len(got) != 632 || fmt.Sprintf("%x", sha256.Sum256([]byte(got))) != digest {
		t.Fatalf("profile (%d bytes): %v\n%s", len(got), err, got)
	}
}

func TestFamiliesAndBudgets(t *testing.T) {
	c := config(t)
	c.MgmtCIDRs = fixture(t, "192.0.2.128/27\n192.0.2.128/26\n")
	src := prefixes("192.0.2.0/24", "2001:db8::/32")
	special := prefixes("192.0.2.192/26", "192.0.2.128/26")
	block := prefixes("192.0.2.64/26", "2001:db8:8000::/33")
	for _, family := range []string{"all", "ipv4", "ipv6"} {
		c.Family = family
		routes := cover.FilterByFamily(prefixes("192.0.2.0/26", "2001:db8::/33"), family)
		denied := cover.FilterByFamily(prefixes("192.0.2.128/26", "192.0.2.192/26"), family)
		c.MaxRoutes = len(routes)
		c.MaxNoRoutes = max(1, len(denied))
		p, err := BuildProfile(c, src, special, block)
		if err != nil || !slices.Equal(p.Routes, routes) || !slices.Equal(p.NoRoutes, denied) {
			t.Fatalf("%s: %+v %v", family, p, err)
		}
	}
	c.Family = "all"
	for _, limits := range [][2]int{{1, 2}, {2, 1}} {
		c.MaxRoutes, c.MaxNoRoutes = limits[0], limits[1]
		if _, err := BuildProfile(c, src, special, block); !errors.Is(err, ErrBudget) {
			t.Fatal(err)
		}
	}
	if _, err := BuildProfile(c, src, nil, src); !errors.Is(err, cover.ErrEmptyCover) {
		t.Fatal(err)
	}
}

func invalidPrefixes() []netip.Prefix {
	mapped := netip.AddrFrom16([16]byte{10: 255, 11: 255})
	return []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(mapped, 96), netip.MustParsePrefix("192.0.2.1/24")}
}

func halves() []netip.Prefix {
	return []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 1), netip.PrefixFrom(netip.AddrFrom4([4]byte{128}), 1)}
}

func TestRejectCombinedNoRoute(t *testing.T) {
	for _, tc := range []struct {
		allowed string
		denied  []netip.Prefix
	}{
		{"2001:db8::/32", halves()},
		{"192.0.2.0/24", []netip.Prefix{
			netip.PrefixFrom(netip.IPv6Unspecified(), 1),
			netip.PrefixFrom(netip.AddrFrom16([16]byte{128}), 1),
		}},
	} {
		c := config(t)
		c.ExcludeFile = fixture(t, tc.denied[0].String()+"\n")
		c.MgmtCIDRs = tc.denied[1].String()
		if _, err := BuildProfile(c, prefixes(tc.allowed), nil, nil); !errors.Is(err, cover.ErrInvalidPrefix) {
			t.Errorf("build with %v: %v", tc.denied, err)
		}
		raw := fmt.Sprintf("%s\nroute = %s\nno-route = %s\nno-route = %s\n", c.title(), tc.allowed, tc.denied[0], tc.denied[1])
		if _, err := ParseProfile([]byte(raw)); !errors.Is(err, cover.ErrInvalidPrefix) {
			t.Errorf("parse with %v: %v", tc.denied, err)
		}
	}
}

func TestInvalidInputs(t *testing.T) {
	c := config(t)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{"", "../", "..", "a/b", "A", ".a", "-a", "_a", "a ", "a\t", "é", strings.Repeat("x", 65)} {
		if ValidGroup(g) {
			t.Errorf("accepted %q", g)
		}
	}
	if !ValidGroup(strings.Repeat("x", 64)) {
		t.Fatal("64 bytes")
	}
	for _, raw := range []string{" ", ",", "192.0.2.1/32,", "192.0.2.0/24, ", "192.0.2.1/24", strings.Repeat("x", maxBytes+1), fixture(t, "")} {
		c.MgmtCIDRs = raw
		if c.Validate() == nil {
			t.Fatal("accepted invalid management list")
		}
	}
	c.MgmtCIDRs = ""
	for _, p := range invalidPrefixes() {
		cut := []netip.Prefix{p}
		for _, inputs := range [][3][]netip.Prefix{{cut, nil, nil}, {nil, cut, nil}, {nil, nil, cut}} {
			if _, err := BuildProfile(c, inputs[0], inputs[1], inputs[2]); !errors.Is(err, ErrProfile) {
				t.Fatal(err)
			}
		}
		bad := c
		bad.ExcludeFile = fixture(t, p.String())
		if bad.Validate() == nil {
			t.Fatal(p)
		}
		bad = c
		bad.MgmtCIDRs = p.String()
		if bad.Validate() == nil {
			t.Fatal(p)
		}
	}
	if _, err := BuildProfile(c, halves(), nil, nil); !errors.Is(err, ErrInvariant) {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(x *Config) { x.Country = "uz" }, func(x *Config) { x.Group = "." }, func(x *Config) { x.Family = "ip" },
		func(x *Config) { x.MaxRoutes = 0 }, func(x *Config) { x.MaxNoRoutes = -1 }, func(x *Config) { x.ExcludeFile = fixture(t, "# empty") },
	} {
		bad := c
		change(&bad)
		if _, _, err := RenderProfile(bad, nil, nil, nil); !errors.Is(err, ErrProfile) {
			t.Fatal(err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	title := config(t).title() + "\n"
	r := "route = 192.0.2.0/25\n"
	n := "no-route = 198.51.100.0/24\n"
	valid := title + r + n
	for _, raw := range []string{
		"", title, "\ufeff" + valid, "\xff" + valid, strings.ReplaceAll(valid, "\n", "\r\n"),
		valid + "\n", strings.TrimSuffix(valid, "\n"), strings.Replace(valid, "\n", " \n", 1),
		strings.Replace(title, "schema=1", "schema=2", 1) + r,
		strings.Replace(valid, "expansion=0", "expansion=1", 1),
		strings.Replace(valid, "country=UZ", "country=uz", 1),
		strings.Replace(valid, "uz-split", "../", 1),
		title + n, title + n + r, title + r + r, title + r + "route = 192.0.2.128/25\n",
		title + "route = 2001:db8::/32\n" + r, valid + n, valid + "no-route = 198.51.100.128/25\n",
		valid + "no-route = 192.0.2.128/25\n", title + r + "no-route = 192.0.2.0/24\n",
		title + "route = " + halves()[0].String() + "\nroute = " + halves()[1].String() + "\n",
		strings.Repeat("x", maxBytes) + "\n",
	} {
		if _, err := ParseProfile([]byte(raw)); !errors.Is(err, ErrProfile) {
			t.Fatalf("accepted %d bytes", len(raw))
		}
	}
	for _, p := range invalidPrefixes() {
		for _, prefix := range []string{title + route, title + r + noRoute} {
			if _, err := ParseProfile([]byte(prefix + p.String() + "\n")); err == nil {
				t.Fatal(p)
			}
		}
	}
}

func TestSizeLimit(t *testing.T) {
	c := config(t)
	c.MaxRoutes = 1 << 15
	src := make([]netip.Prefix, c.MaxRoutes)
	for i := range src {
		a := netip.MustParseAddr("2001:db8:ffff:ffff:ffff:ffff:ffff:0").As16()
		a[14], a[15] = byte(i>>7), byte(i<<1)
		src[i] = netip.PrefixFrom(netip.AddrFrom16(a), 128)
	}
	if data, _, err := RenderProfile(c, src, nil, nil); data != "" || !errors.Is(err, ErrBudget) {
		t.Fatal(err)
	}
}

package iosxe

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/ioplane/georoute/internal/cover"
)

func dualConfig() Config {
	cfg := dialogueConfig()
	cfg.Family = cover.FamilyAll
	cfg.TargetMode = ModeRender
	cfg.ReplacePrefixList = true
	cfg.StaticNextHopV6 = "2001:db8::1"
	cfg.VRFLeakRouteMapV6 = "LEAK6"
	return cfg
}

func TestDualStackGolden(t *testing.T) {
	t.Parallel()
	v4 := []netip.Prefix{mustPrefix(t, "203.0.113.0/24")}
	v6 := []netip.Prefix{mustPrefix(t, "2001:db8:1::/48")}
	four := "no ip prefix-list PL-GEOROUTE-RU-V4\n" + permitLine + "\n" +
		"ip prefix-list PL-GEOROUTE-RU-V4 seq 999999 deny " + netip.PrefixFrom(netip.IPv4Unspecified(), 0).String() + " le 32\n" +
		"ip route 203.0.113.0 " + net.IP(net.CIDRMask(24, 32)).String() + " 192.0.2.1 tag 10 name GEOROUTE_RU\n" +
		"route-map RM-GEOROUTE-RU-STATIC permit 10\n match ip address prefix-list PL-GEOROUTE-RU-V4\n" +
		"route-map RM-GEOROUTE-RU-STATIC deny 9999\nroute-map RM-GLOBAL-TO-TRANSIT permit 20\n" +
		" match ip address prefix-list PL-GEOROUTE-RU-V4\nroute-map RM-GEOROUTE-RU-OUT permit 10\n" +
		" match ip address prefix-list PL-GEOROUTE-RU-V4\nroute-map RM-GEOROUTE-RU-OUT deny 9999\n"
	six := "no ipv6 prefix-list PL-GEOROUTE-RU-V6\nipv6 prefix-list PL-GEOROUTE-RU-V6 seq 10 permit 2001:db8:1::/48\n" +
		"ipv6 prefix-list PL-GEOROUTE-RU-V6 seq 999999 deny " + netip.PrefixFrom(netip.IPv6Unspecified(), 0).String() + " le 128\n" +
		"ipv6 route 2001:db8:1::/48 2001:db8::1 tag 10 name GEOROUTE_RU_V6\n" +
		"route-map RM-GEOROUTE-RU-V6-STATIC permit 10\n match ipv6 address prefix-list PL-GEOROUTE-RU-V6\n" +
		"route-map RM-GEOROUTE-RU-V6-STATIC deny 9999\nroute-map LEAK6 permit 20\n" +
		" match ipv6 address prefix-list PL-GEOROUTE-RU-V6\nroute-map RM-GEOROUTE-RU-V6-OUT permit 10\n" +
		" match ipv6 address prefix-list PL-GEOROUTE-RU-V6\nroute-map RM-GEOROUTE-RU-V6-OUT deny 9999\n"
	const router = "router bgp 65536"
	const af4 = "\n address-family ipv4\n  redistribute static route-map RM-GEOROUTE-RU-STATIC\n exit-address-family"
	const af6 = "\n address-family ipv6\n  redistribute static route-map RM-GEOROUTE-RU-V6-STATIC\n exit-address-family"
	for _, tc := range []struct {
		family, golden string
		v4, v6         []netip.Prefix
	}{
		{cover.FamilyIPv4, four + router + af4, v4, nil},
		{cover.FamilyIPv6, six + router + af6, nil, v6},
		{cover.FamilyAll, four + six + router + af4 + af6, v4, v6},
		{cover.FamilyAll, six + router + af6, nil, v6},
	} {
		cfg := dualConfig()
		cfg.Family = tc.family
		got, err := RenderDualStack(cfg, tc.v4, tc.v6)
		if err != nil || got != tc.golden {
			t.Fatalf("%s: %v\n%s", tc.family, err, got)
		}
		checkRepeated(t, cfg, tc.v4, tc.v6, got)
	}
}

func checkRepeated(t *testing.T, cfg Config, v4, v6 []netip.Prefix, got string) {
	t.Helper()
	want, err := VerifyCandidate(cfg, got)
	if err != nil {
		t.Fatal(err)
	}
	state, err := BuildDesiredState(cfg, v4, v6)
	if err != nil {
		t.Fatal(err)
	}
	again, err := RenderDesiredState(cfg, state)
	if err != nil || again != got {
		t.Fatalf("repeat: %s %v", again, err)
	}
	current, err := VerifyCandidate(cfg, again)
	if err != nil || len(DiffManagedState(cfg, current, want)) != 0 {
		t.Fatalf("diff: %v", err)
	}
	if err = VerifyApplyOutput(cfg, want, snapshot(again)); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{"seq 10 permit", "seq 20 permit"},
		{" tag 10", " tag 20"},
		{" match ip", " match other"},
		{"redistribute static", "redistribute connected"},
		{"2001:db8:1::/48", "2001:db8:2::/48"},
		{"2001:db8::1 tag", "2001:db8::2 tag"},
		{" match ipv6", " match ip"},
		{"address-family ipv6", "address-family ipv4"},
	} {
		bad := strings.Replace(got, change[0], change[1], 1)
		if bad == got {
			continue
		}
		parsed, parseErr := parseState(cfg, bad)
		if parseErr != nil || len(DiffManagedState(cfg, parsed, want)) == 0 {
			t.Fatalf("untracked %v: %v", change, parseErr)
		}
		if verifyErr := VerifyApplyOutput(cfg, want, snapshot(bad)); !errors.Is(verifyErr, ErrPostcheckFailed) {
			t.Fatalf("%v: %v", change, verifyErr)
		}
		if _, verifyErr := VerifyCandidate(cfg, bad); verifyErr == nil {
			t.Fatalf("accepted %v", change)
		}
	}
}

func TestStaticMapSequence(t *testing.T) {
	t.Parallel()
	for _, family := range []string{cover.FamilyIPv4, cover.FamilyIPv6, cover.FamilyAll} {
		cfg := dualConfig()
		cfg.Family, cfg.RouteMapSeq = family, 2
		cfg.BGPAS = ""
		if family == cover.FamilyIPv6 {
			cfg.StaticNextHop = ""
		}
		for _, deny := range []int{5, 10} {
			cfg.RouteMapDenySeq = deny
			if err := Validate(cfg); !errors.Is(err, ErrConfig) {
				t.Fatalf("%s deny %d: %v", family, deny, err)
			}
			bgp := cfg
			bgp.StaticNextHop, bgp.StaticNextHopV6, bgp.BGPAS = "", "", docBGPASN
			if err := Validate(bgp); !errors.Is(err, ErrConfig) {
				t.Fatalf("%s BGP deny %d: %v", family, deny, err)
			}
			bgp.BGPAS = ""
			if err := Validate(bgp); err != nil {
				t.Fatalf("%s outbound only: %v", family, err)
			}
		}
	}
}

func TestOutboundPolicyOwnership(t *testing.T) {
	t.Parallel()
	cfg := dualConfig()
	candidate, err := RenderDualStack(cfg, []netip.Prefix{mustPrefix(t, testCIDR)}, []netip.Prefix{mustPrefix(t, "2001:db8::/48")})
	if err != nil {
		t.Fatal(err)
	}
	want, err := VerifyCandidate(cfg, candidate)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []FamilyTarget{ipv4Target(cfg), ipv6Target(cfg)} {
		header := mapCommand + target.RouteMap + " permit 10"
		for _, allowed := range []string{
			strings.Replace(candidate, header, header+"\n set tag 10\n set local-preference 200", 1),
			mapCommand + target.VRFLeakRouteMap + " permit 5\n set tag 10\n" + candidate,
		} {
			if err := VerifyApplyOutput(cfg, want, snapshot(allowed)); err != nil {
				t.Fatal(err)
			}
		}
		for _, bad := range []string{
			mapCommand + target.RouteMap + " permit 5\n" + candidate,
			strings.Replace(candidate, mapCommand+target.RouteMap+" deny 9999", "", 1),
			strings.Replace(candidate, header+"\n match ", header+"\n description ", 1),
			strings.Replace(candidate, "redistribute static route-map "+target.StaticRouteMap, "", 1),
		} {
			got, parseErr := parseState(cfg, bad)
			if parseErr != nil || len(DiffManagedState(cfg, got, want)) == 0 {
				t.Fatalf("untracked policy change: %v\n%s", parseErr, bad)
			}
			if err := VerifyApplyOutput(cfg, want, snapshot(bad)); !errors.Is(err, ErrPostcheckFailed) {
				t.Fatalf("postcheck: %v\n%s", err, bad)
			}
		}
	}
}

func TestUnnamedStaticRoutes(t *testing.T) {
	t.Parallel()
	cfg := dualConfig()
	cfg.StaticRouteName, cfg.StaticRouteNameV6 = "", ""
	v4 := []netip.Prefix{mustPrefix(t, testCIDR)}
	v6 := []netip.Prefix{mustPrefix(t, "2001:db8::/48")}
	for _, tag := range []int{0, 10} {
		cfg.StaticTag = tag
		candidate, err := RenderDualStack(cfg, v4, v6)
		if err != nil {
			t.Fatal(err)
		}
		want, err := VerifyCandidate(cfg, candidate)
		if err != nil || len(want.ipv4.routes) != 1 || len(want.ipv6.routes) != 1 {
			t.Fatalf("unnamed routes: %v, %v", want, err)
		}
		got, err := runningState(cfg, snapshot(candidate))
		if err != nil || len(DiffManagedState(cfg, got, want)) != 0 {
			t.Fatalf("round trip: %v, %v", got, err)
		}
	}
	cfg.Family, cfg.TargetMode = cover.FamilyIPv4, ModeApply
	if _, err := targetState(cfg, mustRender(t, cfg, v4)); !errors.Is(err, ErrConfig) {
		t.Fatalf("unnamed apply: %v", err)
	}
}

func TestDualGuards(t *testing.T) {
	t.Parallel()
	cfg := dualConfig()
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.PrefixListV6 = c.PrefixList },
		func(c *Config) { c.RouteMapV6 = c.RouteMap },
		func(c *Config) { c.StaticRouteMapV6 = c.StaticRouteMap },
		func(c *Config) { c.StaticRouteNameV6 = c.StaticRouteName },
		func(c *Config) { c.VRFLeakRouteMapV6 = c.VRFLeakRouteMap },
		func(c *Config) { c.RouteMapV6 = "bad name" },
		func(c *Config) { c.PrefixListV6 = "" },
	} {
		bad := cfg
		change(&bad)
		if err := Validate(bad); !errors.Is(err, ErrConfig) {
			t.Fatalf("object guard: %v", err)
		}
	}
	for _, family := range []string{cover.FamilyAll, cover.FamilyIPv6, "invalid"} {
		bad := cfg
		bad.TargetMode = ModeApply
		bad.Family = family
		for _, err := range []error{Validate(bad), ValidateApplyGuard(bad, 1), ApplyOverSSH(t.Context(), bad, "", slog.Default())} {
			if !errors.Is(err, ErrUnsupportedFamily) {
				t.Fatalf("%s: %v", family, err)
			}
		}
	}
	mapped := netip.AddrFrom16(netip.MustParseAddr("192.0.2.1").As16())
	for _, hop := range []string{
		"bad", "192.0.2.1", mapped.String(), netip.IPv6Unspecified().String(), "2001:db8::1%zone",
		netip.AddrFrom16([16]byte{0xff, 2, 15: 1}).String(),
	} {
		cfg.StaticNextHopV6 = hop
		if err := Validate(cfg); !errors.Is(err, ErrConfig) {
			t.Fatalf("accepted %s", hop)
		}
	}
}

func TestDualPrefixes(t *testing.T) {
	t.Parallel()
	cfg := dualConfig()
	v4 := []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 1), netip.PrefixFrom(netip.AddrFrom4([4]byte{128}), 1)}
	v6 := []netip.Prefix{netip.PrefixFrom(netip.IPv6Unspecified(), 1), netip.PrefixFrom(netip.AddrFrom16([16]byte{128}), 1)}
	mapped := netip.AddrFrom16(netip.MustParseAddr("192.0.2.1").As16())
	for _, tc := range []struct{ four, six []netip.Prefix }{
		{v4, nil}, {nil, v6}, {nil, []netip.Prefix{netip.PrefixFrom(mapped, 128)}}, {nil, v4},
	} {
		if _, err := BuildDesiredState(cfg, tc.four, tc.six); err == nil {
			t.Fatal("accepted invalid cover")
		}
	}
	cfg.Family = cover.FamilyIPv6
	if _, err := BuildDesiredState(cfg, v4, nil); !errors.Is(err, ErrUnsupportedFamily) {
		t.Fatal(err)
	}
	ps := []netip.Prefix{mustPrefix(t, "2001:db8::/48")}
	state, err := BuildDesiredState(cfg, nil, ps)
	if err != nil {
		t.Fatal(err)
	}
	state.IPv6.Target.RouteMap = "other"
	if _, err = RenderDesiredState(cfg, state); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
	for _, part := range []string{
		RenderPrefixListV6(cfg.PrefixListV6, ps, 0), RenderRouteMapV6(cfg.RouteMapV6, cfg.PrefixListV6, 0, 0),
		RenderRouteMapPermitV6(cfg.VRFLeakRouteMapV6, cfg.PrefixListV6, 0),
	} {
		if part == "" {
			t.Fatal("missing IPv6 clause")
		}
	}
}

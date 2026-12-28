package iosxe

import (
	"errors"
	"net/netip"
	"testing"
)

func mustRender(t *testing.T, cfg Config, prefixes []netip.Prefix) string {
	t.Helper()
	got, err := Render(cfg, prefixes)
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}

	return got
}

func TestIPv4CandidateAndScript(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	v4 := []netip.Prefix{mustPrefix(t, testCIDR), mustPrefix(t, "198.51.100.0/24")}
	const golden = permitLine + "\n" + staleLine + "\n" +
		"ip prefix-list PL-GEOROUTE-RU-V4 seq 999999 deny 0.0.0.0/0 le 32\n" +
		routeLine + "\n" +
		"ip route 198.51.100.0 255.255.255.0 192.0.2.1 tag 10 name GEOROUTE_RU\n" +
		"route-map RM-GEOROUTE-RU-STATIC permit 10\n" +
		" match ip address prefix-list PL-GEOROUTE-RU-V4\n" +
		"route-map RM-GEOROUTE-RU-STATIC deny 9999\n" +
		"route-map RM-GLOBAL-TO-TRANSIT permit 20\n" +
		" match ip address prefix-list PL-GEOROUTE-RU-V4\n" +
		"route-map RM-GEOROUTE-RU-OUT permit 10\n" +
		" match ip address prefix-list PL-GEOROUTE-RU-V4\n" +
		"route-map RM-GEOROUTE-RU-OUT deny 9999\n" +
		"router bgp 65536\n address-family ipv4\n" +
		"  redistribute static route-map RM-GEOROUTE-RU-STATIC\n exit-address-family"
	direct := mustRender(t, cfg, v4)
	state, err := BuildDesiredState(cfg, v4, nil)
	if err != nil {
		t.Fatal(err)
	}
	v4[0] = netip.Prefix{}
	rendered, err := RenderDesiredState(cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	current, err := runningState(cfg, snapshot("ip prefix-list PL-GEOROUTE-RU-V4 seq 30 permit 192.0.2.0/24\n"+staleRoute))
	if err != nil {
		t.Fatal(err)
	}
	const script = "terminal length 0\nconfigure terminal revert timer 5\nno ip prefix-list PL-GEOROUTE-RU-V4\nno " +
		staleRoute + "\n" + golden + "\nend\nexit\n"
	for _, candidate := range []string{direct, rendered} {
		if candidate != golden {
			t.Fatalf("candidate = %q, want %q", candidate, golden)
		}
		want, parseErr := targetState(cfg, candidate)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		if got := RenderApplyScript(cfg, candidate, current, want); got != script {
			t.Fatalf("script = %q, want %q", got, script)
		}
	}
}

func TestDesiredStateGuards(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	v4 := []netip.Prefix{mustPrefix(t, testCIDR)}
	v6 := []netip.Prefix{mustPrefix(t, "2001:db8::/32")}
	if _, err := BuildDesiredState(cfg, v4, v6); !errors.Is(err, ErrUnsupportedFamily) {
		t.Fatalf("dual stack: %v", err)
	}
	if got, err := Render(cfg, v6); !errors.Is(err, ErrUnsupportedFamily) || got != "" {
		t.Fatalf("IPv6 in IPv4 cover: %q, %v", got, err)
	}
	for _, p := range []netip.Prefix{{}, mustPrefix(t, "192.0.2.1/24"), netip.PrefixFrom(v4[0].Addr(), 0).Masked()} {
		if _, err := BuildDesiredState(cfg, []netip.Prefix{p}, nil); !errors.Is(err, ErrConfig) {
			t.Fatalf("BuildDesiredState prefix %s: %v", p, err)
		}
		if got, err := Render(cfg, []netip.Prefix{p}); !errors.Is(err, ErrConfig) || got != "" {
			t.Fatalf("Render prefix %s: %q, %v", p, got, err)
		}
	}
	state, err := BuildDesiredState(cfg, v4, nil)
	if err != nil {
		t.Fatal(err)
	}
	state.IPv6.Prefixes = v6
	if got, renderErr := RenderDesiredState(cfg, state); !errors.Is(renderErr, ErrUnsupportedFamily) || got != "" {
		t.Fatalf("modified family: %q, %v", got, renderErr)
	}
	state.IPv6.Prefixes = nil
	mutations := []struct {
		mutate func(*Config)
		name   string
	}{
		{func(c *Config) { c.RouteMap = "OTHER" }, "route-map"},
		{func(c *Config) { c.BGPAS = "65537" }, "bgp-as"},
		{func(c *Config) { c.RouteMapSeq = 20 }, "route-map-seq"},
		{func(c *Config) { c.RouteMapDenySeq = 9998 }, "route-map-deny-seq"},
		{func(c *Config) { c.VRFLeakRouteMapSeq = 30 }, "vrf-leak-seq"},
		{func(c *Config) { c.ReplacePrefixList = !c.ReplacePrefixList }, "replace-prefix-list"},
	}
	for _, tc := range mutations {
		mutated := cfg
		tc.mutate(&mutated)
		if got, renderErr := RenderDesiredState(mutated, state); !errors.Is(renderErr, ErrConfig) || got != "" {
			t.Fatalf("mutated %s: %q, %v", tc.name, got, renderErr)
		}
	}
}

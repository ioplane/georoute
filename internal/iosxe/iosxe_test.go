package iosxe

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

const (
	iosxeRUPrefixListTest      = "PL-GEOROUTE-RU-V4"
	iosxeRUDefaultRouteMapTest = "RM-GEOROUTE-RU-OUT"
	iosxeRUOutRouteMapTest     = "RM-RU-GEOROUTE-OUT"
	iosxeRUStaticRouteMapTest  = "RM-GEOROUTE-RU-STATIC"
	iosxeRUStaticRouteNameTest = "GEOROUTE_RU"
	iosxeGlobalToTransitTest   = "RM-GLOBAL-TO-TRANSIT"
	docBGPASN                  = "65536"
)

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("ParsePrefix(%q): %v", s, err)
	}

	return p
}

func TestRenderPrefixListAndCandidates(t *testing.T) {
	t.Parallel()
	prefixes := []netip.Prefix{
		mustPrefix(t, "203.0.113.0/24"),
		mustPrefix(t, "198.51.100.0/24"),
	}
	gotPL := RenderPrefixList(iosxeRUPrefixListTest, prefixes, 10)
	wantPL := "ip prefix-list " + iosxeRUPrefixListTest + " seq 10 permit 203.0.113.0/24\n" +
		"ip prefix-list " + iosxeRUPrefixListTest + " seq 20 permit 198.51.100.0/24\n" +
		"ip prefix-list " + iosxeRUPrefixListTest + " seq 999999 deny 0.0.0.0/0 le 32"
	if gotPL != wantPL {
		t.Fatalf("RenderPrefixList() = %q, want %q", gotPL, wantPL)
	}

	single := []netip.Prefix{mustPrefix(t, "203.0.113.0/24")}
	gotReplace := mustRender(t, Config{
		PrefixList:        iosxeRUPrefixListTest,
		RouteMap:          iosxeRUOutRouteMapTest,
		ReplacePrefixList: true,
		RouteMapSeq:       20,
		RouteMapDenySeq:   9999,
	}, single)
	wantReplace := "no ip prefix-list " + iosxeRUPrefixListTest + "\n" +
		"ip prefix-list " + iosxeRUPrefixListTest + " seq 10 permit 203.0.113.0/24\n" +
		"ip prefix-list " + iosxeRUPrefixListTest + " seq 999999 deny 0.0.0.0/0 le 32\n" +
		"route-map RM-RU-GEOROUTE-OUT permit 20\n" +
		" match ip address prefix-list " + iosxeRUPrefixListTest + "\n" +
		"route-map RM-RU-GEOROUTE-OUT deny 9999"
	if gotReplace != wantReplace {
		t.Fatalf("Render(replace) = %q, want %q", gotReplace, wantReplace)
	}

	gotStatic := mustRender(t, Config{
		PrefixList:      iosxeRUPrefixListTest,
		RouteMap:        iosxeRUOutRouteMapTest,
		StaticNextHop:   "192.0.2.1",
		StaticRouteMap:  iosxeRUStaticRouteMapTest,
		StaticRouteName: iosxeRUStaticRouteNameTest,
		BGPAS:           docBGPASN,
		RouteMapSeq:     20,
		RouteMapDenySeq: 9999,
		StaticTag:       65001,
	}, []netip.Prefix{mustPrefix(t, "203.0.113.0/24"), mustPrefix(t, "198.51.100.0/25")})
	wantStatic := "ip prefix-list " + iosxeRUPrefixListTest + " seq 10 permit 203.0.113.0/24\n" +
		"ip prefix-list " + iosxeRUPrefixListTest + " seq 20 permit 198.51.100.0/25\n" +
		"ip prefix-list " + iosxeRUPrefixListTest + " seq 999999 deny 0.0.0.0/0 le 32\n" +
		"ip route 203.0.113.0 255.255.255.0 192.0.2.1 tag 65001 name " + iosxeRUStaticRouteNameTest + "\n" +
		"ip route 198.51.100.0 255.255.255.128 192.0.2.1 tag 65001 name " + iosxeRUStaticRouteNameTest + "\n" +
		"route-map " + iosxeRUStaticRouteMapTest + " permit 10\n" +
		" match ip address prefix-list " + iosxeRUPrefixListTest + "\n" +
		"route-map " + iosxeRUStaticRouteMapTest + " deny 9999\n" +
		"route-map RM-RU-GEOROUTE-OUT permit 20\n" +
		" match ip address prefix-list " + iosxeRUPrefixListTest + "\n" +
		"route-map RM-RU-GEOROUTE-OUT deny 9999\n" +
		"router bgp " + docBGPASN + "\n" +
		" address-family ipv4\n" +
		"  redistribute static route-map " + iosxeRUStaticRouteMapTest + "\n" +
		" exit-address-family"
	if gotStatic != wantStatic {
		t.Fatalf("Render(static) = %q, want %q", gotStatic, wantStatic)
	}

	gotVRF := mustRender(t, Config{
		PrefixList:         iosxeRUPrefixListTest,
		RouteMap:           iosxeRUOutRouteMapTest,
		VRFLeakRouteMap:    iosxeGlobalToTransitTest,
		RouteMapSeq:        20,
		VRFLeakRouteMapSeq: 20,
		RouteMapDenySeq:    9999,
	}, single)
	wantVRF := "ip prefix-list " + iosxeRUPrefixListTest + " seq 10 permit 203.0.113.0/24\n" +
		"ip prefix-list " + iosxeRUPrefixListTest + " seq 999999 deny 0.0.0.0/0 le 32\n" +
		"route-map " + iosxeGlobalToTransitTest + " permit 20\n" +
		" match ip address prefix-list " + iosxeRUPrefixListTest + "\n" +
		"route-map RM-RU-GEOROUTE-OUT permit 20\n" +
		" match ip address prefix-list " + iosxeRUPrefixListTest + "\n" +
		"route-map RM-RU-GEOROUTE-OUT deny 9999"
	if gotVRF != wantVRF {
		t.Fatalf("Render(vrf) = %q, want %q", gotVRF, wantVRF)
	}
}

func TestIPv4StaticMapSequence(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	cfg.RouteMapSeq, cfg.RouteMapDenySeq = 2, 5
	if got, err := Render(cfg, []netip.Prefix{mustPrefix(t, testCIDR)}); !errors.Is(err, ErrConfig) || got != "" {
		t.Fatalf("invalid static map: %q, %v", got, err)
	}
}

func TestValidateAndApplyGuards(t *testing.T) {
	t.Parallel()
	var cfg Config
	ApplyCountryDefaults(&cfg, "RU", true)
	cfg.TargetMode = ModeApply
	cfg.ApplyMaxPrefixes = 10
	err := Validate(cfg)
	if !errors.Is(err, ErrApplyConfig) || !strings.Contains(err.Error(), "--iosxe-ssh-host is required") {
		t.Fatalf("Validate(apply without ssh) = %v, want --iosxe-ssh-host guard", err)
	}

	cfg.ApplyMaxPrefixes = 1
	err = ValidateApplyGuard(cfg, 2)
	if !errors.Is(err, ErrApplyPrefixLimit) {
		t.Fatalf("ValidateApplyGuard(2 > 1) = %v, want ErrApplyPrefixLimit", err)
	}
}

func TestVerifySaveOutput(t *testing.T) {
	t.Parallel()
	for _, out := range []string{
		"Building configuration...\n",
		"write memory\nexit\n",
		"edge#[OK]\n",
		"[OK]\nedge#write memory\nexit\n",
		"[OK]\nedge# write memory\nedge#exit",
		"[OK]\nedge#exit",
		"terminal length 0\n[OK]\nexit",
		"edge# terminal length 0\n[OK]\nedge#exit",
		"edge#write memory\nedge#[OK]\n",
		"edge#write memory\nedge# [Failed]\n[OK]\n",
		"edge#write memory\nBuilding configuration...[Failed]\n[OK]\n",
		"edge#write memory\n[OK]\nedge# %Error saving configuration",
		"not saved [OK]\n",
		"[OK]\nBuilding configuration...\n",
		"[OK]\n% Error writing startup-config\n",
		"Failed\n[OK]\n",
	} {
		if err := VerifySaveOutput(out); !errors.Is(err, ErrSaveRejected) {
			t.Errorf("VerifySaveOutput(%q) = %v, want ErrSaveRejected", out, err)
		}
	}

	for _, out := range []string{
		"edge#write memory\r\nBuilding configuration...\r\n[OK]\r\nedge#exit\r\n",
		"edge#  write memory\n[OK]\nedge# exit",
		"write memory\n[OK]\nexit",
		"Building configuration...\n[OK]",
	} {
		if err := VerifySaveOutput(out); err != nil {
			t.Errorf("valid save output %q rejected: %v", out, err)
		}
	}
}

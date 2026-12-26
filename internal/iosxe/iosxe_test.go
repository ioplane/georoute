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
	gotReplace := RenderCandidate(Config{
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
		t.Fatalf("RenderCandidate(replace) = %q, want %q", gotReplace, wantReplace)
	}

	gotStatic := RenderCandidate(Config{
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
		t.Fatalf("RenderCandidate(static) = %q, want %q", gotStatic, wantStatic)
	}

	gotVRF := RenderCandidate(Config{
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
		t.Fatalf("RenderCandidate(vrf) = %q, want %q", gotVRF, wantVRF)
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

func TestBuildAndVerifyApplyAndSaveOutput(t *testing.T) {
	t.Parallel()
	cfg := Config{
		PrefixList:      iosxeRUPrefixListTest,
		RouteMap:        iosxeRUOutRouteMapTest,
		VRFLeakRouteMap: iosxeGlobalToTransitTest,
		StaticRouteMap:  iosxeRUStaticRouteMapTest,
		StaticRouteName: iosxeRUStaticRouteNameTest,
		BGPAS:           docBGPASN,
	}
	candidate := "ip prefix-list " + iosxeRUPrefixListTest + " seq 10 permit 203.0.113.0/24\n" +
		"ip route 203.0.113.0 255.255.255.0 192.0.2.1 name " + iosxeRUStaticRouteNameTest + "\n" +
		"route-map " + iosxeRUStaticRouteMapTest + " permit 10\n" +
		" match ip address prefix-list " + iosxeRUPrefixListTest
	gotScript := BuildApplyScript(cfg, candidate)
	for _, marker := range []string{
		"terminal length 0\nconfigure terminal\n",
		"ip route 203.0.113.0 255.255.255.0 192.0.2.1 name " + iosxeRUStaticRouteNameTest,
		"\nend\nshow ip prefix-list " + iosxeRUPrefixListTest,
		"\nshow route-map " + iosxeRUOutRouteMapTest,
		"\nshow route-map " + iosxeGlobalToTransitTest,
		"\nshow route-map " + iosxeRUStaticRouteMapTest,
		"\nshow running-config | section ^router bgp\nexit\n",
	} {
		if !strings.Contains(gotScript, marker) {
			t.Fatalf("BuildApplyScript() missing %q in %q", marker, gotScript)
		}
	}

	validOut := strings.Join([]string{
		"edge-rtr#show ip prefix-list " + iosxeRUPrefixListTest,
		"ip prefix-list " + iosxeRUPrefixListTest + ": 2 entries",
		"   seq 10 permit 203.0.113.0/24",
		"edge-rtr#show route-map " + iosxeRUOutRouteMapTest,
		"route-map " + iosxeRUOutRouteMapTest + ", permit, sequence 20",
		"route-map " + iosxeGlobalToTransitTest + ", permit, sequence 20",
		"route-map " + iosxeRUStaticRouteMapTest + ", permit, sequence 10",
		"router bgp " + docBGPASN,
		" redistribute static route-map " + iosxeRUStaticRouteMapTest,
	}, "\n")
	if err := VerifyApplyOutput(cfg, validOut); err != nil {
		t.Fatalf("VerifyApplyOutput() error = %v", err)
	}

	echoOnly := strings.Join([]string{
		"show ip prefix-list " + iosxeRUPrefixListTest,
		"show route-map " + iosxeRUOutRouteMapTest,
		"show route-map " + iosxeGlobalToTransitTest,
		"show route-map " + iosxeRUStaticRouteMapTest,
	}, "\n")
	if err := VerifyApplyOutput(cfg, echoOnly); !errors.Is(err, ErrPostcheckFailed) {
		t.Fatalf("echo-only output got %v, want ErrPostcheckFailed", err)
	}

	rawSecret := "% Invalid input detected\n neighbor 192.0.2.2 password 7 01100F175804"
	err := VerifyApplyOutput(Config{PrefixList: iosxeRUPrefixListTest, RouteMap: iosxeRUOutRouteMapTest}, rawSecret)
	if !errors.Is(err, ErrApplyRejected) || strings.Contains(err.Error(), "01100F175804") {
		t.Fatalf("VerifyApplyOutput(secret) = %v", err)
	}

	if err := VerifySaveOutput("Building configuration...\n[OK]\n"); err != nil {
		t.Fatalf("valid save output rejected: %v", err)
	}
	if err := VerifySaveOutput("write memory\nexit\n"); !errors.Is(err, ErrSaveRejected) {
		t.Fatalf("unconfirmed save output got %v, want ErrSaveRejected", err)
	}
}

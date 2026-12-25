package main

import (
	"errors"
	"strings"
	"testing"
)

func TestBuildIOSXEApplyScript(t *testing.T) {
	t.Parallel()
	flags := cliFlags{
		iosxePrefixList:      iosxeRUPrefixListTest,
		iosxeRouteMap:        iosxeRUOutRouteMapTest,
		iosxeVRFLeakRouteMap: iosxeGlobalToTransitTest,
		iosxeStaticRouteMap:  iosxeRUStaticRouteMapTest,
		iosxeStaticRouteName: iosxeRUStaticRouteNameTest,
		iosxeBGPAS:           docBGPASN,
	}
	candidate := "ip prefix-list " + iosxeRUPrefixListTest + " seq 10 permit 203.0.113.0/24\n" +
		"ip route 203.0.113.0 255.255.255.0 192.0.2.1 name " + iosxeRUStaticRouteNameTest + "\n" +
		"route-map " + iosxeRUStaticRouteMapTest + " permit 10\n" +
		" match ip address prefix-list " + iosxeRUPrefixListTest
	got := buildIOSXEApplyScript(flags, candidate)
	required := []string{
		"terminal length 0\nconfigure terminal\n",
		"ip route 203.0.113.0 255.255.255.0 192.0.2.1 name " + iosxeRUStaticRouteNameTest,
		"\nend\nshow ip prefix-list " + iosxeRUPrefixListTest,
		"\nshow route-map " + iosxeRUOutRouteMapTest,
		"\nshow route-map " + iosxeGlobalToTransitTest,
		"\nshow route-map " + iosxeRUStaticRouteMapTest,
		"\nshow running-config | section ^router bgp\nexit\n",
	}
	for _, marker := range required {
		if !strings.Contains(got, marker) {
			t.Fatalf("buildIOSXEApplyScript() missing %q in %q", marker, got)
		}
	}
}

func TestVerifyIOSXEApplyOutput(t *testing.T) {
	t.Parallel()
	flags := cliFlags{
		iosxePrefixList:      iosxeRUPrefixListTest,
		iosxeRouteMap:        iosxeRUOutRouteMapTest,
		iosxeVRFLeakRouteMap: iosxeGlobalToTransitTest,
		iosxeStaticRouteMap:  iosxeRUStaticRouteMapTest,
		iosxeBGPAS:           docBGPASN,
	}
	out := strings.Join([]string{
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
	err := verifyIOSXEApplyOutput(flags, out)
	if err != nil {
		t.Fatalf("verifyIOSXEApplyOutput() error = %v", err)
	}

	// Echoed `show ...` commands without real IOS XE state must fail closed.
	echoOnly := strings.Join([]string{
		"show ip prefix-list " + iosxeRUPrefixListTest,
		"show route-map " + iosxeRUOutRouteMapTest,
		"show route-map " + iosxeGlobalToTransitTest,
		"show route-map " + iosxeRUStaticRouteMapTest,
	}, "\n")
	if err := verifyIOSXEApplyOutput(flags, echoOnly); !errors.Is(err, errIOSXEPostcheckFailed) {
		t.Fatalf("echo-only output got %v, want errIOSXEPostcheckFailed", err)
	}
}

func TestVerifyIOSXEApplyOutputRejectsInvalidCommandAndRedactsSecrets(t *testing.T) {
	t.Parallel()
	flags := cliFlags{
		iosxePrefixList: iosxeRUPrefixListTest,
		iosxeRouteMap:   iosxeRUOutRouteMapTest,
	}
	raw := "% Invalid input detected\n neighbor 192.0.2.2 password 7 01100F175804"
	err := verifyIOSXEApplyOutput(flags, raw)
	if err == nil {
		t.Fatal("verifyIOSXEApplyOutput() error = nil, want invalid-command error")
	}
	if !strings.Contains(err.Error(), "% Invalid") {
		t.Fatalf("verifyIOSXEApplyOutput() error = %q, want invalid-command marker", err)
	}
	if strings.Contains(err.Error(), "01100F175804") {
		t.Fatalf("verifyIOSXEApplyOutput() leaked BGP neighbor password in %q", err)
	}
}

func TestVerifyIOSXESaveOutput(t *testing.T) {
	t.Parallel()
	if err := verifyIOSXESaveOutput("Building configuration...\n[OK]\n"); err != nil {
		t.Fatalf("valid save output rejected: %v", err)
	}
	if err := verifyIOSXESaveOutput("write memory\nexit\n"); !errors.Is(err, errIOSXESaveRejected) {
		t.Fatalf("unconfirmed save output got %v, want errIOSXESaveRejected", err)
	}
}

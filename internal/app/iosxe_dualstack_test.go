package app

import (
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/iosxe"
)

func TestIOSXEDualCLI(t *testing.T) {
	const body = `{"status":"ok","data":{"resources":{"ipv4":["192.0.2.0/29"],"ipv6":["2001:db8::/125"]}}}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body) // fail-silent-ok: client checks the response
	}))
	t.Cleanup(srv.Close)
	const inline = "192.0.2.2/31,2001:db8::2/127"
	dir := t.TempDir()
	file := filepath.Join(dir, "mgmt")
	writeBreakerFixture(t, file, strings.ReplaceAll(inline, ",", "\n"))
	exclude := filepath.Join(dir, "exclude")
	writeBreakerFixture(t, exclude, "192.0.2.4/30\n2001:db8::4/126\n")
	for _, tc := range []struct{ family, host, mgmt, want string }{
		{cover.FamilyIPv4, "192.0.2.1", inline, "192.0.2.0/32"},
		{cover.FamilyIPv6, "[2001:db8::1]", file, "2001:db8::/128"},
		{cover.FamilyAll, "2001:db8::1", inline, "192.0.2.0/31 2001:db8::/128"},
		{cover.FamilyAll, "192.0.2.1", file, "192.0.2.0/32 2001:db8::/127"},
	} {
		d := t.TempDir()
		out := filepath.Join(d, "out")
		args := []string{
			"--target=iosxe", "--mode=render", "--country=UZ", "--feed-url=" + srv.URL,
			"--cache-file=" + filepath.Join(d, "cache"), "--last-success-file=" + filepath.Join(d, "last"),
			"--lock-file=" + filepath.Join(d, "lock"), "--target-output=" + out, "--iosxe-family=" + tc.family,
			"--iosxe-exclude-file=" + exclude, "--iosxe-ssh-host=" + tc.host, "--iosxe-mgmt-cidrs=" + tc.mgmt,
		}
		if code := RunCLI(t.Context(), args, "test"); code != 0 {
			t.Fatalf("%s exit %d", tc.family, code)
		}
		var permits []string
		for line := range strings.SplitSeq(string(pairBytes(t, out)), "\n") {
			if strings.Contains(line, " prefix-list ") {
				if _, cidr, ok := strings.Cut(line, " permit "); ok {
					permits = append(permits, cidr)
				}
			}
		}
		if !slices.Equal(permits, strings.Fields(tc.want)) {
			t.Fatalf("%s: got %v, want %s", tc.family, permits, tc.want)
		}
	}
}

func TestIOSXEDualStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out")
	for _, extra := range [][]string{
		{"--mode=render", "--iosxe-revert-timer=-1"},
		{"--mode=render", "--iosxe-revert-timer=0"},
		{"--mode=render", "--iosxe-revert-timer=121"},
		{"--mode=render", "--iosxe-revert-timer=5", "--iosxe-unsafe-no-revert-timer"},
		{"--mode=apply", "--iosxe-family=ipv6"},
		{"--mode=apply", "--iosxe-family=all"},
		{"--mode=render", "--iosxe-family=bad"},
		{"--mode=render", "--iosxe-family="},
		{"--mode=render", "--iosxe-exclude-file="},
		{"--mode=render", "--iosxe-mgmt-cidrs="},
		{"--mode=render", "--iosxe-exclude-file=" + path},
		{"--mode=render", "--iosxe-mgmt-cidrs=" + path},
	} {
		args := append([]string{"--target=iosxe", "--country=UZ", "--target-output=" + path}, extra...)
		if code := RunCLI(t.Context(), args, "test"); code != 2 {
			t.Fatalf("%v: %d", extra, code)
		}
	}
}

func TestIOSXEEnvironment(t *testing.T) {
	t.Parallel()
	var f Flags
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	RegisterMainFlags(fs, &f, new(bool))
	env := map[string]string{
		"GEOROUTE_IOSXE_FAMILY": "all", "GEOROUTE_IOSXE_PREFIX_LIST_V6": "LIST6", "GEOROUTE_IOSXE_ROUTE_MAP_V6": "OUT6",
		"GEOROUTE_IOSXE_STATIC_NEXT_HOP_V6": "2001:db8::1", "GEOROUTE_IOSXE_STATIC_ROUTE_MAP_V6": "STATIC6",
		"GEOROUTE_IOSXE_STATIC_ROUTE_NAME_V6": "NAME6", "GEOROUTE_IOSXE_VRF_LEAK_ROUTE_MAP_V6": "VRF6",
		"GEOROUTE_IOSXE_EXCLUDE_FILE": "cuts", "GEOROUTE_IOSXE_MGMT_CIDRS": "192.0.2.1/32",
	}
	if err := ApplyEnvLookup(fs, func(key string) (string, bool) { v, ok := env[key]; return v, ok }); err != nil {
		t.Fatal(err)
	}
	cfg := f.IOSXEConfig()
	if cfg.Family != "all" || cfg.PrefixListV6 != "LIST6" || cfg.RouteMapV6 != "OUT6" || cfg.StaticNextHopV6 != "2001:db8::1" ||
		cfg.StaticRouteMapV6 != "STATIC6" || cfg.StaticRouteNameV6 != "NAME6" || cfg.VRFLeakRouteMapV6 != "VRF6" ||
		cfg.ExcludeFile != "cuts" || cfg.MgmtCIDRs != "192.0.2.1/32" {
		t.Fatal("incorrect IOS XE bindings")
	}
}

func TestIOSXECutsInvalid(t *testing.T) {
	t.Parallel()
	mapped := netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 192, 13: 0, 14: 2, 15: 1})
	for _, host := range []string{mapped.String(), "[" + mapped.String() + "]"} {
		if _, err := iosxeCuts(iosxe.Config{SSHHost: host}); !errors.Is(err, ErrInvalidStartup) {
			t.Fatalf("mapped SSH host %s: %v", host, err)
		}
	}
	for _, value := range []string{
		"bad", "192.0.2.1/24", "192.0.2.1/32,", netip.PrefixFrom(mapped, 128).String(),
		netip.PrefixFrom(netip.IPv6Unspecified(), 0).String(),
	} {
		if _, err := iosxeCuts(iosxe.Config{MgmtCIDRs: value}); !errors.Is(err, ErrInvalidStartup) {
			t.Fatalf("%s: %v", value, err)
		}
	}
	for _, data := range []string{"", "bad", "2001:db8::1/64", netip.PrefixFrom(netip.IPv4Unspecified(), 0).String()} {
		file := filepath.Join(t.TempDir(), "cuts")
		writeBreakerFixture(t, file, data)
		if err := filterIOSXE(iosxe.Config{ExcludeFile: file}, &targetCovers{}); err == nil {
			t.Fatalf("accepted %q", data)
		}
	}
}

func TestBreakerIOSXEDual(t *testing.T) {
	t.Parallel()
	for _, family := range []string{cover.FamilyIPv6, cover.FamilyAll} {
		f := breakerFlags(t, TargetIOSXE)
		f.IOSXEFamily = family
		f.IOSXEMgmtCIDRs = "192.0.2.128/25,2001:db8::2/127"
		c := targetCovers{v4: feedPrefixes(t, testPrefix1), v6: feedPrefixes(t, "2001:db8::/126")}
		run := func() error { return runTarget(t.Context(), f, discardLogger(), nil, c) }
		if err := run(); err != nil {
			t.Fatal(err)
		}
		checkBaseline(t, f, "ipv6", "aggregate", "2001:db8::/127")
		if family == cover.FamilyAll {
			checkBaseline(t, f, "ipv4", "aggregate", "192.0.2.0/25")
		} else {
			assertMissing(t, breakerPath(t, f, "ipv4", "aggregate"))
		}
		f.IOSXEMgmtCIDRs = "192.0.2.128/25,2001:db8::/127"
		if err := run(); !errors.Is(err, errBreakerBlocked) {
			t.Fatalf("%s: %v", family, err)
		}
		checkBaseline(t, f, "ipv6", "aggregate", "2001:db8::/127")
	}
}

func TestIOSXETimerEnvironment(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		env     map[string]string
		minutes int
		unsafe  bool
		invalid bool
	}{
		{nil, 5, false, false},
		{map[string]string{"GEOROUTE_IOSXE_REVERT_TIMER": "1"}, 1, false, false},
		{map[string]string{"GEOROUTE_IOSXE_REVERT_TIMER": "120"}, 120, false, false},
		{map[string]string{"GEOROUTE_IOSXE_UNSAFE_NO_REVERT_TIMER": "true"}, 0, true, false},
		{map[string]string{"GEOROUTE_IOSXE_REVERT_TIMER": "0"}, 0, false, true},
		{map[string]string{"GEOROUTE_IOSXE_UNSAFE_NO_REVERT_TIMER": ""}, 0, false, true},
		{map[string]string{"GEOROUTE_IOSXE_REVERT_TIMER": "5", "GEOROUTE_IOSXE_UNSAFE_NO_REVERT_TIMER": "true"}, 0, false, true},
	} {
		var f Flags
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		RegisterMainFlags(fs, &f, new(bool))
		if err := fs.Parse([]string{"--target=iosxe", "--mode=render", "--country=UZ"}); err != nil {
			t.Fatal(err)
		}
		err := ApplyEnvLookup(fs, func(key string) (string, bool) { v, ok := tc.env[key]; return v, ok })
		f.ApplyDefaults()
		if err == nil {
			err = validateStartup(&f, fs)
		}
		if (err != nil) != tc.invalid || !tc.invalid && (f.IOSXERevertTimerMinutes != tc.minutes || f.IOSXEAllowUnsafeNoRevert != tc.unsafe) {
			t.Fatalf("env=%v minutes=%d unsafe=%t error=%v", tc.env, f.IOSXERevertTimerMinutes, f.IOSXEAllowUnsafeNoRevert, err)
		}
	}
}

func TestIOSXETimerCLI(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		arg     string
		minutes int
		unsafe  bool
	}{
		{"--iosxe-revert-timer=17", 17, false},
		{"--iosxe-unsafe-no-revert-timer", 0, true},
	} {
		var f Flags
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		RegisterMainFlags(fs, &f, new(bool))
		if err := fs.Parse([]string{"--target=iosxe", "--mode=render", "--country=UZ", tc.arg}); err != nil {
			t.Fatal(err)
		}
		f.ApplyDefaults()
		cfg := f.IOSXEConfig()
		if err := validateStartup(&f, fs); err != nil || cfg.RevertTimerMinutes != tc.minutes || cfg.AllowUnsafeNoRevert != tc.unsafe {
			t.Fatalf("arg=%s minutes=%d unsafe=%t error=%v", tc.arg, cfg.RevertTimerMinutes, cfg.AllowUnsafeNoRevert, err)
		}
	}
}

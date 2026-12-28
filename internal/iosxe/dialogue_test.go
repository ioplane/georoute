package iosxe

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

const (
	permitLine = "ip prefix-list PL-GEOROUTE-RU-V4 seq 10 permit 203.0.113.0/24"
	staleLine  = "ip prefix-list PL-GEOROUTE-RU-V4 seq 20 permit 198.51.100.0/24"
	routeLine  = "ip route 203.0.113.0 255.255.255.0 192.0.2.1 tag 10 name GEOROUTE_RU"
	staleRoute = "ip route 198.51.100.0 255.255.255.0 192.0.2.2 tag 20 name GEOROUTE_RU"
	otherRoute = "ip route 192.0.2.0 255.255.255.0 192.0.2.1 name GEOROUTE_RU2"
)

func dialogueConfig() Config {
	cfg := Config{
		StaticNextHop:   "192.0.2.1",
		StaticTag:       10,
		BGPAS:           docBGPASN,
		VRFLeakRouteMap: iosxeGlobalToTransitTest,
		SaveConfig:      true,
	}
	ApplyCountryDefaults(&cfg, "RU", true)

	return cfg
}

func applyScripts(cfg Config, candidate string, logger *slog.Logger, run func(string) (shellResult, error)) error {
	cfg.AllowUnsafeNoRevert, cfg.RevertTimerMinutes = true, 0
	cfg.Exchange = func(_ context.Context, script string) (string, string, error) {
		out, err := run(script)
		return out.stdout, out.stderr, err
	}
	return ApplyOverSSH(context.Background(), cfg, candidate, logger)
}

func snapshot(state string) string {
	return "edge#show running-config\r\n" + state + "\r\nend\r\nedge#exit\r\n"
}

type dialogue struct {
	before   string
	applied  string
	after    string
	saved    string
	commands []string
}

func (d *dialogue) run(script string) (shellResult, error) {
	d.commands = append(d.commands, script)
	switch len(d.commands) {
	case 1:
		return shellResult{stdout: d.before}, nil
	case 2:
		return shellResult{stdout: script + d.applied}, nil
	case 3:
		return shellResult{stdout: d.after}, nil
	case 4:
		return shellResult{stdout: d.saved}, nil
	default:
		return shellResult{}, errors.New("unexpected SSH script")
	}
}

func TestApplyDialogue(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
	without := func(line string) string { return strings.Replace(candidate, line, "", 1) }
	for _, tc := range []struct {
		wantErr error
		name    string
		state   string
		apply   string
		save    string
		calls   int
	}{
		{ErrApplyRejected, "rejected line", candidate, "% Invalid input", "", 2},
		{ErrApplyRejected, "incomplete", candidate, "% Incomplete command", "", 2},
		{ErrApplyRejected, "ambiguous", candidate, "% Ambiguous command", "", 2},
		{ErrApplyRejected, "prompted error", candidate, "edge(config)#  % Invalid input", "", 2},
		{ErrApplyRejected, "other error", candidate + "\n% Operation refused", "", "", 3},
		{ErrPostcheckFailed, "missing permit", without(permitLine), "", "", 3},
		{ErrPostcheckFailed, "stale permit", candidate + "\n" + staleLine, "", "", 3},
		{ErrPostcheckFailed, "missing static", without(routeLine), "", "", 3},
		{ErrPostcheckFailed, "stale static", candidate + "\n" + staleRoute, "", "", 3},
		{ErrPostcheckFailed, "missing static map", without("route-map " + cfg.StaticRouteMap + " permit 10"), "", "", 3},
		{ErrPostcheckFailed, "missing VRF map", without("route-map " + cfg.VRFLeakRouteMap + " permit 20"), "", "", 3},
		{ErrPostcheckFailed, "wrong ASN", strings.ReplaceAll(candidate, docBGPASN, "65537"), "", "", 3},
		{ErrPostcheckFailed, "wrong family", strings.ReplaceAll(candidate, "ipv4", "ipv6"), "", "", 3},
		{ErrPostcheckFailed, "wrong map", candidate[:strings.LastIndex(candidate, "redistribute")] +
			"redistribute static route-map OTHER", "", "", 3},
		{ErrSaveRejected, "incomplete save", candidate, "", "Building configuration...", 4},
		{nil, "verified", candidate + "\n" + otherRoute, "", "[OK]", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := dialogue{
				before:  snapshot(staleLine + "\n" + staleRoute + "\n" + otherRoute),
				applied: tc.apply,
				after:   snapshot(tc.state),
				saved:   tc.save,
			}
			err := applyScripts(cfg, candidate, slog.Default(), d.run)
			if !errors.Is(err, tc.wantErr) || len(d.commands) != tc.calls {
				t.Fatalf("error = %v, commands = %q", err, d.commands)
			}
			assertScripts(t, &d, candidate, tc.calls == 4)
		})
	}
}

func TestStaticRouteMapMismatchStopsSave(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
	header := "route-map " + cfg.StaticRouteMap
	permit := header + " permit 10"
	deny := header + " deny 9999"
	for _, state := range []string{
		header + " permit 5\n" + candidate,
		strings.Replace(candidate, permit, header+" deny 10", 1),
		strings.Replace(candidate, permit, permit+"\n match tag 10", 1),
		strings.Replace(candidate, permit, permit+"\n match ip address prefix-list "+cfg.PrefixList, 1),
		strings.Replace(candidate, deny, " set tag 10\n"+deny, 1),
		strings.Replace(candidate, deny, deny+"\n match tag 10", 1),
		candidate + "\n" + deny,
	} {
		d := dialogue{before: snapshot(""), after: snapshot(state)}
		err := applyScripts(cfg, candidate, slog.Default(), d.run)
		if !errors.Is(err, ErrPostcheckFailed) || len(d.commands) != 3 || d.commands[2] != showScript {
			t.Fatalf("state %q: error = %v, commands = %q", state, err, d.commands)
		}
	}
}

func TestApplyAllowsConfigTextAndUnmanagedClauses(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	cfg.StaticRouteMap = "RM-Failed-STATIC"
	candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
	state := candidate + "\n neighbor 192.0.2.2 description 100% [Failed] recovery\n" +
		"route-map " + cfg.VRFLeakRouteMap + " permit 30\n set tag 10\n" +
		"route-map " + cfg.StaticRouteMap + "-OTHER permit 5"
	d := dialogue{
		before:  snapshot(state),
		applied: "edge(config)# route-map RM-Failed-STATIC permit 10\n",
		after:   snapshot(state),
		saved:   "edge# write memory\n[OK]\nedge#exit",
	}
	if err := applyScripts(cfg, candidate, slog.Default(), d.run); err != nil || len(d.commands) != 4 {
		t.Fatalf("error = %v, commands = %q", err, d.commands)
	}
}

func assertScripts(t *testing.T, d *dialogue, candidate string, save bool) {
	t.Helper()
	script := d.commands[1]
	for _, line := range []string{"no ip prefix-list " + iosxeRUPrefixListTest, "no " + staleRoute, candidate} {
		if !strings.Contains(script, "\n"+line+"\n") {
			t.Errorf("missing %q in %q", line, script)
		}
	}
	if strings.Contains(script, otherRoute) || strings.Contains(script, "no "+routeLine) {
		t.Errorf("unexpected removal in %q", script)
	}
	if d.commands[0] != showScript || (len(d.commands) > 2 && d.commands[2] != showScript) {
		t.Errorf("expected separate running-config reads in %q", d.commands)
	}
	if strings.Contains(strings.Join(d.commands, ""), "write memory") != save {
		t.Errorf("unexpected save decision in %q", d.commands)
	}
}

func TestApplyWithoutStaticNextHop(t *testing.T) {
	t.Parallel()
	for _, asn := range []string{"", docBGPASN} {
		cfg := Config{BGPAS: asn}
		ApplyCountryDefaults(&cfg, "RU", true)
		candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
		state := candidate
		if asn == "" {
			state += "\nroute-map " + cfg.StaticRouteMap + " permit 5"
		}
		d := dialogue{before: snapshot(staleRoute), after: snapshot(state)}
		if err := applyScripts(cfg, candidate, slog.Default(), d.run); err != nil {
			t.Fatal(err)
		}
		if len(d.commands) != 3 || !strings.Contains(d.commands[1], "\nno "+staleRoute+"\n") {
			t.Fatalf("expected removal without save: %q", d.commands)
		}
		if strings.Contains(d.commands[1], cfg.StaticRouteMap) != (asn != "") {
			t.Fatalf("unexpected commands %q", d.commands)
		}
	}
}

func TestMalformedPrefixStopsPreflight(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
	for _, entry := range []string{
		"", "seq 10 permit", "10 permit 203.0.113.0/24", "seq 0 permit 203.0.113.0/24",
		"seq -1 permit 203.0.113.0/24", "seq invalid permit 203.0.113.0/24",
		"seq 10 allow 203.0.113.0/24", "seq 10 permit invalid", "seq 10 deny 2001:db8::/32",
		"seq 10 permit 203.0.113.1/24", "seq 10 permit 203.0.113.0/24 le",
		"seq 10 permit 203.0.113.0/24\n " + staleLine,
		"seq 10 deny 198.51.100.0/24\n" + permitLine,
	} {
		d := dialogue{before: snapshot("ip prefix-list " + cfg.PrefixList + " " + entry)}
		err := applyScripts(cfg, candidate, slog.Default(), d.run)
		if !errors.Is(err, ErrPostcheckFailed) || len(d.commands) != 1 || d.commands[0] != showScript {
			t.Fatalf("entry %q: error = %v, commands = %q", entry, err, d.commands)
		}
	}
}

func TestPreflightFailure(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
	for _, before := range []string{
		"", "% Authorization failed", candidate, snapshot("configure terminal\n" + candidate),
		snapshot("ip route name " + cfg.StaticRouteName), snapshot(staleLine + "\n" + staleLine),
		snapshot(staleRoute + " track 1"), snapshot(staleRoute + "\n" + staleRoute),
		snapshot(strings.ReplaceAll(staleRoute, "255.255.255.0", "255.0.255.0")),
		snapshot(strings.ReplaceAll(staleRoute, "192.0.2.2", "invalid")),
		snapshot(strings.ReplaceAll(staleRoute, "198.51.100.0", "198.51.100.1")),
		snapshot(strings.ReplaceAll(staleRoute, "tag 20", "tag invalid")),
	} {
		d := dialogue{before: before}
		if err := applyScripts(cfg, candidate, slog.Default(), d.run); err == nil || len(d.commands) != 1 {
			t.Fatalf("preflight %q: error = %v, commands = %q", before, err, d.commands)
		}
	}

	for phase := range 4 {
		calls := 0
		run := func(string) (shellResult, error) {
			calls++
			if calls == phase+1 {
				return shellResult{}, context.DeadlineExceeded
			}

			return shellResult{stdout: snapshot(candidate)}, nil
		}
		err := applyScripts(cfg, candidate, slog.Default(), run)
		if !errors.Is(err, context.DeadlineExceeded) || calls != phase+1 {
			t.Errorf("phase %d: error = %v, calls = %d", phase, err, calls)
		}
	}
}

func TestExactRunningState(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	candidate := mustRender(t, cfg, []netip.Prefix{
		mustPrefix(t, "203.0.113.0/24"),
		mustPrefix(t, "198.51.100.0/24"),
	})
	want, err := targetState(cfg, candidate)
	if err != nil {
		t.Fatal(err)
	}

	for _, state := range []string{
		"edge#show ip prefix-list " + cfg.PrefixList,
		"edge(config)#" + strings.ReplaceAll(candidate, "\n", "\nedge(config)#"),
		"configure terminal\n" + candidate,
		strings.Replace(candidate, staleLine, "edge(config)#"+staleLine, 1),
		strings.Replace(candidate, "seq 20 permit", "seq 30 permit", 1),
		strings.Replace(candidate, "seq 20 permit", "seq 20 deny", 1),
		strings.Replace(candidate, staleLine, staleLine+" ge 25", 1),
		strings.Replace(candidate, "tag 10", "tag 20", 1),
		strings.Replace(candidate, "192.0.2.1", "192.0.2.2", 1),
		strings.Replace(candidate, "match ip address prefix-list", "match OTHER", 1),
		strings.Replace(candidate, "redistribute static", "exit-address-family\n  redistribute static", 1),
	} {
		if checkErr := VerifyApplyOutput(cfg, want, snapshot(state)); !errors.Is(checkErr, ErrPostcheckFailed) {
			t.Errorf("invalid state %q: %v", state, checkErr)
		}
	}
	secret := "% Invalid input\n neighbor 192.0.2.2 password 7 01100F175804"
	err = VerifyApplyOutput(cfg, want, secret)
	if !errors.Is(err, ErrApplyRejected) || strings.Contains(err.Error(), "01100F175804") {
		t.Fatalf("unexpected rejection: %v", err)
	}

	label := "name " + cfg.StaticRouteName
	reordered := strings.ReplaceAll(candidate, "tag 10 "+label, label+" tag 10")
	if err = VerifyApplyOutput(cfg, want, snapshot(reordered)); err != nil {
		t.Errorf("equivalent route options: %v", err)
	}
}

func TestInvalidCandidateDoesNotConnect(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
	for _, tc := range []struct {
		cfg   *Config
		state string
	}{
		{&cfg, ""},
		{&cfg, candidate + "\n" + routeLine},
		{&Config{StaticNextHop: cfg.StaticNextHop}, candidate},
		{&Config{BGPAS: docBGPASN}, candidate},
	} {
		var d dialogue
		if err := applyScripts(*tc.cfg, tc.state, slog.Default(), d.run); err == nil || len(d.commands) != 0 {
			t.Errorf("error = %v, commands = %q", err, d.commands)
		}
	}
}

func TestUnchangedRoutesAndReplacement(t *testing.T) {
	t.Parallel()
	for _, replace := range []bool{false, true} {
		cfg := dialogueConfig()
		cfg.ReplacePrefixList = replace
		cfg.StaticTag = 0
		cfg.BGPAS = ""
		candidate := mustRender(t, cfg, []netip.Prefix{mustPrefix(t, "203.0.113.0/24")})
		state := strings.TrimPrefix(candidate, "no ip prefix-list "+cfg.PrefixList+"\n")
		d := dialogue{before: snapshot(state), after: snapshot(state), saved: "[OK]"}
		if err := applyScripts(cfg, candidate, slog.Default(), d.run); err != nil {
			t.Fatal(err)
		}
		if d.commands[1] != "terminal length 0\nconfigure terminal\n"+candidate+"\nend\nexit\n" {
			t.Errorf("unexpected cleanup: %q", d.commands[1])
		}
	}
}

func TestRevertProbe(t *testing.T) {
	t.Parallel()
	const maximum = "The maximum archive configurations allowed is 10.\n"
	const next = "The next archive file will be named bootflash:archive-1\r\n"
	const ready = maximum + next
	const versioning = "Device# show archive\n" +
		"There are currently 0 archive configurations saved.\n" +
		"The next archive file will be named flash:config-1\n" +
		"Archive #  Name\n"
	const idle = "%No Rollback Confirmed Change pending"
	for _, tc := range []struct {
		want error
		out  string
	}{
		{nil, ready + idle},
		{nil, versioning + "Device# show archive config rollback timer\r\n" + idle + "\r\n"},
		{nil, next + idle},
		{ErrRevertTimerBusy, ready + "No Rollback Confirmed Change pending"},
		{ErrRevertUnsupported, ready + "% No Rollback Confirmed Change pending"},
		{ErrRevertTimerBusy, ready + idle + "\n" + idle},
		{ErrRevertUnsupported, "Archive feature not enabled\n" + idle},
		{ErrRevertUnsupported, ready + "% Archive feature not enabled\n" + idle},
		{ErrRevertUnsupported, maximum + idle},
		{ErrRevertUnsupported, ready + " The maximum archive configurations allowed is 0.\n" + idle},
		{ErrRevertUnsupported, ready + maximum + idle},
		{ErrRevertUnsupported, ready + " " + next + idle},
		{ErrRevertUnsupported, "The next archive file will be named -\n" + idle},
		{ErrRevertUnsupported, "The next archive file will be named bootflash:\n" + idle},
		{ErrRevertUnsupported, "The next archive file will be named :config-1\n" + idle},
		{ErrRevertUnsupported, "The next archive file will be named bad.scheme:config-1\n" + idle},
		{ErrRevertUnsupported, strings.Replace(ready, "10.", "0.", 1) + idle},
		{ErrRevertUnsupported, strings.Replace(ready, "10.", "-1.", 1) + idle},
		{ErrRevertUnsupported, strings.Replace(ready, "10.", "ten.", 1) + idle},
		{ErrRevertUnsupported, strings.Replace(ready, "10.", "10", 1) + idle},
		{ErrRevertUnsupported, strings.Replace(ready, "bootflash:archive-1", "", 1) + idle},
		{ErrRevertUnsupported, strings.Replace(ready, "archive-1", "bad path", 1) + idle},
		{ErrRevertUnsupported, strings.Replace(ready, "archive-1", "bad\x00", 1) + idle},
		{ErrRevertUnsupported, next + "[Failed]\n" + idle},
		{ErrRevertUnsupported, next + "Failed: archive\n" + idle},
		{ErrRevertUnsupported, next + "% Invalid input\n" + idle},
		{ErrRevertUnsupported, next + "Archive feature not enabled\n" + idle},
		{ErrRevertTimerBusy, ready + "Time configured(or reconfigured): now\nTimer type: absolute timer\nTimer value: 5 min\nUser: operator"},
		{ErrRevertTimerBusy, ready + idle + "\nTimer value: 5 min"},
		{ErrRevertUnsupported, idle},
		{ErrRevertUnsupported, ready + idle + "\n% Invalid input"},
		{ErrRevertUnsupported, ready + "Archive feature not enabled\n" + idle},
		{ErrRevertTimerBusy, ready},
		{ErrRevertUnsupported, ready + idle + "?"},
		{ErrRevertTimerBusy, ready + idle + "\nRollback Confirmed Change: pending"},
	} {
		if err := verifyRevertProbe(tc.out); !errors.Is(err, tc.want) {
			t.Fatalf("%q: %v", tc.out, err)
		}
	}
}

func TestTimerValidationBeforeSSH(t *testing.T) {
	t.Parallel()
	cfg := dialogueConfig()
	cfg.TargetMode = ModeApply
	cfg.Exchange = func(context.Context, string) (string, string, error) {
		t.Fatal("SSH started with invalid timer")
		return "", "", ErrConfig
	}
	for _, n := range []int{-1, 0, MaxRevertTimerMinutes + 1, DefaultRevertTimerMinutes} {
		cfg.RevertTimerMinutes = n
		cfg.AllowUnsafeNoRevert = n == DefaultRevertTimerMinutes
		if !errors.Is(Validate(cfg), ErrConfig) || !errors.Is(ApplyOverSSH(t.Context(), cfg, "", slog.Default()), ErrConfig) {
			t.Fatalf("accepted timer=%d unsafe=%t", n, cfg.AllowUnsafeNoRevert)
		}
	}
}

package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/frr"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/iosxe"
	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
	"github.com/ioplane/georoute/internal/ripe"
	"github.com/ioplane/georoute/internal/telemetry"
)

func TestQualificationSystemdBudget(t *testing.T) {
	t.Parallel()
	var f Flags
	fs := flag.NewFlagSet("qualification", flag.ContinueOnError)
	RegisterMainFlags(fs, &f, new(bool))
	if f.RunTimeout != 5*time.Minute || frr.RollbackTimeout <= 0 {
		t.Fatalf("cycle=%v rollback=%v", f.RunTimeout, frr.RollbackTimeout)
	}
	unit := pairBytes(t, "../../deploy/systemd/georoute@.service")
	limits := map[string]time.Duration{"TimeoutStartSec": 0, "TimeoutStopSec": 0}
	service := false
	for raw := range strings.SplitSeq(string(unit), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			service = line == "[Service]"
		}
		key, value, _ := strings.Cut(line, "=")
		if _, ok := limits[key]; !service || !ok {
			continue
		}
		limit, err := time.ParseDuration(strings.ReplaceAll(value, "min", "m"))
		if err != nil || limit <= 0 || limits[key] != 0 {
			t.Fatalf("invalid or duplicate service limit %q", line)
		}
		limits[key] = limit
	}
	for key, limit := range limits {
		margin := limit - f.RunTimeout - frr.RollbackTimeout
		if margin <= 0 {
			t.Errorf("%s=%v, cycle=%v, shared rollback=%v, margin=%v", key, limit, f.RunTimeout, frr.RollbackTimeout, margin)
		}
	}
}

const (
	oldBatch = "flush set inet pbr ru_v4\nadd element inet pbr ru_v4 { 203.0.113.0/24 }\nflush set inet pbr ru_v6\n"
	newBatch = "flush set inet pbr ru_v4\nadd element inet pbr ru_v4 { 192.0.2.0/24 }\nflush set inet pbr ru_v6\n"
)

// TestMain dispatches the real command runner to this per-test model of the two sets.
func qualificationCommand(args []string) error {
	dir := filepath.Dir(args[0])
	state := filepath.Join(dir, "sets")
	data, err := os.ReadFile(state)
	if err != nil {
		return err
	}
	if filepath.Base(args[0]) == "qualification-reload" {
		if len(args) != 3 || args[1] != "--reload" {
			return os.ErrInvalid
		}
		if string(data) == newBatch {
			if err = os.WriteFile(state+".failed", data, 0o600); err != nil {
				return err
			}

			return errors.New("injected reload failure")
		}

		return os.WriteFile(state+".restored", data, 0o600)
	}
	if err = os.WriteFile(state+".called", nil, 0o600); err != nil {
		return err
	}
	switch strings.Join(args[1:], " ") {
	case "-c -f -", "-f -":
		input, readErr := io.ReadAll(io.LimitReader(os.Stdin, 1024))
		if readErr != nil {
			return readErr
		}
		if string(input) != newBatch && string(input) != oldBatch {
			return fmt.Errorf("unexpected batch %q", input)
		}
		if args[1] == "-c" {
			return nil
		}

		return os.WriteFile(state, input, 0o600)
	case "-j list set inet pbr ru_v4", "-j list set inet pbr ru_v6":
		kind, elems := "ipv6_addr", ""
		if args[6] == "ru_v4" {
			addr := "203.0.113.0"
			if string(data) == newBatch {
				addr = "192.0.2.0"
			}
			kind, elems = "ipv4_addr", fmt.Sprintf(`{"prefix":{"addr":%q,"len":24}}`, addr)
		}
		_, err = fmt.Fprintf(os.Stdout, `{"nftables":[{"set":{"family":"inet","table":"pbr","name":%q,"type":%q,"flags":["interval"],"elem":[%s]}}]}`, args[6], kind, elems)

		return err
	default:
		return os.ErrInvalid
	}
}

func TestQualificationFRRCompensation(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFRR)
	dir := filepath.Dir(f.TargetOutput)
	f.TargetMode, f.FRRConf = TargetModeApply, filepath.Join(dir, "frr.conf")
	f.UpdateNft, f.ReloadOK, f.FRRReloadMode = true, true, frr.ReloadModeReload
	f.NftBinary = filepath.Join(dir, "qualification-nft")
	f.FRRReloadScript = filepath.Join(dir, "qualification-reload")
	vtysh := testVtyshPath(t, dir)
	for _, command := range []string{f.NftBinary, f.FRRReloadScript} {
		if err := os.Symlink(vtysh, command); err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(dir, "sets")
	writeBreakerFixture(t, state, oldBatch)
	writeBreakerFixture(t, f.FRRConf, oldIncrementalConfig)
	path := putBaseline(t, f, testPrefix1, time.Unix(1, 0))
	before := map[string][]byte{state: []byte(oldBatch), f.FRRConf: []byte(oldIncrementalConfig), path: pairBytes(t, path)}
	run := func() error {
		return runTarget(t.Context(), f, discardLogger(), nil, targetCovers{v4: feedPrefixes(t, testPrefix1)})
	}
	f.VtyshBinary = mustLookPath(t, "false")
	if err := run(); err == nil || !strings.Contains(err.Error(), "syntax check vtysh -C") {
		t.Fatalf("precheck: %v", err)
	}
	assertMissing(t, state+".called")
	assertQualificationFiles(t, before)
	f.VtyshBinary = vtysh
	if err := run(); !errors.Is(err, frr.ErrRolledBack) || !strings.Contains(err.Error(), "frr-reload") {
		t.Fatalf("reload: %v", err)
	}
	before[state+".failed"], before[state+".restored"] = []byte(newBatch), []byte(oldBatch)
	assertQualificationFiles(t, before)
}

func TestQualificationBreaker(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	run := func(prefixes string) error {
		return runTarget(t.Context(), f, discardLogger(), nil, targetCovers{v4: feedPrefixes(t, prefixes)})
	}
	blocked := func(prefixes, reason string) {
		t.Helper()
		if err := run(prefixes); !errors.Is(err, errBreakerBlocked) || !strings.Contains(err.Error(), reason) {
			t.Fatalf("expected %s, got %v", reason, err)
		}
	}
	f.Breaker.ColdStart = "fail"
	blocked(testPrefix1, "cold_start")
	f.Breaker.ColdStart, f.DryRun = "seed", true
	if err := run(testPrefix1); err != nil {
		t.Fatal(err)
	}
	assertMissing(t, f.Breaker.StateDir)
	f.DryRun = false
	if err := run(testPrefix1); err != nil {
		t.Fatal(err)
	}
	path := breakerPath(t, f, "ipv4", "aggregate")
	before := map[string][]byte{path: pairBytes(t, path), f.TargetOutput: pairBytes(t, f.TargetOutput)}
	f.DryRun = true
	if err := run(testPrefix1 + " " + testPrefix2); err != nil {
		t.Fatal(err)
	}
	f.DryRun, f.Force = false, true
	blocked(testPrefix2, "drop_ratio_exceeded")
	assertQualificationFiles(t, before)
	f.Force, f.Breaker.Override = false, true
	if err := run(testPrefix2); err != nil || f.Force {
		t.Fatalf("override: force=%t err=%v", f.Force, err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix2)
	writeBreakerFixture(t, path, "{")
	blocked(testPrefix1, "corrupt_baseline")
	if string(pairBytes(t, path)) != "{" || string(pairBytes(t, f.TargetOutput)) != testPrefix2+"\n" {
		t.Fatal("override replaced a corrupt baseline or changed the published target")
	}
}

func TestQualificationBreakerSlices(t *testing.T) {
	t.Parallel()
	f := breakerFlags(t, TargetFile)
	v4 := feedPrefixes(t, testPrefix1+" "+testPrefix2)
	c := targetCovers{v4: v4, policies: policyCovers{provenance.Policy201: v4[:1], provenance.Policy202: v4[1:]}}
	run := func() error { return runTarget(t.Context(), f, discardLogger(), nil, c) }
	if err := run(); err != nil {
		t.Fatal(err)
	}
	c.policies = policyCovers{provenance.Policy201: v4[1:], provenance.Policy202: v4[:1]}
	if err := run(); !errors.Is(err, errBreakerBlocked) || strings.Count(err.Error(), "drop_ratio_exceeded") != 2 {
		t.Fatalf("unchanged aggregate hid a policy swap: %v", err)
	}
	checkBaseline(t, f, "ipv4", "201", testPrefix1)
	checkBaseline(t, f, "ipv4", "202", testPrefix2)

	f = breakerFlags(t, TargetFRR)
	f.TargetMode = TargetModeApply
	f.FRRConf = filepath.Join(filepath.Dir(f.TargetOutput), "frr.conf")
	f.VtyshBinary = testVtyshPath(t, filepath.Dir(f.TargetOutput))
	f.FRRReloadMode, f.ReloadOK = frr.ReloadModeIncremental, true
	writeBreakerFixture(t, f.FRRConf, oldIncrementalConfig)
	c = targetCovers{v4: v4, v6: feedPrefixes(t, testIPIntelV6)}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	before := pairBytes(t, f.FRRConf)
	c.v6 = nil
	if err := run(); !errors.Is(err, errBreakerBlocked) || !strings.Contains(err.Error(), "empty_next") {
		t.Fatalf("lost IPv6 family: %v", err)
	}
	checkBaseline(t, f, "ipv6", "aggregate", testIPIntelV6)
	assertQualificationFiles(t, map[string][]byte{f.FRRConf: before})

	// An override permits the replacement but must not force a reload of unchanged FRR state.
	c.v6 = feedPrefixes(t, testIPIntelV6)
	putBaseline(t, f, "203.0.113.0/24", time.Unix(1, 0))
	f.VtyshBinary = filepath.Join(t.TempDir(), "unavailable")
	f.Breaker.Override = true
	if err := run(); err != nil {
		t.Fatalf("override forced a reload: %v", err)
	}
	checkBaseline(t, f, "ipv4", "aggregate", testPrefix1+"\n"+testPrefix2)
}

func TestQualificationSignedFeed(t *testing.T) {
	t.Parallel()
	f := stagingFlags(t, TargetGoBGPFeed, true)
	c := targetCovers{v4: feedPrefixes(t, testPrefix1), v6: feedPrefixes(t, testIPIntelV6)}
	c.policies = policyCovers{provenance.Policy201: c.v4, provenance.Policy203: c.v6}
	run := func() error { return runTarget(t.Context(), f, discardLogger(), nil, c) }
	if err := run(); err != nil {
		t.Fatal(err)
	}
	verifyPairCLI(t, &f, 0)
	before := make(map[string][]byte)
	for _, policy := range []string{"aggregate", "201"} {
		checkBaseline(t, f, "ipv4", policy, "192.0.2.0/25")
		path := breakerPath(t, f, "ipv4", policy)
		before[path] = pairBytes(t, path)
	}
	for _, policy := range []string{"aggregate", "203"} {
		assertMissing(t, breakerPath(t, f, "ipv6", policy))
	}
	before[f.TargetOutput], before[f.ManifestOut] = pairBytes(t, f.TargetOutput), pairBytes(t, f.ManifestOut)
	writeBreakerFixture(t, f.GoBGPExcludeFile, "192.0.2.0/25")
	if err := run(); !errors.Is(err, errBreakerBlocked) || strings.Count(err.Error(), "drop_ratio_exceeded") != 2 {
		t.Fatalf("protected prefix swap: %v", err)
	}
	assertQualificationFiles(t, before)
	writeBreakerFixture(t, f.GoBGPExcludeFile, "192.0.2.128/25")
	c.v4 = feedPrefixes(t, testPrefix1+" "+testPrefix2)
	c.policies[provenance.Policy201] = c.v4
	ops := targetOps{pair: defaultPairOps(), syncParent: fsio.SyncParent}
	ops.pair.rename = func(dir *os.Root, src, dst string) error {
		if dst == filepath.Base(f.ManifestOut) {
			verifyPairCLI(t, &f, 1)

			return syscall.EIO
		}

		return dir.Rename(src, dst)
	}
	if err := ops.run(t.Context(), f, discardLogger(), nil, c); !errors.Is(err, syscall.EIO) || errors.Is(err, errFeedRollback) {
		t.Fatalf("manifest interruption: %v", err)
	}
	assertQualificationFiles(t, before)
	verifyPairCLI(t, &f, 0)
	for _, stage := range []int{1, 2} {
		checkBreakerStagedChange(t, stage, "overwrite")
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	verifyPairCLI(t, &f, 0)
	for _, path := range []string{f.TargetOutput, f.ManifestOut} {
		if bytes.Equal(before[path], pairBytes(t, path)) {
			t.Fatalf("generation did not advance: %s", path)
		}
	}
}

func TestQualificationIOSXE(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		want  error
		steps int
	}{
		{iosxe.ErrApplyRejected, 2},
		{iosxe.ErrOutputTruncated, 3},
	} {
		f := breakerIOSXEApplyFlags(t)
		f.IOSXESaveConfig = true
		path := putBaseline(t, f, testPrefix1, time.Unix(1, 0))
		before := pairBytes(t, path)
		c := targetCovers{v4: feedPrefixes(t, testPrefix1+" "+testPrefix2)}
		var scripts []string
		ops := targetOps{syncParent: fsio.SyncParent}
		ops.exchange = func(_ context.Context, script string) (string, string, error) {
			scripts = append(scripts, script)
			switch len(scripts) {
			case 1:
				return "edge#show running-config\r\n\r\nend\r\nedge#exit\r\n", "", nil
			case 2:
				if !strings.Contains(script, "permit "+testPrefix2) {
					t.Fatalf("incomplete candidate: %s", script)
				}
				if tc.steps == 2 {
					return script + "\r\n% Invalid input\r\n", "", nil
				}

				return script, "", nil
			default:
				return "", "", iosxe.ErrOutputTruncated
			}
		}
		err := ops.run(t.Context(), f, discardLogger(), nil, c)
		if !errors.Is(err, tc.want) || len(scripts) != tc.steps || strings.Contains(strings.Join(scripts, ""), "write memory") {
			t.Fatalf("expected %v, got %v for %q", tc.want, err, scripts)
		}
		assertQualificationFiles(t, map[string][]byte{path: before})
	}
}

func TestQualificationAtomicWrite(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "live")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config")
	writeBreakerFixture(t, path, "old")
	// Distinguish the original mode from both the staging and new-file defaults.
	const mode = 0o644
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	stat := func() os.FileInfo {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}

		return info
	}
	before := stat()
	if err := fsio.AtomicWrite(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	after := stat()
	a, b := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	if os.SameFile(before, after) || after.Mode().Perm() != mode || a.Uid != b.Uid || a.Gid != b.Gid {
		t.Fatalf("replacement metadata: %v -> %v", before, after)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if err := fsio.AtomicWrite(path+".link", nil); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("symlink: %v", err)
	}
	swap := func() error {
		if err := os.Rename(dir, dir+".old"); err != nil {
			return err
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}

		return os.WriteFile(path, []byte("foreign"), 0o600)
	}
	if err := fsio.AtomicWriteChecked(path, []byte("bad"), swap, nil); !errors.Is(err, fsio.ErrArtifact) {
		t.Fatalf("parent swap: %v", err)
	}
	assertQualificationFiles(t, map[string][]byte{path: []byte("foreign"), filepath.Join(dir+".old", "config"): []byte("new")})
}

func TestQualificationTelemetry(t *testing.T) {
	t.Parallel()
	var defaults Flags
	fs := flag.NewFlagSet("telemetry", flag.ContinueOnError)
	RegisterMainFlags(fs, &defaults, new(bool))
	if err := fs.Parse([]string{}); err != nil {
		t.Fatal(err)
	}
	if defaults.HTTPAddr != "" || defaults.EnablePprof {
		t.Fatalf("CLI defaults: http-addr=%q enable-pprof=%t", defaults.HTTPAddr, defaults.EnablePprof)
	}
	f := telemetryFlags(t)
	f.HTTPAddr = "localhost:0"
	if err := ValidateStartup(f); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("oneshot accepted HTTP: %v", err)
	}
	f.RefreshInterval, f.EnablePprof = time.Minute, true
	if err := ValidateStartup(f); err != nil {
		t.Fatal(err)
	}
	f.HTTPAddr = "192.0.2.1:9100"
	if err := ValidateStartup(f); !errors.Is(err, ErrInvalidStartup) {
		t.Fatalf("non-loopback pprof: %v", err)
	}
	f.HTTPAddr, f.EnablePprof = "localhost:0", false
	writeBreakerFixture(t, f.LastSuccessFile, "previous")
	hs := startReadinessServer(t, f)
	addr, err := netip.ParseAddrPort(hs.Addr())
	if err != nil || !addr.Addr().IsLoopback() {
		t.Fatalf("listener %q: %v", hs.Addr(), err)
	}
	probes := func(live, ready int) {
		t.Helper()
		for path, want := range map[string]int{"/live": live, "/ready": ready, "/readyz": ready} {
			rec := httptest.NewRecorder()
			hs.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody))
			if rec.Code != want {
				t.Errorf("%s: HTTP %d, want %d", path, rec.Code, want)
			}
		}
	}
	var ok atomic.Bool
	cycle := func(flags Flags, want int) {
		t.Helper()
		work := buildCycleWork(flags, "test", discardLogger(), hs, hs.Metrics(), &ok, func() { t.Fatal("unexpected rollback") })
		work(t.Context())
		if ok.Load() != (want == http.StatusOK) {
			t.Fatalf("cycle success=%t, expected HTTP %d", ok.Load(), want)
		}
		probes(http.StatusOK, want)
	}
	probes(http.StatusOK, http.StatusServiceUnavailable)
	cycle(f, http.StatusOK)
	previous := pairBytes(t, f.LastSuccessFile)
	broken := f
	broken.FeedURL = "://invalid"
	cycle(broken, http.StatusServiceUnavailable)
	assertQualificationFiles(t, map[string][]byte{f.LastSuccessFile: previous})
	cycle(f, http.StatusOK)
	if err = os.Rename(f.LastSuccessFile, f.LastSuccessFile+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(f.LastSuccessFile+".old", f.LastSuccessFile); err != nil {
		t.Fatal(err)
	}
	cycle(f, http.StatusServiceUnavailable)
	if err = os.Rename(f.LastSuccessFile+".old", f.LastSuccessFile); err != nil {
		t.Fatal(err)
	}
	cycle(f, http.StatusOK)
	if err = shutdownHealthServer(t.Context(), hs); err != nil {
		t.Fatal(err)
	}
	probes(http.StatusServiceUnavailable, http.StatusServiceUnavailable)
}

func TestQualificationRIPE(t *testing.T) {
	t.Parallel()
	active, cancelActive := context.WithCancel(t.Context())
	defer cancelActive()
	var status, requests atomic.Int32
	status.Store(http.StatusOK)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := requests.Add(1)
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
			t.Error("expected TLS 1.3")
		}
		switch call {
		case 1:
			w.Header().Set("ETag", `"verified"`)
			_, _ = io.WriteString(w, minimalRipeBody)

			return
		case 2:
			if r.Header.Get("If-None-Match") != `"verified"` {
				t.Error("request did not use the verified cache validator")
			}
			cancelActive()
			w.WriteHeader(http.StatusServiceUnavailable)

			return
		}
		code := int(status.Load())
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(code)
		if code == http.StatusOK {
			_, _ = io.WriteString(w, strings.Replace(minimalRipeBody, testPrefix2, "bad", 1))
		}
	}))
	t.Cleanup(srv.Close)
	f := telemetryFlags(t)
	f.FeedURL, f.RetryAttempts = srv.URL, 1
	run := func(ctx context.Context) error {
		return Run(ctx, f, "test", discardLogger(), nil)
	}
	if err := run(t.Context()); err != nil {
		t.Fatal(err)
	}
	cached, published := pairBytes(t, f.CacheFile), pairBytes(t, f.TargetOutput)
	writeBreakerFixture(t, f.TargetOutput, "previous")
	before := map[string][]byte{f.CacheFile: cached, f.TargetOutput: []byte("previous")}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := run(canceled); !errors.Is(err, context.Canceled) || requests.Load() != 1 {
		t.Fatalf("canceled fetch: %v", err)
	}
	assertQualificationFiles(t, before)
	reg := prometheus.NewRegistry()
	metrics := telemetry.NewMetrics(reg, "ru")
	if err := Run(active, f, "test", discardLogger(), metrics); !errors.Is(err, context.Canceled) || requests.Load() != 2 {
		t.Fatalf("in-flight cancellation: requests=%d err=%v", requests.Load(), err)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "georoute_provider_cache_stale_total" {
			t.Fatal("canceled request served a stale snapshot")
		}
	}
	assertQualificationFiles(t, before)
	for _, code := range []int32{http.StatusUnauthorized, http.StatusForbidden, http.StatusOK} {
		status.Store(code)
		want := ripe.ErrHTTP
		if code == http.StatusOK {
			want = ripe.ErrInvalidResource
		}
		if err := run(t.Context()); !errors.Is(err, want) {
			t.Fatalf("HTTP %d: expected %v, got %v", code, want, err)
		}
		assertQualificationFiles(t, before)
	}
	for _, code := range []int32{http.StatusInternalServerError, http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		status.Store(code)
		writeBreakerFixture(t, f.TargetOutput, "previous")
		if err := run(t.Context()); err != nil {
			t.Fatalf("HTTP %d: %v", code, err)
		}
		assertQualificationFiles(t, map[string][]byte{f.CacheFile: cached, f.TargetOutput: published})
	}
}

func TestQualificationRIPERetryBudget(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Retry-After", "10")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	var f Flags
	fs := flag.NewFlagSet("retry-budget", flag.ContinueOnError)
	RegisterMainFlags(fs, &f, new(bool))
	if err := fs.Parse([]string{
		"--run-timeout=5s", "--retry-attempts=3", "--retry-base-delay=1ms", "--feed-url=" + srv.URL,
		"--target=file", "--mode=render", "--target-output=" + filepath.Join(dir, "feed"),
		"--cache-file=" + filepath.Join(dir, "cache"),
		"--last-success-file=" + filepath.Join(dir, "last-success"), "--lock-file=" + filepath.Join(dir, "lock"),
	}); err != nil {
		t.Fatal(err)
	}
	f.ApplyDefaults()
	if err := validateStartup(&f, fs); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	var ok atomic.Bool
	ok.Store(true)
	metrics := telemetry.NewMetrics(prometheus.NewRegistry(), "ru")
	work := buildCycleWork(f, "test", logger, nil, metrics, &ok, func() { t.Fatal("unexpected rollback") })
	// The parent permits the retry. Only the cycle deadline rules it out.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	start := time.Now()
	work(ctx)
	if elapsed := time.Since(start); ok.Load() || requests.Load() != 1 || elapsed >= f.RunTimeout ||
		!strings.Contains(log.String(), "status=429") {
		t.Fatalf("success=%t requests=%d elapsed=%v log=%s", ok.Load(), requests.Load(), elapsed, log.String())
	}
	assertMissing(t, f.TargetOutput)
	assertMissing(t, f.LastSuccessFile)
}

func TestQualificationTLSOptIn(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, minimalRipeBody)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	var f Flags
	fs := flag.NewFlagSet("tls", flag.ContinueOnError)
	RegisterMainFlags(fs, &f, new(bool))
	if err := fs.Parse([]string{"--allow-tls12-sources", "--feed-url=" + srv.URL}); err != nil {
		t.Fatal(err)
	}
	f.CacheFile = filepath.Join(t.TempDir(), "cache")
	f.ApplyDefaults()
	resp, source, _, err := ripe.FetchWithCache(t.Context(), f.ripeOptions("test", nil))
	if err != nil || resp == nil || source != ripe.SourceFresh {
		t.Fatalf("TLS 1.2 opt-in: %v", err)
	}
	before := pairBytes(t, f.CacheFile)
	var defaults Flags
	RegisterMainFlags(flag.NewFlagSet("defaults", flag.ContinueOnError), &defaults, new(bool))
	defaults.CacheFile, defaults.FeedURL = f.CacheFile, f.FeedURL
	defaults.ApplyDefaults()
	resp, source, _, err = ripe.FetchWithCache(t.Context(), defaults.ripeOptions("test", nil))
	if !errors.Is(err, ripe.ErrHTTP) || resp != nil || source != 0 {
		t.Fatalf("TLS downgrade or stale fallback: %v, %v", source, err)
	}
	assertQualificationFiles(t, map[string][]byte{f.CacheFile: before})
}

func TestQualificationRIPEGeneration(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cache, replacement := filepath.Join(dir, "cache"), filepath.Join(dir, "other")
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"stable"`)
		switch calls.Add(1) {
		case 1:
			_, _ = io.WriteString(w, minimalRipeBody)

			return
		case 2:
			_, _ = io.WriteString(w, strings.Replace(minimalRipeBody, testPrefix1, "203.0.113.0/24", 1))

			return
		case 4:
			if err := os.Rename(replacement, cache); err != nil {
				t.Error(err)
			}
		}
		if r.Header.Get("If-None-Match") != `"stable"` {
			t.Error("missing generation validator")
		}
		w.WriteHeader(http.StatusNotModified)
	}))
	t.Cleanup(srv.Close)
	f := telemetryFlags(t)
	f.FeedURL = srv.URL
	for _, name := range []string{cache, replacement, cache} {
		f.CacheFile = name
		if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
			t.Fatal(err)
		}
	}
	before := map[string][]byte{cache: pairBytes(t, replacement), f.TargetOutput: pairBytes(t, f.TargetOutput)}
	if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, ripe.ErrCacheCorrupt) {
		t.Fatalf("304 crossed generations: %v", err)
	}
	assertQualificationFiles(t, before)
}

const qualificationVRP = `{"roas":[{"asn":64496,"prefix":"192.0.2.0/24","maxLength":25}]}`

func ageReference(t *testing.T, dir string, age time.Duration) string {
	t.Helper()
	refs, err := filepath.Glob(filepath.Join(dir, "*.ref"))
	if err != nil || len(refs) != 1 {
		t.Fatalf("cache references: %q, %v", refs, err)
	}
	when := time.Now().Add(-age)
	if err := os.Chtimes(refs[0], when, when); err != nil {
		t.Fatal(err)
	}

	return refs[0]
}

func TestQualificationProviderTTL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body string
		ttl  time.Duration
	}{
		{"vrps", qualificationVRP, 15 * time.Minute},
		{"catalog", `[{"asn":64496,"country":"UZ","org":"Example ISP"}]`, 24 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(srv.Close)
			fetcher := providers.NewFetcher(t.TempDir(), "test", 10*time.Second, false, true)
			t.Cleanup(fetcher.Client.CloseIdleConnections)
			for i, age := range []time.Duration{0, tc.ttl - time.Minute, tc.ttl + time.Minute} {
				if age > 0 {
					ageReference(t, fetcher.CacheDir, age)
				}
				if tc.name == "vrps" {
					seen := 0
					err := providers.StreamVRPs(t.Context(), fetcher, srv.URL, func(v provenance.VRP) error {
						seen++
						if v.ASN != 64496 {
							return providers.ErrFormat
						}

						return nil
					})
					if err != nil || seen != 1 {
						t.Fatalf("VRPs=%d err=%v", seen, err)
					}
				} else if _, err := providers.FetchASNCatalog(t.Context(), fetcher, srv.URL+"/catalog.json", 0); err != nil {
					t.Fatal(err)
				}
				if want := []int32{1, 1, 2}[i]; hits.Load() != want {
					t.Fatalf("age %v: requests=%d, want %d", age, hits.Load(), want)
				}
			}
		})
	}
}

func TestQualificationProviderGeneration(t *testing.T) {
	t.Parallel()
	cache := t.TempDir()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		stages, err := filepath.Glob(filepath.Join(cache, ".staging-*"))
		if err != nil || len(stages) != 1 {
			t.Errorf("managed download directories: %v, %v", stages, err)

			return
		}
		info, err := os.Lstat(stages[0])
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Errorf("unsafe staging directory: %v, %v", info, err)
		}
		switch calls.Add(1) {
		case 1:
			_, _ = io.WriteString(w, qualificationVRP)
		case 2:
			_, _ = io.WriteString(w, qualificationVRP+"!")
		case 3:
			_, _ = io.WriteString(w, qualificationVRP+"  ")
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	reg := prometheus.NewRegistry()
	var f Flags
	fs := flag.NewFlagSet("stale", flag.ContinueOnError)
	RegisterMainFlags(fs, &f, new(bool))
	if err := fs.Parse([]string{"--cache-max-stale-age=1h", "--retry-attempts=1"}); err != nil {
		t.Fatal(err)
	}
	f.ApplyDefaults()
	fetcher := f.sourcePolicy(telemetry.NewMetrics(reg, "uz")).NewFetcher(cache, "test", 10*time.Second, false, true)
	t.Cleanup(fetcher.Client.CloseIdleConnections)
	fetch := func() (*provenance.VRPTable, error) {
		return providers.FetchVRPTable(t.Context(), fetcher, srv.URL, 0)
	}
	if table, err := fetch(); err != nil || table == nil || table.Len() != 1 {
		t.Fatalf("initial VRP load: %v", err)
	}
	ref := ageReference(t, fetcher.CacheDir, 30*time.Minute)
	blobs, err := filepath.Glob(filepath.Join(fetcher.CacheDir, "*.blob"))
	if err != nil || len(blobs) != 1 {
		t.Fatalf("verified blobs: %v, %v", blobs, err)
	}
	before := map[string][]byte{ref: pairBytes(t, ref), blobs[0]: pairBytes(t, blobs[0])}
	for _, tc := range []struct {
		want  error
		limit int64
	}{
		{providers.ErrFormat, fetcher.MaxBytes},
		{providers.ErrDownload, int64(len(qualificationVRP) + 1)},
	} {
		fetcher.MaxBytes = tc.limit
		if table, fetchErr := fetch(); !errors.Is(fetchErr, tc.want) || table != nil {
			t.Fatalf("invalid HTTP 200: expected %v and no VRPs, got %v", tc.want, fetchErr)
		}
		assertQualificationFiles(t, before)
		if entries, readErr := os.ReadDir(fetcher.CacheDir); readErr != nil || len(entries) != 3 || entries[0].Name() != providers.CacheLockName {
			t.Fatalf("staging residue: %v, %v", entries, readErr)
		}
	}
	table, err := fetch()
	if err != nil || table == nil || table.Validate(netip.MustParsePrefix(testPrefix1), 64496) != provenance.RPKIValid {
		t.Fatalf("verified stale VRPs: %v", err)
	}
	ageReference(t, fetcher.CacheDir, 2*time.Hour)
	if expired, fetchErr := fetch(); fetchErr == nil || expired != nil || calls.Load() != 5 {
		t.Fatalf("expired cache: calls=%d err=%v", calls.Load(), fetchErr)
	}
	const metric = "georoute_provider_cache_stale_total"
	expected := "# HELP " + metric + " Verified stale snapshots served after transient source failures.\n" +
		"# TYPE " + metric + " counter\n" + metric + `{provider="rpki-vrps"} 1` + "\n"
	if err := testutil.GatherAndCompare(reg, strings.NewReader(expected), metric); err != nil {
		t.Fatal(err)
	}
	assertQualificationFiles(t, before)
}

func assertQualificationFiles(t *testing.T, expected map[string][]byte) {
	t.Helper()
	for path, data := range expected {
		if !bytes.Equal(pairBytes(t, path), data) {
			t.Fatalf("unexpected generation at %s", path)
		}
	}
}

func TestQualificationIPIntel(t *testing.T) {
	t.Parallel()
	const (
		valid = `{"prefix":"192.0.2.0/24","country":"UZ","source":"bgp_rpki_irr","policy":"201","asn":64496}`
		page  = `{"items":[` + valid + `],"nextCursor":null}`
	)
	var body atomic.Value
	body.Store(page)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/asns":
			_, _ = io.WriteString(w, `{"items":[{"asn":64496,"org":"Example ISP"}],"nextCursor":null}`)
		case "/v1/prefixes":
			_, _ = io.WriteString(w, body.Load().(string))
		default:
			t.Errorf("unexpected endpoint %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	f := telemetryFlags(t)
	f.Country, f.Source, f.IPIntelURL = "UZ", SourceIPIntel, srv.URL
	f.IPIntelTokenFile = writeTokenFile(t, t.TempDir(), "tok")
	f.Multi.SourcesCacheDir = t.TempDir()
	for _, sources := range []string{"", "ipintel"} {
		f.Multi.Sources = sources
		f.Multi.PolicyByProvider = sources != ""
		body.Store(page)
		if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
			t.Fatal(err)
		}
		if string(pairBytes(t, f.TargetOutput)) != testPrefix1+"\n" {
			t.Fatal("unexpected valid IP intelligence output")
		}
		writeBreakerFixture(t, f.TargetOutput, "previous")
		invalid := map[string]string{
			strings.Replace(page, "bgp_rpki_irr", "operator_override", 1): "invalid IP intelligence page",
			strings.Replace(page, valid, valid+",{", 1):                   "invalid IP intelligence page",
			page + strings.Repeat(" ", 4<<20):                             ipintel.ErrBodyTooLarge.Error(),
		}
		if f.Multi.PolicyByProvider {
			invalid[strings.Replace(page, "64496", "64497", 1)] = "unconfirmed ipintel provider"
		}
		for payload, detail := range invalid {
			body.Store(payload)
			err := Run(t.Context(), f, "test", discardLogger(), nil)
			if err == nil || !strings.Contains(err.Error(), detail) {
				t.Fatalf("%q: expected %q, got %v", sources, detail, err)
			}
			assertQualificationFiles(t, map[string][]byte{f.TargetOutput: []byte("previous")})
			assertMissing(t, f.CacheFile)
		}
	}
}

func TestQualificationDFZ(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"mrt", "bgptools"} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			f := Flags{Country: "UZ", Source: SourceMulti, Target: TargetFile, TargetMode: TargetModeRender}
			f.TargetOutput = filepath.Join(dir, "out")
			f.Multi = MultiSourceFlags{
				Sources:             "rir," + source,
				SourcesCacheDir:     t.TempDir(),
				RequireDFZAnnounced: true,
				RIRSources:          filepath.Join(dir, "rir"),
				RPKIVRPSource:       filepath.Join(dir, "vrps.json"),
			}
			writeBreakerFixture(t, f.Multi.RIRSources, "ripencc|UZ|ipv4|192.0.2.0|256|20200101|allocated\n")
			if source == "mrt" {
				var rib bytes.Buffer
				if err := writeRIB(&rib, 1); err != nil {
					t.Fatal(err)
				}
				f.Multi.MRTSources = filepath.Join(dir, "rib")
				writeBreakerFixture(t, f.Multi.MRTSources, rib.String())
			} else {
				f.BGPToolsCache, f.BGPToolsASNs, f.BGPToolsAgent = t.TempDir(), "64511", "test ops@example.org"
				seedBGPFiles(t, f.BGPToolsCache, map[string]string{
					"asns.csv":    "asn,name,class\nAS64511,Test,Unknown\n",
					"table.jsonl": `{"CIDR":"192.0.2.0/25","ASN":64511}`,
				})
			}
			f.ApplyDefaults()
			writeBreakerFixture(t, f.TargetOutput, "previous")
			writeBreakerFixture(t, f.Multi.RPKIVRPSource, qualificationVRP)
			if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, cover.ErrEmptyCover) {
				t.Fatalf("invalid origin escaped DFZ filtering: %v", err)
			}
			assertQualificationFiles(t, map[string][]byte{f.TargetOutput: []byte("previous")})
			valid := strings.Replace(qualificationVRP, "64496", "64511", 1)
			writeBreakerFixture(t, f.Multi.RPKIVRPSource, valid)
			if err := Run(t.Context(), f, "test", discardLogger(), nil); err != nil {
				t.Fatal(err)
			}
			want := map[string][]byte{f.TargetOutput: []byte("192.0.2.0/25\n")}
			assertQualificationFiles(t, want)
			large := strings.Replace(valid, "64511", strings.Repeat(" ", 64<<10)+"64511", 1)
			writeBreakerFixture(t, f.Multi.RPKIVRPSource, large)
			if err := Run(t.Context(), f, "test", discardLogger(), nil); !errors.Is(err, provenance.ErrInvalidVRP) {
				t.Fatalf("oversized VRP: %v", err)
			}
			assertQualificationFiles(t, want)
		})
	}
}

func TestQualificationVRPWorkingSet(t *testing.T) {
	t.Parallel()
	var merger shardMerger
	root := netip.MustParsePrefix(testPrefix1)
	for range 1024 {
		if err := merger.indexVRP(packRow(root, 64496, vrpID, 25), 1); err != nil {
			t.Fatal(err)
		}
	}
	if merger.opts.VRPs.Len() != 1 {
		t.Fatal("duplicate VRPs consumed additional origin slots")
	}
	if err := merger.indexVRP(packRow(root, 64497, vrpID, 25), 1); !errors.Is(err, providers.ErrFormat) {
		t.Fatalf("origin limit: %v", err)
	}
}

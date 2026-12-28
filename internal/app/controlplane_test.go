package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"flag"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	cp "github.com/ioplane/georoute/internal/controlplane"
	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/telemetry"
)

func controlCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func controlFlags(t *testing.T) Flags {
	t.Helper()
	return Flags{
		Country: "US", Target: TargetFile, TargetMode: TargetModeRender, RefreshInterval: time.Minute,
		Control: ControlFlags{
			StateDir: t.TempDir(), HTTPAddr: "127.0.0.1:9443", Audience: "lab",
			TLSCert: "cert", TLSKey: "key",
		},
		Breaker: BreakerFlags{Enabled: true, MaxDropRatio: big.NewRat(1, 2)},
	}
}

func TestControlRun(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := t.Context()
	f := controlFlags(t)
	d := newDaemonControl(ctx, &f)
	controlCheck(t, d.restore(ctx))
	release := make(chan struct{})
	d.work = func(parent context.Context, _ bool) {
		<-release
		d.finish(telemetry.RunIDFromContext(parent), nil)
	}
	req := cp.RunRequest{Country: f.Country, Target: TargetFile}
	r, err := d.StartRun(ctx, req)
	controlCheck(t, err)
	_, err = d.StartRun(ctx, req)
	close(release)
	d.wg.Wait()
	if e, ok := errors.AsType[*cp.Error](err); !ok || e.Reason != cp.ReasonRunInProgress {
		t.Fatal(err)
	}
	done, err := d.Run(ctx, r.RunID)
	controlCheck(t, err)
	if done.State != "succeeded" {
		t.Fatal(done)
	}
	health, err := d.Health(ctx)
	controlCheck(t, err)
	status, err := d.Status(ctx, f.Country)
	controlCheck(t, err)
	if !health.Ready || status[0].LastRun.RunID != r.RunID {
		t.Fatal(health, status)
	}
	targets, err := d.Targets(ctx)
	controlCheck(t, err)
	target, err := d.Target(ctx, TargetFile)
	controlCheck(t, err)
	if target != targets[0] {
		t.Fatal(target)
	}
	interrupted, err := d.begin(req)
	controlCheck(t, err)
	other := newDaemonControl(ctx, &f)
	controlCheck(t, other.restore(ctx))
	lost, err := other.Run(ctx, interrupted.RunID)
	controlCheck(t, err)
	if lost.FailureReason != cp.ReasonOutcomeUnknown {
		t.Fatal(lost)
	}
}

func TestControlPublication(t *testing.T) {
	f := controlFlags(t)
	ctx := t.Context()
	d := newDaemonControl(ctx, &f)
	r, err := d.begin(cp.RunRequest{Country: f.Country, Target: TargetFile})
	controlCheck(t, err)
	c := targetCovers{v4: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24")}}
	controlCheck(t, d.published(&f, c))
	q := cp.PrefixQuery{Country: f.Country, Limit: 1}
	first, err := d.Prefixes(ctx, q)
	controlCheck(t, err)
	q.Cursor = first.NextCursor
	last, err := d.Prefixes(ctx, q)
	controlCheck(t, err)
	if first.RunID != r.RunID || last.RunID != r.RunID || last.NextCursor != "" || last.Items[0] == first.Items[0] {
		t.Fatal(first, last)
	}
	q.Family = cover.FamilyIPv6
	if _, err = d.Prefixes(ctx, q); err == nil {
		t.Fatal("cursor reused across filters")
	}
	cfg := f.breakerThresholds()
	decision := cover.BreakerDecision{Key: cfg.Key, Cover: c.v4, TripReason: cover.ReasonDropRatioExceeded}
	d.observe(cfg, nil, &decision, false)
	items, err := d.BreakerBaselines(ctx, cp.BreakerFilter{})
	controlCheck(t, err)
	base, err := d.BreakerBaseline(ctx, controlKey(cfg.Key))
	controlCheck(t, err)
	if len(items) == 0 || base.AddrCount != "512" {
		t.Fatal(items)
	}
	calls := 0
	grant := cp.OverrideGrant{
		Key: base.Key, ExpiresAt: time.Now().Add(time.Minute),
		CandidateSHA256: base.LastDecision.CandidateSHA256,
		Consume:         func() error { calls++; return nil },
	}
	controlCheck(t, d.GrantOverride(ctx, grant))
	d.observe(cfg, nil, &decision, false)
	if !decision.Overridden {
		t.Fatal(decision)
	}
	controlCheck(t, d.consume())
	decision.Allowed, decision.Overridden = false, false
	d.observe(cfg, nil, &decision, false)
	if decision.Allowed || calls != 1 {
		t.Fatal("override reused")
	}
}

func TestControlFlags(t *testing.T) {
	f := controlFlags(t)
	controlCheck(t, f.validateControl())
	for _, field := range []string{"StateDir", "Audience", "TLSCert", "TLSKey", "HTTPAddr"} {
		bad := f
		switch field {
		case "StateDir":
			bad.Control.StateDir = ""
		case "Audience":
			bad.Control.Audience = ""
		case "TLSCert":
			bad.Control.TLSCert = ""
		case "TLSKey":
			bad.Control.TLSKey = ""
		case "HTTPAddr":
			bad.Control.HTTPAddr = "192.0.2.1:9443"
		}
		if bad.validateControl() == nil {
			t.Error(field)
		}
	}
	var flags Flags
	fs := flag.NewFlagSet("control", flag.ContinueOnError)
	RegisterMainFlags(fs, &flags, new(bool))
	if flags.Control.HTTPAddr != "" {
		t.Fatal("enabled by default")
	}
	controlCheck(t, ApplyEnvLookup(fs, func(k string) (string, bool) {
		return f.Control.HTTPAddr, k == "GEOROUTE_CONTROL_PLANE_HTTP_ADDR"
	}))
	if flags.Control.HTTPAddr != f.Control.HTTPAddr {
		t.Fatal(flags.Control)
	}
}

func recoveryFile(t *testing.T) string {
	t.Helper()
	var file cp.BootstrapFile
	for _, id := range []string{"alice", "bob"} {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		controlCheck(t, err)
		key, err := ssh.NewPublicKey(pub)
		controlCheck(t, err)
		file.Keys = append(file.Keys, cp.BootstrapKeyEntry{
			KeyID: id, Principal: id, Role: cp.RoleKeyAdmin,
			AuthScheme: cp.AuthSchemeEd25519, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		})
	}
	b, err := json.Marshal(file)
	controlCheck(t, err)
	p := filepath.Join(t.TempDir(), "admins")
	controlCheck(t, os.WriteFile(p, b, 0o600))
	return p
}

func TestControlRecovery(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "state")
	path := recoveryFile(t)
	args := []string{"--control-plane-state-dir=" + dir, "--control-plane-recover-keys=" + path}
	if RunCLI(ctx, args, "test") != 0 {
		t.Fatal("recovery failed")
	}
	store, err := cp.OpenStore(dir, "")
	controlCheck(t, err)
	if RunCLI(ctx, args, "test") != 1 {
		t.Error("lock contention ignored")
	}
	controlCheck(t, store.Close())
	controlCheck(t, os.WriteFile(path, []byte("{}"), 0o600))
	if RunCLI(ctx, args, "test") != 1 {
		t.Fatal("accepted empty recovery")
	}
	store, err = cp.OpenStore(dir, "")
	controlCheck(t, err)
	page, err := store.ListAuditRecords(cp.AuditQuery{})
	controlCheck(t, err)
	controlCheck(t, store.Close())
	if len(page.Items) != 2 || page.Items[0].Outcome != cp.AuditDenied {
		t.Fatal(page)
	}
}

func TestControlRuntime(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	f := controlFlags(t)
	c := &f.Control
	c.HTTPAddr = "127.0.0.1:0"
	c.GRPCAddr = c.HTTPAddr
	c.UDSPath = filepath.Join(t.TempDir(), "control.sock")
	dir := t.TempDir()
	c.StateDir = filepath.Join(dir, "state")
	c.BootstrapKeys = recoveryFile(t)
	d := newDaemonControl(ctx, &f)
	m := telemetry.NewMetrics(prometheus.NewRegistry(), f.Country)
	r := runtimeControl{logger: slog.New(slog.DiscardHandler), metrics: m, stop: stop, interval: f.RefreshInterval}
	c.TLSCert = filepath.Join(dir, "cert")
	c.TLSKey = filepath.Join(dir, "key")
	if r.start(ctx, *c, d) == nil {
		t.Fatal("missing certificate accepted")
	}
	seed := httptest.NewTLSServer(http.NotFoundHandler())
	cert := seed.TLS.Certificates[0]
	seed.Close()
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	controlCheck(t, err)
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	controlCheck(t, os.WriteFile(c.TLSCert, chain, 0o600))
	controlCheck(t, os.WriteFile(c.TLSKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	c.ClientCA = c.TLSCert
	d.work = func(parent context.Context, _ bool) {
		d.finish(telemetry.RunIDFromContext(parent), errBreakerBlocked)
		stop()
	}
	controlCheck(t, r.start(ctx, *c, d))
	if d.target.LastRun == nil || d.target.LastRun.FailureReason != cp.ReasonBreakerBlocked {
		t.Fatal("scheduled cycle not recorded")
	}
}

func TestRunRetention(t *testing.T) {
	f := controlFlags(t)
	d := newDaemonControl(t.Context(), &f)
	now := time.Now().UTC()
	old := now.Add(-2 * cp.MinIdempotencyTTL)
	add := func(id, state string, at time.Time) {
		d.runs[id] = cp.Run{RunID: id, Country: f.Country, Target: TargetFile, State: state, AcceptedAt: at, FinishedAt: at}
	}
	add("expired", "failed", old)
	add("snapshot", "succeeded", old)
	add("previous", "succeeded", old)
	previous := d.runs["previous"]
	previous.Target = "frr"
	d.runs["previous"] = previous
	add("latest", "failed", old)
	add("accepted", runAccepted, old)
	add("running", runRunning, old)
	d.snapshot.RunID = "snapshot"
	last := d.runs["latest"]
	d.target.LastRun = &last
	d.pruneRuns(now)
	if _, ok := d.runs["expired"]; ok {
		t.Fatal("expired run survived below capacity")
	}
	add("oldest", "failed", now.Add(-time.Hour))
	for i := range maxStoredRuns {
		add(telemetry.NewRunID(), "succeeded", now.Add(-time.Duration(i)*time.Second))
	}
	controlCheck(t, d.save())
	if len(d.runs) != maxStoredRuns {
		t.Fatal(len(d.runs))
	}
	for _, id := range []string{"expired", "oldest"} {
		if _, ok := d.runs[id]; ok {
			t.Fatal("retained", id)
		}
	}
	for _, id := range []string{"previous", "snapshot", "latest", "accepted", "running"} {
		if _, ok := d.runs[id]; !ok {
			t.Fatal("evicted", id)
		}
	}
	reloaded := newDaemonControl(t.Context(), &f)
	controlCheck(t, reloaded.restore(t.Context()))
	if len(reloaded.runs) != maxStoredRuns-2 || reloaded.runs["previous"].RunID != "previous" ||
		reloaded.runs["running"].FailureReason != cp.ReasonOutcomeUnknown {
		t.Fatal("unexpected recovered history", len(reloaded.runs))
	}
}

func TestControlEndpoints(t *testing.T) {
	f := controlFlags(t)
	c := &f.Control
	c.GRPCAddr = "192.0.2.1:9443"
	if f.validateControl() == nil {
		t.Fatal("non-loopback gRPC accepted")
	}
	c.GRPCAddr, c.HTTPAddr, c.TLSCert, c.TLSKey = "127.0.0.1:0", "", "", ""
	if f.validateControl() == nil {
		t.Fatal("missing TLS pair")
	}
	c.UDSPath = filepath.Join(t.TempDir(), "control.sock")
	c.GRPCAddr = ""
	controlCheck(t, f.validateControl())
	c.UDSMode = "0666"
	if f.validateControl() == nil {
		t.Fatal("world writable socket accepted")
	}
	c.UDSMode = "0660"
	controlCheck(t, f.validateControl())
	f.RefreshInterval = 0
	if f.validateControl() == nil {
		t.Fatal("one-shot control server")
	}
	fs := flag.NewFlagSet("control", flag.ContinueOnError)
	c.register(fs)
	if c.UDSMode != "0600" || c.enabled() {
		t.Fatal(c)
	}
	for _, bad := range []string{"", "666", " 0600", "0660 "} {
		if fs.Set("control-plane-uds-mode", bad) == nil {
			t.Fatal(bad)
		}
	}
	env := map[string]string{
		"GEOROUTE_CONTROL_PLANE_GRPC_ADDR": "127.0.0.1:0",
		"GEOROUTE_CONTROL_PLANE_UDS_PATH":  "/tmp/test.sock",
		"GEOROUTE_CONTROL_PLANE_UDS_MODE":  "0660",
	}
	controlCheck(t, ApplyEnvLookup(fs, func(k string) (string, bool) { v, ok := env[k]; return v, ok }))
	if c.GRPCAddr != "127.0.0.1:0" || c.UDSPath != "/tmp/test.sock" || c.UDSMode != "0660" {
		t.Fatal(c)
	}
}

func TestWatchDaemonRun(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	f := controlFlags(t)
	d := newDaemonControl(ctx, &f)
	d.work = func(parent context.Context, _ bool) {
		cfg := f.breakerThresholds()
		prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		d.observe(cfg, nil, &cover.BreakerDecision{Key: cfg.Key, Cover: prefixes, TripReason: cover.ReasonNone}, false)
		err := d.published(&f, targetCovers{v4: prefixes})
		d.finish(telemetry.RunIDFromContext(parent), err)
	}
	events := make(chan cp.Event, 8)
	done := make(chan error, 1)
	go func() {
		done <- d.Watch(ctx, cp.EventFilter{Country: f.Country}, func(e cp.Event) error {
			events <- e
			if e.Run != nil && e.Run.State == "succeeded" {
				cancel()
			}
			return nil
		})
	}()
	// A probe establishes a subscription barrier before starting the run.
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
			d.Broker().Publish(cp.Event{Type: cp.EventTypeKey, Key: &cp.KeyEvent{}})
		case <-events:
			goto ready
		}
	}
ready:
	r, err := d.StartRun(ctx, cp.RunRequest{Country: f.Country, Target: TargetFile})
	controlCheck(t, err)
	d.wg.Wait()
	if err = <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(events)
	var got []string
	for e := range events {
		if e.Type != cp.EventTypeKey {
			got = append(got, e.Type)
		}
		if e.Run != nil && e.Run.RunID != r.RunID {
			t.Fatal(e)
		}
	}
	if strings.Join(got, ",") != "cycle,cycle,breaker,target,cycle" {
		t.Fatal(got)
	}
}

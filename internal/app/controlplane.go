package app

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	cp "github.com/ioplane/georoute/internal/controlplane"
	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/telemetry"
)

const (
	runAccepted   = "accepted"
	runRunning    = "running"
	maxConfigured = 1000
	maxStoredRuns = 1024
	historyLimit  = 128 << 20
)

type daemonControl struct {
	events   cp.EventBroker
	failed   error
	halt     func()
	grants   map[cp.BreakerKey]cp.OverrideGrant
	stopped  func() error
	onStop   func(func()) func() bool
	work     func(context.Context, bool)
	runs     map[string]cp.Run
	bases    map[cp.BreakerKey]cp.BreakerBaseline
	target   cp.Target
	history  string
	active   string
	snapshot cp.PrefixPage
	selected []cp.OverrideGrant
	status   cp.CountryStatus
	wg       sync.WaitGroup
	mu       sync.Mutex
	dry      bool
}

func newDaemonControl(ctx context.Context, f *Flags) *daemonControl {
	country := strings.ToUpper(f.Country)
	d := &daemonControl{
		stopped: ctx.Err, onStop: func(fn func()) func() bool { return context.AfterFunc(ctx, fn) }, dry: f.DryRun,
		history: filepath.Join(f.Control.StateDir, "runs.json"),
		target: cp.Target{
			Target: cp.TargetKind(f.Target), Country: country, Instance: cover.DefaultBreakerInstance,
			Mode: cp.TargetMode(f.TargetMode),
		}, status: cp.CountryStatus{Country: country},
		runs: map[string]cp.Run{}, bases: map[cp.BreakerKey]cp.BreakerBaseline{},
		grants: map[cp.BreakerKey]cp.OverrideGrant{},
	}
	if f.Breaker.Enabled {
		d.configure(f)
	}
	return d
}

func controlError(reason cp.ErrorReason) error {
	return fmt.Errorf("daemon: %w", cp.NewError(reason))
}

func (d *daemonControl) restore(ctx context.Context) error {
	targets, err := d.Targets(ctx)
	if err != nil || len(targets) > maxConfigured || len(d.bases) > maxConfigured {
		return ErrInvalidStartup
	}
	raw, err := fsio.ReadRegularBounded(d.history, historyLimit, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("run history: %w", err)
	}
	if err = json.Unmarshal(raw, &d.runs, json.RejectUnknownMembers(true)); err != nil || d.runs == nil {
		return ErrInvalidStartup
	}
	return d.recoverRuns()
}

func (d *daemonControl) recoverRuns() error {
	for id, r := range d.runs {
		if id != r.RunID || r.Country != d.target.Country || r.AcceptedAt.IsZero() {
			return ErrInvalidStartup
		}
		if r.State == runAccepted || r.State == runRunning {
			r.State, r.FailureReason, r.FinishedAt = "failed", cp.ReasonOutcomeUnknown, time.Now().UTC()
			d.runs[id] = r
		}
		if r.Target == d.target.Target && (d.target.LastRun == nil || r.AcceptedAt.After(d.target.LastRun.AcceptedAt)) {
			d.target.LastRun = &r
		}
	}
	return d.save()
}

// History belongs to one country but the configured target can change across restarts.
func (d *daemonControl) latestRuns() map[cp.TargetKind]string {
	latest := make(map[cp.TargetKind]string)
	for id, r := range d.runs {
		prev, ok := d.runs[latest[r.Target]]
		if !ok || r.AcceptedAt.After(prev.AcceptedAt) || (r.AcceptedAt.Equal(prev.AcceptedAt) && id > prev.RunID) {
			latest[r.Target] = id
		}
	}
	return latest
}

func (d *daemonControl) pruneRuns(now time.Time) {
	cutoff := now.Add(-cp.MinIdempotencyTTL)
	latest := d.latestRuns()
	var candidates []string
	for id, r := range d.runs {
		if r.State == runAccepted || r.State == runRunning || id == d.snapshot.RunID || id == latest[r.Target] ||
			(d.target.LastRun != nil && id == d.target.LastRun.RunID) {
			continue
		}
		if r.FinishedAt.Before(cutoff) {
			delete(d.runs, id)
		} else if len(d.runs) > maxStoredRuns {
			candidates = append(candidates, id)
		}
	}
	if len(d.runs) <= maxStoredRuns {
		return
	}
	slices.SortFunc(candidates, func(a, b string) int {
		if order := d.runs[a].FinishedAt.Compare(d.runs[b].FinishedAt); order != 0 {
			return order
		}
		return strings.Compare(a, b)
	})
	for _, id := range candidates {
		if len(d.runs) <= maxStoredRuns {
			break
		}
		delete(d.runs, id)
	}
}

func (d *daemonControl) save() error {
	d.pruneRuns(time.Now())
	raw, err := json.Marshal(d.runs)
	if len(d.runs) > maxStoredRuns || err != nil || len(raw) > historyLimit ||
		fsio.AtomicWriteMode(d.history, raw, 0o600) != nil {
		d.failed = controlError(cp.ReasonUnavailable)
		if d.halt != nil {
			d.halt()
		}
	}
	return d.failed
}

func (d *daemonControl) begin(req cp.RunRequest) (cp.Run, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.stopped() != nil || d.failed != nil:
		return cp.Run{}, controlError(cp.ReasonUnavailable)
	case req.Country != d.target.Country || req.Target != d.target.Target:
		return cp.Run{}, controlError(cp.ReasonNotFound)
	case d.active != "":
		return cp.Run{}, controlError(cp.ReasonRunInProgress)
	case d.dry && !req.DryRun:
		return cp.Run{}, controlError(cp.ReasonPermissionDenied)
	}
	now := time.Now().UTC()
	r := cp.Run{
		RunID: telemetry.NewRunID(), Country: req.Country, Target: req.Target, DryRun: req.DryRun,
		State: runAccepted, AcceptedAt: now,
	}
	d.active = r.RunID
	d.runs[r.RunID] = r
	d.target.LastRun = &r
	d.selected = nil
	if err := d.save(); err != nil {
		return cp.Run{}, err
	}
	d.cycle(r)
	return r, nil
}

func (d *daemonControl) execute(ctx context.Context, r cp.Run) {
	d.mu.Lock()
	r.State, r.StartedAt = runRunning, time.Now().UTC()
	d.runs[r.RunID] = r
	d.target.LastRun = &r
	d.cycle(r)
	d.mu.Unlock()
	d.work(telemetry.ContextWithRunID(ctx, r.RunID), r.DryRun)
}

func (d *daemonControl) scheduled(ctx context.Context) {
	r, err := d.begin(cp.RunRequest{Country: d.target.Country, Target: d.target.Target, DryRun: d.dry})
	if err == nil {
		d.execute(ctx, r)
	}
}

// StartRun retains daemon cancellation after the accepting request returns.
func (d *daemonControl) StartRun(ctx context.Context, req cp.RunRequest) (cp.Run, error) {
	r, err := d.begin(req)
	if err != nil {
		return cp.Run{}, err
	}
	parent, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := d.onStop(cancel)
	d.wg.Go(func() { defer cancel(); defer stop(); d.execute(parent, r) })
	return r, nil
}

func (d *daemonControl) finish(id string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r := d.runs[id]
	r.FinishedAt = time.Now().UTC()
	switch {
	case errors.Is(err, errBreakerBlocked):
		r.State, r.FailureReason = "blocked", cp.ReasonBreakerBlocked
	case err != nil:
		r.State, r.FailureReason = "failed", cp.ReasonInternal
	default:
		r.State = "succeeded"
		if !r.DryRun {
			d.status.LastSuccessAt = r.FinishedAt
			r.IPv4Prefixes, r.IPv6Prefixes = new(d.status.IPv4Prefixes), new(d.status.IPv6Prefixes)
		}
	}
	d.status.Ready = err == nil
	d.runs[id] = r
	d.target.LastRun = &r
	d.active = ""
	d.failed = d.save()
	if d.failed == nil {
		d.cycle(r)
	}
}

func (d *daemonControl) Run(_ context.Context, id string) (cp.Run, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r, ok := d.runs[id]
	if !ok {
		return cp.Run{}, controlError(cp.ReasonNotFound)
	}
	return r, nil
}

func (d *daemonControl) Health(context.Context) (cp.Health, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return cp.Health{Live: true, Ready: d.status.Ready && d.failed == nil, CheckedAt: time.Now().UTC()}, nil
}

func (d *daemonControl) Status(_ context.Context, country string) ([]cp.CountryStatus, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if country != "" && country != d.target.Country {
		return nil, controlError(cp.ReasonNotFound)
	}
	s := d.status
	s.LastRun = d.target.LastRun
	s.Targets = []cp.Target{d.target}
	return []cp.CountryStatus{s}, nil
}

func (d *daemonControl) Targets(context.Context) ([]cp.Target, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return []cp.Target{d.target}, nil
}

func (d *daemonControl) Target(_ context.Context, k cp.TargetKind) (cp.Target, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if k != d.target.Target {
		return cp.Target{}, controlError(cp.ReasonNotFound)
	}
	return d.target, nil
}

func (d *daemonControl) cycle(r cp.Run) {
	d.events.Publish(cp.Event{Type: cp.EventTypeCycle, Country: r.Country, Run: &r})
}

func (d *daemonControl) Broker() *cp.EventBroker { return &d.events }

func (d *daemonControl) Watch(ctx context.Context, f cp.EventFilter, emit func(cp.Event) error) error {
	if err := d.events.Watch(ctx, f, emit); err != nil {
		return fmt.Errorf("watch daemon: %w", err)
	}
	return nil
}

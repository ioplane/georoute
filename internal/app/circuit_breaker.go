package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/telemetry"
)

var errBreakerBlocked = errors.New("circuit breaker blocked target")

type policyCovers map[provenance.Policy][]netip.Prefix

func routablePolicies() []provenance.Policy {
	return []provenance.Policy{provenance.Policy201, provenance.Policy202, provenance.Policy203}
}

type breakerSlice struct {
	family   string
	policy   string
	prefixes []netip.Prefix
}

func (c targetCovers) breakerSlices(f *Flags) []breakerSlice {
	var keys []breakerSlice
	if (f.Target != TargetOcserv || f.OcservFamily != cover.FamilyIPv6) &&
		(f.Target != TargetIOSXE || f.IOSXEFamily != cover.FamilyIPv6) {
		keys = append(keys, breakerSlice{cover.FamilyIPv4, cover.BreakerPolicyAggregate, c.v4})
	}
	if targetSupportsIPv6(f.Target, f.IOSXEFamily) &&
		(f.Target != TargetOcserv || f.OcservFamily != cover.FamilyIPv4) {
		keys = append(keys, breakerSlice{cover.FamilyIPv6, cover.BreakerPolicyAggregate, c.v6})
	}
	if c.policies == nil {
		return keys
	}
	aggregates := keys
	for _, agg := range aggregates {
		for _, policy := range routablePolicies() {
			ps := cover.Aggregate(cover.FilterByFamily(c.policies[policy], agg.family))
			// Intersect each policy with the final publication, including all target exclusions.
			published := cover.Difference(ps, cover.Difference(ps, agg.prefixes))
			keys = append(keys, breakerSlice{agg.family, string(policy), published})
		}
	}

	return keys
}

type baselineUpdate struct {
	stream    *fileKey
	path      string
	key       cover.BreakerKey
	prefixes  []netip.Prefix
	coldStart bool
}

type baselineBatch struct {
	recordedAt time.Time
	control    *daemonControl
	state      *atomic.Pointer[breakerDir]
	pinned     *breakerDir
	dir        *fsio.PrivateDir
	cycle      string
	stateDir   string
	updates    []baselineUpdate
	dry        bool
}

func (b *baselineBatch) startCycle() {
	b.recordedAt, b.cycle = time.Now(), rand.Text()
}

func (b *baselineBatch) close() {
	if b.dir != nil {
		fsio.CloseQuietly(b.dir)
	}
}

func (b *baselineBatch) beforeRename() error {
	if b.dir == nil {
		return nil
	}
	if err := b.dir.Check(); err != nil {
		return fmt.Errorf("check breaker state: %w", err)
	}
	if err := b.pinned.checkSeedRoot(); err != nil {
		return err
	}
	current, err := canonicalStateDir(b.stateDir)
	if err != nil {
		return err
	}
	if !b.pinned.expected().sameDirectory(current) {
		return fmt.Errorf("%w: state directory changed: %s", fsio.ErrArtifact, b.stateDir)
	}

	return nil
}

func (a artifactPath) openStateDir() (*fsio.PrivateDir, error) {
	path, expected, tail := a.canonical, a.info, ""
	if expected == nil {
		path, expected, tail = a.ancestorPath(), a.dir, a.base
	}
	dir, err := fsio.OpenPrivateDir(path, expected, tail)
	if err != nil {
		return nil, fmt.Errorf("pin breaker state: %w", err)
	}

	return dir, nil
}

func evaluateCovers(
	ctx context.Context,
	f *Flags,
	logger *slog.Logger,
	m *telemetry.Metrics,
	covers targetCovers,
) (baselineBatch, error) {
	churn := newPolicyComparison(f, covers)
	if !f.Breaker.Enabled {
		if churn != nil {
			logger.InfoContext(ctx, "policy_churn omitted", slog.String("reason", "circuit breaker disabled"))
		}
		return baselineBatch{}, nil
	}
	batch, err := openBaselineBatch(f)
	if err != nil {
		return baselineBatch{}, err
	}
	batch.control, batch.dry = f.control, f.DryRun
	batch.updates, err = batch.evaluateKeys(ctx, f.breakerThresholds(), covers.breakerSlices(f), logger, m, churn)
	if churn != nil {
		churn.log(logger)
	}
	if err == nil {
		err = batch.dir.Check()
	}
	if err != nil {
		return baselineBatch{}, errors.Join(err, batch.dir.Close())
	}

	return batch, nil
}

func openBaselineBatch(f *Flags) (baselineBatch, error) {
	if err := f.CheckArtifactPaths(); err != nil {
		return baselineBatch{}, err
	}
	state := f.Breaker.checkedDir
	pinned := state.Load()
	dir, err := pinned.expected().openStateDir()
	if err != nil {
		return baselineBatch{}, err
	}
	dir.BeforePublish = pinned.checkSeedRoot
	return baselineBatch{state: state, pinned: pinned, dir: dir, stateDir: f.Breaker.StateDir}, nil
}

func (b *baselineBatch) evaluateKeys(
	ctx context.Context,
	cfg cover.BreakerThresholds,
	keys []breakerSlice,
	logger *slog.Logger,
	m *telemetry.Metrics,
	churn *policyComparison,
) ([]baselineUpdate, error) {
	now := time.Now()
	updates := make([]baselineUpdate, 0, len(keys))
	var blocked error
	for _, key := range keys {
		cfg.Key.Family, cfg.Key.Policy = key.family, key.policy
		name, err := cfg.Key.FileName()
		if err != nil {
			return nil, fmt.Errorf("baseline name: %w", err)
		}
		path := filepath.Join(b.pinned.canonical, name)
		prev, readErr := readBaseline(b.dir, name, cfg.Key)
		if churn != nil {
			churn.observe(key, prev, readErr)
		}
		if errors.Is(readErr, os.ErrNotExist) && len(key.prefixes) == 0 {
			continue
		}
		decision, err := evaluateKey(cfg, key.prefixes, now, prev, readErr)
		if b.control != nil {
			b.control.observe(cfg, prev, &decision, b.dry)
		}
		recordBreaker(ctx, logger, m, path, decision)
		if err != nil || !decision.Allowed {
			blocked = errors.Join(blocked, fmt.Errorf("%w: %s: %s", errBreakerBlocked, path, decision.TripReason), err)

			continue
		}
		if len(decision.Cover) > 0 {
			updates = append(updates, baselineUpdate{
				path: path, key: decision.Key, prefixes: decision.Cover, coldStart: decision.ColdStart,
			})
		}
	}
	if blocked != nil {
		return nil, blocked
	}

	return updates, nil
}

func evaluateKey(
	cfg cover.BreakerThresholds,
	next []netip.Prefix,
	now time.Time,
	prev *cover.BreakerBaseline,
	readErr error,
) (cover.BreakerDecision, error) {
	// Evaluate the candidate first so a family error takes precedence over a damaged baseline.
	decision, evalErr := cover.EvaluateBreaker(prev, next, now, cfg)
	if evalErr != nil {
		return decision, fmt.Errorf("evaluate breaker: %w", evalErr)
	}
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return cover.BreakerDecision{Key: cfg.Key, TripReason: cover.BreakerReasonForError(readErr)}, readErr
	}

	return decision, nil
}

func readBaseline(dir *fsio.PrivateDir, name string, key cover.BreakerKey) (*cover.BreakerBaseline, error) {
	raw, err := dir.Read(name, cover.MaxBreakerBaselineBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("missing baseline: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", cover.ErrBreakerCorruptBaseline, err)
	}
	base, err := cover.ParseBaseline(raw, key)
	if err != nil {
		return nil, fmt.Errorf("parse baseline: %w", err)
	}

	return base, nil
}

func recordBreaker(ctx context.Context,
	logger *slog.Logger, m *telemetry.Metrics, path string, d cover.BreakerDecision,
) {
	k := d.Key
	if m != nil && d.TripReason != cover.ReasonNone {
		m.IncBreakerTripContext(ctx, k.Target, k.Family, k.Policy, string(d.TripReason))
	}
	var drop, churn any
	if d.Changes.DropRatio != nil {
		drop, churn = d.Changes.DropRatio.String(), d.ChurnRatio.String()
	}
	logger.InfoContext(ctx, "circuit breaker decision",
		slog.String("target", k.Target), slog.String("instance", k.Instance),
		slog.String("family", k.Family), slog.String("policy", k.Policy), slog.String("state_file", path),
		slog.String("reason", string(d.TripReason)), slog.Bool("allowed", d.Allowed),
		slog.Bool("overridden", d.Overridden), slog.Bool("cold_start", d.ColdStart),
		slog.Any("drop_ratio", drop), slog.Any("churn_ratio", churn))
}

func persistBaselines(ctx context.Context, batch baselineBatch, syncParent func(*os.Root) error) error {
	if len(batch.updates) == 0 {
		return nil
	}
	// Streamed baselines already fixed both fields for the pre-publication size check.
	if batch.cycle == "" {
		batch.startCycle()
	}
	expected := batch.pinned.expected()
	for _, update := range batch.updates {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("target committed, before baseline write: %w", err)
		}
		if err := batch.write(ctx, update, &expected, syncParent); err != nil {
			return fmt.Errorf("target committed, write baseline %s: %w", update.path, err)
		}
	}
	root := batch.pinned.seedRoot
	if root == nil {
		return nil
	}
	// A retry may have reopened a published directory without repeating its failed parent sync.
	if err := fsio.SyncSeedParents(root.ancestorPath(), root.dir, root.base, syncParent); err != nil {
		return fmt.Errorf("target committed, sync seed parents: %w", err)
	}
	if err := batch.pinned.checkSeedRoot(); err != nil {
		return err
	}
	if err := verifyPersistedDir(&expected, batch.stateDir); err != nil {
		return err
	}
	if err := batch.dir.Check(); err != nil {
		return fmt.Errorf("target committed, check baselines after seed sync: %w", err)
	}

	return batch.pin(&breakerDir{artifactPath: &expected})
}

func (b *baselineBatch) pin(next *breakerDir) error {
	if !b.state.CompareAndSwap(b.pinned, next) {
		return fmt.Errorf("%w: target committed, concurrent state directory creation", fsio.ErrArtifact)
	}
	b.pinned = next

	return nil
}

func (b *baselineBatch) write(
	ctx context.Context,
	u baselineUpdate,
	expected *artifactPath,
	syncParent func(*os.Root) error,
) error {
	write, err := u.writer(ctx, b.recordedAt, b.cycle)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return fmt.Errorf("persist baseline: %w", err)
	}
	if err = b.pinned.checkSeedRoot(); err != nil {
		return err
	}
	if expected.info == nil {
		if err = b.prepareSeed(expected); err != nil {
			return err
		}
	}
	if err = b.dir.WriteStream(ctx, filepath.Base(u.path), write, u.coldStart, syncParent); err != nil {
		return fmt.Errorf("persist baseline: %w", err)
	}
	if err = b.pinned.checkSeedRoot(); err != nil {
		return err
	}

	return verifyPersistedDir(expected, b.stateDir)
}

func (u *baselineUpdate) writer(ctx context.Context, now time.Time, cycle string) (func(io.Writer) error, error) {
	if u.stream != nil {
		return func(dst io.Writer) error { return u.stream.write(ctx, dst, now, cycle) }, nil
	}
	base, err := cover.NewBreakerBaselineWithCycle(u.key, u.prefixes, now, cycle)
	if err != nil {
		return nil, fmt.Errorf("build baseline: %w", err)
	}
	raw, err := base.MarshalCanonical()
	if err != nil {
		return nil, fmt.Errorf("encode baseline: %w", err)
	}

	return func(dst io.Writer) error {
		if _, writeErr := dst.Write(raw); writeErr != nil {
			return fmt.Errorf("write baseline: %w", writeErr)
		}

		return nil
	}, nil
}

func (b *baselineBatch) prepareSeed(expected *artifactPath) error {
	info, err := b.dir.Prepare()
	// A post-rename failure must still restrict the retry to the directory we published.
	if info != nil {
		pending := *b.pinned
		pending.pendingSeed = info
		err = errors.Join(err, b.pin(&pending))
	}
	if err != nil {
		return fmt.Errorf("prepare baseline directory: %w", err)
	}
	expected.info = info

	return nil
}

func verifyPersistedDir(pinned *artifactPath, path string) error {
	if pinned == nil || pinned.info == nil {
		return fmt.Errorf("%w: state directory not persisted: %s", fsio.ErrArtifact, path)
	}
	// The configured path may traverse a link outside the pinned canonical path.
	current, err := canonicalStateDir(path)
	if err != nil {
		return fmt.Errorf("verify baseline directory: %w", err)
	}
	if !pinned.sameDirectory(current) {
		return fmt.Errorf("%w: state directory changed: %s", fsio.ErrArtifact, path)
	}

	return nil
}

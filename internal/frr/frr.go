// Package frr renders and applies dual-stack FRRouting BGP marker blocks and
// nftables inet pbr sets with shared flock coordination and byte-exact rollback.
package frr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/telemetry"
)

const (
	// DefaultConfPath is the default live FRRouting unified config path.
	DefaultConfPath = "/etc/frr/frr.conf"
	// DefaultReloadMode is the default FRR update mechanism ("reload").
	DefaultReloadMode = ReloadModeReload
	// ReloadModeReload runs frr-reload.py against a pre-validated candidate.
	ReloadModeReload = "reload"
	// ReloadModeIncremental applies make-before-break vtysh deltas before writing frr.conf.
	ReloadModeIncremental = "incremental"
	// ReloadModeNone writes frr.conf atomically without changing the running configuration.
	ReloadModeNone = "none"
	// ModeApply is the only supported target mode for FRRouting.
	ModeApply = "apply"
	// DefaultVtyshBinary is the default path to vtysh.
	DefaultVtyshBinary = "/usr/bin/vtysh"
	// DefaultReloadScript is the Debian/Ubuntu path to frr-reload.py.
	DefaultReloadScript = "/usr/lib/frr/frr-reload.py"
	// RHELReloadScript is the RHEL/Fedora path to frr-reload.py.
	RHELReloadScript = "/usr/libexec/frr/frr-reload.py"
	// DefaultNftBinary is the default path to nft.
	DefaultNftBinary = "/usr/sbin/nft"
	// DefaultReloadTimeout bounds frr-reload.py and incremental vtysh runs.
	DefaultReloadTimeout = 3 * time.Minute
	// DefaultNftTimeout bounds atomic nft -f set replacements.
	DefaultNftTimeout = 30 * time.Second
	// SharedLockName serializes multi-country instances sharing frr.conf.
	SharedLockName = ".georoute-frr.lock"

	nftTable         = "inet pbr"
	envPATH          = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"
	hashPreviewChars = 12
)

var (
	// ErrBeginMissing reports a missing BEGIN-<PREFIX>-V4/V6 marker line in frr.conf.
	ErrBeginMissing = errors.New("begin marker not found in FRR config")
	// ErrEndMissing reports a missing or out-of-order END-<PREFIX>-V4/V6 marker line.
	ErrEndMissing = errors.New("end marker not found or misplaced in FRR config")
	// ErrInvalidConfig reports invalid FRR route-map, marker, reload-mode, or nft set parameters.
	ErrInvalidConfig = errors.New("invalid FRR or nftables configuration")
	// ErrUnsupportedMode reports a target mode other than "apply" for target "frr".
	ErrUnsupportedMode = errors.New("unsupported target mode")

	frrName         = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	nftIdentPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

// Config holds FRR and nftables target execution parameters for one country cycle.
type Config struct {
	BeforeApply   func() error
	ConfPath      string
	ReloadMode    string
	VtyshBinary   string
	ReloadScript  string
	NftBinary     string
	RouteMap      string
	MarkerPrefix  string
	NftSetV4      string
	NftSetV6      string
	TargetMode    string
	ReloadTimeout time.Duration
	NftTimeout    time.Duration
	ReloadOK      bool
	DryRun        bool
	Force         bool
	UpdateNft     bool
}

// ResolveReloadScript probes Debian and RHEL locations for frr-reload.py.
func ResolveReloadScript() string {
	if _, err := os.Stat(DefaultReloadScript); err == nil {
		return DefaultReloadScript
	}
	if _, err := os.Stat(RHELReloadScript); err == nil {
		return RHELReloadScript
	}

	return DefaultReloadScript
}

// Markers returns the four marker comment lines delimiting per-country blocks
// inside frr.conf in order: beginV4, endV4, beginV6, endV6.
func Markers(markerPrefix string) (string, string, string, string) {
	return "  ! BEGIN-" + markerPrefix + "-V4",
		"  ! END-" + markerPrefix + "-V4",
		"  ! BEGIN-" + markerPrefix + "-V6",
		"  ! END-" + markerPrefix + "-V6"
}

// ValidateMode ensures target "frr" runs only in "apply" mode.
func ValidateMode(mode string) error {
	if mode == ModeApply {
		return nil
	}

	return fmt.Errorf("%w: target %q only supports %q", ErrUnsupportedMode, "frr", ModeApply)
}

// ValidateReloadMode validates --frr-reload-mode values.
func ValidateReloadMode(reloadMode string) error {
	switch reloadMode {
	case ReloadModeIncremental, ReloadModeReload, ReloadModeNone:
		return nil
	default:
		return fmt.Errorf("%w: invalid --frr-reload-mode %q", ErrInvalidConfig, reloadMode)
	}
}

// ValidateIdentifiers validates route-map, marker-prefix, and distinct nftables set names.
func ValidateIdentifiers(cfg Config) error {
	if !frrName.MatchString(cfg.RouteMap) || !frrName.MatchString(cfg.MarkerPrefix) {
		return fmt.Errorf("%w: invalid --route-map or --marker-prefix syntax", ErrInvalidConfig)
	}
	if !nftIdentPattern.MatchString(cfg.NftSetV4) || !nftIdentPattern.MatchString(cfg.NftSetV6) {
		return fmt.Errorf("%w: invalid nft set identifier", ErrInvalidConfig)
	}
	if cfg.NftSetV4 == cfg.NftSetV6 {
		return fmt.Errorf("%w: --nft-set-v4 and --nft-set-v6 must differ", ErrInvalidConfig)
	}

	return nil
}

// RenderNetworks formats BGP `network <cidr> route-map <name>` statements without a trailing newline.
func RenderNetworks(ps []netip.Prefix, routeMap string) string {
	if len(ps) == 0 {
		return ""
	}

	var sb strings.Builder
	for _, p := range ps {
		sb.WriteString("  network " + p.String() + " route-map " + routeMap + "\n")
	}

	return strings.TrimRight(sb.String(), "\n")
}

// Splice replaces the lines strictly between begin and end markers in cfg with body.
func Splice(cfg, begin, end, body string) (string, error) {
	bIdx := strings.Index(cfg, begin)
	if bIdx < 0 {
		return "", fmt.Errorf("%w: %q", ErrBeginMissing, begin)
	}
	eIdx := strings.Index(cfg, end)
	if eIdx < 0 || eIdx < bIdx {
		return "", fmt.Errorf("%w: %q", ErrEndMissing, end)
	}

	afterBegin := bIdx + len(begin)
	if afterBegin < len(cfg) && cfg[afterBegin] == '\n' {
		afterBegin++
	}

	bodyText := body
	if bodyText != "" {
		bodyText += "\n"
	}

	return cfg[:afterBegin] + bodyText + cfg[eIdx:], nil
}

// Apply executes a full FRR + nftables update cycle under the shared frr.conf flock.
func Apply(
	ctx context.Context,
	cfg Config,
	logger *slog.Logger,
	m *telemetry.Metrics,
	v4Agg, v6Agg []netip.Prefix,
) error {
	tx := transaction{cfg: cfg, run: runCommand, write: fsio.AtomicWrite}

	return tx.apply(ctx, logger, m, networks{v4Agg, v6Agg})
}

func (tx *transaction) apply(ctx context.Context, logger *slog.Logger, m *telemetry.Metrics, target networks) error {
	cfg := &tx.cfg
	if err := ValidateMode(cfg.TargetMode); err != nil {
		return err
	}
	if err := ValidateReloadMode(cfg.ReloadMode); err != nil {
		return err
	}
	if err := ValidateIdentifiers(*cfg); err != nil {
		return err
	}
	if cfg.UpdateNft && !tx.changesRuntime() {
		return fmt.Errorf("%w: --nft=true requires --reload=true and --frr-reload-mode=reload or incremental",
			ErrInvalidConfig)
	}

	v4Agg, v6Agg := target[ipv4], target[ipv6]
	if len(v4Agg)+len(v6Agg) == 0 {
		return ErrFeedBlock
	}
	if cfg.UpdateNft && (len(v4Agg) > maxSetPrefixes || len(v6Agg) > maxSetPrefixes) {
		return fmt.Errorf("%w: too many nft prefixes", ErrInvalidConfig)
	}
	if err := target.validate(); err != nil {
		return err
	}

	v4Block := RenderNetworks(v4Agg, cfg.RouteMap)
	v6Block := RenderNetworks(v6Agg, cfg.RouteMap)
	logger.Debug("rendered",
		slog.String("v4_hash", fsio.HashSHA256Hex(v4Block)[:hashPreviewChars]),
		slog.String("v6_hash", fsio.HashSHA256Hex(v6Block)[:hashPreviewChars]))

	if cfg.DryRun {
		telemetry.PrintSample(logger, "v4-bgp", v4Block, true)
		telemetry.PrintSample(logger, "v6-bgp", v6Block, true)
		logger.Info("dry-run summary",
			slog.String("nft_set_v4", cfg.NftSetV4), slog.Int("v4_count", len(v4Agg)),
			slog.String("nft_set_v6", cfg.NftSetV6), slog.Int("v6_count", len(v6Agg)))

		return nil
	}

	return tx.applyLocked(ctx, logger, m, target, [familyCount]string{v4Block, v6Block})
}

type transaction struct {
	run      commandRunner
	write    func(string, []byte) error
	nftBatch string
	routers  routers
	cfg      Config
}

type snapshot struct {
	config  string
	file    networks
	runtime networks
	nft     networks
}

func (tx *transaction) applyLocked(
	ctx context.Context,
	logger *slog.Logger,
	m *telemetry.Metrics,
	target networks,
	blocks [familyCount]string,
) error {
	cfg := &tx.cfg
	lock, err := fsio.AcquireLockWait(ctx, filepath.Join(filepath.Dir(cfg.ConfPath), SharedLockName))
	if err != nil {
		return fmt.Errorf("acquire shared frr lock: %w", err)
	}
	defer fsio.CloseQuietly(lock)

	before, after, err := tx.prepare(ctx, target, blocks)
	if err != nil {
		return err
	}
	changed := cfg.Force || before.config != after.config
	if cfg.BeforeApply != nil {
		if err = cfg.BeforeApply(); err != nil {
			return fmt.Errorf("before FRR apply: %w", err)
		}
	}
	if !changed && !cfg.UpdateNft {
		logger.Info("frr.conf unchanged — skipping reload")

		return nil
	}
	if err = ctx.Err(); err != nil {
		return fmt.Errorf("before apply: %w", err)
	}
	if cfg.UpdateNft {
		if err = tx.runNftPhase(ctx, logger, m, target); err != nil {
			return tx.rollback(ctx, before, err, false)
		}
	}

	return tx.commitAndReport(ctx, logger, m, before, after, changed)
}

func (tx *transaction) commitAndReport(
	ctx context.Context,
	logger *slog.Logger,
	m *telemetry.Metrics,
	before, after snapshot,
	changed bool,
) error {
	start := time.Now()
	err := tx.commitPhase(ctx, before, after, changed)
	if changed && tx.changesRuntime() && m != nil {
		m.ObserveFrrReloadContext(ctx, transactionResult(err), time.Since(start))
	}
	if err != nil {
		return fmt.Errorf("apply frr.conf: %w", err)
	}
	switch {
	case !tx.changesRuntime():
		logger.Info("frr.conf staged without live updates")
	case changed:
		logger.Info("frr.conf updated", slog.Duration("duration", time.Since(start)))
	default:
		logger.Info("frr.conf unchanged — skipping reload")
	}

	return nil
}

func transactionResult(err error) string {
	switch {
	case err == nil:
		return telemetry.ResultSuccess
	case errors.Is(err, ErrRolledBack):
		return telemetry.ResultRolledBack
	default:
		return telemetry.ResultError
	}
}

func spliceBlocks(current, marker string, blocks [familyCount]string) (string, error) {
	b4, e4, b6, e6 := Markers(marker)
	next, err := Splice(current, b4, e4, blocks[ipv4])
	if err != nil {
		return "", err
	}

	return Splice(next, b6, e6, blocks[ipv6])
}

func (tx *transaction) changesRuntime() bool {
	return tx.cfg.ReloadOK && tx.cfg.ReloadMode != ReloadModeNone
}

func (tx *transaction) prepare(
	ctx context.Context,
	target networks,
	blocks [familyCount]string,
) (snapshot, snapshot, error) {
	cfg := &tx.cfg
	raw, err := fsio.ReadRegularBounded(cfg.ConfPath, maxConfigBytes, false)
	if err != nil {
		return snapshot{}, snapshot{}, fmt.Errorf("read frr.conf: %w", err)
	}
	before := snapshot{config: string(raw)}
	tx.routers, before.file, err = markerNetworks(before.config, *cfg)
	if err != nil {
		return snapshot{}, snapshot{}, err
	}

	next, err := spliceBlocks(before.config, cfg.MarkerPrefix, blocks)
	if err != nil {
		return snapshot{}, snapshot{}, err
	}
	changed := cfg.Force || before.config != next
	if !changed && !cfg.UpdateNft {
		return before, before, nil
	}
	if err = tx.StageAndCheckConfig(ctx, next); err != nil {
		return snapshot{}, snapshot{}, err
	}
	before.runtime, err = tx.readRuntime(ctx, target)
	if err != nil {
		return snapshot{}, snapshot{}, err
	}
	after := snapshot{config: next, runtime: before.runtime}
	if tx.changesRuntime() {
		if !changed && !before.runtime.equal(target) {
			return snapshot{}, snapshot{}, fmt.Errorf("%w: running networks differ, use --force", ErrFeedBlock)
		}
		after.runtime = target
	}
	if cfg.UpdateNft {
		before.nft, err = tx.readNft(ctx)
		if err != nil {
			return snapshot{}, snapshot{}, err
		}
		tx.nftBatch = tx.renderNft(target)
		if _, err = tx.nftCommand(ctx, tx.nftBatch, "-c", "-f", "-"); err != nil {
			return snapshot{}, snapshot{}, err
		}
		after.nft = target
	}

	return before, after, nil
}

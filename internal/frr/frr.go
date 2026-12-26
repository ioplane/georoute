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
	// ReloadModeNone writes frr.conf atomically without invoking frr-reload or vtysh.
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
		_, _ = fmt.Fprintf(&sb, "  network %s route-map %s\n", p.String(), routeMap)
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
	if err := ValidateMode(cfg.TargetMode); err != nil {
		return err
	}
	if err := ValidateIdentifiers(cfg); err != nil {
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

	sharedLockPath := filepath.Join(filepath.Dir(cfg.ConfPath), SharedLockName)
	frrLock, err := fsio.AcquireLockWait(ctx, sharedLockPath)
	if err != nil {
		return fmt.Errorf("acquire shared frr lock: %w", err)
	}
	defer fsio.CloseQuietly(frrLock)

	return applyLocked(ctx, cfg, logger, m, v4Agg, v6Agg, v4Block, v6Block)
}

func applyLocked(
	ctx context.Context,
	cfg Config,
	logger *slog.Logger,
	m *telemetry.Metrics,
	v4Agg, v6Agg []netip.Prefix,
	v4Block, v6Block string,
) error {
	cur, err := os.ReadFile(cfg.ConfPath)
	if err != nil {
		return fmt.Errorf("read frr.conf: %w", err)
	}

	beginV4, endV4, beginV6, endV6 := Markers(cfg.MarkerPrefix)
	next, err := Splice(string(cur), beginV4, endV4, v4Block)
	if err != nil {
		return fmt.Errorf("splice v4: %w", err)
	}
	next, err = Splice(next, beginV6, endV6, v6Block)
	if err != nil {
		return fmt.Errorf("splice v6: %w", err)
	}

	incremental := cfg.ReloadOK && cfg.ReloadMode == ReloadModeIncremental
	skipReload := !cfg.ReloadOK || cfg.ReloadMode == ReloadModeNone
	changed := cfg.Force || string(cur) != next

	var batch string
	if incremental {
		batch, err = IncrementalBatch(string(cur), cfg, v4Agg, v6Agg)
		if err != nil {
			return err
		}
	} else if changed && !skipReload {
		err = StageAndCheckConfig(ctx, cfg.ConfPath, next, ApplyOpts{
			VtyshBinary: cfg.VtyshBinary,
		})
		if err != nil {
			return err
		}
	}

	if cfg.UpdateNft {
		if err := runNftPhase(ctx, cfg, logger, m, v4Agg, v6Agg); err != nil {
			return err
		}
	}
	if !changed {
		logger.Info("frr.conf unchanged — skipping reload")

		return nil
	}

	return commitPhase(ctx, cfg, logger, m, cur, next, batch, incremental, skipReload)
}

func runNftPhase(
	ctx context.Context,
	cfg Config,
	logger *slog.Logger,
	m *telemetry.Metrics,
	v4Agg, v6Agg []netip.Prefix,
) error {
	nftStart := time.Now()
	err := ApplyNft(ctx, cfg, v4Agg, v6Agg)
	if m != nil {
		nftResult := telemetry.ResultSuccess
		if err != nil {
			nftResult = telemetry.ResultError
		}
		m.ObserveNftApply(nftResult, time.Since(nftStart))
	}
	if err != nil {
		return fmt.Errorf("apply nft: %w", err)
	}
	logger.Info("nft sets updated",
		slog.String("v4_set", cfg.NftSetV4), slog.Int("v4_count", len(v4Agg)),
		slog.String("v6_set", cfg.NftSetV6), slog.Int("v6_count", len(v6Agg)),
		slog.Duration("duration", time.Since(nftStart)))

	return nil
}

func commitPhase(
	ctx context.Context,
	cfg Config,
	logger *slog.Logger,
	m *telemetry.Metrics,
	cur []byte,
	next, batch string,
	incremental, skipReload bool,
) error {
	frrStart := time.Now()
	var err error
	if incremental {
		err = ApplyIncrementalLocked(ctx, cfg, cur, next, batch)
	} else {
		err = ApplyConfigOpts(ctx, cfg.ConfPath, next, ApplyOpts{
			SkipReload:    skipReload,
			PreValidated:  !skipReload,
			VtyshBinary:   cfg.VtyshBinary,
			ReloadScript:  cfg.ReloadScript,
			ReloadTimeout: cfg.ReloadTimeout,
		})
	}
	if m != nil {
		frrResult := telemetry.ResultSuccess
		if err != nil {
			frrResult = telemetry.ResultError
			if errors.Is(err, ErrRolledBack) {
				frrResult = telemetry.ResultRolledBack
			}
		}
		m.ObserveFrrReload(frrResult, time.Since(frrStart))
	}
	if err != nil {
		return fmt.Errorf("apply frr.conf: %w", err)
	}
	logger.Info("frr.conf updated", slog.Duration("duration", time.Since(frrStart)))

	return nil
}

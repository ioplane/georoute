package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ioplane/georoute/internal/bgptools"
	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/extras"
	"github.com/ioplane/georoute/internal/frr"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/gobgp"
	"github.com/ioplane/georoute/internal/iosxe"
	"github.com/ioplane/georoute/internal/ripe"
	"github.com/ioplane/georoute/internal/telemetry"
)

const shutdownTimeout = 10 * time.Second

func userAgentString(version string) string {
	if version == "" {
		version = "dev"
	}

	return "georoute/" + version + " (+https://github.com/ioplane/georoute)"
}

// RunCLI parses args, binds GEOROUTE_* environment variables, handles offline
// artifact subcommands, and runs either oneshot or daemon mode.
func RunCLI(sigCtx context.Context, args []string, version string) int {
	var (
		showVersion bool
		flags       Flags
	)
	fs := flag.NewFlagSet("georoute", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	RegisterMainFlags(fs, &flags, &showVersion)
	if parseErr := fs.Parse(args); parseErr != nil {
		return 2
	}
	if showVersion {
		_, _ = fmt.Fprintln(os.Stdout, version)

		return 0
	}
	if envErr := ApplyEnv(fs); envErr != nil {
		_, _ = fmt.Fprintln(os.Stderr, envErr) // fail-silent-ok: exits with failure

		return 2
	}
	if handled, code := flags.HandleArtifacts(fs); handled {
		return code
	}

	flags.ApplyDefaults()
	if err := validateStartup(flags, fs); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err) // fail-silent-ok: exits with failure

		return 2
	}

	logger, err := telemetry.NewLogger(flags.LogFormat, flags.LogLevel, os.Stderr)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "logger:", err) // fail-silent-ok: exits with failure

		return 1
	}
	logger = logger.With(slog.String("country", strings.ToLower(flags.Country)))
	slog.SetDefault(logger)

	return ExecuteRuntime(sigCtx, flags, version, logger)
}

// ExecuteRuntime acquires the per-country flock, starts the optional health/metrics
// HTTP server, and runs oneshot or refresh-interval cycles.
func ExecuteRuntime(sigCtx context.Context, flags Flags, version string, logger *slog.Logger) int {
	if !flags.DryRun {
		lockF, err := fsio.AcquireLock(flags.LockFile)
		if err != nil {
			logger.Error("acquire lock",
				slog.String("err", err.Error()),
				slog.String("lock_file", flags.LockFile))

			return 1
		}
		defer fsio.CloseQuietly(lockF)
	}

	hs, err := startOptionalHealthServer(sigCtx, flags, logger)
	if err != nil {
		return 1
	}
	var m *telemetry.Metrics
	if hs != nil {
		m = hs.Metrics()
		defer shutdownHealthServer(sigCtx, hs)
	}

	runCtx, stop := context.WithCancel(sigCtx)
	defer stop()
	var lastRunOK, rollbackFailed atomic.Bool
	work := buildCycleWork(flags, version, logger, m, &lastRunOK, func() {
		rollbackFailed.Store(true)
		stop()
	})

	if flags.RefreshInterval > 0 {
		loopErr := telemetry.RefreshLoop(runCtx, flags.RefreshInterval, work, telemetry.DefaultTickerFactory, logger, m)
		if loopErr != nil {
			logger.Error("refresh loop exited", slog.String("err", loopErr.Error()))

			return 1
		}

		if rollbackFailed.Load() {
			return 1
		}

		return 0
	}

	work(runCtx)
	if hs != nil && !rollbackFailed.Load() {
		logger.Info("oneshot complete; parking until SIGTERM")
		<-runCtx.Done()
	}
	if !lastRunOK.Load() {
		return 1
	}

	return 0
}

func startOptionalHealthServer(
	ctx context.Context,
	flags Flags,
	logger *slog.Logger,
) (*telemetry.Server, error) {
	if flags.HTTPAddr == "" {
		return nil, nil //nolint:nilnil // Disabled health server is an explicit nil pointer, not an error.
	}
	hs, err := telemetry.NewServerOpts(
		flags.HTTPAddr,
		flags.LastSuccessFile,
		strings.ToLower(flags.Country),
		flags.ReadyMaxAge,
		flags.EnablePprof,
	)
	if err != nil {
		logger.Error("health server init", slog.String("err", err.Error()))

		return nil, fmt.Errorf("init health server: %w", err)
	}
	bindCtx, cancel := context.WithTimeout(ctx, flags.HTTPTimeout)
	err = hs.PreBind(bindCtx)
	cancel()
	if err != nil {
		logger.Error("health server bind", slog.String("err", err.Error()), slog.String("addr", flags.HTTPAddr))

		return nil, fmt.Errorf("bind health server: %w", err)
	}
	go func() {
		logger.Info("health server listening",
			slog.String("addr", flags.HTTPAddr),
			slog.String("endpoints", hs.EndpointsSummary()))
		if servErr := hs.Start(ctx); servErr != nil {
			logger.Error("health server exited unexpectedly", slog.String("err", servErr.Error()))
		}
	}()

	return hs, nil
}

func shutdownHealthServer(ctx context.Context, hs *telemetry.Server) {
	shutdownCtx, shutdownCancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer shutdownCancel()
	if err := hs.Shutdown(shutdownCtx); err != nil {
		slog.Warn("health server shutdown", slog.String("err", err.Error()))
	}
}

func buildCycleWork(
	flags Flags,
	version string,
	processLogger *slog.Logger,
	m *telemetry.Metrics,
	lastRunOK *atomic.Bool,
	onRollbackFailure func(),
) func(context.Context) {
	return func(parentCtx context.Context) {
		cycleCtx, cancel := context.WithTimeout(parentCtx, flags.RunTimeout)
		defer cancel()

		cycleLogger := telemetry.WithRunID(processLogger, telemetry.NewRunID())
		runStart := time.Now()
		if runErr := Run(cycleCtx, flags, version, cycleLogger, m); runErr != nil {
			cycleLogger.Error("run failed",
				slog.String("err", runErr.Error()),
				slog.Duration("elapsed", time.Since(runStart)))
			if m != nil {
				m.ObserveRun(telemetry.ResultError, time.Since(runStart))
			}
			lastRunOK.Store(false)
			if errors.Is(runErr, frr.ErrRollbackFailed) {
				onRollbackFailure()
			}

			return
		}
		if m != nil {
			m.ObserveRun(telemetry.ResultSuccess, time.Since(runStart))
			m.SetLastSuccess(time.Now())
		}
		if !flags.DryRun && (flags.HTTPAddr != "" || flags.LastSuccessFile != "") {
			if writeErr := telemetry.WriteLastSuccess(flags.LastSuccessFile); writeErr != nil {
				cycleLogger.Warn("last-success write failed", slog.String("err", writeErr.Error()))
			}
		}
		lastRunOK.Store(true)
	}
}

// Run executes a single source-to-target cycle (RIPE Stat, IP intelligence, or multi-source).
func Run(
	ctx context.Context,
	f Flags,
	version string,
	logger *slog.Logger,
	m *telemetry.Metrics,
) error {
	// A daemon can encounter different symlinks on a later cycle.
	if err := f.CheckArtifactPaths(); err != nil {
		return err
	}
	if IsMultiSourceMode(f) {
		return runMultiSource(ctx, f, version, logger, m)
	}
	if f.Source == SourceIPIntel {
		return runIPIntel(ctx, f, logger, m)
	}

	return runRIPE(ctx, f, version, logger, m)
}

func runRIPE(ctx context.Context, f Flags, version string, logger *slog.Logger, m *telemetry.Metrics) error {
	logger.Info("fetching RIPE Stat resources")

	fetchStart := time.Now()
	raw, source, cacheAge, err := ripe.FetchWithCache(ctx, ripe.FetchOpts{
		URL:            f.FeedURL,
		CachePath:      f.CacheFile,
		UserAgent:      userAgentString(version),
		CacheMaxAge:    f.CacheMaxAge,
		RetryAttempts:  f.RetryAttempts,
		RetryBaseDelay: f.RetryBaseDelay,
		HTTPTimeout:    f.HTTPTimeout,
		ReadOnly:       f.DryRun,
	})
	if m != nil {
		fetchResult := telemetry.ResultSuccess
		srcLabel := source.String()
		if err != nil {
			fetchResult = telemetry.ResultError
			srcLabel = ripe.SourceFresh.String()
		} else {
			m.SetCacheAge(cacheAge)
		}
		m.ObserveFetch(srcLabel, fetchResult, time.Since(fetchStart))
	}
	if err != nil {
		return fmt.Errorf("fetch: %w", err)
	}
	logger.Info("raw fetched",
		slog.Int("v4_count", len(raw.Data.Resources.IPv4)),
		slog.Int("v6_count", len(raw.Data.Resources.IPv6)),
		slog.String("source", source.String()),
		slog.Duration("duration", time.Since(fetchStart)))

	res := raw.Data.Resources
	if err := ripe.ValidateResources(res); err != nil {
		return fmt.Errorf("validate ripe resources: %w", err)
	}

	return runSingleSource(ctx, f, logger, m, sourceSnapshot{
		v4:    ripe.ParsePrefixes(res.IPv4),
		v6:    ripe.ParsePrefixes(res.IPv6),
		rawV4: len(res.IPv4),
		rawV6: len(res.IPv6),
	})
}

type sourceSnapshot struct {
	v4       []netip.Prefix
	v6       []netip.Prefix
	blocksV4 []netip.Prefix
	blocksV6 []netip.Prefix
	rawV4    int
	rawV6    int
}

func runSingleSource(
	ctx context.Context,
	f Flags,
	logger *slog.Logger,
	m *telemetry.Metrics,
	snap sourceSnapshot,
) error {
	extrasV4, extrasV6, err := loadAndLogExtras(f, logger)
	if err != nil {
		return err
	}
	candidates, err := bgptools.Extras(ctx, f.BGPToolsConfig(), snap.v4, snap.v6)
	if err != nil {
		return fmt.Errorf("bgp.tools: %w", err)
	}
	if f.BGPToolsMerge {
		extrasV4, extrasV6 = appendCandidates(extrasV4, extrasV6, candidates)
	}

	v4, v6, err := aggregateSource(f.Source, snap, extrasV4, extrasV6)
	if err != nil {
		return err
	}
	if len(v4)+len(v6) == 0 || (f.Target != TargetFRR && f.Target != TargetGoBGPFeed && len(v4) == 0) {
		return cover.ErrEmptyCover
	}
	logger.Info("aggregated", slog.Int("v4_count", len(v4)), slog.Int("v6_count", len(v6)))
	if m != nil {
		m.SetPrefixCount("v4", f.Source, snap.rawV4)
		m.SetPrefixCount("v6", f.Source, snap.rawV6)
		m.SetPrefixCount("v4", "extras", len(extrasV4))
		m.SetPrefixCount("v6", "extras", len(extrasV6))
		m.SetPrefixCount("v4", "merged", len(v4))
		m.SetPrefixCount("v6", "merged", len(v6))
	}
	if err := dispatchTarget(ctx, f, logger, m, v4, v6); err != nil {
		return err
	}
	if f.DryRun || f.BGPToolsOutput == "" {
		return nil
	}
	if err := fsio.AtomicWrite(f.BGPToolsOutput, []byte(cover.RenderLines(candidates))); err != nil {
		return fmt.Errorf("write bgptools output: %w", err)
	}

	return nil
}

func aggregateSource(
	source string,
	snap sourceSnapshot,
	extrasV4, extrasV6 []netip.Prefix,
) ([]netip.Prefix, []netip.Prefix, error) {
	if source == SourceIPIntel {
		return buildIPIntelAggregates(snap, extrasV4, extrasV6)
	}
	v4 := cover.Aggregate(append(snap.v4, extrasV4...))
	v6 := cover.Aggregate(append(snap.v6, extrasV6...))
	if err := cover.RejectZeroLength(v4, "aggregated ripe v4"); err != nil {
		return nil, nil, fmt.Errorf("validate ripe v4: %w", err)
	}
	if err := cover.RejectZeroLength(v6, "aggregated ripe v6"); err != nil {
		return nil, nil, fmt.Errorf("validate ripe v6: %w", err)
	}

	return v4, v6, nil
}

func appendCandidates(v4, v6, candidates []netip.Prefix) ([]netip.Prefix, []netip.Prefix) {
	for _, p := range candidates {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}

	return v4, v6
}

func loadAndLogExtras(f Flags, logger *slog.Logger) ([]netip.Prefix, []netip.Prefix, error) {
	extrasV4, err := extras.Load(f.ExtrasV4File, extras.FamilyV4)
	if err != nil {
		return nil, nil, fmt.Errorf("load extras v4: %w", err)
	}
	extrasV6, err := extras.Load(f.ExtrasV6File, extras.FamilyV6)
	if err != nil {
		return nil, nil, fmt.Errorf("load extras v6: %w", err)
	}
	if f.ExtrasV4File != "" {
		logger.Info("extras loaded",
			slog.String("family", "v4"),
			slog.Int("count", len(extrasV4)),
			slog.String("file", f.ExtrasV4File))
	}
	if f.ExtrasV6File != "" {
		logger.Info("extras loaded",
			slog.String("family", "v6"),
			slog.Int("count", len(extrasV6)),
			slog.String("file", f.ExtrasV6File))
	}

	return extrasV4, extrasV6, nil
}

func dispatchTarget(
	ctx context.Context,
	f Flags,
	logger *slog.Logger,
	m *telemetry.Metrics,
	v4Agg, v6Agg []netip.Prefix,
) error {
	if f.Target != TargetFRR {
		if f.Target == TargetGoBGPFeed {
			return runTarget(ctx, f, logger, append(v4Agg, v6Agg...))
		}

		return runTarget(ctx, f, logger, v4Agg)
	}
	if err := frr.Apply(ctx, f.FRRConfig(), logger, m, v4Agg, v6Agg); err != nil {
		if errors.Is(err, frr.ErrUnsupportedMode) {
			return fmt.Errorf("%w: %w", ErrUnsupportedTargetMode, err)
		}

		return fmt.Errorf("apply frr target: %w", err)
	}

	return nil
}

func runTarget(ctx context.Context, f Flags, logger *slog.Logger, prefixes []netip.Prefix) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("target context: %w", err)
	}

	candidate, err := renderTargetCandidate(&f, prefixes)
	if err != nil {
		return err
	}

	telemetry.PrintSample(logger, "target-"+f.Target, candidate, f.DryRun)
	logger.Info("target render summary",
		slog.String("target", f.Target),
		slog.String("mode", f.TargetMode),
		slog.Int("input_count", len(prefixes)),
		slog.String("candidate_hash", fsio.HashSHA256Hex(candidate)))

	if f.DryRun {
		return nil
	}
	if f.TargetMode == TargetModeApply {
		iosCfg := f.IOSXEConfig()
		if err = iosxe.ValidateApplyGuard(iosCfg, len(prefixes)); err != nil {
			return fmt.Errorf("iosxe apply guard: %w", err)
		}
		if err = iosxe.ApplyOverSSH(ctx, iosCfg, candidate, logger); err != nil {
			return fmt.Errorf("iosxe apply: %w", err)
		}

		return nil
	}
	if f.ManifestOut != "" {
		return f.WriteSignedOutput(candidate)
	}

	return WriteTargetOutput(f.TargetOutput, candidate)
}

func renderTargetCandidate(f *Flags, prefixes []netip.Prefix) (string, error) {
	switch f.Target {
	case TargetFile:
		if err := validateFileTargetMode(f.TargetMode); err != nil {
			return "", err
		}

		return cover.RenderLines(prefixes), nil
	case TargetGoBGPFeed:
		candidate, err := gobgp.Render(f.GoBGPConfig(), prefixes)
		if err != nil {
			if errors.Is(err, gobgp.ErrUnsupportedMode) {
				return "", fmt.Errorf("%w: %w", ErrUnsupportedTargetMode, err)
			}

			return "", fmt.Errorf("render gobgp feed: %w", err)
		}

		return candidate, nil
	case TargetIOSXE:
		if f.TargetMode != TargetModeRender && f.TargetMode != TargetModeApply {
			return "", fmt.Errorf("%w: target %q supports %q or %q",
				ErrUnsupportedTargetMode, TargetIOSXE, TargetModeRender, TargetModeApply)
		}

		return iosxe.RenderCandidate(f.IOSXEConfig(), prefixes), nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedTarget, f.Target)
	}
}

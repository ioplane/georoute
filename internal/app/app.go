package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/ioplane/georoute/internal/bgptools"
	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/extras"
	"github.com/ioplane/georoute/internal/frr"
	"github.com/ioplane/georoute/internal/fsio"
	"github.com/ioplane/georoute/internal/gobgp"
	"github.com/ioplane/georoute/internal/iosxe"
	"github.com/ioplane/georoute/internal/ripe"
	"github.com/ioplane/georoute/internal/sourcehttp"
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
	if !showVersion {
		if envErr := ApplyEnv(fs); envErr != nil {
			_, _ = fmt.Fprintln(os.Stderr, envErr) // fail-silent-ok: exits with failure

			return 2
		}
	}
	if !showVersion && flags.Control.RecoverKeys != "" {
		return flags.Control.recover()
	}
	if err := flags.validateSignedDestination(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err) // fail-silent-ok: exits with failure

		return 2
	}
	if showVersion {
		if _, err := fmt.Fprintln(os.Stdout, version); err != nil {
			return 1
		}

		return 0
	}
	if err := errors.Join(flags.validateBreaker(), validateHTTPFlags(sigCtx, flags)); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err) // fail-silent-ok: exits with failure

		return 2
	}
	if handled, code := flags.HandleArtifacts(sigCtx, fs); handled {
		return code
	}

	flags.ApplyDefaults()
	if err := validateStartup(&flags, fs); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err) // fail-silent-ok: exits with failure

		return 2
	}

	return runConfigured(sigCtx, flags, version)
}

func runConfigured(sigCtx context.Context, flags Flags, version string) int {
	flags.OTLP.ServiceVersion = version
	pipeline, err := telemetry.NewOTLP(sigCtx, flags.OTLP)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err) // fail-silent-ok: exits with failure
		return 2
	}
	flags.otlp = pipeline
	if pipeline != nil {
		defer flags.stopOTLP(sigCtx, slog.Default())
	}
	logger, err := telemetry.NewLoggerWithOTLP(flags.LogFormat, flags.LogLevel, os.Stderr, pipeline)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "logger:", err) // fail-silent-ok: exits with failure

		return 1
	}

	return ExecuteRuntime(sigCtx, flags, version, logger)
}

func (f *Flags) countryLogger(logger *slog.Logger) *slog.Logger {
	return logger.With(slog.String("country", strings.ToLower(f.Country)))
}

// ExecuteRuntime acquires the per-country flock, starts the optional health/metrics
// HTTP server, and runs oneshot or refresh-interval cycles.
func ExecuteRuntime(sigCtx context.Context, flags Flags, version string, logger *slog.Logger) int {
	return executeRuntime(sigCtx, flags, version, logger, prometheus.NewRegistry())
}

func executeRuntime(
	sigCtx context.Context,
	flags Flags,
	version string,
	logger *slog.Logger,
	localReg prometheus.Registerer,
) int {
	processLogger := flags.countryLogger(logger)
	if err := flags.CheckArtifactPaths(); err != nil {
		processLogger.ErrorContext(sigCtx, "invalid artifact configuration", slog.String("err", err.Error()))

		return 2
	}
	if err := validateHTTPFlags(sigCtx, flags); err != nil {
		processLogger.ErrorContext(sigCtx, "invalid daemon configuration", slog.String("err", err.Error()))

		return 2
	}
	if !flags.DryRun {
		lockF, err := fsio.AcquireLock(flags.LockFile)
		if err != nil {
			processLogger.ErrorContext(sigCtx, "acquire lock",
				slog.String("err", err.Error()),
				slog.String("lock_file", flags.LockFile))

			return 1
		}
		defer fsio.CloseQuietly(lockF)
	}

	runCtx, stop := context.WithCancel(sigCtx)
	defer stop()
	hs, err := bindOptionalHealthServer(runCtx, flags, processLogger)
	if err != nil {
		processLogger.ErrorContext(runCtx, "health server startup",
			slog.String("err", err.Error()), slog.String("addr", flags.HTTPAddr))

		return 1
	}

	m := hs.Metrics()
	if m == nil {
		m = telemetry.NewMetrics(localReg, flags.Country)
	}
	m.AttachOTLP(flags.otlp)
	var lastRunOK, rollbackFailed atomic.Bool
	work := buildCycleWork(flags, version, logger, hs, m, &lastRunOK, func() {
		rollbackFailed.Store(true)
		stop()
	})
	if err = serveCycles(runCtx, stop, flags, version, work, processLogger, hs, m,
		&lastRunOK, &rollbackFailed); err != nil {
		processLogger.ErrorContext(runCtx, "runtime failed", slog.String("err", err.Error()))

		return 1
	}
	if rollbackFailed.Load() || (flags.RefreshInterval == 0 && !lastRunOK.Load()) {
		return 1
	}

	return 0
}

func bindOptionalHealthServer(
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
		return nil, fmt.Errorf("init health server: %w", err)
	}
	bindCtx, cancel := context.WithTimeout(ctx, flags.HTTPTimeout)
	err = hs.PreBind(bindCtx)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("bind health server: %w", errors.Join(err, shutdownHealthServer(ctx, hs)))
	}
	logger.InfoContext(ctx, "health server listening",
		slog.String("addr", hs.Addr()),
		slog.String("endpoints", hs.EndpointsSummary()))

	return hs, nil
}

func runCycles(
	ctx context.Context,
	stop context.CancelFunc,
	interval time.Duration,
	work func(context.Context),
	logger *slog.Logger,
	hs *telemetry.Server,
	m *telemetry.Metrics,
) error {
	var served chan error
	if hs != nil {
		served = make(chan error, 1)
		go func() {
			err := hs.Start(ctx)
			if err != nil {
				stop()
			}
			served <- err
		}()
	}
	err := telemetry.RefreshLoop(ctx, interval, work, telemetry.DefaultTickerFactory, logger, m)
	if hs != nil {
		shutdownErr := shutdownHealthServer(ctx, hs)
		err = errors.Join(err, <-served, shutdownErr)
	}
	if err != nil {
		return fmt.Errorf("run cycles: %w", err)
	}

	return nil
}

func shutdownHealthServer(ctx context.Context, hs *telemetry.Server) error {
	shutdownCtx, shutdownCancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer shutdownCancel()

	if err := hs.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("stop health server: %w", err)
	}

	return nil
}

func buildCycleWork(
	flags Flags,
	version string,
	processLogger *slog.Logger,
	hs *telemetry.Server,
	m *telemetry.Metrics,
	lastRunOK *atomic.Bool,
	onRollbackFailure func(),
) func(context.Context) {
	return func(parentCtx context.Context) {
		cycleCtx, cancel := context.WithTimeout(parentCtx, flags.RunTimeout)
		defer cancel()

		runID := telemetry.RunIDFromContext(parentCtx)
		if runID == "" {
			runID = telemetry.NewRunID()
		}
		cycleCtx = telemetry.ContextWithRunID(cycleCtx, runID)
		if flags.otlp == nil {
			traceID := telemetry.TraceIDFromContext(parentCtx)
			if traceID == "" {
				traceID = telemetry.NewTraceID()
			}
			cycleCtx = telemetry.ContextWithTrace(cycleCtx, traceID, telemetry.NewSpanID())
		}
		cycleCtx, end := flags.otlp.StartSpan(cycleCtx, "georoute.cycle",
			telemetry.SpanAttr{Key: "country", Value: flags.Country}, telemetry.SpanAttr{Key: "run_id", Value: runID})
		cycleLogger := telemetry.WithCycleCorrelation(processLogger, runID,
			telemetry.TraceIDFromContext(cycleCtx), telemetry.SpanIDFromContext(cycleCtx))
		cycleLogger = flags.otlp.WithCycleSampling(cycleCtx, cycleLogger)
		runStart := time.Now()
		cycleCtx = sourcehttp.WithLogger(cycleCtx, processLogger)
		runErr := Run(cycleCtx, flags, version, cycleLogger, m)
		if runErr == nil {
			runErr = finishCycle(cycleCtx, flags, hs, nil)
		}
		end(runErr)
		if flags.control != nil {
			defer flags.control.finish(runID, runErr)
		}
		if hs != nil {
			hs.SetCycleFailed(runErr != nil)
		}
		if runErr != nil {
			flags.countryLogger(cycleLogger).ErrorContext(cycleCtx, "run failed",
				slog.String("err", runErr.Error()),
				slog.Duration("elapsed", time.Since(runStart)))
			m.ObserveRunContext(cycleCtx, telemetry.ResultError, time.Since(runStart))
			lastRunOK.Store(false)
			if errors.Is(runErr, frr.ErrRollbackFailed) || errors.Is(runErr, errFeedRollback) {
				onRollbackFailure()
			}

			return
		}
		m.ObserveRunContext(cycleCtx, telemetry.ResultSuccess, time.Since(runStart))
		m.SetLastSuccessContext(cycleCtx, time.Now())
		lastRunOK.Store(true)
	}
}

func finishCycle(ctx context.Context, f Flags, hs *telemetry.Server, syncFile func(*os.File) error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("finish cycle: %w", err)
	}
	if f.DryRun {
		return nil
	}
	var verifyState func() error
	if f.Breaker.Enabled {
		var pinned *artifactPath
		if f.Breaker.checkedDir != nil {
			pinned = f.Breaker.checkedDir.Load().artifactPath
		}
		verifyState = func() error { return verifyPersistedDir(pinned, f.Breaker.StateDir) }
	}
	var err error
	if hs == nil {
		err = telemetry.WriteLastSuccess(f.LastSuccessFile, verifyState, syncFile)
	} else {
		err = hs.WriteLastSuccess(verifyState, syncFile)
	}
	if err != nil {
		return fmt.Errorf("record cycle success: %w", err)
	}

	return nil
}

// Run executes a single source-to-target cycle (RIPE Stat, IP intelligence, or multi-source).
func Run(
	ctx context.Context,
	f Flags,
	version string,
	logger *slog.Logger,
	m *telemetry.Metrics,
) error {
	logger = f.countryLogger(logger)
	if err := f.validateCoverSelection(); err != nil {
		return err
	}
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
	fetchCtx, fetchLogger, end := f.fetchSpan(ctx, logger, "ripe")
	fetchLogger.InfoContext(fetchCtx, "fetching RIPE Stat resources")

	fetchStart := time.Now()
	raw, source, cacheAge, err := ripe.FetchWithCache(fetchCtx, f.ripeOptions(version, m))
	end(err)
	if m != nil {
		fetchResult := telemetry.ResultSuccess
		srcLabel := source.String()
		if err != nil {
			fetchResult = telemetry.ResultError
			srcLabel = ripe.SourceFresh.String()
		} else {
			m.SetCacheAgeContext(fetchCtx, cacheAge)
		}
		m.ObserveFetchContext(fetchCtx, srcLabel, fetchResult, time.Since(fetchStart))
	}
	if err != nil {
		return fmt.Errorf("fetch: %w", err)
	}
	fetchLogger.InfoContext(fetchCtx, "raw fetched",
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
	policies  policyCovers
	filtered  []netip.Prefix
	blockedV4 []netip.Prefix
	blockedV6 []netip.Prefix
	v4        []netip.Prefix
	v6        []netip.Prefix
	blocksV4  []netip.Prefix
	blocksV6  []netip.Prefix
	rawV4     int
	rawV6     int
}

func runSingleSource(
	ctx context.Context,
	f Flags,
	logger *slog.Logger,
	m *telemetry.Metrics,
	snap sourceSnapshot,
) error {
	extrasV4, extrasV6, err := loadAndLogExtras(f, logger, extras.Load)
	if err != nil {
		return err
	}
	candidates, err := bgptools.Extras(ctx, f.BGPToolsConfig(m), snap.v4, snap.v6)
	if err != nil {
		return fmt.Errorf("bgp.tools: %w", err)
	}
	if f.BGPToolsMerge {
		extrasV4, extrasV6 = appendCandidates(extrasV4, extrasV6, candidates)
	}

	if f.Target == TargetGoBGPFeed && f.GoBGPSchemaVersion == "2" {
		snap.addV2Extras(extrasV4, extrasV6)
	}
	v4, v6, err := aggregateSource(f.Source, snap, extrasV4, extrasV6)
	if err != nil {
		return err
	}
	logger.InfoContext(ctx, "aggregated", slog.Int("v4_count", len(v4)), slog.Int("v6_count", len(v6)))
	if m != nil {
		m.SetPrefixCountContext(ctx, "v4", f.Source, snap.rawV4)
		m.SetPrefixCountContext(ctx, "v6", f.Source, snap.rawV6)
		m.SetPrefixCountContext(ctx, "v4", "extras", len(extrasV4))
		m.SetPrefixCountContext(ctx, "v6", "extras", len(extrasV6))
		m.SetPrefixCountContext(ctx, "v4", "merged", len(v4))
		m.SetPrefixCountContext(ctx, "v6", "merged", len(v6))
	}
	covers := targetCovers{
		policies:  snap.policies,
		v4:        v4,
		v6:        v6,
		blockedV4: snap.blockedV4,
		blockedV6: snap.blockedV6,
	}
	if err := runTarget(ctx, f, logger, m, covers); err != nil {
		return err
	}
	if f.DryRun || f.BGPToolsOutput == "" {
		return nil
	}

	return writeBGPToolsOutput(ctx, f.BGPToolsOutput, candidates)
}

func writeBGPToolsOutput(ctx context.Context, path string, candidates []netip.Prefix) error {
	data := []byte(cover.RenderLines(candidates))
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("write bgptools output: %w", err)
	}
	if err := fsio.AtomicWrite(path, data); err != nil {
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

func loadAndLogExtras(
	f Flags, logger *slog.Logger, load func(string, int) ([]netip.Prefix, error),
) ([]netip.Prefix, []netip.Prefix, error) {
	extrasV4, err := load(f.ExtrasV4File, extras.FamilyV4)
	if err != nil {
		return nil, nil, fmt.Errorf("load extras v4: %w", err)
	}
	extrasV6, err := load(f.ExtrasV6File, extras.FamilyV6)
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

type targetCovers struct {
	policies  policyCovers
	v4        []netip.Prefix
	v6        []netip.Prefix
	blockedV4 []netip.Prefix
	blockedV6 []netip.Prefix
}

type targetOps struct {
	exchange   iosxe.SSHExchange
	pair       pairOps
	syncParent func(*os.Root) error
}

func runTarget(ctx context.Context, f Flags, logger *slog.Logger, m *telemetry.Metrics, covers targetCovers) error {
	ops := targetOps{pair: defaultPairOps(), syncParent: fsio.SyncParent}

	ctx, end := f.otlp.StartSpan(ctx, "georoute.target", telemetry.SpanAttr{Key: "target", Value: f.Target})
	err := ops.run(ctx, f, f.spanLogger(ctx, logger), m, covers)
	end(err)
	return err
}

func (ops targetOps) run(
	ctx context.Context,
	f Flags,
	logger *slog.Logger,
	m *telemetry.Metrics,
	covers targetCovers,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("target context: %w", err)
	}
	candidate, renderErr := renderTargetCandidate(&f, &covers)
	if renderErr != nil && !errors.Is(renderErr, cover.ErrEmptyCover) {
		return renderErr
	}
	updates, err := evaluateCovers(ctx, &f, logger, m, covers)
	defer updates.close()
	if err != nil || renderErr != nil {
		return errors.Join(err, renderErr)
	}
	// An override can retire a family, but cannot authorize an empty target.
	if len(covers.v4)+len(covers.v6) == 0 {
		return cover.ErrEmptyCover
	}
	if err = ctx.Err(); err != nil {
		return fmt.Errorf("before target commit: %w", err)
	}
	if f.control != nil && !f.DryRun {
		if err = f.control.consume(); err != nil {
			return err
		}
	}
	if err = ops.commitTarget(ctx, f, logger, m, covers, candidate, updates.beforeRename); err != nil {
		return err
	}
	if f.DryRun {
		return nil
	}

	if err = persistBaselines(ctx, updates, ops.syncParent); err != nil {
		return err
	}
	if f.control != nil {
		return f.control.published(&f, covers)
	}
	return nil
}

func (ops targetOps) commitTarget(
	ctx context.Context,
	f Flags,
	logger *slog.Logger,
	m *telemetry.Metrics,
	covers targetCovers,
	candidate string,
	beforeRename func() error,
) error {
	if f.Target == TargetFRR {
		cfg := f.FRRConfig()
		cfg.BeforeApply = beforeRename
		err := frr.Apply(ctx, cfg, logger, m, covers.v4, covers.v6)
		if errors.Is(err, frr.ErrUnsupportedMode) {
			return fmt.Errorf("%w: %w", ErrUnsupportedTargetMode, err)
		}
		if err != nil {
			return fmt.Errorf("apply frr target: %w", err)
		}

		return nil
	}
	telemetry.PrintSample(logger, "target-"+f.Target, candidate, f.DryRun)
	logger.InfoContext(ctx, "target render summary",
		slog.String("target", f.Target),
		slog.String("mode", f.TargetMode),
		slog.Int("input_count", len(covers.v4)+len(covers.v6)),
		slog.String("candidate_hash", fsio.HashSHA256Hex(candidate)))

	if f.DryRun {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("publish target: %w", err)
	}
	if f.TargetMode == TargetModeApply {
		iosCfg := f.IOSXEConfig()
		if err := iosxe.ValidateApplyGuard(iosCfg, len(covers.v4)); err != nil {
			return fmt.Errorf("iosxe apply guard: %w", err)
		}
		iosCfg.Exchange = ops.exchange
		iosCfg.BeforeApply = beforeRename
		if err := iosxe.ApplyOverSSH(ctx, iosCfg, candidate, logger); err != nil {
			return fmt.Errorf("iosxe apply: %w", err)
		}

		return nil
	}
	if f.ManifestOut != "" {
		pair := ops.pair
		pair.beforeRename = beforeRename

		return f.writeSignedOutput(ctx, candidate, pair)
	}

	return writeTargetOutput(ctx, f.TargetOutput, candidate, ops.pair.syncFile, beforeRename)
}

func renderTargetCandidate(f *Flags, covers *targetCovers) (string, error) {
	if err := f.validateCoverSelection(); err != nil {
		return "", err
	}
	switch f.Target {
	case TargetFRR:
		return "", nil
	case TargetFile:
		if err := validateFileTargetMode(f.TargetMode); err != nil {
			return "", err
		}
		covers.v6 = nil

		return cover.RenderLines(covers.v4), nil
	case TargetOcserv:
		return renderOcserv(f, covers)
	case TargetGoBGPFeed:
		if f.GoBGPSchemaVersion == "2" {
			return renderV2(f, covers)
		}
		ps := slices.Concat(covers.v4, covers.v6)
		candidate, published, err := gobgp.RenderWithCover(f.GoBGPConfig(), ps)
		if errors.Is(err, gobgp.ErrUnsupportedMode) {
			return "", fmt.Errorf("%w: %w", ErrUnsupportedTargetMode, err)
		}
		if f.Breaker.Enabled {
			// Evaluate lost families even when exclusions remove every prefix.
			covers.v4 = cover.FilterByFamily(published, cover.FamilyIPv4)
			covers.v6 = cover.FilterByFamily(published, cover.FamilyIPv6)
		}
		if err != nil {
			return "", fmt.Errorf("render gobgp feed: %w", err)
		}

		return candidate, nil
	case TargetIOSXE:
		return renderIOSXE(f, covers)
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedTarget, f.Target)
	}
}

func targetSupportsIPv6(target, iosFamily string) bool {
	if target == TargetIOSXE {
		return iosFamily == cover.FamilyAll || iosFamily == cover.FamilyIPv6
	}
	return target == TargetFRR || target == TargetGoBGPFeed || target == TargetOcserv
}

func renderIOSXE(f *Flags, covers *targetCovers) (string, error) {
	if f.TargetMode != TargetModeRender && f.TargetMode != TargetModeApply {
		return "", fmt.Errorf("%w: target %q supports %q or %q",
			ErrUnsupportedTargetMode, TargetIOSXE, TargetModeRender, TargetModeApply)
	}
	cfg := f.IOSXEConfig()
	if err := filterIOSXE(cfg, covers); err != nil {
		return "", err
	}
	state, err := iosxe.BuildDesiredState(cfg, covers.v4, covers.v6)
	if err != nil {
		return "", fmt.Errorf("build iosxe state: %w", err)
	}
	candidate, err := iosxe.RenderDesiredState(cfg, state)
	if err != nil {
		return "", fmt.Errorf("render iosxe candidate: %w", err)
	}

	return candidate, nil
}

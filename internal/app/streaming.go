package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
	"github.com/ioplane/georoute/internal/telemetry"
)

const (
	envelopeBatch = 8192
	envelopeLimit = 4 * envelopeBatch
)

// Aggregate equal-sized batches in pairs to avoid repeatedly sorting a sparse country.
type envelope struct {
	cover  []netip.Prefix
	batch  []netip.Prefix
	levels [][]netip.Prefix
	full   bool
}

func (e *envelope) add(p netip.Prefix) {
	if e.full {
		return
	}
	if len(e.cover) != 0 {
		i := e.first(p)
		if i < len(e.cover) && e.cover[i].Bits() <= p.Bits() && e.cover[i].Contains(p.Addr()) {
			return
		}
	}
	e.batch = append(e.batch, p)
	if len(e.batch) < envelopeBatch {
		return
	}
	retained := len(e.cover)
	for _, level := range e.levels {
		retained += cap(level)
	}
	if retained >= envelopeLimit {
		// A conservative filter sends more rows to the exact external merge.
		*e = envelope{full: true}

		return
	}
	part := cover.Aggregate(e.batch)
	e.batch = e.batch[:0]
	for i, prev := range e.levels {
		if prev == nil {
			e.levels[i] = part

			return
		}
		part = cover.Aggregate(append(prev, part...))
		e.levels[i] = nil
	}
	e.levels = append(e.levels, part)
}

func (e *envelope) seal() {
	e.cover = append(e.cover, e.batch...)
	for _, level := range e.levels {
		e.cover = append(e.cover, level...)
	}
	e.cover = cover.Aggregate(e.cover)
	e.batch, e.levels = nil, nil
}

func (e *envelope) first(p netip.Prefix) int {
	return sort.Search(len(e.cover), func(i int) bool {
		return !cover.LastAddr(e.cover[i]).Less(p.Addr())
	})
}

func (e *envelope) overlaps(p netip.Prefix) bool {
	if e.full {
		return true
	}
	i := e.first(p)

	return i < len(e.cover) && e.cover[i].Overlaps(p)
}

type multiCycle struct {
	snap       *providers.Snapshot
	logger     *slog.Logger
	metrics    *telemetry.Metrics
	phase      func(string)
	trace      func(bool)
	targetASNs map[uint32]bool
	output     shardOutput
	passes     providers.Passes
	rpki       providers.Passes
	apiBlocks  []netip.Prefix
	target     envelope
	accounting envelope
	fetcher    providers.Fetcher
	store      shardStore
	opts       provenance.MergeOptions
	flags      Flags
	geo        int
	observed   int
	routes     int
	vrps       int
	dropped    int
	blockCount int
	strict     bool
	staging    bool
}

func newMultiCycle(f Flags, fetcher *providers.Fetcher, logger *slog.Logger, metrics *telemetry.Metrics) *multiCycle {
	f.Country = strings.ToUpper(f.Country)
	c := &multiCycle{
		flags: f, fetcher: *fetcher, snap: providers.NewSnapshot(), logger: logger, metrics: metrics,
		targetASNs: make(map[uint32]bool), phase: func(string) {}, strict: requiresASNClassification(f),
	}
	c.store.base = cmp.Or(f.Multi.SourcesCacheDir, fetcher.CacheDir)
	c.store.dryRun = f.DryRun || fetcher.DryRun
	c.passes.Strict = c.strict
	c.passes.Observe = c.discover
	c.passes.Route = func(provenance.DFZRoute) error {
		c.routes++

		return nil
	}

	return c
}

func (c *multiCycle) run(ctx context.Context, selected []string, version string) error {
	err := c.collect(ctx, orderProvidersForASNResolution(selected, c.flags), version)
	if err == nil {
		err = c.configureMerge()
	}
	if err == nil {
		err = c.stage(ctx)
	}
	if err == nil {
		err = c.merge(ctx)
	}
	if err == nil {
		err = c.verify(ctx)
	}

	return errors.Join(err, c.store.close(), c.rpki.Close(), c.passes.Close())
}

func (c *multiCycle) verify(ctx context.Context) error {
	if err := errors.Join(c.passes.Verify(ctx), c.rpki.Verify(ctx)); err != nil {
		return fmt.Errorf("verify source snapshots: %w", err)
	}

	return nil
}

func (c *multiCycle) pinVRPs(ctx context.Context) error {
	src := c.flags.Multi.RPKIVRPSource
	if src == "" {
		return nil
	}
	f := c.fetcher
	f.Passes = &c.rpki
	if err := f.ReserveLocal(ctx, src); err != nil {
		return fmt.Errorf("reserve VRP source: %w", err)
	}
	discovering := true
	err := providers.StreamVRPs(ctx, &f, src, func(v provenance.VRP) error {
		if discovering {
			return nil
		}

		return c.vrp(ctx, v)
	})
	discovering = false
	if err != nil {
		return fmt.Errorf("validate RPKI VRPs: %w", err)
	}

	return nil
}

func (c *multiCycle) prepare(ctx context.Context, ordered []string) error {
	m := c.flags.Multi
	paths := []string{c.flags.ExtrasV4File, c.flags.ExtrasV6File, m.ASNCatalogSource}
	paths = append(paths, splitCSVList(m.BlocklistSources)...)
	for _, name := range ordered {
		switch name {
		case providerRIR:
			paths = append(paths, splitCSVList(m.RIRSources)...)
		case providerGeofeed:
			paths = append(paths, splitCSVList(m.GeofeedSources)...)
		case providerIPInfo:
			paths = append(paths, strings.TrimSpace(m.IPInfoURL))
		case providerIPLocate:
			paths = append(paths, strings.TrimSpace(m.IPLocateASNURL), strings.TrimSpace(m.IPLocateCountryURL))
		case providerDBIP:
			paths = append(paths, strings.TrimSpace(m.DBIPASNURL), strings.TrimSpace(m.DBIPCountryURL))
		case providerIP2Location:
			for _, src := range []string{strings.TrimSpace(m.IP2LocationDB), strings.TrimSpace(m.IP2ProxyDB)} {
				if providers.IsDatabasePath(src) {
					paths = append(paths, src)
				}
			}
		}
	}
	if err := c.fetcher.ReserveLocal(ctx, paths...); err != nil {
		return fmt.Errorf("reserve local inputs: %w", err)
	}
	if err := c.selectASNs(ordered); err != nil {
		return err
	}
	if err := c.pinVRPs(ctx); err != nil {
		return err
	}
	if err := appendOperatorExtras(ctx, c.flags, &c.fetcher, c.logger, c.snap); err != nil {
		return err
	}

	return c.loadBlocklists(ctx)
}

func (c *multiCycle) collect(ctx context.Context, ordered []string, version string) error {
	c.fetcher.Passes = &c.passes
	// Preserve catalog conflict diagnostics before reporting an unavailable RIB.
	var ribErr error
	if slices.Contains(ordered, providerMRT) {
		ribErr = c.fetcher.ReserveLocal(ctx, splitCSVList(c.flags.Multi.MRTSources)...)
	}
	if err := c.prepare(ctx, ordered); err != nil {
		return err
	}
	dependent := []string{providerIPInfoBatch, providerMRT, providerBGPTools, providerIPIntel}
	first := 0
	for _, name := range ordered {
		if slices.Contains(dependent, name) {
			break
		}
		if err := c.ingest(ctx, name, version); err != nil {
			return err
		}
		first++
	}
	if err := c.catalog(ctx); err != nil {
		return err
	}
	if ribErr != nil {
		return errors.Join(validateProviderCatalog(c.flags, c.snap), fmt.Errorf("reserve RIB: %w", ribErr))
	}
	c.target.seal()
	c.phase("ingest")
	for _, name := range ordered[first:] {
		if err := c.ingest(ctx, name, version); err != nil {
			return err
		}
	}
	for _, o := range c.snap.Observations {
		if err := c.discover(o); err != nil {
			return err
		}
	}
	c.target.seal()
	c.phase("dfz")

	return validateProviderCatalog(c.flags, c.snap)
}

func (c *multiCycle) selectASNs(ordered []string) error {
	for _, raw := range []string{c.flags.BGPToolsASNs, c.flags.Multi.IPInfoASNs} {
		asns, err := parseExplicitASNList(raw)
		if err != nil {
			return err
		}
		for _, asn := range asns {
			c.targetASNs[asn] = true
		}
	}
	if len(c.targetASNs) > providers.MaxSelectedASNs {
		return fmt.Errorf("%w: explicit ASN limit exceeded", providers.ErrFormat)
	}
	// Only these consumers require classifications for catalog-only origins.
	batch := c.flags.Multi.IPInfoBatchASNs && slices.Contains(ordered, providerIPInfoBatch)
	intel := c.strict && slices.Contains(ordered, providerIPIntel)
	c.passes.KeepASN = func(asn uint32, cc string) bool {
		_, known := c.snap.ASNs[asn]

		return batch || intel || known || cc == c.flags.Country || c.targetASNs[asn]
	}

	return nil
}

func (c *multiCycle) catalog(ctx context.Context) error {
	if err := c.loadCatalog(ctx); err != nil {
		return err
	}
	if c.strict {
		if err := c.passes.ResolveASNs(ctx, c.snap); err != nil {
			return fmt.Errorf("resolve target ASNs: %w", err)
		}
	}

	return nil
}

func (c *multiCycle) loadCatalog(ctx context.Context) error {
	if c.flags.Multi.ASNCatalogSource == "" {
		return nil
	}
	cat, err := providers.FetchCatalogSubset(ctx, &c.fetcher, c.flags.Multi.ASNCatalogSource,
		c.flags.CacheRefreshTTL, c.passes.KeepASN)
	if err != nil {
		return fmt.Errorf("load ASN catalog: %w", err)
	}
	cat.Merge(c.snap)
	if err = cat.CheckSelection(); err != nil {
		return fmt.Errorf("merge ASN metadata: %w", err)
	}
	c.snap = cat

	return nil
}

func (c *multiCycle) ingest(ctx context.Context, name, version string) error {
	start := time.Now()
	before := c.observed
	ctx, logger, end := c.flags.fetchSpan(ctx, c.logger, name)
	sub, blocks, err := runSingleProvider(ctx, c.flags, version, &c.fetcher, name, c.snap, logger, c.metrics)
	end(err)
	if c.metrics != nil {
		res := telemetry.ResultSuccess
		if err != nil {
			res = telemetry.ResultError
		}
		c.metrics.ObserveFetchContext(ctx, name, res, time.Since(start))
	}
	if err != nil {
		return fmt.Errorf("source %s: %w", name, err)
	}
	c.snap.Merge(sub)
	if err = c.snap.CheckSelection(); err != nil {
		return fmt.Errorf("merge ASN metadata: %w", err)
	}
	if len(blocks) > runRows-len(c.apiBlocks) {
		return fmt.Errorf("%w: ipintel blocklist limit exceeded", providers.ErrFormat)
	}
	c.apiBlocks = append(c.apiBlocks, blocks...)
	logger.InfoContext(ctx, "provider ingested", slog.String("provider", name),
		slog.Int("observations", c.observed-before+len(sub.Observations)), slog.Duration("duration", time.Since(start)))

	return nil
}

func (c *multiCycle) discover(o provenance.Observation) error {
	norm, err := o.Normalize()
	if err != nil {
		return fmt.Errorf("validate observation: %w", err)
	}
	c.observed++
	if norm.Source != provenance.SourceBGPRPKI {
		c.geo++
	}
	if norm.Country != c.flags.Country || !norm.Policy.Routable() {
		return nil
	}
	if norm.OriginASN != 0 {
		c.targetASNs[norm.OriginASN] = true
		if len(c.targetASNs) > providers.MaxSelectedASNs {
			return fmt.Errorf("%w: target ASN limit exceeded", providers.ErrFormat)
		}
	}
	c.target.add(norm.Prefix)

	return nil
}

func (c *multiCycle) stage(ctx context.Context) error {
	c.staging = true
	c.blockCount = 0
	c.passes.Observe = func(o provenance.Observation) error { return c.observe(ctx, o) }
	c.passes.Route = func(r provenance.DFZRoute) error { return c.route(ctx, r) }
	if err := c.passes.Replay(ctx); err != nil {
		return fmt.Errorf("replay snapshots: %w", err)
	}
	for _, o := range c.snap.Observations {
		if err := c.observe(ctx, o); err != nil {
			return err
		}
	}
	for _, p := range c.apiBlocks {
		if err := c.block(ctx, p); err != nil {
			return err
		}
	}
	c.accounting.seal()
	c.phase("replay")
	if c.flags.Multi.RPKIVRPSource != "" {
		if err := c.rpki.Replay(ctx); err != nil {
			return fmt.Errorf("load RPKI VRPs: %w", err)
		}
		c.logger.InfoContext(ctx, "RPKI VRPs loaded", slog.Int("vrp_count", c.vrps))
	}
	c.phase("rpki")

	return c.verify(ctx)
}

func (c *multiCycle) block(ctx context.Context, p netip.Prefix) error {
	c.blockCount++
	if !c.target.overlaps(p) {
		return nil
	}

	return c.store.add(ctx, packRow(p, 0, blockID, 0))
}

// Select origins only once the envelope includes all dependent sources.
func (c *multiCycle) selectOrigin(asn uint32) error {
	if !c.strict || asn == 0 || c.targetASNs[asn] {
		return nil
	}
	if len(c.targetASNs) >= providers.MaxSelectedASNs {
		return fmt.Errorf("%w: overlapping ASN limit exceeded", providers.ErrFormat)
	}
	c.targetASNs[asn] = true
	if pt := c.passes.Class(asn); pt != provenance.ProviderUnknown {
		c.snap.RecordASNInfo(asn, providers.ASNMeta{Provider: pt})
		if err := c.snap.CheckSelection(); err != nil {
			return fmt.Errorf("select overlapping origin: %w", err)
		}
	}

	return nil
}

func (c *multiCycle) observe(ctx context.Context, raw provenance.Observation) error {
	o, err := raw.Normalize()
	if err != nil {
		return fmt.Errorf("replay observation: %w", err)
	}
	overlap := c.target.overlaps(o.Prefix)
	if overlap {
		if err = c.selectOrigin(o.OriginASN); err != nil {
			return err
		}
	}
	if o.OriginASN != 0 {
		meta := c.snap.ASNs[o.OriginASN]
		if c.strict && meta.ConflictsWith(providers.ASNMeta{Provider: o.Provider}) {
			return providerConflictError(o.OriginASN)
		}
		if o.Provider == provenance.ProviderUnknown && meta.Provider != "" {
			o.Provider = meta.Provider
		}
	}
	if overlap {
		return c.store.observe(ctx, o)
	}
	if c.opts.RejectRPKIInvalid && o.OriginASN != 0 && provenance.EffectivePolicy(o, c.opts).Routable() {
		c.accounting.add(o.Prefix)

		return c.store.add(ctx, packRow(o.Prefix, o.OriginASN, countID, 0))
	}

	return nil
}

func (c *multiCycle) route(ctx context.Context, r provenance.DFZRoute) error {
	if !c.flags.Multi.RequireDFZAnnounced || !c.target.overlaps(r.Prefix) {
		return nil
	}

	return c.store.add(ctx, packRow(r.Prefix, r.OriginASN, routeID, 0))
}

func (c *multiCycle) vrp(ctx context.Context, v provenance.VRP) error {
	c.vrps++
	if !c.target.overlaps(v.Prefix) && !c.accounting.overlaps(v.Prefix) {
		return nil
	}

	return c.store.add(ctx, packRow(v.Prefix, v.ASN, vrpID, v.MaxLength))
}

func (c *multiCycle) configureMerge() error {
	f := c.flags.Multi
	excluded, err := parseExcludedProviders(f.ExcludeProviderTypes)
	if err != nil {
		return err
	}
	c.opts = provenance.MergeOptions{
		TargetCountry:          c.flags.Country,
		TraceOracle:            c.trace,
		RejectRPKIInvalid:      f.RPKIVRPSource != "",
		ExcludedProviderTypes:  excluded,
		RequireDFZAnnounced:    f.RequireDFZAnnounced,
		ExcludeSpecialUse:      f.ExcludeSpecialUse,
		ExcludeDocumentation:   f.ExcludeDocumentation,
		StrictIPv6Global:       f.StrictIPv6Global,
		AssignPolicyByProvider: f.PolicyByProvider,
	}

	return nil
}

func (c *multiCycle) merge(ctx context.Context) error {
	var err error
	c.output.filter, err = parsePolicyFilter(c.flags.Multi.GoBGPPolicyFilter)
	if err != nil {
		return err
	}
	m := shardMerger{store: &c.store, output: &c.output, limit: shardRows, opts: c.opts}
	for c.store.window.trimmed {
		if err = c.store.scan(ctx, m.accept); err != nil {
			return err
		}
		c.store.nextWindow()
		c.vrps = 0
		if err = c.stage(ctx); err != nil {
			return err
		}
	}
	if err = m.merge(ctx); err != nil {
		return err
	}
	c.dropped = m.dropped

	return nil
}

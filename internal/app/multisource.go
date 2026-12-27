package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/bgptools"
	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/extras"
	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
	"github.com/ioplane/georoute/internal/ripe"
	"github.com/ioplane/georoute/internal/telemetry"
)

const (
	providerRIPE        = "ripe"
	providerRIR         = "rir"
	providerIPInfo      = "ipinfo"
	providerIPInfoBatch = "ipinfo-asn-api"
	providerIPLocate    = "iplocate"
	providerDBIP        = "dbip"
	providerIP2Location = "ip2location"
	providerGeofeed     = "geofeed"
	providerMRT         = "mrt"
	providerBGPTools    = "bgptools"
	providerIPIntel     = "ipintel"
)

// ErrMultiSource reports an invalid autonomous multi-source flag or provider list.
var ErrMultiSource = errors.New("invalid multi-source configuration")

// RegisterMultiSourceFlags binds all --sources, provider, RPKI, and provenance flags onto fs.
//
//nolint:funlen // Declarative CLI flag registration table for multi-source providers.
func RegisterMultiSourceFlags(fs *flag.FlagSet, mf *MultiSourceFlags) {
	fs.StringVar(&mf.Sources, "sources", "",
		"comma-separated autonomous sources: rir,ripe,ipinfo,iplocate,dbip,ip2location,geofeed,mrt,bgptools,ipintel")
	fs.StringVar(&mf.SourcesCacheDir, "sources-cache-dir", DefaultSourcesCacheDir,
		"cache directory for downloaded multi-source databases")
	fs.StringVar(&mf.RIRRegistries, "rir-registries", "",
		"comma-separated RIRs for rir source (default ripencc,arin,apnic,lacnic,afrinic)")
	fs.StringVar(&mf.RIRSources, "rir-sources", "",
		"optional comma-separated RIR delegated file paths or HTTPS URLs")
	fs.StringVar(&mf.IPInfoTokenFile, "ipinfo-token-file", "",
		"path to mode-0600 IPinfo API token file")
	fs.StringVar(&mf.IPInfoURL, "ipinfo-url", "",
		"IPinfo CSV/CSV.GZ or JSONL/JSON.GZ URL or local path (default ipinfo_lite.csv.gz)")
	fs.StringVar(&mf.IPInfoAPIURL, "ipinfo-api-url", "",
		"IPinfo REST API base URL override for /AS{asn} and /batch lookups")
	fs.StringVar(&mf.IPInfoASNs, "ipinfo-asns", "",
		"optional comma-separated ASNs queried via IPinfo /AS{asn} or /batch REST API")
	fs.BoolVar(&mf.IPInfoBatchASNs, "ipinfo-batch-asns", false,
		"enrich all ASNs discovered before BGP selection via the IPinfo ASN API")
	fs.StringVar(&mf.IPLocateTokenFile, "iplocate-token-file", "",
		"optional path to mode-0600 IPLocate API key file")
	fs.StringVar(&mf.IPLocateCountryURL, "iplocate-country-url", "",
		"IPLocate IP-to-Country ZIP/CSV URL or local path")
	fs.StringVar(&mf.IPLocateASNURL, "iplocate-asn-url", "",
		"IPLocate IP-to-ASN ZIP/CSV URL or local path")
	fs.BoolVar(&mf.IPLocateAllowOpenFallback, "iplocate-allow-open-fallback", true,
		"fall back to IPLocate open CC BY 4.0 daily archive if API key lacks commercial feed entitlement")
	fs.StringVar(&mf.DBIPBaseURL, "dbip-base-url", "",
		"DB-IP Lite monthly base URL (default https://download.db-ip.com/free)")
	fs.StringVar(&mf.DBIPCountryURL, "dbip-country-url", "",
		"DB-IP Lite Country/City CSV/CSV.GZ URL or local path")
	fs.StringVar(&mf.DBIPASNURL, "dbip-asn-url", "",
		"DB-IP Lite ASN CSV/CSV.GZ URL or local path")
	fs.StringVar(&mf.IP2LocationTokenFile, "ip2location-token-file", "",
		"path to mode-0600 IP2Location download token file")
	fs.StringVar(&mf.IP2LocationDB, "ip2location-db", "",
		"IP2Location database code (e.g. DB1LITEIPV6) or local ZIP/CSV path")
	fs.StringVar(&mf.IP2ProxyDB, "ip2proxy-db", "",
		"optional IP2Proxy database code (e.g. PX1LITEIPV6, PX2LITEIPV6) or local ZIP/CSV path")
	fs.StringVar(&mf.GeofeedSources, "geofeed-sources", "",
		"comma-separated RFC 8805 geofeed CSV file paths or HTTPS URLs")
	fs.StringVar(&mf.MRTSources, "mrt-sources", "",
		"comma-separated RFC 6396 TABLE_DUMP_V2 MRT file paths or HTTPS URLs")
	fs.StringVar(&mf.BGPKITCollectors, "bgpkit-collectors", "",
		"comma-separated RouteViews/RIPE RIS collectors resolved via BGPKIT Broker (e.g. route-views2,rrc00)")
	fs.StringVar(&mf.BGPKITBrokerURL, "bgpkit-broker-url", "",
		"BGPKIT Broker v3 search endpoint override")
	fs.BoolVar(&mf.BGPToolsAutoCountryASNs, "bgptools-auto-country-asns", true,
		"in multi-source mode, intersect bgp.tools table with all discovered national ASNs when --bgptools-asns is unset")
	fs.StringVar(&mf.RPKIVRPSource, "rpki-vrp-source", "",
		"Routinator or rpki-client JSON VRP file path or HTTPS URL for RFC 6811 filtering")
	fs.StringVar(&mf.ASNCatalogSource, "asn-catalog", "",
		"optional ASN classification catalog (JSON or CSV from allvps.io / Stanford ASdb)")
	fs.StringVar(&mf.BlocklistSources, "blocklist-sources", "",
		"comma-separated CIDR blocklist file paths or HTTPS URLs to subtract fail-closed")
	fs.StringVar(&mf.ExcludeProviderTypes, "exclude-provider-types", "",
		"comma-separated provider classes to exclude (e.g. vpn,hosting,cloud,cdn)")
	fs.BoolVar(&mf.PolicyByProvider, "policy-by-provider", false,
		"classify routes into policies 201 (ISP/mobile), 202 (cloud/hosting), 203 (CDN), and block (VPN/proxy)")
	fs.StringVar(&mf.GoBGPPolicyFilter, "gobgp-policy-filter", "",
		"optional comma-separated policies to include in target output (201,202,203)")
	fs.BoolVar(&mf.RequireDFZAnnounced, "require-dfz-announced", false,
		"intersect final cover with DFZ-announced BGP prefixes from mrt or bgptools")
	fs.BoolVar(&mf.ExcludeSpecialUse, "exclude-special-use", false,
		"subtract RFC 6890 bogon, private, CGNAT, link-local, and multicast ranges")
	fs.BoolVar(&mf.ExcludeDocumentation, "exclude-documentation", false,
		"subtract RFC 5737 / RFC 3849 documentation prefixes when --exclude-special-use is enabled")
	fs.BoolVar(&mf.StrictIPv6Global, "strict-ipv6-global", false,
		"restrict IPv6 output to 2000::/3 global unicast when --exclude-special-use is enabled")
}

// IsMultiSourceMode reports whether Flags selects the multi-source provenance pipeline.
func IsMultiSourceMode(f Flags) bool {
	if strings.TrimSpace(f.Multi.Sources) != "" {
		return true
	}
	if f.Source == SourceMulti || strings.Contains(f.Source, ",") {
		return true
	}
	switch f.Source {
	case "", SourceRIPE, SourceIPIntel:
		return false
	default:
		return isKnownProviderName(f.Source)
	}
}

func isKnownProviderName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case providerRIPE,
		providerRIR,
		providerIPInfo,
		providerIPLocate,
		providerDBIP,
		providerIP2Location,
		providerGeofeed,
		providerMRT,
		providerBGPTools,
		providerIPIntel:
		return true
	default:
		return false
	}
}

func resolveSelectedProviders(f Flags) ([]string, error) {
	raw := strings.TrimSpace(f.Multi.Sources)
	if raw == "" && f.Source != SourceMulti {
		raw = f.Source
	}
	if raw == "" {
		return nil, fmt.Errorf("%w: --source=multi requires --sources", ErrMultiSource)
	}

	seen := make(map[string]bool)
	var list []string
	for item := range strings.SplitSeq(raw, ",") {
		name := strings.ToLower(strings.TrimSpace(item))
		if name == "" {
			continue
		}
		if !isKnownProviderName(name) {
			return nil, fmt.Errorf("%w: unknown source provider %q", ErrMultiSource, item)
		}
		if seen[name] {
			return nil, fmt.Errorf("%w: duplicate source provider %q", ErrMultiSource, name)
		}
		seen[name] = true
		list = append(list, name)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%w: empty --sources list", ErrMultiSource)
	}

	return list, nil
}

// ValidateMultiSourceFlags validates selected providers, ASN lists, provider filters, and policy filters.
func ValidateMultiSourceFlags(f Flags) error {
	selected, err := resolveSelectedProviders(f)
	if err != nil {
		return err
	}
	hasSet := make(map[string]bool, len(selected))
	for _, s := range selected {
		hasSet[s] = true
	}
	if err = validateProviderInputs(f, hasSet); err != nil {
		return err
	}
	if _, err = parseExplicitASNList(f.Multi.IPInfoASNs); err != nil {
		return err
	}
	if _, err = parseExcludedProviders(f.Multi.ExcludeProviderTypes); err != nil {
		return err
	}
	_, err = parsePolicyFilter(f.Multi.GoBGPPolicyFilter)

	return err
}

func validateProviderInputs(f Flags, hasSet map[string]bool) error {
	if hasSet[providerIPIntel] {
		if f.IPIntelURL == "" || f.IPIntelTokenFile == "" {
			return fmt.Errorf("%w: ipintel provider requires --ipintel-url and --ipintel-token-file", ErrMultiSource)
		}
		if _, blErr := ipintel.ParseBlocklistNames(f.IPIntelBlocklists); blErr != nil {
			return fmt.Errorf("%w: %w", ErrInvalidIPIntel, blErr)
		}
	}
	if hasSet[providerGeofeed] && len(splitCSVList(f.Multi.GeofeedSources)) == 0 {
		return fmt.Errorf("%w: geofeed provider requires --geofeed-sources", ErrMultiSource)
	}
	if hasSet[providerMRT] &&
		len(splitCSVList(f.Multi.MRTSources)) == 0 &&
		len(splitCSVList(f.Multi.BGPKITCollectors)) == 0 {
		return fmt.Errorf("%w: mrt provider requires --mrt-sources or --bgpkit-collectors", ErrMultiSource)
	}
	if f.Multi.RequireDFZAnnounced && !hasSet[providerMRT] && !hasSet[providerBGPTools] {
		return fmt.Errorf("%w: --require-dfz-announced requires mrt or bgptools in --sources", ErrMultiSource)
	}

	return nil
}

func parseExcludedProviders(raw string) (map[provenance.ProviderType]bool, error) {
	items := splitCSVList(raw)
	if len(items) == 0 {
		return nil, nil //nolint:nilnil // Empty filter means zero excluded provider classes.
	}
	out := make(map[provenance.ProviderType]bool, len(items))
	for _, item := range items {
		if strings.EqualFold(item, "proxy") || strings.EqualFold(item, "tor") {
			out[provenance.ProviderVPN] = true

			continue
		}
		pt, err := provenance.ParseProviderType(item)
		if err != nil {
			return nil, fmt.Errorf("%w: --exclude-provider-types: %w", ErrMultiSource, err)
		}
		out[pt] = true
	}

	return out, nil
}

func parsePolicyFilter(raw string) (map[provenance.Policy]bool, error) {
	items := splitCSVList(raw)
	if len(items) == 0 {
		return nil, nil //nolint:nilnil // Empty filter keeps all routable policies (201, 202, 203).
	}
	out := make(map[provenance.Policy]bool, len(items))
	for _, item := range items {
		pol := provenance.Policy(strings.TrimSpace(item))
		if !pol.Routable() {
			return nil, fmt.Errorf("%w: --gobgp-policy-filter %q must be 201, 202, or 203", ErrMultiSource, item)
		}
		out[pol] = true
	}

	return out, nil
}

func splitCSVList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}

	return out
}

func runMultiSource(
	ctx context.Context,
	f Flags,
	version string,
	logger *slog.Logger,
	m *telemetry.Metrics,
) error {
	selected, err := resolveSelectedProviders(f)
	if err != nil {
		return err
	}
	logger.Info("starting autonomous multi-source ingestion",
		slog.String("sources", strings.Join(selected, ",")))

	start := time.Now()
	fetcher := providers.NewFetcher(
		f.Multi.SourcesCacheDir,
		userAgentString(version),
		f.HTTPTimeout,
		f.DryRun,
		f.Multi.AllowInsecureLoopback,
	)

	combined, vrpTable, extraBlocks, err := collectAllSources(ctx, f, version, fetcher, selected, logger, m)
	if err != nil {
		return err
	}

	merged, err := mergeMultiSourceSnapshot(f, combined, vrpTable, extraBlocks)
	if err != nil {
		return err
	}

	v4Agg, v6Agg, err := selectPolicyFilteredCovers(f, merged)
	if err != nil {
		return err
	}
	logger.Info("multi-source merge completed",
		slog.Int("v4_count", len(v4Agg)),
		slog.Int("v6_count", len(v6Agg)),
		slog.Int("rpki_dropped", merged.RPKIDropped),
		slog.Duration("duration", time.Since(start)))

	if m != nil {
		m.SetPrefixCount("v4", "merged", len(v4Agg))
		m.SetPrefixCount("v6", "merged", len(v6Agg))
	}

	return dispatchTarget(ctx, f, logger, m, v4Agg, v6Agg)
}

func collectAllSources(
	ctx context.Context,
	f Flags,
	version string,
	fetcher *providers.Fetcher,
	selected []string,
	logger *slog.Logger,
	m *telemetry.Metrics,
) (*providers.Snapshot, *provenance.VRPTable, []netip.Prefix, error) {
	combined := providers.NewSnapshot()
	if f.Multi.ASNCatalogSource != "" {
		catSnap, err := providers.FetchASNCatalog(ctx, fetcher, f.Multi.ASNCatalogSource, f.CacheRefreshTTL)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("load ASN catalog: %w", err)
		}
		combined.Merge(catSnap)
	}

	var extraBlocks []netip.Prefix
	if err := appendOperatorExtrasAndBlocklists(ctx, f, fetcher, logger, combined, &extraBlocks); err != nil {
		return nil, nil, nil, err
	}
	var vrpTable *provenance.VRPTable
	if f.Multi.RPKIVRPSource != "" {
		var err error
		vrpTable, err = providers.FetchVRPTable(ctx, fetcher, f.Multi.RPKIVRPSource, 0)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("load RPKI VRPs: %w", err)
		}
		logger.Info("RPKI VRP table loaded", slog.Int("vrp_count", vrpTable.Len()))
	}

	for _, name := range orderProvidersForASNResolution(selected, f) {
		pStart := time.Now()
		sub, blocks, err := runSingleProvider(ctx, f, version, fetcher, name, combined, logger, m)
		if m != nil {
			res := telemetry.ResultSuccess
			if err != nil {
				res = telemetry.ResultError
			}
			m.ObserveFetch(name, res, time.Since(pStart))
		}
		if err != nil {
			return nil, nil, nil, fmt.Errorf("source %s: %w", name, err)
		}
		combined.Merge(sub)
		extraBlocks = append(extraBlocks, blocks...)
		logger.Info("provider ingested",
			slog.String("provider", name),
			slog.Int("observations", countObservations(sub)),
			slog.Duration("duration", time.Since(pStart)))
	}

	return combined, vrpTable, extraBlocks, nil
}

func countObservations(s *providers.Snapshot) int {
	if s == nil {
		return 0
	}

	return len(s.Observations)
}

func orderProvidersForASNResolution(selected []string, f Flags) []string {
	var independent, enrichment, bgp, intel []string
	for _, name := range selected {
		switch name {
		case providerMRT, providerBGPTools:
			bgp = append(bgp, name)
		case providerIPIntel:
			intel = append(intel, name)
		default:
			independent = append(independent, name)
		}
	}
	if slices.Contains(independent, providerIPInfo) && (f.Multi.IPInfoBatchASNs || f.Multi.IPInfoASNs != "") {
		enrichment = append(enrichment, providerIPInfoBatch)
	}
	slices.Sort(independent)
	slices.Sort(bgp)

	return slices.Concat(independent, enrichment, bgp, intel)
}

func runSingleProvider(
	ctx context.Context,
	f Flags,
	version string,
	fetcher *providers.Fetcher,
	name string,
	accumulated *providers.Snapshot,
	logger *slog.Logger,
	m *telemetry.Metrics,
) (*providers.Snapshot, []netip.Prefix, error) {
	if slices.Contains([]string{providerMRT, providerBGPTools, providerIPIntel}, name) {
		if err := validateProviderCatalog(f, accumulated); err != nil {
			return nil, nil, err
		}
	}
	cc := strings.ToUpper(f.Country)
	switch name {
	case providerRIPE:
		return ingestRIPEProvider(ctx, f, version, cc)
	case providerRIR:
		return ingestRIRProvider(ctx, f, fetcher, cc)
	case providerIPInfo, providerIPInfoBatch:
		return ingestIPInfoProvider(ctx, f, fetcher, cc, name, accumulated)
	case providerIPLocate:
		return ingestIPLocateProvider(ctx, f, fetcher, cc)
	case providerDBIP:
		return ingestDBIPProvider(ctx, f, fetcher, cc)
	case providerIP2Location:
		return ingestIP2LocationProvider(ctx, f, fetcher, cc)
	case providerGeofeed:
		return ingestGeofeedProvider(ctx, f, fetcher, cc)
	case providerMRT:
		return ingestMRTProvider(ctx, f, fetcher, cc, accumulated)
	case providerBGPTools:
		snap, err := bgptools.CollectMultiSource(ctx, f.BGPToolsConfig(), cc, accumulated)

		return wrapProviderResult("bgptools", snap, err)
	case providerIPIntel:
		return ingestIPIntelProvider(ctx, f, cc, accumulated.ASNs, logger, m)
	default:
		return nil, nil, fmt.Errorf("%w: unsupported provider %q", ErrMultiSource, name)
	}
}

func ingestRIRProvider(
	ctx context.Context,
	f Flags,
	fetcher *providers.Fetcher,
	cc string,
) (*providers.Snapshot, []netip.Prefix, error) {
	snap, err := providers.FetchRIR(ctx, fetcher, providers.RIRConfig{
		TargetCountry: cc,
		Registries:    splitCSVList(f.Multi.RIRRegistries),
		URLsOrPaths:   splitCSVList(f.Multi.RIRSources),
		CacheTTL:      f.CacheRefreshTTL,
	})

	return wrapProviderResult("rir", snap, err)
}

func ingestDBIPProvider(
	ctx context.Context,
	f Flags,
	fetcher *providers.Fetcher,
	cc string,
) (*providers.Snapshot, []netip.Prefix, error) {
	snap, err := providers.FetchDBIP(ctx, fetcher, providers.DBIPConfig{
		BaseURL:       f.Multi.DBIPBaseURL,
		CountryURL:    f.Multi.DBIPCountryURL,
		ASNURL:        f.Multi.DBIPASNURL,
		TargetCountry: cc,
		CacheTTL:      f.CacheRefreshTTL,
	})

	return wrapProviderResult("dbip", snap, err)
}

func ingestGeofeedProvider(
	ctx context.Context,
	f Flags,
	fetcher *providers.Fetcher,
	cc string,
) (*providers.Snapshot, []netip.Prefix, error) {
	snap, err := providers.FetchGeofeeds(ctx, fetcher, providers.GeofeedConfig{
		TargetCountry: cc,
		Sources:       splitCSVList(f.Multi.GeofeedSources),
		CacheTTL:      f.CacheRefreshTTL,
	})

	return wrapProviderResult("geofeed", snap, err)
}

func ingestMRTProvider(
	ctx context.Context,
	f Flags,
	fetcher *providers.Fetcher,
	cc string,
	accumulated *providers.Snapshot,
) (*providers.Snapshot, []netip.Prefix, error) {
	snap, err := providers.FetchMRT(ctx, fetcher, providers.MRTConfig{
		TargetCountry: cc,
		Sources:       splitCSVList(f.Multi.MRTSources),
		Collectors:    splitCSVList(f.Multi.BGPKITCollectors),
		BrokerURL:     f.Multi.BGPKITBrokerURL,
		CacheTTL:      f.CacheRefreshTTL,
		TargetASNs:    accumulated.CountryASNs(cc),
	})

	return wrapProviderResult("mrt", snap, err)
}

func ingestRIPEProvider(
	ctx context.Context,
	f Flags,
	version, cc string,
) (*providers.Snapshot, []netip.Prefix, error) {
	raw, _, _, err := ripe.FetchWithCache(ctx, ripe.FetchOpts{
		URL:            f.FeedURL,
		CachePath:      f.CacheFile,
		UserAgent:      userAgentString(version),
		CacheMaxAge:    f.CacheMaxStaleAge,
		RetryAttempts:  f.RetryAttempts,
		RetryBaseDelay: f.RetryBaseDelay,
		HTTPTimeout:    f.HTTPTimeout,
		ReadOnly:       f.DryRun,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("fetch ripe: %w", err)
	}
	if err := ripe.ValidateResources(raw.Data.Resources); err != nil {
		return nil, nil, fmt.Errorf("validate ripe resources: %w", err)
	}
	snap := providers.NewSnapshot()
	all := slices.Concat(ripe.ParsePrefixes(raw.Data.Resources.IPv4), ripe.ParsePrefixes(raw.Data.Resources.IPv6))
	for _, p := range all {
		snap.Observations = append(snap.Observations, provenance.Observation{
			Prefix:  p,
			Source:  provenance.SourceRIPEStat,
			Country: cc,
			Policy:  provenance.Policy201,
		})
	}

	return snap, nil, nil
}

func ingestIPInfoProvider(
	ctx context.Context,
	f Flags,
	fetcher *providers.Fetcher,
	cc, phase string,
	accumulated *providers.Snapshot,
) (*providers.Snapshot, []netip.Prefix, error) {
	var tok *ipintel.Token
	if f.Multi.IPInfoTokenFile != "" {
		var err error
		tok, err = ipintel.LoadTokenFile(f.Multi.IPInfoTokenFile)
		if err != nil {
			return nil, nil, fmt.Errorf("load ipinfo token: %w", err)
		}
		defer tok.Zero()
	}

	asns, err := parseExplicitASNList(f.Multi.IPInfoASNs)
	if err != nil {
		return nil, nil, err
	}
	if phase == providerIPInfo {
		if len(asns) != 0 && strings.TrimSpace(f.Multi.IPInfoURL) == "" {
			return providers.NewSnapshot(), nil, nil
		}
		snap, fetchErr := providers.FetchIPInfo(ctx, fetcher, providers.IPInfoConfig{
			Token:         tok,
			URLOrPath:     f.Multi.IPInfoURL,
			TargetCountry: cc,
			CacheTTL:      f.CacheRefreshTTL,
		})

		return wrapProviderResult(providerIPInfo, snap, fetchErr)
	}
	if f.Multi.IPInfoBatchASNs {
		asns = append(asns, accumulated.EnrichmentASNs()...)
	}
	if len(asns) == 0 {
		return providers.NewSnapshot(), nil, nil
	}

	apiSnap, apiErr := providers.FetchIPInfoASNBatch(ctx, fetcher, providers.IPInfoASNBatchConfig{
		Token:             tok,
		APIBaseURL:        f.Multi.IPInfoAPIURL,
		TargetCountry:     cc,
		ASNs:              asns,
		RejectRPKIInvalid: f.Multi.RPKIVRPSource != "",
	})

	return wrapProviderResult(providerIPInfoBatch, apiSnap, apiErr)
}

func parseExplicitASNList(raw string) ([]uint32, error) {
	items := splitCSVList(raw)
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]uint32, 0, len(items))
	for _, item := range items {
		asn, err := bgptools.ParseASN(item)
		if err != nil || asn == 0 {
			return nil, fmt.Errorf("%w: invalid ASN %q", ErrMultiSource, item)
		}
		out = append(out, asn)
	}

	return out, nil
}

func ingestIPLocateProvider(
	ctx context.Context,
	f Flags,
	fetcher *providers.Fetcher,
	cc string,
) (*providers.Snapshot, []netip.Prefix, error) {
	var tok *ipintel.Token
	if f.Multi.IPLocateTokenFile != "" {
		var err error
		tok, err = ipintel.LoadTokenFile(f.Multi.IPLocateTokenFile)
		if err != nil {
			return nil, nil, fmt.Errorf("load iplocate token: %w", err)
		}
		defer tok.Zero()
	}
	snap, err := providers.FetchIPLocate(ctx, fetcher, providers.IPLocateConfig{
		Token:          tok,
		CountryURLPath: f.Multi.IPLocateCountryURL,
		ASNURLPath:     f.Multi.IPLocateASNURL,
		TargetCountry:  cc,
		CacheTTL:       f.CacheRefreshTTL,
		AllowOpen:      f.Multi.IPLocateAllowOpenFallback,
	})

	return wrapProviderResult("iplocate", snap, err)
}

func ingestIP2LocationProvider(
	ctx context.Context,
	f Flags,
	fetcher *providers.Fetcher,
	cc string,
) (*providers.Snapshot, []netip.Prefix, error) {
	var tok *ipintel.Token
	if f.Multi.IP2LocationTokenFile != "" {
		var err error
		tok, err = ipintel.LoadTokenFile(f.Multi.IP2LocationTokenFile)
		if err != nil {
			return nil, nil, fmt.Errorf("load ip2location token: %w", err)
		}
		defer tok.Zero()
	}
	snap, err := providers.FetchIP2Location(ctx, fetcher, providers.IP2LocationConfig{
		Token:         tok,
		DBFileOrCode:  f.Multi.IP2LocationDB,
		PXFileOrCode:  f.Multi.IP2ProxyDB,
		TargetCountry: cc,
		CacheTTL:      f.CacheRefreshTTL,
	})

	return wrapProviderResult("ip2location", snap, err)
}

func wrapProviderResult(
	label string,
	snap *providers.Snapshot,
	err error,
) (*providers.Snapshot, []netip.Prefix, error) {
	if err != nil {
		return nil, nil, fmt.Errorf("fetch %s: %w", label, err)
	}

	return snap, nil, nil
}

func ingestIPIntelProvider(
	ctx context.Context,
	f Flags,
	cc string,
	known map[uint32]providers.ASNMeta,
	logger *slog.Logger,
	m *telemetry.Metrics,
) (*providers.Snapshot, []netip.Prefix, error) {
	records, blocks, asns, err := fetchIPIntelRecords(ctx, f, cc, logger, m)
	if err != nil {
		return nil, nil, err
	}
	snap, err := ipintelObservations(f, records, asns, known)
	if err != nil {
		return nil, nil, err
	}

	return snap, blocks, nil
}

func ipintelCatalog(
	asns []ipintel.ASNRecord,
	known map[uint32]providers.ASNMeta,
	strict bool,
) (*providers.Snapshot, error) {
	snap := providers.NewSnapshot()
	for _, a := range asns {
		if _, duplicate := snap.ASNs[a.ASN]; duplicate {
			return nil, fmt.Errorf("%w: duplicate ipintel ASN %d", providers.ErrFormat, a.ASN)
		}
		pt := provenance.ClassifyProvider(a.Org, "", "")
		// ClassifyProvider defaults unmatched organizations to enterprise.
		if strict && pt == provenance.ProviderEnterprise {
			pt = provenance.ProviderUnknown
		}
		// Check catalog-only ASNs too, before deriving any prefix policy.
		meta := providers.ASNMeta{Org: a.Org, Provider: pt}
		if strict && known[a.ASN].ConflictsWith(meta) {
			return nil, providerConflictError(a.ASN)
		}
		snap.RecordASNInfo(a.ASN, meta)
	}

	return snap, nil
}

func ipintelObservations(
	f Flags,
	records []ipintel.PrefixRecord,
	asns []ipintel.ASNRecord,
	known map[uint32]providers.ASNMeta,
) (*providers.Snapshot, error) {
	excluded, err := parseExcludedProviders(f.Multi.ExcludeProviderTypes)
	if err != nil {
		return nil, err
	}
	strict := requiresASNClassification(f)
	snap, err := ipintelCatalog(asns, known, strict)
	if err != nil {
		return nil, err
	}
	snap.Observations = make([]provenance.Observation, 0, len(records))
	for _, rec := range records {
		if !rec.ValidMetadata() {
			return nil, fmt.Errorf("%w: invalid ipintel source or policy", providers.ErrFormat)
		}
		pol := provenance.Policy(rec.Policy)
		if pol == provenance.PolicyIgnore {
			continue
		}
		pt := snap.ASNs[rec.OriginASN].Provider
		if strict && (rec.OriginASN == 0 || pt == "" || pt == provenance.ProviderUnknown) {
			return nil, fmt.Errorf("%w: unconfirmed ipintel provider for %s", providers.ErrFormat, rec.Prefix)
		}
		if excluded[pt] {
			pol = provenance.PolicyBlock
		} else if f.Multi.PolicyByProvider && pol.Routable() {
			pol = provenance.PolicyForProvider(pt)
		}
		snap.Observations = append(snap.Observations, provenance.Observation{
			Prefix:    rec.Prefix,
			Source:    provenance.Source(rec.Source),
			Country:   rec.Country,
			Policy:    pol,
			OriginASN: rec.OriginASN,
			Provider:  pt,
		})
	}
	if len(snap.Observations) == 0 {
		return nil, cover.ErrEmptyCover
	}

	return snap, nil
}

func fetchIPIntelRecords(
	ctx context.Context,
	f Flags,
	cc string,
	logger *slog.Logger,
	m *telemetry.Metrics,
) ([]ipintel.PrefixRecord, []netip.Prefix, []ipintel.ASNRecord, error) {
	blockNames, err := ipintel.ParseBlocklistNames(f.IPIntelBlocklists)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse ipintel blocklists: %w", err)
	}
	rootCAs, err := ipintel.LoadCertPool(f.IPIntelCAFile)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load ipintel CA: %w", err)
	}
	tok, err := ipintel.LoadTokenFile(f.IPIntelTokenFile)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load ipintel token: %w", err)
	}
	defer tok.Zero()

	client, err := ipintel.NewClient(ipintel.Config{
		BaseURL:               f.IPIntelURL,
		Token:                 tok,
		RootCAs:               rootCAs,
		AllowInsecureLoopback: IsMultiSourceMode(f) && f.Multi.AllowInsecureLoopback,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("init ipintel client: %w", err)
	}
	defer client.Close()

	records, err := client.FetchPrefixRecords(ctx, cc)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("fetch ipintel prefixes: %w", err)
	}
	if len(records) == 0 {
		return nil, nil, nil, cover.ErrEmptyCover
	}
	var blocks []netip.Prefix
	for _, name := range blockNames {
		bl, blErr := client.FetchBlocklists(ctx, name)
		if blErr != nil {
			return nil, nil, nil, fmt.Errorf("fetch ipintel blocklist %q: %w", name, blErr)
		}
		if len(bl) == 0 {
			return nil, nil, nil, fmt.Errorf("%w: %q", ipintel.ErrEmptyBlocklist, name)
		}
		blocks = append(blocks, bl...)
	}
	asns, err := fetchIPIntelASNs(ctx, client, f, logger, m)
	if err != nil {
		return nil, nil, nil, err
	}

	return records, blocks, asns, nil
}

func fetchIPIntelASNs(
	ctx context.Context,
	client *ipintel.Client,
	f Flags,
	logger *slog.Logger,
	m *telemetry.Metrics,
) ([]ipintel.ASNRecord, error) {
	if !IsMultiSourceMode(f) && !requiresASNClassification(f) {
		return nil, nil
	}
	asns, asnErr := client.FetchASNs(ctx)
	if ctxErr := ctx.Err(); ctxErr != nil {
		if asnErr != nil && !errors.Is(asnErr, ctxErr) {
			return nil, fmt.Errorf("fetch ipintel ASNs: %w", errors.Join(ctxErr, asnErr))
		}

		return nil, fmt.Errorf("fetch ipintel ASNs: %w", ctxErr)
	}
	if asnErr != nil {
		if requiresASNClassification(f) {
			return nil, fmt.Errorf("fetch ipintel ASNs: %w", asnErr)
		}
		if m != nil {
			m.IncDegradedSource(providerIPIntel, "asns_unavailable")
		}
		if logger != nil {
			logger.Warn("ipintel /v1/asns enrichment unavailable; continuing without ASN org metadata",
				slog.String("error", asnErr.Error()))
		}

		// fail-silent-ok: optional /v1/asns org metadata when provider-type policy and exclusions are disabled
		return nil, nil
	}
	if len(asns) == 0 && requiresASNClassification(f) {
		return nil, fmt.Errorf("%w: empty ipintel /v1/asns catalog with provider policy/filter active", ErrMultiSource)
	}

	return asns, nil
}

func requiresASNClassification(f Flags) bool {
	return f.Multi.PolicyByProvider || strings.TrimSpace(f.Multi.ExcludeProviderTypes) != ""
}

func providerConflictError(asn uint32) error {
	return fmt.Errorf("%w: conflicting provider for ASN %d", providers.ErrFormat, asn)
}

func validateProviderCatalog(f Flags, snap *providers.Snapshot) error {
	if !requiresASNClassification(f) {
		return nil
	}
	for asn, meta := range snap.ASNs {
		if meta.ProviderConflict {
			return providerConflictError(asn)
		}
	}
	for i := range snap.Observations {
		obs := &snap.Observations[i]
		if obs.OriginASN == 0 || obs.Provider == "" || obs.Provider == provenance.ProviderUnknown {
			continue
		}
		if snap.ASNs[obs.OriginASN].ConflictsWith(providers.ASNMeta{Provider: obs.Provider}) {
			return providerConflictError(obs.OriginASN)
		}
	}

	return nil
}

func appendOperatorExtrasAndBlocklists(
	ctx context.Context,
	f Flags,
	fetcher *providers.Fetcher,
	logger *slog.Logger,
	combined *providers.Snapshot,
	extraBlocks *[]netip.Prefix,
) error {
	cc := strings.ToUpper(f.Country)
	extrasV4, extrasV6, err := loadAndLogExtras(f, logger)
	if err != nil {
		return err
	}
	for _, p := range slices.Concat(extrasV4, extrasV6) {
		if p.Bits() == 0 {
			return fmt.Errorf("%w: default route %s forbidden in extras", cover.ErrInvalidPrefix, p)
		}
		combined.Observations = append(combined.Observations, provenance.Observation{
			Prefix:  p,
			Source:  provenance.SourceOperatorOverride,
			Country: cc,
			Policy:  provenance.Policy201,
		})
	}

	for _, src := range splitCSVList(f.Multi.BlocklistSources) {
		cidrs, loadErr := fetchBlocklist(ctx, fetcher, src, f.CacheRefreshTTL)
		if loadErr != nil {
			return fmt.Errorf("load blocklist: %w", loadErr)
		}
		*extraBlocks = append(*extraBlocks, cidrs...)
	}

	return nil
}

func fetchBlocklist(
	ctx context.Context,
	fetcher *providers.Fetcher,
	src string,
	ttl time.Duration,
) ([]netip.Prefix, error) {
	const defaultBlocklistTTL = 24 * time.Hour
	if ttl == 0 {
		ttl = defaultBlocklistTTL
	}
	var cidrs []netip.Prefix
	spec := providers.RequestSpec{URLOrPath: src, CacheKey: "blocklist", CacheTTL: ttl}
	spec.Validate = func(r *io.SectionReader) error {
		if r.Size() > extras.MaxFileBytes {
			return extras.ErrTooLarge
		}
		data, err := io.ReadAll(r)
		if err != nil {
			return fmt.Errorf("read blocklist: %w", err)
		}
		parsed, err := extras.ParseCanonicalCIDRs(data, "blocklist")
		if err != nil {
			return fmt.Errorf("parse blocklist: %w", err)
		}
		if len(parsed) == 0 {
			return ipintel.ErrEmptyBlocklist
		}
		for _, p := range parsed {
			if p.Bits() == 0 {
				return fmt.Errorf("%w: default route forbidden in blocklist", cover.ErrInvalidPrefix)
			}
		}
		cidrs = parsed

		return nil
	}
	_, cleanup, err := fetcher.Open(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("open blocklist: %w", err)
	}
	cleanup()

	return cidrs, nil
}

func mergeMultiSourceSnapshot(
	f Flags,
	combined *providers.Snapshot,
	vrpTable *provenance.VRPTable,
	extraBlocks []netip.Prefix,
) (provenance.MergeResult, error) {
	if err := validateProviderCatalog(f, combined); err != nil {
		return provenance.MergeResult{}, err
	}
	exclProviders, err := parseExcludedProviders(f.Multi.ExcludeProviderTypes)
	if err != nil {
		return provenance.MergeResult{}, err
	}
	enrichObservationsFromASNCatalog(combined.Observations, combined.ASNs)

	res, err := provenance.Merge(combined.Observations, provenance.MergeOptions{
		TargetCountry:          strings.ToUpper(f.Country),
		VRPs:                   vrpTable,
		RejectRPKIInvalid:      vrpTable != nil,
		ExcludedProviderTypes:  exclProviders,
		AdditionalExclusions:   extraBlocks,
		DFZAnnounced:           combined.DFZRoutes,
		RequireDFZAnnounced:    f.Multi.RequireDFZAnnounced,
		ExcludeSpecialUse:      f.Multi.ExcludeSpecialUse,
		ExcludeDocumentation:   f.Multi.ExcludeDocumentation,
		StrictIPv6Global:       f.Multi.StrictIPv6Global,
		AssignPolicyByProvider: f.Multi.PolicyByProvider,
	})
	if err != nil {
		return provenance.MergeResult{}, fmt.Errorf("merge observations: %w", err)
	}

	return res, nil
}

func enrichObservationsFromASNCatalog(obs []provenance.Observation, catalog map[uint32]providers.ASNMeta) {
	if len(catalog) == 0 {
		return
	}
	for i := range obs {
		if obs[i].OriginASN == 0 || (obs[i].Provider != "" && obs[i].Provider != provenance.ProviderUnknown) {
			continue
		}
		if meta, ok := catalog[obs[i].OriginASN]; ok && meta.Provider != "" {
			obs[i].Provider = meta.Provider
		}
	}
}

func selectPolicyFilteredCovers(f Flags, merged provenance.MergeResult) ([]netip.Prefix, []netip.Prefix, error) {
	filter, err := parsePolicyFilter(f.Multi.GoBGPPolicyFilter)
	if err != nil {
		return nil, nil, err
	}
	v4Agg := merged.IPv4
	v6Agg := merged.IPv6
	if len(filter) > 0 {
		var selV4, selV6 []netip.Prefix
		for _, pol := range []provenance.Policy{provenance.Policy201, provenance.Policy202, provenance.Policy203} {
			if filter[pol] {
				selV4 = append(selV4, merged.ByPolicyV4[pol]...)
				selV6 = append(selV6, merged.ByPolicyV6[pol]...)
			}
		}
		v4Agg = cover.Aggregate(selV4)
		v6Agg = cover.Aggregate(selV6)
	}
	if err := cover.RejectZeroLength(v4Agg, "multi-source v4"); err != nil {
		return nil, nil, fmt.Errorf("validate multi-source v4: %w", err)
	}
	if err := cover.RejectZeroLength(v6Agg, "multi-source v6"); err != nil {
		return nil, nil, fmt.Errorf("validate multi-source v6: %w", err)
	}
	if len(v4Agg)+len(v6Agg) == 0 {
		return nil, nil, cover.ErrEmptyCover
	}
	if f.Target != TargetFRR && f.Target != TargetGoBGPFeed && len(v4Agg) == 0 {
		return nil, nil, cover.ErrEmptyCover
	}

	return v4Agg, v6Agg, nil
}

package main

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

	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
)

const (
	sourceMulti            = "multi"
	providerRIPE           = "ripe"
	providerRIR            = "rir"
	providerIPInfo         = "ipinfo"
	providerIPLocate       = "iplocate"
	providerDBIP           = "dbip"
	providerIP2Location    = "ip2location"
	providerGeofeed        = "geofeed"
	providerMRT            = "mrt"
	providerBGPTools       = "bgptools"
	providerIPIntel        = "ipintel"
	defaultSourcesCacheDir = "/var/lib/georoute/sources"
)

var errMultiSource = errors.New("invalid multi-source configuration")

type multiSourceFlags struct {
	sources                   string
	sourcesCacheDir           string
	rirRegistries             string
	rirSources                string
	ipinfoTokenFile           string
	ipinfoURL                 string
	ipinfoAPIURL              string
	ipinfoASNs                string
	iplocateTokenFile         string
	iplocateCountryURL        string
	iplocateASNURL            string
	dbipBaseURL               string
	dbipCountryURL            string
	dbipASNURL                string
	ip2locationTokenFile      string
	ip2locationDB             string
	ip2proxyDB                string
	geofeedSources            string
	mrtSources                string
	bgpkitCollectors          string
	bgpkitBrokerURL           string
	rpkiVRPSource             string
	asnCatalogSource          string
	blocklistSources          string
	excludeProviderTypes      string
	gobgpPolicyFilter         string
	ipinfoBatchASNs           bool
	iplocateAllowOpenFallback bool
	bgpToolsAutoCountryASNs   bool
	policyByProvider          bool
	requireDFZAnnounced       bool
	excludeSpecialUse         bool
	excludeDocumentation      bool
	strictIPv6Global          bool
	allowInsecureLoopback     bool
}

//nolint:funlen // Declarative CLI flag registration table for multi-source providers.
func registerMultiSourceFlags(fs *flag.FlagSet, mf *multiSourceFlags) {
	fs.StringVar(&mf.sources, "sources", "",
		"comma-separated autonomous sources: rir,ripe,ipinfo,iplocate,dbip,ip2location,geofeed,mrt,bgptools,ipintel")
	fs.StringVar(&mf.sourcesCacheDir, "sources-cache-dir", defaultSourcesCacheDir,
		"cache directory for downloaded multi-source databases")
	fs.StringVar(&mf.rirRegistries, "rir-registries", "",
		"comma-separated RIRs for rir source (default ripencc,arin,apnic,lacnic,afrinic)")
	fs.StringVar(&mf.rirSources, "rir-sources", "",
		"optional comma-separated RIR delegated file paths or HTTPS URLs")
	fs.StringVar(&mf.ipinfoTokenFile, "ipinfo-token-file", "",
		"path to mode-0600 IPinfo API token file")
	fs.StringVar(&mf.ipinfoURL, "ipinfo-url", "",
		"IPinfo CSV/CSV.GZ or JSONL/JSON.GZ URL or local path (default ipinfo_lite.csv.gz)")
	fs.StringVar(&mf.ipinfoAPIURL, "ipinfo-api-url", "",
		"IPinfo REST API base URL override for /AS{asn} and /batch lookups")
	fs.StringVar(&mf.ipinfoASNs, "ipinfo-asns", "",
		"optional comma-separated ASNs queried via IPinfo /AS{asn} or /batch REST API")
	fs.BoolVar(&mf.ipinfoBatchASNs, "ipinfo-batch-asns", false,
		"enrich discovered national ASNs via IPinfo POST /batch?filter=1 REST API")
	fs.StringVar(&mf.iplocateTokenFile, "iplocate-token-file", "",
		"optional path to mode-0600 IPLocate API key file")
	fs.StringVar(&mf.iplocateCountryURL, "iplocate-country-url", "",
		"IPLocate IP-to-Country ZIP/CSV URL or local path")
	fs.StringVar(&mf.iplocateASNURL, "iplocate-asn-url", "",
		"IPLocate IP-to-ASN ZIP/CSV URL or local path")
	fs.BoolVar(&mf.iplocateAllowOpenFallback, "iplocate-allow-open-fallback", true,
		"fall back to IPLocate open CC BY 4.0 daily archive if API key lacks commercial feed entitlement")
	fs.StringVar(&mf.dbipBaseURL, "dbip-base-url", "",
		"DB-IP Lite monthly base URL (default https://download.db-ip.com/free)")
	fs.StringVar(&mf.dbipCountryURL, "dbip-country-url", "",
		"DB-IP Lite Country/City CSV/CSV.GZ URL or local path")
	fs.StringVar(&mf.dbipASNURL, "dbip-asn-url", "",
		"DB-IP Lite ASN CSV/CSV.GZ URL or local path")
	fs.StringVar(&mf.ip2locationTokenFile, "ip2location-token-file", "",
		"path to mode-0600 IP2Location download token file")
	fs.StringVar(&mf.ip2locationDB, "ip2location-db", "",
		"IP2Location database code (e.g. DB1LITEIPV6) or local ZIP/CSV path")
	fs.StringVar(&mf.ip2proxyDB, "ip2proxy-db", "",
		"optional IP2Proxy database code (e.g. PX1LITEIPV6, PX2LITEIPV6) or local ZIP/CSV path")
	fs.StringVar(&mf.geofeedSources, "geofeed-sources", "",
		"comma-separated RFC 8805 geofeed CSV file paths or HTTPS URLs")
	fs.StringVar(&mf.mrtSources, "mrt-sources", "",
		"comma-separated RFC 6396 TABLE_DUMP_V2 MRT file paths or HTTPS URLs")
	fs.StringVar(&mf.bgpkitCollectors, "bgpkit-collectors", "",
		"comma-separated RouteViews/RIPE RIS collectors resolved via BGPKIT Broker (e.g. route-views2,rrc00)")
	fs.StringVar(&mf.bgpkitBrokerURL, "bgpkit-broker-url", "",
		"BGPKIT Broker v3 search endpoint override")
	fs.BoolVar(&mf.bgpToolsAutoCountryASNs, "bgptools-auto-country-asns", true,
		"in multi-source mode, intersect bgp.tools table with all discovered national ASNs when --bgptools-asns is unset")
	fs.StringVar(&mf.rpkiVRPSource, "rpki-vrp-source", "",
		"Routinator or rpki-client JSON VRP file path or HTTPS URL for RFC 6811 filtering")
	fs.StringVar(&mf.asnCatalogSource, "asn-catalog", "",
		"optional ASN classification catalog (JSON or CSV from allvps.io / Stanford ASdb)")
	fs.StringVar(&mf.blocklistSources, "blocklist-sources", "",
		"comma-separated CIDR blocklist file paths or HTTPS URLs to subtract fail-closed")
	fs.StringVar(&mf.excludeProviderTypes, "exclude-provider-types", "",
		"comma-separated provider classes to exclude (e.g. vpn,hosting,cloud,cdn)")
	fs.BoolVar(&mf.policyByProvider, "policy-by-provider", false,
		"classify routes into policies 201 (ISP/mobile), 202 (cloud/hosting), 203 (CDN), and block (VPN/proxy)")
	fs.StringVar(&mf.gobgpPolicyFilter, "gobgp-policy-filter", "",
		"optional comma-separated policies to include in target output (201,202,203)")
	fs.BoolVar(&mf.requireDFZAnnounced, "require-dfz-announced", false,
		"intersect final cover with DFZ-announced BGP prefixes from mrt or bgptools")
	fs.BoolVar(&mf.excludeSpecialUse, "exclude-special-use", false,
		"subtract RFC 6890 bogon, private, CGNAT, link-local, and multicast ranges")
	fs.BoolVar(&mf.excludeDocumentation, "exclude-documentation", false,
		"subtract RFC 5737 / RFC 3849 documentation prefixes when --exclude-special-use is enabled")
	fs.BoolVar(&mf.strictIPv6Global, "strict-ipv6-global", false,
		"restrict IPv6 output to 2000::/3 global unicast when --exclude-special-use is enabled")
}

func isMultiSourceMode(f cliFlags) bool {
	if strings.TrimSpace(f.multi.sources) != "" {
		return true
	}
	if f.source == sourceMulti || strings.Contains(f.source, ",") {
		return true
	}
	switch f.source {
	case "", sourceRIPE, sourceIPIntel:
		return false
	default:
		return isKnownProviderName(f.source)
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

func resolveSelectedProviders(f cliFlags) ([]string, error) {
	raw := strings.TrimSpace(f.multi.sources)
	if raw == "" && f.source != sourceMulti {
		raw = f.source
	}
	if raw == "" {
		return nil, fmt.Errorf("%w: --source=multi requires --sources", errMultiSource)
	}

	seen := make(map[string]bool)
	var list []string
	for item := range strings.SplitSeq(raw, ",") {
		name := strings.ToLower(strings.TrimSpace(item))
		if name == "" {
			continue
		}
		if !isKnownProviderName(name) {
			return nil, fmt.Errorf("%w: unknown source provider %q", errMultiSource, item)
		}
		if seen[name] {
			return nil, fmt.Errorf("%w: duplicate source provider %q", errMultiSource, name)
		}
		seen[name] = true
		list = append(list, name)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%w: empty --sources list", errMultiSource)
	}

	return list, nil
}

func validateMultiSourceFlags(f cliFlags) error {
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
	if _, err = parseExplicitASNList(f.multi.ipinfoASNs); err != nil {
		return err
	}
	if _, err = parseExcludedProviders(f.multi.excludeProviderTypes); err != nil {
		return err
	}
	_, err = parsePolicyFilter(f.multi.gobgpPolicyFilter)

	return err
}

func validateProviderInputs(f cliFlags, hasSet map[string]bool) error {
	if hasSet[providerIPIntel] {
		if f.ipintelURL == "" || f.ipintelTokenFile == "" {
			return fmt.Errorf("%w: ipintel provider requires --ipintel-url and --ipintel-token-file", errMultiSource)
		}
		if _, blErr := parseBlocklistNames(f.ipintelBlocklists); blErr != nil {
			return blErr
		}
	}
	if hasSet[providerGeofeed] && len(splitCSVList(f.multi.geofeedSources)) == 0 {
		return fmt.Errorf("%w: geofeed provider requires --geofeed-sources", errMultiSource)
	}
	if hasSet[providerMRT] &&
		len(splitCSVList(f.multi.mrtSources)) == 0 &&
		len(splitCSVList(f.multi.bgpkitCollectors)) == 0 {
		return fmt.Errorf("%w: mrt provider requires --mrt-sources or --bgpkit-collectors", errMultiSource)
	}
	if f.multi.requireDFZAnnounced && !hasSet[providerMRT] && !hasSet[providerBGPTools] {
		return fmt.Errorf("%w: --require-dfz-announced requires mrt or bgptools in --sources", errMultiSource)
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
			return nil, fmt.Errorf("%w: --exclude-provider-types: %w", errMultiSource, err)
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
			return nil, fmt.Errorf("%w: --gobgp-policy-filter %q must be 201, 202, or 203", errMultiSource, item)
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

func runMultiSource(ctx context.Context, f cliFlags, logger *slog.Logger, m *metrics) error {
	selected, err := resolveSelectedProviders(f)
	if err != nil {
		return err
	}
	logger.Info("starting autonomous multi-source ingestion",
		slog.String("sources", strings.Join(selected, ",")))

	start := time.Now()
	fetcher := providers.NewFetcher(
		f.multi.sourcesCacheDir,
		"georoute/"+version+" (+https://github.com/ioplane/georoute)",
		f.httpTimeout,
		f.dryRun,
		f.multi.allowInsecureLoopback,
	)

	combined, vrpTable, extraBlocks, err := collectAllSources(ctx, f, fetcher, selected, logger, m)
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
		m.setPrefixCount("v4", "merged", len(v4Agg))
		m.setPrefixCount("v6", "merged", len(v6Agg))
	}

	return dispatchTarget(ctx, f, logger, m, v4Agg, v6Agg)
}

func collectAllSources(
	ctx context.Context,
	f cliFlags,
	fetcher *providers.Fetcher,
	selected []string,
	logger *slog.Logger,
	m *metrics,
) (*providers.Snapshot, *provenance.VRPTable, []netip.Prefix, error) {
	combined := providers.NewSnapshot()
	if f.multi.asnCatalogSource != "" {
		catSnap, err := providers.FetchASNCatalog(ctx, fetcher, f.multi.asnCatalogSource, f.cacheMaxAge)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("load ASN catalog: %w", err)
		}
		combined.Merge(catSnap)
	}

	// Run non-BGP-table providers first so RIR/IPinfo/IPLocate populate national
	// ASNs before MRT or bgp.tools filter routes by national origin ASNs.
	ordered := orderProvidersForASNResolution(selected)
	var extraBlocks []netip.Prefix
	for _, name := range ordered {
		pStart := time.Now()
		sub, blocks, err := runSingleProvider(ctx, f, fetcher, name, combined)
		if m != nil {
			res := metricResultSuccess
			if err != nil {
				res = metricResultError
			}
			m.observeFetch(name, res, time.Since(pStart))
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

	if err := appendOperatorExtrasAndBlocklists(ctx, f, fetcher, logger, combined, &extraBlocks); err != nil {
		return nil, nil, nil, err
	}

	var vrpTable *provenance.VRPTable
	if f.multi.rpkiVRPSource != "" {
		var err error
		vrpTable, err = providers.FetchVRPTable(ctx, fetcher, f.multi.rpkiVRPSource, 0)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("load RPKI VRPs: %w", err)
		}
		logger.Info("RPKI VRP table loaded", slog.Int("vrp_count", vrpTable.Len()))
	}

	return combined, vrpTable, extraBlocks, nil
}

func countObservations(s *providers.Snapshot) int {
	if s == nil {
		return 0
	}

	return len(s.Observations)
}

func orderProvidersForASNResolution(selected []string) []string {
	var first, middle, late []string
	for _, name := range selected {
		switch name {
		case providerRIR:
			first = append(first, name)
		case providerMRT, providerBGPTools:
			late = append(late, name)
		default:
			middle = append(middle, name)
		}
	}

	return slices.Concat(first, middle, late)
}

func runSingleProvider(
	ctx context.Context,
	f cliFlags,
	fetcher *providers.Fetcher,
	name string,
	accumulated *providers.Snapshot,
) (*providers.Snapshot, []netip.Prefix, error) {
	cc := strings.ToUpper(f.country)
	switch name {
	case providerRIPE:
		return ingestRIPEProvider(ctx, f, cc)
	case providerRIR:
		snap, err := providers.FetchRIR(ctx, fetcher, providers.RIRConfig{
			TargetCountry: cc,
			Registries:    splitCSVList(f.multi.rirRegistries),
			URLsOrPaths:   splitCSVList(f.multi.rirSources),
			CacheTTL:      f.cacheMaxAge,
		})

		return wrapProviderResult("rir", snap, err)
	case providerIPInfo:
		return ingestIPInfoProvider(ctx, f, fetcher, cc, accumulated)
	case providerIPLocate:
		return ingestIPLocateProvider(ctx, f, fetcher, cc)
	case providerDBIP:
		snap, err := providers.FetchDBIP(ctx, fetcher, providers.DBIPConfig{
			BaseURL:       f.multi.dbipBaseURL,
			CountryURL:    f.multi.dbipCountryURL,
			ASNURL:        f.multi.dbipASNURL,
			TargetCountry: cc,
			CacheTTL:      f.cacheMaxAge,
		})

		return wrapProviderResult("dbip", snap, err)
	case providerIP2Location:
		return ingestIP2LocationProvider(ctx, f, fetcher, cc)
	case providerGeofeed:
		snap, err := providers.FetchGeofeeds(ctx, fetcher, providers.GeofeedConfig{
			TargetCountry: cc,
			Sources:       splitCSVList(f.multi.geofeedSources),
			CacheTTL:      f.cacheMaxAge,
		})

		return wrapProviderResult("geofeed", snap, err)
	case providerMRT:
		snap, err := providers.FetchMRT(ctx, fetcher, providers.MRTConfig{
			TargetCountry: cc,
			Sources:       splitCSVList(f.multi.mrtSources),
			Collectors:    splitCSVList(f.multi.bgpkitCollectors),
			BrokerURL:     f.multi.bgpkitBrokerURL,
			TargetASNs:    accumulated.CountryASNs(cc),
		})

		return wrapProviderResult("mrt", snap, err)
	case providerBGPTools:
		return ingestBGPToolsProvider(ctx, f, cc, accumulated)
	case providerIPIntel:
		return ingestIPIntelProvider(ctx, f, cc)
	default:
		return nil, nil, fmt.Errorf("%w: unsupported provider %q", errMultiSource, name)
	}
}

func ingestRIPEProvider(ctx context.Context, f cliFlags, cc string) (*providers.Snapshot, []netip.Prefix, error) {
	raw, _, _, err := fetchWithCacheOpts(
		ctx, f.feedURL, f.cacheFile, f.cacheMaxAge,
		f.retryAttempts, f.retryBaseDelay, f.httpTimeout, f.dryRun,
	)
	if err != nil {
		return nil, nil, err
	}
	if err := validateFeedResources(raw.Data.Resources); err != nil {
		return nil, nil, err
	}
	snap := providers.NewSnapshot()
	for _, p := range slices.Concat(parsePrefixes(raw.Data.Resources.IPv4), parsePrefixes(raw.Data.Resources.IPv6)) {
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
	f cliFlags,
	fetcher *providers.Fetcher,
	cc string,
	accumulated *providers.Snapshot,
) (*providers.Snapshot, []netip.Prefix, error) {
	var tok *ipintel.Token
	if f.multi.ipinfoTokenFile != "" {
		var err error
		tok, err = ipintel.LoadTokenFile(f.multi.ipinfoTokenFile)
		if err != nil {
			return nil, nil, fmt.Errorf("load ipinfo token: %w", err)
		}
		defer tok.Zero()
	}

	explicitASNs, err := parseExplicitASNList(f.multi.ipinfoASNs)
	if err != nil {
		return nil, nil, err
	}
	batchASNs := slices.Clone(explicitASNs)
	if f.multi.ipinfoBatchASNs {
		for asn := range accumulated.CountryASNs(cc) {
			batchASNs = append(batchASNs, asn)
		}
	}

	snap := providers.NewSnapshot()
	// Download bulk database unless operator requested pure ASN REST lookups (--ipinfo-asns without --ipinfo-url).
	if len(explicitASNs) == 0 || strings.TrimSpace(f.multi.ipinfoURL) != "" {
		dbSnap, dbErr := providers.FetchIPInfo(ctx, fetcher, providers.IPInfoConfig{
			Token:         tok,
			URLOrPath:     f.multi.ipinfoURL,
			TargetCountry: cc,
			CacheTTL:      f.cacheMaxAge,
		})
		if dbErr != nil {
			return wrapProviderResult("ipinfo", nil, dbErr)
		}
		snap.Merge(dbSnap)
		if f.multi.ipinfoBatchASNs && len(explicitASNs) == 0 {
			for asn := range snap.CountryASNs(cc) {
				batchASNs = append(batchASNs, asn)
			}
		}
	}
	if len(batchASNs) > 0 {
		apiSnap, apiErr := providers.FetchIPInfoASNBatch(ctx, fetcher, providers.IPInfoASNBatchConfig{
			Token:             tok,
			APIBaseURL:        f.multi.ipinfoAPIURL,
			TargetCountry:     cc,
			ASNs:              batchASNs,
			RejectRPKIInvalid: f.multi.rpkiVRPSource != "",
		})
		if apiErr != nil {
			return wrapProviderResult("ipinfo-asn-api", nil, apiErr)
		}
		snap.Merge(apiSnap)
	}

	return snap, nil, nil
}

func parseExplicitASNList(raw string) ([]uint32, error) {
	items := splitCSVList(raw)
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]uint32, 0, len(items))
	for _, item := range items {
		asn, err := parseASN(item)
		if err != nil || asn == 0 {
			return nil, fmt.Errorf("%w: invalid ASN %q", errMultiSource, item)
		}
		out = append(out, asn)
	}

	return out, nil
}

func ingestIPLocateProvider(
	ctx context.Context,
	f cliFlags,
	fetcher *providers.Fetcher,
	cc string,
) (*providers.Snapshot, []netip.Prefix, error) {
	var tok *ipintel.Token
	if f.multi.iplocateTokenFile != "" {
		var err error
		tok, err = ipintel.LoadTokenFile(f.multi.iplocateTokenFile)
		if err != nil {
			return nil, nil, fmt.Errorf("load iplocate token: %w", err)
		}
		defer tok.Zero()
	}
	snap, err := providers.FetchIPLocate(ctx, fetcher, providers.IPLocateConfig{
		Token:          tok,
		CountryURLPath: f.multi.iplocateCountryURL,
		ASNURLPath:     f.multi.iplocateASNURL,
		TargetCountry:  cc,
		CacheTTL:       f.cacheMaxAge,
		AllowOpen:      f.multi.iplocateAllowOpenFallback,
	})

	return wrapProviderResult("iplocate", snap, err)
}

func ingestIP2LocationProvider(
	ctx context.Context,
	f cliFlags,
	fetcher *providers.Fetcher,
	cc string,
) (*providers.Snapshot, []netip.Prefix, error) {
	var tok *ipintel.Token
	if f.multi.ip2locationTokenFile != "" {
		var err error
		tok, err = ipintel.LoadTokenFile(f.multi.ip2locationTokenFile)
		if err != nil {
			return nil, nil, fmt.Errorf("load ip2location token: %w", err)
		}
		defer tok.Zero()
	}
	snap, err := providers.FetchIP2Location(ctx, fetcher, providers.IP2LocationConfig{
		Token:         tok,
		DBFileOrCode:  f.multi.ip2locationDB,
		PXFileOrCode:  f.multi.ip2proxyDB,
		TargetCountry: cc,
		CacheTTL:      f.cacheMaxAge,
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

func ingestBGPToolsProvider(
	ctx context.Context,
	f cliFlags,
	cc string,
	accumulated *providers.Snapshot,
) (*providers.Snapshot, []netip.Prefix, error) {
	wantASNs, err := resolveBGPToolsTargetASNs(f, cc, accumulated)
	if err != nil {
		return nil, nil, err
	}
	err = cachedBGP(ctx, f, "asns.csv", asnCacheTTL, func(r io.Reader) error {
		return checkASNsSubset(r, wantASNs, f.bgpToolsASNs != "")
	})
	if err != nil {
		return nil, nil, err
	}
	snap := providers.NewSnapshot()
	err = cachedBGP(ctx, f, "table.jsonl", tableCacheTTL, func(r io.Reader) error {
		return collectBGPTableObservations(r, cc, wantASNs, accumulated.ASNs, snap)
	})
	if err != nil {
		return nil, nil, err
	}

	return snap, nil, nil
}

func resolveBGPToolsTargetASNs(
	f cliFlags,
	cc string,
	accumulated *providers.Snapshot,
) (map[uint32]bool, error) {
	contact := strings.Contains(f.bgpToolsAgent, "@") || strings.Contains(f.bgpToolsAgent, "https://")
	if f.bgpToolsCache == "" || len(f.bgpToolsAgent) > maxAgentLen || !contact ||
		strings.ContainsAny(f.bgpToolsAgent, "\r\n") {
		return nil, errBGPOptions
	}
	if f.bgpToolsASNs != "" {
		want := make(map[uint32]bool)
		for value := range strings.SplitSeq(f.bgpToolsASNs, ",") {
			n, err := parseASN(strings.TrimSpace(value))
			if err != nil {
				return nil, errBGPOptions
			}
			want[n] = true
		}

		return want, nil
	}
	if !f.multi.bgpToolsAutoCountryASNs {
		return nil, errBGPOptions
	}
	discovered := accumulated.CountryASNs(cc)
	if len(discovered) == 0 {
		return nil, fmt.Errorf("%w: bgptools auto-ASN requires rir, ipinfo, iplocate, or --asn-catalog", errMultiSource)
	}
	want := make(map[uint32]bool, len(discovered))
	for asn := range discovered {
		want[asn] = true
	}

	return want, nil
}

func ingestIPIntelProvider(
	ctx context.Context,
	f cliFlags,
	cc string,
) (*providers.Snapshot, []netip.Prefix, error) {
	records, blocks, asns, err := fetchIPIntelRecords(ctx, f, cc)
	if err != nil {
		return nil, nil, err
	}
	snap := providers.NewSnapshot()
	for _, a := range asns {
		pt := provenance.ClassifyProvider(a.Org, a.Org, "")
		snap.ASNs[a.ASN] = providers.ASNMeta{Org: a.Org, Provider: pt}
	}
	for _, rec := range records {
		src := provenance.Source(rec.Source)
		if !src.Valid() {
			src = provenance.SourceRIPEStat
		}
		pol := provenance.Policy(rec.Policy)
		if !pol.Valid() {
			pol = provenance.Policy201
		}
		snap.Observations = append(snap.Observations, provenance.Observation{
			Prefix:  rec.Prefix,
			Source:  src,
			Country: rec.Country,
			Policy:  pol,
		})
	}

	return snap, blocks, nil
}

func fetchIPIntelRecords(
	ctx context.Context,
	f cliFlags,
	cc string,
) ([]ipintel.PrefixRecord, []netip.Prefix, []ipintel.ASNRecord, error) {
	blockNames, err := parseBlocklistNames(f.ipintelBlocklists)
	if err != nil {
		return nil, nil, nil, err
	}
	rootCAs := loadOptionalCertPool(f.ipintelCAFile, &err)
	if err != nil {
		return nil, nil, nil, err
	}
	tok, err := ipintel.LoadTokenFile(f.ipintelTokenFile)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load ipintel token: %w", err)
	}
	defer tok.Zero()

	client, err := ipintel.NewClient(ipintel.Config{
		BaseURL:               f.ipintelURL,
		Token:                 tok,
		RootCAs:               rootCAs,
		AllowInsecureLoopback: f.multi.allowInsecureLoopback,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("init ipintel client: %w", err)
	}
	defer client.Close()

	records, err := client.FetchPrefixRecords(ctx, cc)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("fetch ipintel prefixes: %w", err)
	}
	var blocks []netip.Prefix
	for _, name := range blockNames {
		bl, blErr := client.FetchBlocklists(ctx, name)
		if blErr != nil {
			return nil, nil, nil, fmt.Errorf("fetch ipintel blocklist %q: %w", name, blErr)
		}
		if len(bl) == 0 {
			return nil, nil, nil, fmt.Errorf("%w: %q", errEmptyBlocklist, name)
		}
		blocks = append(blocks, bl...)
	}
	asns, asnErr := client.FetchASNs(ctx)
	if asnErr != nil {
		// /v1/asns is optional on older edge/ip-intel deployments; prefixes remain authoritative.
		asns = nil
	}

	return records, blocks, asns, nil
}

func appendOperatorExtrasAndBlocklists(
	ctx context.Context,
	f cliFlags,
	fetcher *providers.Fetcher,
	logger *slog.Logger,
	combined *providers.Snapshot,
	extraBlocks *[]netip.Prefix,
) error {
	cc := strings.ToUpper(f.country)
	extrasV4, extrasV6, err := loadAndLogExtras(f, logger)
	if err != nil {
		return err
	}
	for _, p := range slices.Concat(extrasV4, extrasV6) {
		if p.Bits() == 0 {
			return fmt.Errorf("%w: default route %s forbidden in extras", errInvalidPrefix, p)
		}
		combined.Observations = append(combined.Observations, provenance.Observation{
			Prefix:  p,
			Source:  provenance.SourceOperatorOverride,
			Country: cc,
			Policy:  provenance.Policy201,
		})
	}

	for idx, rawSrc := range splitCSVList(f.multi.blocklistSources) {
		path, cleanup, openErr := fetcher.Open(ctx, providers.RequestSpec{
			URLOrPath: rawSrc,
			CacheKey:  fmt.Sprintf("blocklist-%d.txt", idx),
			CacheTTL:  f.cacheMaxAge,
		})
		if openErr != nil {
			return fmt.Errorf("open blocklist %q: %w", rawSrc, openErr)
		}
		cidrs, readErr := readCIDRs(path)
		cleanup()
		if readErr != nil {
			return fmt.Errorf("parse blocklist %q: %w", rawSrc, readErr)
		}
		if len(cidrs) == 0 {
			return fmt.Errorf("%w: blocklist %q is empty", errEmptyBlocklist, rawSrc)
		}
		*extraBlocks = append(*extraBlocks, cidrs...)
	}

	return nil
}

func mergeMultiSourceSnapshot(
	f cliFlags,
	combined *providers.Snapshot,
	vrpTable *provenance.VRPTable,
	extraBlocks []netip.Prefix,
) (provenance.MergeResult, error) {
	exclProviders, err := parseExcludedProviders(f.multi.excludeProviderTypes)
	if err != nil {
		return provenance.MergeResult{}, err
	}
	enrichObservationsFromASNCatalog(combined.Observations, combined.ASNs)

	res, err := provenance.Merge(combined.Observations, provenance.MergeOptions{
		TargetCountry:          strings.ToUpper(f.country),
		VRPs:                   vrpTable,
		RejectRPKIInvalid:      vrpTable != nil,
		ExcludedProviderTypes:  exclProviders,
		AdditionalExclusions:   extraBlocks,
		DFZAnnounced:           combined.DFZPrefixes,
		RequireDFZAnnounced:    f.multi.requireDFZAnnounced,
		ExcludeSpecialUse:      f.multi.excludeSpecialUse,
		ExcludeDocumentation:   f.multi.excludeDocumentation,
		StrictIPv6Global:       f.multi.strictIPv6Global,
		AssignPolicyByProvider: f.multi.policyByProvider,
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

func selectPolicyFilteredCovers(f cliFlags, merged provenance.MergeResult) ([]netip.Prefix, []netip.Prefix, error) {
	filter, err := parsePolicyFilter(f.multi.gobgpPolicyFilter)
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
		v4Agg = aggregate(selV4)
		v6Agg = aggregate(selV6)
	}
	if err := rejectZeroLengthPrefixes(v4Agg, "multi-source v4"); err != nil {
		return nil, nil, err
	}
	if err := rejectZeroLengthPrefixes(v6Agg, "multi-source v6"); err != nil {
		return nil, nil, err
	}
	if len(v4Agg)+len(v6Agg) == 0 {
		return nil, nil, errEmptyFeed
	}
	if f.target != targetFRR && f.target != targetGoBGPFeed && len(v4Agg) == 0 {
		return nil, nil, errEmptyFeed
	}

	return v4Agg, v6Agg, nil
}

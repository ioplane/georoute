package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ioplane/georoute/internal/bgptools"
	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/frr"
	"github.com/ioplane/georoute/internal/gobgp"
	"github.com/ioplane/georoute/internal/iosxe"
	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
	"github.com/ioplane/georoute/internal/ripe"
	"github.com/ioplane/georoute/internal/sourcehttp"
	"github.com/ioplane/georoute/internal/telemetry"
)

const (
	// SourceRIPE selects the RIPE Stat country-resource-list source.
	SourceRIPE = "ripe"
	// SourceIPIntel selects the edge IP intelligence HTTPS API source.
	SourceIPIntel = "ipintel"
	// SourceMulti selects the autonomous multi-source provenance engine.
	SourceMulti = "multi"

	// TargetFRR updates local FRRouting BGP marker blocks and nftables sets.
	TargetFRR = "frr"
	// TargetFile renders canonical newline-delimited IPv4 CIDRs.
	TargetFile = "file"
	// TargetGoBGPFeed renders a versioned GoBGP prefix feed.
	TargetGoBGPFeed = "gobgp-feed"
	// TargetOcserv renders or verifies ocserv split-tunnel profiles.
	TargetOcserv = "ocserv"
	// TargetIOSXE renders or applies Cisco IOS XE prefix-list/route-map configuration.
	TargetIOSXE = "iosxe"

	// TargetModeApply mutates the live target (FRR or IOS XE over SSH).
	TargetModeApply = "apply"
	// TargetModeRender writes a rendered artifact without mutating live daemons.
	TargetModeRender = "render"
	// TargetOutputStdout selects standard output for rendered target artifacts.
	TargetOutputStdout = "-"

	// DefaultTarget is the default target ("frr").
	DefaultTarget = TargetFRR
	// DefaultTargetMode is the default target mode ("apply").
	DefaultTargetMode = TargetModeApply
	// DefaultRunTimeout bounds a single refresh cycle.
	DefaultRunTimeout = 5 * time.Minute
	// DefaultCacheMaxAge bounds source fallback age.
	DefaultCacheMaxAge = 7 * 24 * time.Hour
	// DefaultReadyMaxAge bounds /ready last-success freshness.
	DefaultReadyMaxAge = 24 * time.Hour
	// DefaultHTTPTimeout bounds per-request HTTP downloads.
	DefaultHTTPTimeout = 60 * time.Second
	// DefaultRetryAttempts is the default source request attempt count.
	DefaultRetryAttempts = 3
	// DefaultRetryBaseDelay is the linear backoff base delay between retries.
	DefaultRetryBaseDelay = 2 * time.Second
	// DefaultSourcesCacheDir stores cached multi-source feeds.
	DefaultSourcesCacheDir = "/var/lib/georoute/sources"
)

var (
	// ErrInvalidStartup reports invalid duration, count, or startup flag combinations.
	ErrInvalidStartup = errors.New("invalid startup flag configuration")
	// ErrInvalidSource reports an unsupported --source value.
	ErrInvalidSource = errors.New("invalid --source value")
	// ErrInvalidCountry reports an invalid ISO-3166 alpha-2 --country value.
	ErrInvalidCountry = errors.New("invalid --country code")
	// ErrInvalidIPIntel reports invalid --ipintel-* flag combinations.
	ErrInvalidIPIntel = errors.New("invalid IP intelligence flag configuration")
	// ErrUnsupportedTarget reports an unknown --target value.
	ErrUnsupportedTarget = errors.New("unsupported target")
	// ErrUnsupportedTargetMode reports a --mode unsupported by the chosen --target.
	ErrUnsupportedTargetMode = errors.New("unsupported target mode")

	asciiCountryPattern = regexp.MustCompile(`^[A-Za-z]{2}$`)
)

// ArtifactFlags holds offline manifest-signing, verification, and CIDR-diff CLI flags.
type ArtifactFlags struct {
	ManifestOut    string
	KeyFile        string
	VerifyManifest string
	VerifyFeed     string
	DiffPrev       string
	DiffNext       string
	MaxDrop        string
}

// MultiSourceFlags holds CLI flags for autonomous multi-source ingestion and provenance filtering.
type MultiSourceFlags struct {
	Sources                   string
	SourcesCacheDir           string
	RIRRegistries             string
	RIRSources                string
	IPInfoTokenFile           string
	IPInfoURL                 string
	IPInfoAPIURL              string
	IPInfoASNs                string
	IPLocateTokenFile         string
	IPLocateCountryURL        string
	IPLocateASNURL            string
	DBIPBaseURL               string
	DBIPCountryURL            string
	DBIPASNURL                string
	IP2LocationTokenFile      string
	IP2LocationDB             string
	IP2ProxyDB                string
	GeofeedSources            string
	MRTSources                string
	BGPKITCollectors          string
	BGPKITBrokerURL           string
	RPKIVRPSource             string
	ASNCatalogSource          string
	BlocklistSources          string
	ExcludeProviderTypes      string
	GoBGPPolicyFilter         string
	IPInfoBatchASNs           bool
	IPLocateAllowOpenFallback bool
	BGPToolsAutoCountryASNs   bool
	PolicyByProvider          bool
	RequireDFZAnnounced       bool
	ExcludeSpecialUse         bool
	ExcludeDocumentation      bool
	StrictIPv6Global          bool
	AllowInsecureLoopback     bool
}

// BreakerFlags holds the opt-in circuit breaker configuration.
type BreakerFlags struct {
	checkedDir     *atomic.Pointer[breakerDir]
	MaxDropRatio   *big.Rat
	MaxChurnRatio  *big.Rat
	StateDir       string
	ColdStart      string
	MaxBaselineAge time.Duration
	Enabled        bool
	Override       bool
}

// Flags holds the full parsed CLI and environment configuration for georoute.
type Flags struct {
	ArtifactFlags

	otlp *telemetry.OTLP

	Control ControlFlags
	control *daemonControl

	Source                  string
	IPIntelURL              string
	IPIntelTokenFile        string
	IPIntelCAFile           string
	IPIntelBlocklists       string
	FRRReloadMode           string
	VtyshBinary             string
	BGPToolsASNs            string
	BGPToolsAgent           string
	BGPToolsCache           string
	BGPToolsOutput          string
	FRRConf                 string
	LockFile                string
	Country                 string
	RouteMap                string
	NftSetV4                string
	NftSetV6                string
	MarkerPrefix            string
	FeedURL                 string
	ExtrasV4File            string
	ExtrasV6File            string
	CacheFile               string
	HTTPAddr                string
	LastSuccessFile         string
	LogFormat               string
	LogLevel                string
	FRRReloadScript         string
	NftBinary               string
	Target                  string
	TargetMode              string
	TargetOutput            string
	OcservGroup             string
	OcservFamily            string
	OcservExcludeFile       string
	OcservMgmtCIDRs         string
	OcservMaxRoutes         string
	OcservMaxNoRoutes       string
	GoBGPSchemaVersion      string
	GoBGPFormat             string
	GoBGPCommunityASN       string
	GoBGPNextHopV4          string
	GoBGPNextHopV6          string
	GoBGPPolicyNextHops     string
	GoBGPCommunity          string
	GoBGPLocalPref          string
	GoBGPNextHop            string
	GoBGPFamily             string
	GoBGPExcludeFile        string
	IOSXEFamily             string
	IOSXEPrefixListV6       string
	IOSXERouteMapV6         string
	IOSXEStaticNextHopV6    string
	IOSXEStaticRouteMapV6   string
	IOSXEStaticRouteNameV6  string
	IOSXEVRFLeakRouteMapV6  string
	IOSXEExcludeFile        string
	IOSXEMgmtCIDRs          string
	IOSXEPrefixList         string
	IOSXERouteMap           string
	IOSXEStaticNextHop      string
	IOSXEStaticRouteMap     string
	IOSXEStaticRouteName    string
	IOSXEBGPAS              string
	IOSXESSHHost            string
	IOSXESSHUser            string
	IOSXESSHKeyFile         string
	IOSXEKnownHostsFile     string
	IOSXEVRFLeakRouteMap    string
	Breaker                 BreakerFlags
	Multi                   MultiSourceFlags
	OTLP                    telemetry.OTLPConfig
	RunTimeout              time.Duration
	CacheMaxAge             time.Duration
	CacheRefreshTTL         time.Duration
	CacheMaxStaleAge        time.Duration
	ReadyMaxAge             time.Duration
	HTTPTimeout             time.Duration
	FRRReloadTimeout        time.Duration
	NftTimeout              time.Duration
	IOSXESSHTimeout         time.Duration
	RetryBaseDelay          time.Duration
	RefreshInterval         time.Duration
	RetryAttempts           int
	IOSXESSHPort            int
	IOSXERouteMapSeq        int
	IOSXERouteMapDenySeq    int
	IOSXEVRFLeakRouteMapSeq int
	IOSXEStaticTag          int
	IOSXEApplyMaxPrefixes   int
	IOSXERevertTimerMinutes int
	AllowTLS12Sources       bool
	staleDisabled           bool
	BGPToolsMerge           bool
	IOSXESaveConfig         bool
	ReloadOK                bool
	DryRun                  bool
	Force                   bool
	UpdateNft               bool
	IOSXEReplacePrefixList  bool
	EnablePprof             bool

	IOSXEAllowUnsafeNoRevert bool
}

// RegisterMainFlags binds all georoute CLI flags onto fs.
//
//nolint:funlen // Declarative CLI flag registration table preserving 1:1 public contract.
func RegisterMainFlags(fs *flag.FlagSet, flags *Flags, showVersion *bool) {
	flags.Control.register(fs)
	registerOTLP(fs, &flags.OTLP)
	fs.BoolVar(showVersion, "version", false, "print version and exit")
	fs.StringVar(&flags.FRRConf, "frr-conf", frr.DefaultConfPath, "path to FRR config")
	fs.StringVar(&flags.FRRReloadMode, "frr-reload-mode", frr.DefaultReloadMode,
		"FRR update: incremental, reload or none")
	fs.StringVar(&flags.VtyshBinary, "vtysh-binary", frr.DefaultVtyshBinary, "incremental vtysh executable")
	fs.DurationVar(&flags.RunTimeout, "run-timeout", DefaultRunTimeout, "per-cycle execution time budget")
	fs.StringVar(&flags.BGPToolsASNs, "bgptools-asns", "", "comma-separated numeric origin ASNs")
	fs.StringVar(&flags.BGPToolsAgent, "bgptools-user-agent", "", "contact User-Agent for bgp.tools")
	fs.StringVar(&flags.BGPToolsCache, bgpToolsCacheFlag, "", "dedicated bgp.tools cache directory")
	fs.StringVar(&flags.BGPToolsOutput, "bgptools-output", "", "candidate extras file")
	fs.BoolVar(&flags.BGPToolsMerge, "bgptools-merge", false, "include candidates in routing")
	fs.BoolVar(&flags.ReloadOK, "reload", true, "run frr-reload on change")
	fs.BoolVar(&flags.DryRun, "dry-run", false, "print summary without writing files or reloading")
	fs.BoolVar(&flags.Force, "force", false, "force write even if unchanged")
	fs.BoolVar(&flags.UpdateNft, "nft", true, "atomically replace nft set inet pbr {<cc>_v4,<cc>_v6}")
	fs.StringVar(&flags.LockFile, "lock-file", "", "exclusive flock path (default /run/georoute-<cc>.lock)")
	fs.StringVar(&flags.Country, "country", "RU", "ISO-3166 alpha-2 country code (RU, UZ, KZ, …)")
	fs.StringVar(&flags.RouteMap, "route-map", "", "FRR route-map name (default MARK-<CC>-EXIT)")
	fs.StringVar(&flags.NftSetV4, "nft-set-v4", "", "nftables v4 set name (default <cc>_v4)")
	fs.StringVar(&flags.NftSetV6, "nft-set-v6", "", "nftables v6 set name (default <cc>_v6)")
	fs.StringVar(&flags.MarkerPrefix, "marker-prefix", "",
		"marker comment prefix between BEGIN-/END- and -V4/-V6 (default <CC>-FEED)")
	fs.StringVar(&flags.Source, "source", SourceRIPE,
		"prefix source: ripe|ipintel|multi (or comma-separated provider list)")
	RegisterMultiSourceFlags(fs, &flags.Multi)
	fs.StringVar(&flags.IPIntelURL, "ipintel-url", "",
		"IP intelligence HTTPS base URL (required when --source=ipintel)")
	fs.StringVar(&flags.IPIntelTokenFile, "ipintel-token-file", "",
		"path to mode-0600 bearer token file (required when --source=ipintel)")
	fs.StringVar(&flags.IPIntelCAFile, "ipintel-ca-file", "",
		"optional PEM CA bundle replacing system roots for --source=ipintel")
	fs.StringVar(&flags.IPIntelBlocklists, "ipintel-blocklists", "",
		"optional comma-separated blocklist names to subtract when --source=ipintel")
	fs.StringVar(&flags.FeedURL, "feed-url", "", "RIPE Stat URL (default country-resource-list for <cc>)")
	fs.StringVar(&flags.ExtrasV4File, "extras-v4-file", "", "path to operator-maintained IPv4 prefix list")
	fs.StringVar(&flags.ExtrasV6File, "extras-v6-file", "", "path to operator-maintained IPv6 prefix list")
	fs.StringVar(&flags.CacheFile, "cache-file", "", "path to gzipped JSON cache of last valid RIPE response")
	registerCacheDurations(fs, flags)
	fs.BoolVar(&flags.AllowTLS12Sources, "allow-tls12-sources", false, "permit TLS 1.2 for legacy source mirrors")
	fs.StringVar(&flags.HTTPAddr, "http-addr", "",
		"daemon address for /live, /ready and /metrics (e.g. 127.0.0.1:9090, empty disables HTTP)")
	fs.BoolVar(&flags.EnablePprof, "enable-pprof", false,
		"expose /debug/pprof/ only on a loopback --http-addr with a positive --refresh-interval")
	fs.StringVar(&flags.LastSuccessFile, "last-success-file", "",
		"timestamp marker written after each successful run (default /var/lib/georoute/last-success-<cc>)")
	fs.DurationVar(&flags.ReadyMaxAge, "ready-max-age", 0,
		"maximum age of last-success before /ready returns 503 (default 24h)")
	fs.StringVar(&flags.LogFormat, "log-format", "", "log output format: text|json (default text)")
	fs.StringVar(&flags.LogLevel, "log-level", "", "minimum log level: debug|info|warn|error (default info)")
	fs.DurationVar(&flags.HTTPTimeout, "http-timeout", 0, "per-request timeout for source downloads (default 60s)")
	fs.DurationVar(&flags.FRRReloadTimeout, "frr-reload-timeout", 0, "timeout for FRR reload/vtysh (default 3m)")
	fs.DurationVar(&flags.NftTimeout, "nft-timeout", 0, "timeout for nft set replacement (default 30s)")
	fs.IntVar(&flags.RetryAttempts, "retry-attempts", 0, "source fetch attempts before cache fallback (default 3)")
	fs.DurationVar(&flags.RetryBaseDelay, "retry-base-delay", 0, "base delay before retry jitter (default 2s)")
	fs.StringVar(&flags.FRRReloadScript, "frr-reload-script", "", "path to frr-reload.py")
	fs.StringVar(&flags.NftBinary, "nft-binary", "", "path to nft binary (default /usr/sbin/nft)")
	fs.StringVar(&flags.Target, "target", "", "prefix-loader target: frr|file|iosxe|gobgp-feed|ocserv (default frr)")
	flags.Breaker.register(fs)
	RegisterFeedFlags(fs, flags)
	fs.StringVar(&flags.TargetOutput, "target-output", "", "output path; '-' writes to stdout without --manifest-out")
	registerIOSXEFlags(fs, flags)
	fs.DurationVar(&flags.RefreshInterval, "refresh-interval", 0,
		"when >0, re-run the work pipeline on an internal ticker (daemon mode); 0 runs once")
}

const (
	breakerDirFlag    = "circuit-breaker-state-dir"
	bgpToolsCacheFlag = "bgptools-cache-dir"
)

func (b *BreakerFlags) register(fs *flag.FlagSet) {
	fs.BoolVar(&b.Enabled, "circuit-breaker", false, "check target covers against committed baselines")
	fs.StringVar(&b.StateDir, breakerDirFlag, "/var/lib/georoute/circuit-breaker", "private baseline directory")
	b.MaxDropRatio = big.NewRat(1, 10)
	fs.Func("circuit-breaker-max-drop-ratio", "maximum removed address fraction (num/den, default 1/10)",
		func(raw string) error { return parseBreakerRatio(raw, &b.MaxDropRatio) })
	fs.Func("circuit-breaker-max-churn-ratio", "maximum changed address fraction (num/den, empty disables)",
		func(raw string) error {
			if raw == "" {
				b.MaxChurnRatio = nil

				return nil
			}

			return parseBreakerRatio(raw, &b.MaxChurnRatio)
		})
	fs.DurationVar(&b.MaxBaselineAge, "circuit-breaker-max-baseline-age", 0, "maximum baseline age (0 disables)")
	fs.StringVar(&b.ColdStart, "circuit-breaker-cold-start", string(cover.BreakerColdStartFail),
		"missing baseline policy: fail or seed")
	fs.BoolVar(&b.Override, "circuit-breaker-override", false, "allow overridable trips for one run")
}

func parseBreakerRatio(raw string, dst **big.Rat) error {
	if !fractionPattern.MatchString(raw) {
		return fmt.Errorf("%w: expected num/den", ErrInvalidStartup)
	}
	ratio, ok := new(big.Rat).SetString(raw)
	if !ok {
		return fmt.Errorf("%w: invalid fraction", ErrInvalidStartup)
	}
	*dst = ratio

	return nil
}

func (f *Flags) breakerThresholds() cover.BreakerThresholds {
	return cover.BreakerThresholds{
		Key: cover.BreakerKey{
			Country:  strings.ToUpper(f.Country),
			Target:   f.Target,
			Instance: cover.DefaultBreakerInstance,
			Family:   cover.FamilyIPv4,
			Policy:   cover.BreakerPolicyAggregate,
		},
		MaxDropRatio:   f.Breaker.MaxDropRatio,
		MaxChurnRatio:  f.Breaker.MaxChurnRatio,
		MaxBaselineAge: f.Breaker.MaxBaselineAge,
		ColdStart:      cover.BreakerMode(f.Breaker.ColdStart),
		Override:       f.Breaker.Override,
	}
}

func (f *Flags) validateBreaker() error {
	if !f.Breaker.Enabled {
		return nil
	}
	if strings.TrimSpace(f.Breaker.StateDir) == "" {
		return fmt.Errorf("%w: empty --%s", ErrInvalidStartup, breakerDirFlag)
	}
	if f.Breaker.Override && f.RefreshInterval > 0 {
		return fmt.Errorf("%w: --circuit-breaker-override requires a oneshot run", ErrInvalidStartup)
	}
	if err := f.breakerThresholds().ValidateLimits(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidStartup, err)
	}

	return nil
}

// RegisterFeedFlags binds GoBGP, ocserv and offline artifact flags onto fs.
func RegisterFeedFlags(fs *flag.FlagSet, f *Flags) {
	f.RegisterArtifacts(fs)
	registerOcserv(fs, f)
	var mode, alias string
	bindMode := func(name, usage string, current, other *string) {
		fs.Func(name, usage, func(value string) error {
			if value == "" {
				return fmt.Errorf("%w: empty --%s", ErrInvalidStartup, name)
			}
			if *other != "" && *other != value {
				return fmt.Errorf("%w: --mode and --target-mode must agree", ErrInvalidStartup)
			}
			*current = value
			f.TargetMode = value

			return nil
		})
	}
	bindMode("mode", "target mode: render|apply (default apply)", &mode, &alias)
	bindMode("target-mode", "alias for --mode", &alias, &mode)
	fs.StringVar(&f.GoBGPSchemaVersion, "gobgp-schema-version", "", "GoBGP schema: 1 (default) or 2")
	fs.StringVar(&f.GoBGPFormat, "gobgp-format", "", "GoBGP format: json (default) or ndjson (schema 2 only)")
	fs.StringVar(&f.GoBGPCommunityASN, "gobgp-community-asn", "", "schema 2 community ASN (1..65534)")
	fs.StringVar(&f.GoBGPNextHopV4, "gobgp-next-hop-v4", "", "schema 2 IPv4 next hop")
	fs.StringVar(&f.GoBGPNextHopV6, "gobgp-next-hop-v6", "", "schema 2 IPv6 next hop")
	fs.StringVar(&f.GoBGPPolicyNextHops, "gobgp-policy-next-hops", "", "schema 2 comma-separated policy=address overrides")
	fs.StringVar(&f.GoBGPCommunity, "gobgp-community", "", "comma-separated standard BGP communities")
	fs.StringVar(&f.GoBGPLocalPref, "gobgp-local-pref", "", "decimal uint32 local preference")
	fs.StringVar(&f.GoBGPNextHop, "gobgp-next-hop", "", "IPv4 or IPv6 next hop")
	fs.StringVar(&f.GoBGPFamily, "gobgp-family", gobgp.FamilyAll, "address family to emit: all|ipv4|ipv6")
	fs.StringVar(&f.GoBGPExcludeFile, "gobgp-exclude-file", "", "protected CIDRs, one per line")
}

func registerIOSXEFlags(fs *flag.FlagSet, flags *Flags) {
	fs.StringVar(&flags.IOSXEFamily, "iosxe-family", cover.FamilyIPv4,
		"IOS XE families: ipv4|ipv6|all (apply requires ipv4)")
	fs.StringVar(&flags.IOSXEPrefixListV6, "iosxe-prefix-list-v6", "", "IOS XE IPv6 prefix-list name")
	fs.StringVar(&flags.IOSXERouteMapV6, "iosxe-route-map-v6", "", "IOS XE IPv6 outbound route-map")
	fs.StringVar(&flags.IOSXEStaticNextHopV6, "iosxe-static-next-hop-v6", "", "IOS XE IPv6 static next hop")
	fs.StringVar(&flags.IOSXEStaticRouteMapV6, "iosxe-static-route-map-v6", "", "IOS XE IPv6 redistribution route-map")
	fs.StringVar(&flags.IOSXEStaticRouteNameV6, "iosxe-static-route-name-v6", "", "IOS XE IPv6 static route name")
	fs.StringVar(&flags.IOSXEVRFLeakRouteMapV6, "iosxe-vrf-leak-route-map-v6", "", "IOS XE IPv6 VRF leak route-map")
	fs.StringVar(&flags.IOSXEExcludeFile, "iosxe-exclude-file", "", "IOS XE protected CIDR file")
	fs.StringVar(&flags.IOSXEMgmtCIDRs, "iosxe-mgmt-cidrs", "", "IOS XE management CIDRs or absolute file path")
	fs.StringVar(&flags.IOSXEPrefixList, "iosxe-prefix-list", "", "IOS XE prefix-list name")
	fs.StringVar(&flags.IOSXERouteMap, "iosxe-route-map", "", "IOS XE route-map name")
	fs.StringVar(&flags.IOSXEStaticNextHop, "iosxe-static-next-hop", "",
		"IOS XE static route IPv4 next-hop used to originate generated prefixes")
	fs.StringVar(&flags.IOSXEStaticRouteMap, "iosxe-static-route-map", "",
		"IOS XE route-map name for redistribute static")
	fs.StringVar(&flags.IOSXEStaticRouteName, "iosxe-static-route-name", "",
		"IOS XE static route name for generated routes")
	fs.StringVar(&flags.IOSXEBGPAS, "iosxe-bgp-as", "",
		"IOS XE BGP AS used to render redistribute static route-map")
	fs.StringVar(&flags.IOSXESSHHost, "iosxe-ssh-host", "", "IOS XE SSH host for apply mode")
	fs.StringVar(&flags.IOSXESSHUser, "iosxe-ssh-user", "", "IOS XE SSH username for apply mode")
	fs.StringVar(&flags.IOSXESSHKeyFile, "iosxe-ssh-key-file", "", "IOS XE 0600 SSH private key file")
	fs.StringVar(&flags.IOSXEKnownHostsFile, "iosxe-known-hosts-file", "", "IOS XE SSH known_hosts file")
	fs.StringVar(&flags.IOSXEVRFLeakRouteMap, "iosxe-vrf-leak-route-map", "",
		"optional IOS XE route-map name used to leak generated prefixes into a VRF")
	fs.IntVar(&flags.IOSXESSHPort, "iosxe-ssh-port", 0, "IOS XE SSH port (default 22)")
	fs.DurationVar(&flags.IOSXESSHTimeout, "iosxe-ssh-timeout", 0, "IOS XE SSH timeout (default 30s)")
	fs.IntVar(&flags.IOSXERouteMapSeq, "iosxe-route-map-seq", 0, "IOS XE route-map permit sequence (default 10)")
	fs.IntVar(&flags.IOSXERouteMapDenySeq, "iosxe-route-map-deny-seq", 0,
		"IOS XE route-map deny sequence (default 9999)")
	fs.IntVar(&flags.IOSXEVRFLeakRouteMapSeq, "iosxe-vrf-leak-route-map-seq", 0,
		"IOS XE VRF leak route-map permit sequence (default 20)")
	fs.IntVar(&flags.IOSXEStaticTag, "iosxe-static-tag", 0, "optional IOS XE static route tag")
	fs.IntVar(&flags.IOSXEApplyMaxPrefixes, "iosxe-apply-max-prefixes", iosxe.DefaultApplyMaxPrefixes,
		"maximum IPv4 prefixes allowed in IOS XE apply mode")
	fs.Func("iosxe-revert-timer", "IOS XE rollback timer in minutes (1..120, default 5)", func(raw string) error {
		n, err := strconv.Atoi(raw)
		if err != nil || n < iosxe.MinRevertTimerMinutes || n > iosxe.MaxRevertTimerMinutes {
			return fmt.Errorf("%w: --iosxe-revert-timer must be in 1..120", ErrInvalidStartup)
		}
		flags.IOSXERevertTimerMinutes = n
		return nil
	})
	fs.BoolVar(&flags.IOSXEAllowUnsafeNoRevert, "iosxe-unsafe-no-revert-timer", false,
		"disable IOS XE automatic rollback for emergency use")
	fs.BoolVar(&flags.IOSXESaveConfig, "iosxe-save-config", false, "write memory after IOS XE apply postcheck")
	fs.BoolVar(&flags.IOSXEReplacePrefixList, "iosxe-replace-prefix-list", false,
		"render 'no ip prefix-list <name>' before IOS XE prefix-list entries")
}

// ApplyDefaults fills country-derived and runtime defaults when unset.
func (f *Flags) ApplyDefaults() {
	cc := strings.ToUpper(f.Country)
	ccLower := strings.ToLower(f.Country)
	f.applyBaseDefaults(cc, ccLower)
	f.applyRuntimeDefaults(ccLower)
	f.applyTargetDefaults()
	f.applyIOSXEDefaults(cc)
}

func (f *Flags) applyBaseDefaults(cc, ccLower string) {
	if f.Source == "" {
		f.Source = SourceRIPE
	}
	if f.FRRConf == "" {
		f.FRRConf = frr.DefaultConfPath
	}
	if f.FRRReloadMode == "" {
		f.FRRReloadMode = frr.DefaultReloadMode
	}
	if f.VtyshBinary == "" {
		f.VtyshBinary = frr.DefaultVtyshBinary
	}
	if f.RouteMap == "" {
		f.RouteMap = "MARK-" + cc + "-EXIT"
	}
	if f.NftSetV4 == "" {
		f.NftSetV4 = ccLower + "_v4"
	}
	if f.NftSetV6 == "" {
		f.NftSetV6 = ccLower + "_v6"
	}
	if f.MarkerPrefix == "" {
		f.MarkerPrefix = cc + "-FEED"
	}
	if f.FeedURL == "" {
		f.FeedURL = ripe.FeedURL(cc)
	}
	if f.LockFile == "" {
		f.LockFile = "/run/georoute-" + ccLower + ".lock"
	}
	if f.CacheFile == "" {
		f.CacheFile = "/var/lib/georoute/feed-" + ccLower + ".json.gz"
	}
}

func registerCacheDurations(fs *flag.FlagSet, flags *Flags) {
	fs.DurationVar(&flags.CacheMaxAge, "cache-max-age", 0, "legacy provider refresh TTL and fallback age")
	fs.DurationVar(&flags.CacheRefreshTTL, "cache-refresh-ttl", 0, "provider refresh TTL (except VRPs)")
	fs.Func("cache-max-stale-age", "maximum fallback age (default 168h, 0 disables)", func(raw string) error {
		age, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("parse stale age: %w", err)
		}
		flags.CacheMaxStaleAge = age
		flags.staleDisabled = age == 0

		return nil
	})
}

func (f *Flags) applyRuntimeDefaults(ccLower string) {
	if f.RunTimeout == 0 {
		f.RunTimeout = DefaultRunTimeout
	}
	if f.CacheRefreshTTL == 0 {
		f.CacheRefreshTTL = f.CacheMaxAge
	}
	if f.CacheMaxStaleAge == 0 {
		f.CacheMaxStaleAge = f.CacheMaxAge
	}
	if f.CacheMaxStaleAge == 0 && !f.staleDisabled {
		f.CacheMaxStaleAge = DefaultCacheMaxAge
	}
	if f.LastSuccessFile == "" {
		f.LastSuccessFile = "/var/lib/georoute/last-success-" + ccLower
	}
	if f.ReadyMaxAge == 0 {
		f.ReadyMaxAge = DefaultReadyMaxAge
	}
	if f.LogFormat == "" {
		f.LogFormat = telemetry.LogFormatText
	}
	if f.LogLevel == "" {
		f.LogLevel = telemetry.DefaultLogLevel
	}
	f.applyTimeoutAndRetryDefaults()
}

func (f *Flags) applyTimeoutAndRetryDefaults() {
	if f.HTTPTimeout == 0 {
		f.HTTPTimeout = DefaultHTTPTimeout
	}
	if f.FRRReloadTimeout == 0 {
		f.FRRReloadTimeout = frr.DefaultReloadTimeout
	}
	if f.NftTimeout == 0 {
		f.NftTimeout = frr.DefaultNftTimeout
	}
	if f.RetryAttempts == 0 {
		f.RetryAttempts = DefaultRetryAttempts
	}
	if f.RetryBaseDelay == 0 {
		f.RetryBaseDelay = DefaultRetryBaseDelay
	}
}

func (f *Flags) applyTargetDefaults() {
	if f.FRRReloadScript == "" {
		f.FRRReloadScript = frr.ResolveReloadScript()
	}
	if f.NftBinary == "" {
		f.NftBinary = frr.DefaultNftBinary
	}
	if f.Target == "" {
		f.Target = DefaultTarget
	}
	if f.TargetMode == "" {
		f.TargetMode = DefaultTargetMode
	}
	if f.TargetOutput == "" {
		f.TargetOutput = TargetOutputStdout
	}
	if f.Target == TargetOcserv && f.OcservFamily == "" {
		f.OcservFamily = cover.FamilyAll
	}
	if f.Target == TargetOcserv && f.OcservMaxNoRoutes == "" {
		f.OcservMaxNoRoutes = "64"
	}
	if f.GoBGPFamily == "" {
		f.GoBGPFamily = gobgp.FamilyAll
	}
}

func (f *Flags) applyIOSXEDefaults(cc string) {
	cfg := f.IOSXEConfig()
	iosxe.ApplyCountryDefaults(&cfg, cc, f.Target == TargetIOSXE)
	if f.Target == TargetIOSXE {
		f.IOSXEFamily = cfg.Family
		f.IOSXEPrefixListV6 = cfg.PrefixListV6
		f.IOSXERouteMapV6 = cfg.RouteMapV6
		f.IOSXEStaticRouteMapV6 = cfg.StaticRouteMapV6
		f.IOSXEStaticRouteNameV6 = cfg.StaticRouteNameV6
	}
	f.IOSXEPrefixList = cfg.PrefixList
	f.IOSXERouteMap = cfg.RouteMap
	f.IOSXEStaticRouteMap = cfg.StaticRouteMap
	f.IOSXEStaticRouteName = cfg.StaticRouteName
	f.IOSXERouteMapSeq = cfg.RouteMapSeq
	f.IOSXERouteMapDenySeq = cfg.RouteMapDenySeq
	f.IOSXEVRFLeakRouteMapSeq = cfg.VRFLeakRouteMapSeq
	f.IOSXESSHTimeout = cfg.SSHTimeout
	f.IOSXESSHPort = cfg.SSHPort
	f.IOSXERevertTimerMinutes = cfg.RevertTimerMinutes
}

// FRRConfig builds the vertical-slice frr.Config from Flags.
func (f *Flags) FRRConfig() frr.Config {
	return frr.Config{
		ConfPath:      f.FRRConf,
		ReloadMode:    f.FRRReloadMode,
		VtyshBinary:   f.VtyshBinary,
		ReloadScript:  f.FRRReloadScript,
		NftBinary:     f.NftBinary,
		RouteMap:      f.RouteMap,
		MarkerPrefix:  f.MarkerPrefix,
		NftSetV4:      f.NftSetV4,
		NftSetV6:      f.NftSetV6,
		TargetMode:    f.TargetMode,
		ReloadTimeout: f.FRRReloadTimeout,
		NftTimeout:    f.NftTimeout,
		ReloadOK:      f.ReloadOK,
		DryRun:        f.DryRun,
		Force:         f.Force,
		UpdateNft:     f.UpdateNft,
	}
}

// GoBGPConfig builds the vertical-slice gobgp.Config from Flags.
func (f *Flags) GoBGPConfig() gobgp.Config {
	return gobgp.Config{
		CommunityASN: f.GoBGPCommunityASN, NextHopV4: f.GoBGPNextHopV4,
		NextHopV6: f.GoBGPNextHopV6, PolicyNextHops: f.GoBGPPolicyNextHops,
		Country:     f.Country,
		TargetMode:  f.TargetMode,
		Community:   f.GoBGPCommunity,
		LocalPref:   f.GoBGPLocalPref,
		NextHop:     f.GoBGPNextHop,
		Family:      f.GoBGPFamily,
		ExcludeFile: f.GoBGPExcludeFile,
	}
}

// IOSXEConfig builds the vertical-slice iosxe.Config from Flags.
func (f *Flags) IOSXEConfig() iosxe.Config {
	return iosxe.Config{
		Family:             f.IOSXEFamily,
		PrefixListV6:       f.IOSXEPrefixListV6,
		RouteMapV6:         f.IOSXERouteMapV6,
		StaticNextHopV6:    f.IOSXEStaticNextHopV6,
		StaticRouteMapV6:   f.IOSXEStaticRouteMapV6,
		StaticRouteNameV6:  f.IOSXEStaticRouteNameV6,
		VRFLeakRouteMapV6:  f.IOSXEVRFLeakRouteMapV6,
		ExcludeFile:        f.IOSXEExcludeFile,
		MgmtCIDRs:          f.IOSXEMgmtCIDRs,
		TargetMode:         f.TargetMode,
		PrefixList:         f.IOSXEPrefixList,
		RouteMap:           f.IOSXERouteMap,
		StaticNextHop:      f.IOSXEStaticNextHop,
		StaticRouteMap:     f.IOSXEStaticRouteMap,
		StaticRouteName:    f.IOSXEStaticRouteName,
		BGPAS:              f.IOSXEBGPAS,
		VRFLeakRouteMap:    f.IOSXEVRFLeakRouteMap,
		SSHHost:            f.IOSXESSHHost,
		SSHUser:            f.IOSXESSHUser,
		SSHKeyFile:         f.IOSXESSHKeyFile,
		KnownHostsFile:     f.IOSXEKnownHostsFile,
		SSHTimeout:         f.IOSXESSHTimeout,
		SSHPort:            f.IOSXESSHPort,
		RouteMapSeq:        f.IOSXERouteMapSeq,
		RouteMapDenySeq:    f.IOSXERouteMapDenySeq,
		VRFLeakRouteMapSeq: f.IOSXEVRFLeakRouteMapSeq,
		StaticTag:          f.IOSXEStaticTag,
		ApplyMaxPrefixes:   f.IOSXEApplyMaxPrefixes,

		RevertTimerMinutes:  f.IOSXERevertTimerMinutes,
		AllowUnsafeNoRevert: f.IOSXEAllowUnsafeNoRevert,
		SaveConfig:          f.IOSXESaveConfig,
		ReplacePrefixList:   f.IOSXEReplacePrefixList,
	}
}

func (f *Flags) sourcePolicy(m *telemetry.Metrics) providers.Policy {
	return providers.Policy{
		OnStale:           m.IncProviderCacheStale,
		Retry:             sourcehttp.Retry{Attempts: f.RetryAttempts, BaseDelay: f.RetryBaseDelay},
		MaxStaleAge:       f.CacheMaxStaleAge,
		AllowTLS12Sources: f.AllowTLS12Sources,
	}
}

func (f *Flags) ripeOptions(version string, m *telemetry.Metrics) ripe.FetchOpts {
	return ripe.FetchOpts{
		URL:               f.FeedURL,
		CachePath:         f.CacheFile,
		UserAgent:         userAgentString(version),
		CacheMaxAge:       f.CacheMaxStaleAge,
		RetryAttempts:     f.RetryAttempts,
		RetryBaseDelay:    f.RetryBaseDelay,
		HTTPTimeout:       f.HTTPTimeout,
		ReadOnly:          f.DryRun,
		AllowTLS12Sources: f.AllowTLS12Sources,
		OnStale:           m.IncProviderCacheStale,
	}
}

// BGPToolsConfig builds the vertical-slice bgptools.Config from Flags.
func (f *Flags) BGPToolsConfig(m *telemetry.Metrics) bgptools.Config {
	return bgptools.Config{
		Policy:      f.sourcePolicy(m),
		ASNs:        f.BGPToolsASNs,
		UserAgent:   f.BGPToolsAgent,
		CacheDir:    f.BGPToolsCache,
		OutputPath:  f.BGPToolsOutput,
		HTTPTimeout: f.HTTPTimeout,
		CacheTTL:    f.CacheRefreshTTL,
		Merge:       f.BGPToolsMerge,
		DryRun:      f.DryRun,
		AutoASNs:    f.Multi.BGPToolsAutoCountryASNs,
	}
}

// ValidateCountry checks that country matches the two-letter ASCII alpha-2
// format and rejects reserved synthetic ("OT") and unallocated ("ZZ") codes.
func ValidateCountry(country string) error {
	if !asciiCountryPattern.MatchString(country) {
		return fmt.Errorf("%w: %q (must match ^[A-Za-z]{2}$)", ErrInvalidCountry, country)
	}
	if strings.EqualFold(country, provenance.SyntheticForeignCountry) ||
		strings.EqualFold(country, provenance.UnallocatedCountry) {
		return fmt.Errorf("%w: reserved country code %q is not routable", ErrInvalidCountry, country)
	}

	return nil
}

func (f *Flags) validateSignedDestination() error {
	if f.ManifestOut != "" && (f.TargetOutput == "" || f.TargetOutput == TargetOutputStdout) {
		return fmt.Errorf("%w: --manifest-out requires a file for --target-output", ErrInvalidStartup)
	}

	return nil
}

// ValidateStartup checks country, source, timeout, and target flag invariants before runtime starts.
func ValidateStartup(f Flags) error {
	if err := validateHTTPFlags(context.Background(), f); err != nil {
		return err
	}

	return validateStartup(&f, nil)
}

func validateHTTPFlags(ctx context.Context, f Flags) error {
	if err := f.validateControl(); err != nil {
		return err
	}
	if err := validateDaemonMode(f); err != nil {
		return err
	}
	if f.EnablePprof {
		if _, err := telemetry.ParsePprofAddr(f.HTTPAddr); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidStartup, err)
		}

		return nil
	}
	if f.HTTPAddr == "" {
		return nil
	}
	_, port, err := net.SplitHostPort(f.HTTPAddr)
	if err != nil {
		return fmt.Errorf("%w: --http-addr: %w", ErrInvalidStartup, err)
	}
	if port == "" {
		return fmt.Errorf("%w: --http-addr requires a port", ErrInvalidStartup)
	}
	if _, err = net.DefaultResolver.LookupPort(ctx, "tcp", port); err != nil {
		return fmt.Errorf("%w: --http-addr: %w", ErrInvalidStartup, err)
	}

	return nil
}

func validateDaemonMode(f Flags) error {
	if f.RefreshInterval < 0 {
		return fmt.Errorf("%w: --refresh-interval must not be negative", ErrInvalidStartup)
	}
	if f.HTTPAddr != "" && f.RefreshInterval == 0 {
		return fmt.Errorf("%w: --http-addr requires a positive --refresh-interval", ErrInvalidStartup)
	}
	if f.EnablePprof && f.HTTPAddr == "" {
		return fmt.Errorf("%w: %w", ErrInvalidStartup, telemetry.ErrPprofAddress)
	}

	return nil
}

func strictIOSXEOption(name string) bool {
	switch name {
	case "iosxe-unsafe-no-revert-timer", "iosxe-family", "iosxe-prefix-list-v6", "iosxe-route-map-v6",
		"iosxe-static-next-hop-v6", "iosxe-static-route-map-v6", "iosxe-static-route-name-v6",
		"iosxe-vrf-leak-route-map-v6", "iosxe-exclude-file", "iosxe-mgmt-cidrs":
		return true
	}
	return false
}

func validateExplicitArtifactFlags(fs *flag.FlagSet) error {
	if fs == nil {
		return nil
	}
	var err error
	fs.Visit(func(opt *flag.Flag) {
		if strictIOSXEOption(opt.Name) && strings.TrimSpace(opt.Value.String()) == "" {
			err = fmt.Errorf("%w: empty --%s", ErrInvalidStartup, opt.Name)
		}
		switch opt.Name {
		case "otlp-timeout", "otlp-metric-interval", "otlp-queue-size", "otlp-service-name", "otlp-protocol":
			if opt.Value.String() == "" || ((opt.Name != "otlp-service-name") &&
				(opt.Value.String() == "0" || opt.Value.String() == "0s")) {
				err = fmt.Errorf("%w: invalid --%s", ErrInvalidStartup, opt.Name)
			}
		case "gobgp-community", "gobgp-next-hop":
			if version := fs.Lookup("gobgp-schema-version"); version != nil && version.Value.String() == "2" {
				err = fmt.Errorf("%w: --%s requires schema 1", ErrInvalidStartup, opt.Name)
			}
		case "target", "gobgp-schema-version", "gobgp-format", "gobgp-community-asn",
			"gobgp-next-hop-v4", "gobgp-next-hop-v6", "gobgp-policy-next-hops":
			if opt.Value.String() == "" {
				err = fmt.Errorf("%w: empty --%s", ErrInvalidStartup, opt.Name)
			}
		}
	})

	return err
}

func validateStartup(f *Flags, fs *flag.FlagSet) error {
	if err := f.OTLP.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidStartup, err)
	}
	if err := validateExplicitArtifactFlags(fs); err != nil {
		return err
	}
	if err := ValidateCountry(f.Country); err != nil {
		return err
	}
	if err := validateSourceFlags(*f, fs); err != nil {
		return err
	}
	if err := validateTimingAndReloadFlags(*f); err != nil {
		return err
	}

	f.ApplyDefaults()
	if err := f.CheckArtifactPaths(); err != nil {
		return err
	}

	return validateEffectiveTargetFlags(*f)
}

func (f *Flags) validateCoverSelection() error {
	if err := f.validateSchemaFlags(); err != nil {
		return err
	}
	if (f.GoBGPSchemaVersion != "" || f.GoBGPFormat != "") && f.Target != TargetGoBGPFeed {
		return fmt.Errorf("%w: expected --target=gobgp-feed", ErrInvalidStartup)
	}
	if f.GoBGPSchemaVersion == "2" {
		if err := f.validateV2PolicyFilter(); err != nil {
			return err
		}
	}
	if IsMultiSourceMode(*f) {
		return nil
	}
	if f.GoBGPSchemaVersion != "2" && f.Source != SourceIPIntel && f.Multi.GoBGPPolicyFilter != "" {
		return fmt.Errorf("%w: --gobgp-policy-filter requires multi-source or ipintel", ErrInvalidStartup)
	}

	return f.rejectMultiSourceGuards(nil)
}

func validateSourceFlags(f Flags, fs *flag.FlagSet) error {
	if err := f.validateCoverSelection(); err != nil {
		return err
	}
	if IsMultiSourceMode(f) {
		return ValidateMultiSourceFlags(f)
	}
	if err := f.rejectMultiSourceGuards(fs); err != nil {
		return err
	}
	switch f.Source {
	case "", SourceRIPE:
		if f.IPIntelURL != "" || f.IPIntelTokenFile != "" || f.IPIntelCAFile != "" || f.IPIntelBlocklists != "" {
			return fmt.Errorf("%w: --ipintel-* flags require --source=%s", ErrInvalidIPIntel, SourceIPIntel)
		}

		return nil
	case SourceIPIntel:
		if f.IPIntelURL == "" {
			return fmt.Errorf("%w: --ipintel-url is required", ErrInvalidIPIntel)
		}
		if f.IPIntelTokenFile == "" {
			return fmt.Errorf("%w: --ipintel-token-file is required", ErrInvalidIPIntel)
		}
		if _, err := parsePolicyFilter(f.Multi.GoBGPPolicyFilter); err != nil {
			return err
		}
		if _, err := ipintel.ParseBlocklistNames(f.IPIntelBlocklists); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidIPIntel, err)
		}

		return nil
	default:
		return fmt.Errorf("%w: %q (want %s, %s, or %s)",
			ErrInvalidSource, f.Source, SourceRIPE, SourceIPIntel, SourceMulti)
	}
}

func (f *Flags) rejectMultiSourceGuards(fs *flag.FlagSet) error {
	m := f.Multi
	explicit := make(map[string]bool)
	if fs != nil {
		fs.Visit(func(opt *flag.Flag) { explicit[opt.Name] = true })
	}
	for _, guard := range []struct {
		name string
		set  bool
	}{
		{"blocklist-sources", m.BlocklistSources != ""},
		{"require-dfz-announced", m.RequireDFZAnnounced},
		{"rpki-vrp-source", m.RPKIVRPSource != ""},
		{"asn-catalog", m.ASNCatalogSource != ""},
		{"exclude-provider-types", m.ExcludeProviderTypes != ""},
		{"policy-by-provider", m.PolicyByProvider},
		{"exclude-special-use", m.ExcludeSpecialUse},
		{"exclude-documentation", m.ExcludeDocumentation},
		{"strict-ipv6-global", m.StrictIPv6Global},
	} {
		if f.Target == TargetOcserv &&
			(guard.name == "exclude-special-use" || guard.name == "exclude-documentation" ||
				guard.name == "strict-ipv6-global") {
			continue
		}
		if guard.set || explicit[guard.name] {
			return fmt.Errorf("%w: --%s requires multi-source mode", ErrInvalidStartup, guard.name)
		}
	}

	return nil
}

func validateCacheDurations(f Flags) error {
	if f.CacheMaxAge < 0 || f.CacheRefreshTTL < 0 || f.CacheMaxStaleAge < 0 {
		return fmt.Errorf("%w: cache durations must not be negative", ErrInvalidStartup)
	}

	return nil
}

func validateTimingAndReloadFlags(f Flags) error {
	if f.RunTimeout <= 0 || f.FRRReloadTimeout <= 0 {
		return fmt.Errorf("%w: run and frr-reload timeouts must be positive", ErrInvalidStartup)
	}
	if err := frr.ValidateReloadMode(f.FRRReloadMode); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidStartup, err)
	}
	if err := validateCacheDurations(f); err != nil {
		return err
	}
	if f.HTTPTimeout < 0 || f.NftTimeout < 0 || f.ReadyMaxAge < 0 ||
		f.RetryBaseDelay < 0 || f.IOSXESSHTimeout < 0 {
		return fmt.Errorf("%w: durations must not be negative", ErrInvalidStartup)
	}
	if f.RetryAttempts < 0 || f.IOSXEApplyMaxPrefixes < 0 || f.IOSXEStaticTag < 0 {
		return fmt.Errorf("%w: counts and tags must not be negative", ErrInvalidStartup)
	}

	return nil
}

func validateEffectiveTargetFlags(f Flags) error {
	switch f.Target {
	case TargetFRR:
		if err := frr.ValidateMode(f.TargetMode); err != nil {
			return fmt.Errorf("%w: %w", ErrUnsupportedTargetMode, err)
		}
		if err := frr.ValidateIdentifiers(f.FRRConfig()); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidStartup, err)
		}

		return nil
	case TargetOcserv:
		return f.validateOcserv()
	case TargetFile:
		return validateFileTargetMode(f.TargetMode)
	case TargetGoBGPFeed:
		if f.GoBGPSchemaVersion == "2" {
			_, _, err := gobgp.ValidateV2(f.GoBGPConfig())
			if err != nil {
				return fmt.Errorf("%w: %w", ErrInvalidStartup, err)
			}
			return nil
		}
		_, err := gobgp.Validate(f.GoBGPConfig())
		if errors.Is(err, gobgp.ErrUnsupportedMode) {
			return fmt.Errorf("%w: %w", ErrUnsupportedTargetMode, err)
		}
		if err != nil {
			return fmt.Errorf("validate gobgp feed flags: %w", err)
		}

		return nil
	case TargetIOSXE:
		err := iosxe.Validate(f.IOSXEConfig())
		if errors.Is(err, iosxe.ErrUnsupportedMode) {
			return fmt.Errorf("%w: %w", ErrUnsupportedTargetMode, err)
		}
		if err != nil {
			return fmt.Errorf("%w: validate iosxe flags: %w", ErrInvalidStartup, err)
		}

		return nil
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedTarget, f.Target)
	}
}

func validateFileTargetMode(mode string) error {
	if mode == TargetModeRender {
		return nil
	}

	return fmt.Errorf("%w: target %q only supports %q", ErrUnsupportedTargetMode, TargetFile, TargetModeRender)
}

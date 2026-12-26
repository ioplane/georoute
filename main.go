// Command georoute fetches a country prefix list from RIPE Stat or an IP
// intelligence snapshot, aggregates it into a minimal CIDR cover, updates
// nftables sets and FRR BGP blocks (or renders/applies target artifacts),
// and reloads FRR only when the resulting configuration changes.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ioplane/georoute/internal/cover"
)

const (
	defaultFRRConf          = "/etc/frr/frr.conf"
	defaultFRRReloadMode    = "reload"
	defaultRunTimeout       = 5 * time.Minute
	defaultCacheMaxAge      = 7 * 24 * time.Hour
	defaultReadyMaxAge      = 24 * time.Hour
	defaultHTTPTimeout      = 60 * time.Second
	defaultFrrReloadTimeout = 3 * time.Minute
	defaultNftTimeout       = 30 * time.Second
	shutdownTimeout         = 10 * time.Second
	sampleLines             = 5
	hashPreviewChars        = 12
	maxBodyBytes            = 32 << 20 // cap RIPE Stat JSON at 32 MiB
	defaultRetryAttempts    = 3
	defaultRetryBaseDelay   = 2 * time.Second
	configFileMode          = 0o640
	lockFileMode            = 0o644
	limitErrorBody          = 4096
	maxRedirects            = 5
	ipv4Bits                = 32
	ipv6Bits                = 128
	uint64Bits              = 64
	ipv6HalfBytes           = 8
	rangePartsCount         = 2
	defaultFrrReloadScript  = "/usr/lib/frr/frr-reload.py"
	rhelFrrReloadScript     = "/usr/libexec/frr/frr-reload.py"
	defaultNftBinary        = "/usr/sbin/nft"
	nftTable                = "inet pbr"
	envPATH                 = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"
	feedURLTemplate         = "https://stat.ripe.net/data/country-resource-list/data.json" +
		"?resource=%s&v4_format=prefix&sourceapp=ioplane-georoute"
)

// version is overwritten at link time via `-X main.version=…` in GoReleaser,
// Containerfile, or Makefile. The literal "dev" is the unstamped fallback.
var version = "dev"

var (
	errBadStatus      = errors.New("RIPE Stat status not ok")
	errHTTP           = errors.New("RIPE Stat HTTP error")
	errBeginMissing   = errors.New("begin marker not found in FRR config")
	errEndMissing     = errors.New("end marker not found or misplaced in FRR config")
	errLocked         = errors.New("another georoute run holds the lock")
	errInvalidStartup = errors.New("invalid startup flag configuration")
	nftIdentPattern   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

type ripeResources struct {
	IPv4 []string `json:"ipv4"`
	IPv6 []string `json:"ipv6"`
}

type ripeData struct {
	Resources ripeResources `json:"resources"`
}

type ripeResp struct {
	Status string   `json:"status"`
	Data   ripeData `json:"data"`
}

func main() {
	os.Exit(realMain())
}

type cliFlags struct {
	artifactFlags

	source                  string
	ipintelURL              string
	ipintelTokenFile        string
	ipintelCAFile           string
	ipintelBlocklists       string
	frrReloadMode           string
	vtyshBinary             string
	bgpToolsASNs            string
	bgpToolsAgent           string
	bgpToolsCache           string
	bgpToolsOutput          string
	frrConf                 string
	lockFile                string
	country                 string
	routeMap                string
	nftSetV4                string
	nftSetV6                string
	markerPrefix            string
	feedURL                 string
	extrasV4File            string
	extrasV6File            string
	cacheFile               string
	httpAddr                string
	lastSuccessFile         string
	logFormat               string
	logLevel                string
	frrReloadScript         string
	nftBinary               string
	target                  string
	targetMode              string
	targetOutput            string
	gobgpCommunity          string
	gobgpLocalPref          string
	gobgpNextHop            string
	gobgpFamily             string
	gobgpExcludeFile        string
	iosxePrefixList         string
	iosxeRouteMap           string
	iosxeStaticNextHop      string
	iosxeStaticRouteMap     string
	iosxeStaticRouteName    string
	iosxeBGPAS              string
	iosxeSSHHost            string
	iosxeSSHUser            string
	iosxeSSHKeyFile         string
	iosxeKnownHostsFile     string
	iosxeVRFLeakRouteMap    string
	multi                   multiSourceFlags
	runTimeout              time.Duration
	cacheMaxAge             time.Duration
	readyMaxAge             time.Duration
	httpTimeout             time.Duration
	frrReloadTimeout        time.Duration
	nftTimeout              time.Duration
	iosxeSSHTimeout         time.Duration
	retryBaseDelay          time.Duration
	refreshInterval         time.Duration
	retryAttempts           int
	iosxeSSHPort            int
	iosxeRouteMapSeq        int
	iosxeRouteMapDenySeq    int
	iosxeVRFLeakRouteMapSeq int
	iosxeStaticTag          int
	iosxeApplyMaxPrefixes   int
	bgpToolsMerge           bool
	iosxeSaveConfig         bool
	reloadOK                bool
	dryRun                  bool
	force                   bool
	updateNft               bool
	iosxeReplacePrefixList  bool
	enablePprof             bool
}

// applyDefaults fills country-dependent and runtime fields when not overridden
// on the CLI or environment.
func (f *cliFlags) applyDefaults() {
	cc := strings.ToUpper(f.country)
	ccLower := strings.ToLower(f.country)
	f.applyBaseDefaults(cc, ccLower)
	f.applyRuntimeDefaults(ccLower)
	f.applyTargetDefaults()
	f.applyIOSXETargetDefaults(cc)
	f.applyIOSXEDefaults(cc)
}

func (f *cliFlags) applyBaseDefaults(cc, ccLower string) {
	if f.source == "" {
		f.source = sourceRIPE
	}
	if f.frrConf == "" {
		f.frrConf = defaultFRRConf
	}
	if f.frrReloadMode == "" {
		f.frrReloadMode = defaultFRRReloadMode
	}
	if f.vtyshBinary == "" {
		f.vtyshBinary = defaultVtyshBinary
	}
	if f.routeMap == "" {
		f.routeMap = "MARK-" + cc + "-EXIT"
	}
	if f.nftSetV4 == "" {
		f.nftSetV4 = ccLower + "_v4"
	}
	if f.nftSetV6 == "" {
		f.nftSetV6 = ccLower + "_v6"
	}
	if f.markerPrefix == "" {
		f.markerPrefix = cc + "-FEED"
	}
	if f.feedURL == "" {
		f.feedURL = fmt.Sprintf(feedURLTemplate, cc)
	}
	if f.lockFile == "" {
		f.lockFile = "/run/georoute-" + ccLower + ".lock"
	}
	if f.cacheFile == "" {
		f.cacheFile = "/var/lib/georoute/feed-" + ccLower + ".json.gz"
	}
}

func (f *cliFlags) applyRuntimeDefaults(ccLower string) {
	if f.runTimeout == 0 {
		f.runTimeout = defaultRunTimeout
	}
	if f.cacheMaxAge == 0 {
		f.cacheMaxAge = defaultCacheMaxAge
	}
	if f.lastSuccessFile == "" {
		f.lastSuccessFile = "/var/lib/georoute/last-success-" + ccLower
	}
	if f.readyMaxAge == 0 {
		f.readyMaxAge = defaultReadyMaxAge
	}
	if f.logFormat == "" {
		f.logFormat = logFormatText
	}
	if f.logLevel == "" {
		f.logLevel = defaultLogLevel
	}
	f.applyTimeoutAndRetryDefaults()
}

func (f *cliFlags) applyTimeoutAndRetryDefaults() {
	if f.httpTimeout == 0 {
		f.httpTimeout = defaultHTTPTimeout
	}
	if f.frrReloadTimeout == 0 {
		f.frrReloadTimeout = defaultFrrReloadTimeout
	}
	if f.nftTimeout == 0 {
		f.nftTimeout = defaultNftTimeout
	}
	if f.iosxeSSHTimeout == 0 {
		f.iosxeSSHTimeout = defaultIOSXESSHTimeout
	}
	if f.iosxeSSHPort == 0 {
		f.iosxeSSHPort = defaultIOSXESSHPort
	}
	if f.retryAttempts == 0 {
		f.retryAttempts = defaultRetryAttempts
	}
	if f.retryBaseDelay == 0 {
		f.retryBaseDelay = defaultRetryBaseDelay
	}
}

func (f *cliFlags) applyTargetDefaults() {
	if f.frrReloadScript == "" {
		f.frrReloadScript = resolveFrrReloadScript()
	}
	if f.nftBinary == "" {
		f.nftBinary = defaultNftBinary
	}
	if f.target == "" {
		f.target = defaultTarget
	}
	if f.targetMode == "" {
		f.targetMode = defaultTargetMode
	}
	if f.targetOutput == "" {
		f.targetOutput = targetOutputStdout
	}
	if f.gobgpFamily == "" {
		f.gobgpFamily = gobgpFamilyAll
	}
}

func resolveFrrReloadScript() string {
	_, err := os.Stat(defaultFrrReloadScript)
	if err == nil {
		return defaultFrrReloadScript
	}
	_, err = os.Stat(rhelFrrReloadScript)
	if err == nil {
		return rhelFrrReloadScript
	}

	return defaultFrrReloadScript
}

func (f *cliFlags) applyIOSXETargetDefaults(cc string) {
	if f.iosxePrefixList == "" {
		f.iosxePrefixList = fmt.Sprintf(iosxePrefixListBase, cc)
	}
	if f.target != targetIOSXE {
		return
	}
	if f.iosxeStaticRouteMap == "" {
		f.iosxeStaticRouteMap = fmt.Sprintf(iosxeStaticRouteMapBase, cc)
	}
	if f.iosxeStaticRouteName == "" {
		f.iosxeStaticRouteName = fmt.Sprintf(iosxeStaticRouteNameBase, cc)
	}
}

func (f *cliFlags) applyIOSXEDefaults(cc string) {
	if f.iosxeRouteMap == "" {
		f.iosxeRouteMap = fmt.Sprintf(iosxeRouteMapBase, cc)
	}
	if f.iosxeRouteMapSeq == 0 {
		f.iosxeRouteMapSeq = defaultRouteMapSeq
	}
	if f.iosxeRouteMapDenySeq == 0 {
		f.iosxeRouteMapDenySeq = defaultDenySeq
	}
	if f.iosxeVRFLeakRouteMapSeq == 0 {
		f.iosxeVRFLeakRouteMapSeq = defaultVRFLeakRouteMapSeq
	}
}

// markers returns the four marker comment lines used to delimit per-country
// blocks inside frr.conf — order: beginV4, endV4, beginV6, endV6.
func (f *cliFlags) markers() (string, string, string, string) {
	return "  ! BEGIN-" + f.markerPrefix + "-V4",
		"  ! END-" + f.markerPrefix + "-V4",
		"  ! BEGIN-" + f.markerPrefix + "-V6",
		"  ! END-" + f.markerPrefix + "-V6"
}

func validateStartup(f cliFlags) error {
	err := validateCountry(f.country)
	if err != nil {
		return err
	}
	err = validateSourceFlags(f)
	if err != nil {
		return err
	}
	err = validateTimingAndReloadFlags(f)
	if err != nil {
		return err
	}

	eff := f
	eff.applyDefaults()

	return validateEffectiveTargetFlags(eff)
}

func validateTimingAndReloadFlags(f cliFlags) error {
	if f.runTimeout <= 0 || f.frrReloadTimeout <= 0 {
		return fmt.Errorf("%w: run and frr-reload timeouts must be positive", errInvalidStartup)
	}
	switch f.frrReloadMode {
	case "incremental", "reload", "none":
	default:
		return fmt.Errorf("%w: invalid --frr-reload-mode %q", errInvalidStartup, f.frrReloadMode)
	}
	if f.httpTimeout < 0 || f.nftTimeout < 0 || f.cacheMaxAge < 0 || f.readyMaxAge < 0 ||
		f.retryBaseDelay < 0 || f.refreshInterval < 0 || f.iosxeSSHTimeout < 0 {
		return fmt.Errorf("%w: durations must not be negative", errInvalidStartup)
	}
	if f.retryAttempts < 0 || f.iosxeApplyMaxPrefixes < 0 || f.iosxeStaticTag < 0 {
		return fmt.Errorf("%w: counts and tags must not be negative", errInvalidStartup)
	}

	return nil
}

func validateEffectiveTargetFlags(f cliFlags) error {
	switch f.target {
	case targetFRR:
		err := validateFRRTargetMode(f.targetMode)
		if err != nil {
			return err
		}

		return validateFRRIdentifiers(f)
	case targetFile:
		return validateFileTargetMode(f.targetMode)
	case targetGoBGPFeed:
		_, err := feedAttributes(f)

		return err
	case targetIOSXE:
		return validateIOSXETargetFlags(f)
	default:
		return fmt.Errorf("%w: %q", errUnsupportedTarget, f.target)
	}
}

func validateFRRIdentifiers(f cliFlags) error {
	if !frrName.MatchString(f.routeMap) || !frrName.MatchString(f.markerPrefix) {
		return fmt.Errorf("%w: invalid --route-map or --marker-prefix syntax", errInvalidStartup)
	}
	if !nftIdentPattern.MatchString(f.nftSetV4) || !nftIdentPattern.MatchString(f.nftSetV6) {
		return fmt.Errorf("%w: invalid nft set identifier", errInvalidStartup)
	}
	if f.nftSetV4 == f.nftSetV6 {
		return fmt.Errorf("%w: --nft-set-v4 and --nft-set-v6 must differ", errInvalidStartup)
	}

	return nil
}

//nolint:funlen // Declarative CLI flag registration table.
func registerMainFlags(fs *flag.FlagSet, flags *cliFlags, showVersion *bool) {
	fs.BoolVar(showVersion, "version", false, "print version and exit")
	fs.StringVar(&flags.frrConf, "frr-conf", defaultFRRConf, "path to FRR config")
	fs.StringVar(&flags.frrReloadMode, "frr-reload-mode", defaultFRRReloadMode,
		"FRR update: incremental, reload or none")
	fs.StringVar(&flags.vtyshBinary, "vtysh-binary", defaultVtyshBinary, "incremental vtysh executable")
	fs.DurationVar(&flags.runTimeout, "run-timeout", defaultRunTimeout, "per-cycle execution time budget")
	fs.StringVar(&flags.bgpToolsASNs, "bgptools-asns", "", "comma-separated numeric origin ASNs")
	fs.StringVar(&flags.bgpToolsAgent, "bgptools-user-agent", "", "contact User-Agent for bgp.tools")
	fs.StringVar(&flags.bgpToolsCache, "bgptools-cache-dir", "", "dedicated bgp.tools cache directory")
	fs.StringVar(&flags.bgpToolsOutput, "bgptools-output", "", "candidate extras file")
	fs.BoolVar(&flags.bgpToolsMerge, "bgptools-merge", false, "include candidates in routing")
	fs.BoolVar(&flags.reloadOK, "reload", true, "run frr-reload on change")
	fs.BoolVar(&flags.dryRun, "dry-run", false, "print summary without writing files or reloading")
	fs.BoolVar(&flags.force, "force", false, "force write even if unchanged")
	fs.BoolVar(&flags.updateNft, "nft", true, "atomically replace nft set inet pbr {<cc>_v4,<cc>_v6}")
	fs.StringVar(&flags.lockFile, "lock-file", "", "exclusive flock path (default /run/georoute-<cc>.lock)")
	fs.StringVar(&flags.country, "country", "RU", "ISO-3166 alpha-2 country code (RU, UZ, KZ, …)")
	fs.StringVar(&flags.routeMap, "route-map", "", "FRR route-map name (default MARK-<CC>-EXIT)")
	fs.StringVar(&flags.nftSetV4, "nft-set-v4", "", "nftables v4 set name (default <cc>_v4)")
	fs.StringVar(&flags.nftSetV6, "nft-set-v6", "", "nftables v6 set name (default <cc>_v6)")
	fs.StringVar(&flags.markerPrefix, "marker-prefix", "",
		"marker comment prefix between BEGIN-/END- and -V4/-V6 (default <CC>-FEED)")
	fs.StringVar(&flags.source, "source", sourceRIPE,
		"prefix source: ripe|ipintel|multi (or comma-separated provider list)")
	registerMultiSourceFlags(fs, &flags.multi)
	fs.StringVar(&flags.ipintelURL, "ipintel-url", "",
		"IP intelligence HTTPS base URL (required when --source=ipintel)")
	fs.StringVar(&flags.ipintelTokenFile, "ipintel-token-file", "",
		"path to mode-0600 bearer token file (required when --source=ipintel)")
	fs.StringVar(&flags.ipintelCAFile, "ipintel-ca-file", "",
		"optional PEM CA bundle replacing system roots for --source=ipintel")
	fs.StringVar(&flags.ipintelBlocklists, "ipintel-blocklists", "",
		"optional comma-separated blocklist names to subtract when --source=ipintel")
	fs.StringVar(&flags.feedURL, "feed-url", "", "RIPE Stat URL (default country-resource-list for <cc>)")
	fs.StringVar(&flags.extrasV4File, "extras-v4-file", "", "path to operator-maintained IPv4 prefix list")
	fs.StringVar(&flags.extrasV6File, "extras-v6-file", "", "path to operator-maintained IPv6 prefix list")
	fs.StringVar(&flags.cacheFile, "cache-file", "", "path to gzipped JSON cache of last valid RIPE response")
	fs.DurationVar(&flags.cacheMaxAge, "cache-max-age", 0, "maximum age of the cache file (default 7d)")
	fs.StringVar(&flags.httpAddr, "http-addr", "",
		"listen address for /live, /ready and /metrics HTTP server; empty disables it")
	fs.BoolVar(&flags.enablePprof, "enable-pprof", false,
		"expose /debug/pprof/ on --http-addr (restrict --http-addr to loopback)")
	fs.StringVar(&flags.lastSuccessFile, "last-success-file", "",
		"timestamp marker written after each successful run (default /var/lib/georoute/last-success-<cc>)")
	fs.DurationVar(&flags.readyMaxAge, "ready-max-age", 0,
		"maximum age of last-success before /ready returns 503 (default 24h)")
	fs.StringVar(&flags.logFormat, "log-format", "", "log output format: text|json (default text)")
	fs.StringVar(&flags.logLevel, "log-level", "", "minimum log level: debug|info|warn|error (default info)")
	fs.DurationVar(&flags.httpTimeout, "http-timeout", 0, "per-request timeout for RIPE Stat fetch (default 60s)")
	fs.DurationVar(&flags.frrReloadTimeout, "frr-reload-timeout", 0, "timeout for FRR reload/vtysh (default 3m)")
	fs.DurationVar(&flags.nftTimeout, "nft-timeout", 0, "timeout for nft set replacement (default 30s)")
	fs.IntVar(&flags.retryAttempts, "retry-attempts", 0, "RIPE Stat fetch attempts before cache fallback (default 3)")
	fs.DurationVar(&flags.retryBaseDelay, "retry-base-delay", 0, "base delay for linear retry backoff (default 2s)")
	fs.StringVar(&flags.frrReloadScript, "frr-reload-script", "", "path to frr-reload.py")
	fs.StringVar(&flags.nftBinary, "nft-binary", "", "path to nft binary (default /usr/sbin/nft)")
	fs.StringVar(&flags.target, "target", "", "prefix-loader target: frr|file|iosxe|gobgp-feed (default frr)")
	registerFeedFlags(fs, flags)
	fs.StringVar(&flags.targetMode, "mode", "", "target mode: render|apply (default apply)")
	fs.StringVar(&flags.targetOutput, "target-output", "", "rendered target artifact path; '-' writes to stdout")
	registerIOSXEFlags(fs, flags)
	fs.DurationVar(&flags.refreshInterval, "refresh-interval", 0,
		"when >0, re-run the work pipeline on an internal ticker (daemon mode); 0 runs once")
}

func registerIOSXEFlags(fs *flag.FlagSet, flags *cliFlags) {
	fs.StringVar(&flags.iosxePrefixList, "iosxe-prefix-list", "", "IOS XE prefix-list name")
	fs.StringVar(&flags.iosxeRouteMap, "iosxe-route-map", "", "IOS XE route-map name")
	fs.StringVar(&flags.iosxeStaticNextHop, "iosxe-static-next-hop", "",
		"IOS XE static route IPv4 next-hop used to originate generated prefixes")
	fs.StringVar(&flags.iosxeStaticRouteMap, "iosxe-static-route-map", "",
		"IOS XE route-map name for redistribute static")
	fs.StringVar(&flags.iosxeStaticRouteName, "iosxe-static-route-name", "",
		"IOS XE static route name for generated routes")
	fs.StringVar(&flags.iosxeBGPAS, "iosxe-bgp-as", "",
		"IOS XE BGP AS used to render redistribute static route-map")
	fs.StringVar(&flags.iosxeSSHHost, "iosxe-ssh-host", "", "IOS XE SSH host for apply mode")
	fs.StringVar(&flags.iosxeSSHUser, "iosxe-ssh-user", "", "IOS XE SSH username for apply mode")
	fs.StringVar(&flags.iosxeSSHKeyFile, "iosxe-ssh-key-file", "", "IOS XE 0600 SSH private key file")
	fs.StringVar(&flags.iosxeKnownHostsFile, "iosxe-known-hosts-file", "", "IOS XE SSH known_hosts file")
	fs.StringVar(&flags.iosxeVRFLeakRouteMap, "iosxe-vrf-leak-route-map", "",
		"optional IOS XE route-map name used to leak generated prefixes into a VRF")
	fs.IntVar(&flags.iosxeSSHPort, "iosxe-ssh-port", 0, "IOS XE SSH port (default 22)")
	fs.DurationVar(&flags.iosxeSSHTimeout, "iosxe-ssh-timeout", 0, "IOS XE SSH timeout (default 30s)")
	fs.IntVar(&flags.iosxeRouteMapSeq, "iosxe-route-map-seq", 0, "IOS XE route-map permit sequence (default 10)")
	fs.IntVar(&flags.iosxeRouteMapDenySeq, "iosxe-route-map-deny-seq", 0,
		"IOS XE route-map deny sequence (default 9999)")
	fs.IntVar(&flags.iosxeVRFLeakRouteMapSeq, "iosxe-vrf-leak-route-map-seq", 0,
		"IOS XE VRF leak route-map permit sequence (default 20)")
	fs.IntVar(&flags.iosxeStaticTag, "iosxe-static-tag", 0, "optional IOS XE static route tag")
	fs.IntVar(&flags.iosxeApplyMaxPrefixes, "iosxe-apply-max-prefixes", defaultIOSXEApplyMaxPrefixes,
		"maximum IPv4 prefixes allowed in IOS XE apply mode")
	fs.BoolVar(&flags.iosxeSaveConfig, "iosxe-save-config", false, "write memory after IOS XE apply postcheck")
	fs.BoolVar(&flags.iosxeReplacePrefixList, "iosxe-replace-prefix-list", false,
		"render 'no ip prefix-list <name>' before IOS XE prefix-list entries")
}

func realMain() int {
	sigCtx, sigStop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer sigStop()

	return runCLI(sigCtx, os.Args[1:])
}

func runCLI(sigCtx context.Context, args []string) int {
	var (
		showVersion bool
		flags       cliFlags
	)
	fs := flag.NewFlagSet("georoute", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	registerMainFlags(fs, &flags, &showVersion)
	parseErr := fs.Parse(args)
	if parseErr != nil {
		return 2
	}
	if showVersion {
		_, _ = fmt.Fprintln(os.Stdout, version)

		return 0
	}
	envErr := applyEnv(fs)
	if envErr != nil {
		_, _ = fmt.Fprintln(os.Stderr, envErr) // fail-silent-ok: exits with failure

		return 1
	}
	if handled, code := flags.artifacts(fs); handled {
		return code
	}

	flags.applyDefaults()
	err := validateStartup(flags)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err) // fail-silent-ok: exits with failure

		return 1
	}

	logger, err := newLogger(flags.logFormat, flags.logLevel, os.Stderr)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "logger:", err) // fail-silent-ok: exits with failure

		return 1
	}
	logger = logger.With(slog.String("country", strings.ToLower(flags.country)))
	slog.SetDefault(logger)

	return executeRuntime(sigCtx, flags, logger)
}

func executeRuntime(sigCtx context.Context, flags cliFlags, logger *slog.Logger) int {
	if !flags.dryRun {
		lockF, err := acquireLock(flags.lockFile)
		if err != nil {
			logger.Error("acquire lock",
				slog.String("err", err.Error()),
				slog.String("lock_file", flags.lockFile))

			return 1
		}
		defer closeBestEffort(lockF)
	}

	hs, err := startOptionalHealthServer(sigCtx, flags, logger)
	if err != nil {
		return 1
	}
	var m *metrics
	if hs != nil {
		m = hs.metrics
		defer shutdownHealthServer(sigCtx, hs)
	}

	var lastRunOK atomic.Bool
	work := buildCycleWork(flags, logger, m, &lastRunOK)

	if flags.refreshInterval > 0 {
		loopErr := refreshLoop(sigCtx, flags.refreshInterval, work, defaultTickerFactory, logger, m)
		if loopErr != nil {
			logger.Error("refresh loop exited", slog.String("err", loopErr.Error()))

			return 1
		}

		return 0
	}

	work(sigCtx)
	if hs != nil {
		logger.Info("oneshot complete; parking until SIGTERM")
		<-sigCtx.Done()
	}
	if !lastRunOK.Load() {
		return 1
	}

	return 0
}

func startOptionalHealthServer(ctx context.Context, flags cliFlags, logger *slog.Logger) (*healthServer, error) {
	if flags.httpAddr == "" {
		return nil, nil //nolint:nilnil // Disabled health server is an explicit nil pointer, not an error.
	}
	hs, err := newHealthServerOpts(
		flags.httpAddr,
		flags.lastSuccessFile,
		strings.ToLower(flags.country),
		flags.readyMaxAge,
		flags.enablePprof,
	)
	if err != nil {
		logger.Error("health server init", slog.String("err", err.Error()))

		return nil, err
	}
	bindCtx, cancel := context.WithTimeout(ctx, flags.httpTimeout)
	err = hs.preBind(bindCtx)
	cancel()
	if err != nil {
		logger.Error("health server bind", slog.String("err", err.Error()), slog.String("addr", flags.httpAddr))

		return nil, err
	}
	go func() {
		logger.Info("health server listening",
			slog.String("addr", flags.httpAddr),
			slog.String("endpoints", hs.endpointsSummary()))
		servErr := hs.start(ctx)
		if servErr != nil {
			logger.Error("health server exited unexpectedly", slog.String("err", servErr.Error()))
		}
	}()

	return hs, nil
}

func shutdownHealthServer(ctx context.Context, hs *healthServer) {
	shutdownCtx, shutdownCancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer shutdownCancel()
	if err := hs.shutdown(shutdownCtx); err != nil {
		slog.Warn("health server shutdown", slog.String("err", err.Error()))
	}
}

func buildCycleWork(
	flags cliFlags,
	processLogger *slog.Logger,
	m *metrics,
	lastRunOK *atomic.Bool,
) func(context.Context) {
	return func(parentCtx context.Context) {
		cycleCtx, cancel := context.WithTimeout(parentCtx, flags.runTimeout)
		defer cancel()

		cycleLogger := withRunID(processLogger, newRunID())
		runStart := time.Now()
		runErr := run(cycleCtx, flags, cycleLogger, m)
		if runErr != nil {
			cycleLogger.Error("run failed",
				slog.String("err", runErr.Error()),
				slog.Duration("elapsed", time.Since(runStart)))
			if m != nil {
				m.observeRun(metricResultError, time.Since(runStart))
			}
			lastRunOK.Store(false)

			return
		}
		if m != nil {
			m.observeRun(metricResultSuccess, time.Since(runStart))
			m.setLastSuccess(time.Now())
		}
		if !flags.dryRun && (flags.httpAddr != "" || flags.lastSuccessFile != "") {
			writeErr := writeLastSuccess(flags.lastSuccessFile)
			if writeErr != nil {
				cycleLogger.Warn("last-success write failed", slog.String("err", writeErr.Error()))
			}
		}
		lastRunOK.Store(true)
	}
}

// acquireLock takes a non-blocking exclusive (LOCK_EX | LOCK_NB) flock on path.
func acquireLock(path string) (*os.File, error) {
	//nolint:gosec // G302,G304: operator-configured lock file path; flock requires open descriptor.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, lockFileMode)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err != nil {
		closeBestEffort(f)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s", errLocked, path)
		}

		return nil, fmt.Errorf("flock: %w", err)
	}

	return f, nil
}

// acquireLockWait acquires an exclusive flock on path, polling until ctx is
// cancelled so multi-country instances sharing frr.conf serialize cleanly.
func acquireLockWait(ctx context.Context, path string) (*os.File, error) {
	//nolint:gosec // G302,G304: shared FRR lock file alongside frr.conf.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, lockFileMode)
	if err != nil {
		return nil, fmt.Errorf("open lock %s: %w", path, err)
	}
	for {
		flockErr := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if flockErr == nil {
			return f, nil
		}
		if !errors.Is(flockErr, unix.EWOULDBLOCK) {
			closeBestEffort(f)

			return nil, fmt.Errorf("flock %s: %w", path, flockErr)
		}
		select {
		case <-ctx.Done():
			closeBestEffort(f)

			return nil, fmt.Errorf("wait lock %s: %w", path, ctx.Err())
		case <-time.After(lockPollInterval):
		}
	}
}

func run(ctx context.Context, f cliFlags, logger *slog.Logger, m *metrics) error {
	if isMultiSourceMode(f) {
		return runMultiSource(ctx, f, logger, m)
	}
	if f.source == sourceIPIntel {
		return runIPIntel(ctx, f, logger, m)
	}
	logger.Info("fetching RIPE Stat resources")

	fetchStart := time.Now()
	raw, source, cacheAge, err := fetchWithCacheOpts(
		ctx,
		f.feedURL,
		f.cacheFile,
		f.cacheMaxAge,
		f.retryAttempts,
		f.retryBaseDelay,
		f.httpTimeout,
		f.dryRun,
	)
	if m != nil {
		fetchResult := metricResultSuccess
		srcLabel := source.String()
		if err != nil {
			fetchResult = metricResultError
			srcLabel = feedSourceFresh.String()
		} else {
			m.setCacheAge(cacheAge)
		}
		m.observeFetch(srcLabel, fetchResult, time.Since(fetchStart))
	}
	if err != nil {
		return fmt.Errorf("fetch: %w", err)
	}
	logger.Info("raw fetched",
		slog.Int("v4_count", len(raw.Data.Resources.IPv4)),
		slog.Int("v6_count", len(raw.Data.Resources.IPv6)),
		slog.String("source", source.String()),
		slog.Duration("duration", time.Since(fetchStart)))

	v4Agg, v6Agg, extrasV4Count, extrasV6Count, err := buildRIPEAggregates(ctx, f, logger, raw.Data.Resources)
	if err != nil {
		return err
	}

	if m != nil {
		m.setPrefixCount("v4", "ripe", len(raw.Data.Resources.IPv4))
		m.setPrefixCount("v6", "ripe", len(raw.Data.Resources.IPv6))
		m.setPrefixCount("v4", "extras", extrasV4Count)
		m.setPrefixCount("v6", "extras", extrasV6Count)
		m.setPrefixCount("v4", "merged", len(v4Agg))
		m.setPrefixCount("v6", "merged", len(v6Agg))
	}

	return dispatchTarget(ctx, f, logger, m, v4Agg, v6Agg)
}

func buildRIPEAggregates(
	ctx context.Context,
	f cliFlags,
	logger *slog.Logger,
	res ripeResources,
) ([]netip.Prefix, []netip.Prefix, int, int, error) {
	err := validateFeedResources(res)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	extrasV4, extrasV6, err := loadAndLogExtras(f, logger)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	v4Parsed := parsePrefixes(res.IPv4)
	v6Parsed := parsePrefixes(res.IPv6)
	candidates, err := bgpToolsExtras(ctx, f, v4Parsed, v6Parsed)
	if err != nil {
		return nil, nil, 0, 0, fmt.Errorf("bgp.tools: %w", err)
	}
	extrasV4, extrasV6 = appendCandidates(extrasV4, extrasV6, candidates)
	v4Agg := aggregate(append(v4Parsed, extrasV4...))
	v6Agg := aggregate(append(v6Parsed, extrasV6...))
	err = rejectZeroLengthPrefixes(v4Agg, "aggregated ripe v4")
	if err != nil {
		return nil, nil, 0, 0, err
	}
	err = rejectZeroLengthPrefixes(v6Agg, "aggregated ripe v6")
	if err != nil {
		return nil, nil, 0, 0, err
	}
	if len(v4Agg)+len(v6Agg) == 0 {
		return nil, nil, 0, 0, errEmptyFeed
	}
	if f.target != targetFRR && f.target != targetGoBGPFeed && len(v4Agg) == 0 {
		return nil, nil, 0, 0, errEmptyFeed
	}
	logger.Info("aggregated",
		slog.Int("v4_count", len(v4Agg)),
		slog.Int("v6_count", len(v6Agg)))

	return v4Agg, v6Agg, len(extrasV4), len(extrasV6), nil
}

func loadAndLogExtras(f cliFlags, logger *slog.Logger) ([]netip.Prefix, []netip.Prefix, error) {
	extrasV4, err := loadExtras(f.extrasV4File, extrasFamilyV4)
	if err != nil {
		return nil, nil, fmt.Errorf("load extras v4: %w", err)
	}
	extrasV6, err := loadExtras(f.extrasV6File, extrasFamilyV6)
	if err != nil {
		return nil, nil, fmt.Errorf("load extras v6: %w", err)
	}
	if f.extrasV4File != "" {
		logger.Info("extras loaded",
			slog.String("family", "v4"),
			slog.Int("count", len(extrasV4)),
			slog.String("file", f.extrasV4File))
	}
	if f.extrasV6File != "" {
		logger.Info("extras loaded",
			slog.String("family", "v6"),
			slog.Int("count", len(extrasV6)),
			slog.String("file", f.extrasV6File))
	}

	return extrasV4, extrasV6, nil
}

func dispatchTarget(
	ctx context.Context,
	f cliFlags,
	logger *slog.Logger,
	m *metrics,
	v4Agg, v6Agg []netip.Prefix,
) error {
	if f.target != targetFRR {
		if f.target == targetGoBGPFeed {
			return runTarget(ctx, f, logger, append(v4Agg, v6Agg...))
		}

		return runTarget(ctx, f, logger, v4Agg)
	}

	return runFRR(ctx, f, logger, m, v4Agg, v6Agg)
}

func runFRR(ctx context.Context, f cliFlags, logger *slog.Logger, m *metrics, v4Agg, v6Agg []netip.Prefix) error {
	targetErr := validateFRRTargetMode(f.targetMode)
	if targetErr != nil {
		return targetErr
	}
	idErr := validateFRRIdentifiers(f)
	if idErr != nil {
		return idErr
	}

	v4Block := renderNetworks(v4Agg, f.routeMap)
	v6Block := renderNetworks(v6Agg, f.routeMap)
	logger.Debug("rendered",
		slog.String("v4_hash", hashOf(v4Block)[:hashPreviewChars]),
		slog.String("v6_hash", hashOf(v6Block)[:hashPreviewChars]))

	if f.dryRun {
		printSample(logger, "v4-bgp", v4Block, true)
		printSample(logger, "v6-bgp", v6Block, true)
		logger.Info("dry-run summary",
			slog.String("nft_set_v4", f.nftSetV4), slog.Int("v4_count", len(v4Agg)),
			slog.String("nft_set_v6", f.nftSetV6), slog.Int("v6_count", len(v6Agg)))

		return nil
	}

	// Serialize multi-country instances across the entire read-splice-apply
	// transaction on frr.conf so concurrent RU and UZ timers never clobber
	// each other's marker block.
	sharedLockPath := filepath.Join(filepath.Dir(f.frrConf), sharedFRRLockName)
	frrLock, err := acquireLockWait(ctx, sharedLockPath)
	if err != nil {
		return fmt.Errorf("acquire shared frr lock: %w", err)
	}
	defer closeBestEffort(frrLock)

	return applyFRRLocked(ctx, f, logger, m, v4Agg, v6Agg, v4Block, v6Block)
}

func applyFRRLocked(
	ctx context.Context,
	f cliFlags,
	logger *slog.Logger,
	m *metrics,
	v4Agg, v6Agg []netip.Prefix,
	v4Block, v6Block string,
) error {
	cur, err := os.ReadFile(f.frrConf)
	if err != nil {
		return fmt.Errorf("read frr.conf: %w", err)
	}

	beginV4, endV4, beginV6, endV6 := f.markers()
	next, err := splice(string(cur), beginV4, endV4, v4Block)
	if err != nil {
		return fmt.Errorf("splice v4: %w", err)
	}
	next, err = splice(next, beginV6, endV6, v6Block)
	if err != nil {
		return fmt.Errorf("splice v6: %w", err)
	}

	incremental := f.reloadOK && f.frrReloadMode == "incremental"
	skipReload := !f.reloadOK || f.frrReloadMode == "none"
	changed := f.force || string(cur) != next

	var batch string
	if incremental {
		batch, err = incrementalBatch(string(cur), f, v4Agg, v6Agg)
		if err != nil {
			return err
		}
	} else if changed && !skipReload {
		// Pre-validate candidate syntax before touching nftables so a broken
		// FRR candidate aborts cleanly before any data-plane mutation.
		err = stageAndCheckFRRConfig(ctx, f.frrConf, next, applyOpts{
			vtyshBinary: f.vtyshBinary,
		})
		if err != nil {
			return err
		}
	}

	if f.updateNft {
		err = runNftPhase(ctx, f, logger, m, v4Agg, v6Agg)
		if err != nil {
			return err
		}
	}

	if !changed {
		logger.Info("frr.conf unchanged — skipping reload")

		return nil
	}

	return commitFRRPhase(ctx, f, logger, m, cur, next, batch, incremental, skipReload)
}

func runNftPhase(
	ctx context.Context,
	f cliFlags,
	logger *slog.Logger,
	m *metrics,
	v4Agg, v6Agg []netip.Prefix,
) error {
	nftStart := time.Now()
	err := applyNft(ctx, f, v4Agg, v6Agg)
	if m != nil {
		nftResult := metricResultSuccess
		if err != nil {
			nftResult = metricResultError
		}
		m.observeNftApply(nftResult, time.Since(nftStart))
	}
	if err != nil {
		return fmt.Errorf("apply nft: %w", err)
	}
	logger.Info("nft sets updated",
		slog.String("v4_set", f.nftSetV4), slog.Int("v4_count", len(v4Agg)),
		slog.String("v6_set", f.nftSetV6), slog.Int("v6_count", len(v6Agg)),
		slog.Duration("duration", time.Since(nftStart)))

	return nil
}

func commitFRRPhase(
	ctx context.Context,
	f cliFlags,
	logger *slog.Logger,
	m *metrics,
	cur []byte,
	next, batch string,
	incremental, skipReload bool,
) error {
	frrStart := time.Now()
	var err error
	if incremental {
		err = applyIncrementalLocked(ctx, f, cur, next, batch)
	} else {
		err = applyFRRConfigOpts(ctx, f.frrConf, next, applyOpts{
			skipReload:       skipReload,
			preValidated:     !skipReload,
			vtyshBinary:      f.vtyshBinary,
			frrReloadScript:  f.frrReloadScript,
			frrReloadTimeout: f.frrReloadTimeout,
		})
	}
	if m != nil {
		frrResult := metricResultSuccess
		if err != nil {
			frrResult = metricResultError
			if errors.Is(err, errFRRRolledBack) {
				frrResult = metricResultRolledBack
			}
		}
		m.observeFrrReload(frrResult, time.Since(frrStart))
	}
	if err != nil {
		return fmt.Errorf("apply frr.conf: %w", err)
	}
	logger.Info("frr.conf updated", slog.Duration("duration", time.Since(frrStart)))

	return nil
}

// applyNft atomically replaces the contents of inet pbr {<cc>_v4, <cc>_v6}.
func applyNft(ctx context.Context, f cliFlags, v4, v6 []netip.Prefix) error {
	var script strings.Builder
	_, _ = fmt.Fprintf(&script, "flush set %s %s\n", nftTable, f.nftSetV4)
	if len(v4) > 0 {
		_, _ = fmt.Fprintf(&script, "add element %s %s { %s }\n", nftTable, f.nftSetV4, joinPrefixes(v4))
	}
	_, _ = fmt.Fprintf(&script, "flush set %s %s\n", nftTable, f.nftSetV6)
	if len(v6) > 0 {
		_, _ = fmt.Fprintf(&script, "add element %s %s { %s }\n", nftTable, f.nftSetV6, joinPrefixes(v6))
	}

	nftCtx, cancel := context.WithTimeout(ctx, f.nftTimeout)
	defer cancel()

	//nolint:gosec // G204: operator-configured nft binary with fixed -f - stdin invocation.
	cmd := exec.CommandContext(nftCtx, f.nftBinary, "-f", "-")
	cmd.Stdin = strings.NewReader(script.String())
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = []string{envPATH}
	err := cmd.Run()
	if err != nil {
		return fmt.Errorf("nft -f: %w", err)
	}
	slog.Debug("applyNft completed",
		slog.String("v4_set", f.nftSetV4), slog.Int("v4_len", len(v4)),
		slog.String("v6_set", f.nftSetV6), slog.Int("v6_len", len(v6)))

	return nil
}

func joinPrefixes(ps []netip.Prefix) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = p.String()
	}

	return strings.Join(parts, ", ")
}

// fetchWithRetry calls fetch up to attempts times with linear backoff.
// Non-retryable 4xx client errors fail fast without pointless retries.
func fetchWithRetry(
	ctx context.Context,
	url string,
	attempts int,
	baseDelay, httpTimeout time.Duration,
) (*ripeResp, error) {
	if attempts <= 0 {
		attempts = 1
	}
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		if attempt > 1 {
			backoff := time.Duration(attempt-1) * baseDelay
			slog.Info("fetch retry",
				slog.Int("attempt", attempt),
				slog.Int("max", attempts),
				slog.Duration("backoff", backoff),
				slog.String("last_err", lastErr.Error()))
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("retry wait: %w", ctx.Err())
			case <-time.After(backoff):
			}
		}
		resp, err := fetch(ctx, url, httpTimeout)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if isPermanentClientError(err) {
			return nil, err
		}
	}

	return nil, fmt.Errorf("retries exhausted: %w", lastErr)
}

func fetch(ctx context.Context, url string, timeout time.Duration) (*ripeResp, error) {
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("%w: exceeded %d redirects", errHTTP, maxRedirects)
			}
			if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return fmt.Errorf("%w: refused HTTPS to %s downgrade redirect", errHTTP, req.URL.Scheme)
			}

			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("User-Agent", "georoute/"+version+" (+https://github.com/ioplane/georoute)")

	resp, err := client.Do(req) //nolint:bodyclose // drainAndClose closes resp.Body.
	if err != nil {
		return nil, fmt.Errorf("http do: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, limitErrorBody))
		if readErr != nil {
			body = nil
		}

		return nil, &httpStatusError{
			status: resp.StatusCode,
			body:   strings.TrimSpace(string(body)),
		}
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(raw)) > maxBodyBytes {
		return nil, fmt.Errorf("%w: response exceeds %d bytes", errHTTP, maxBodyBytes)
	}

	var parsed ripeResp
	err = json.Unmarshal(raw, &parsed)
	if err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	err = validateRIPEResponse(&parsed)
	if err != nil {
		return nil, err
	}

	return &parsed, nil
}

func validateRIPEResponse(resp *ripeResp) error {
	if resp == nil {
		return fmt.Errorf("%w: nil response", errBadStatus)
	}
	if resp.Status != "ok" {
		return fmt.Errorf("%w: %s", errBadStatus, resp.Status)
	}
	if len(resp.Data.Resources.IPv4) == 0 && len(resp.Data.Resources.IPv6) == 0 {
		return errEmptyFeed
	}

	return validateFeedResources(resp.Data.Resources)
}

func drainAndClose(rc io.ReadCloser) {
	if _, copyErr := io.Copy(io.Discard, io.LimitReader(rc, limitErrorBody)); copyErr != nil {
		closeBestEffort(rc)

		return
	}
	closeBestEffort(rc)
}

func closeBestEffort(c io.Closer) {
	if closeErr := c.Close(); closeErr != nil {
		return // fail-silent-ok: best-effort cleanup of read-only or already-failed descriptor
	}
}

func removeBestEffort(path string) {
	if rmErr := os.Remove(path); rmErr != nil {
		return // fail-silent-ok: best-effort temp file cleanup on error or post-rename path
	}
}

func parsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		clean := strings.TrimSpace(s)
		if clean == "" {
			continue
		}
		if strings.Contains(clean, "-") {
			out = append(out, parseRange(clean)...)

			continue
		}

		prefix, err := netip.ParsePrefix(clean)
		if err != nil || prefix.Addr().Is4In6() {
			slog.Warn("skipping bad prefix", slog.String("prefix", clean))

			continue
		}
		out = append(out, prefix.Masked())
	}

	return out
}

func parseRange(s string) []netip.Prefix {
	parts := strings.SplitN(s, "-", rangePartsCount)
	if len(parts) != rangePartsCount {
		return nil
	}

	start, errA := netip.ParseAddr(strings.TrimSpace(parts[0]))
	end, errB := netip.ParseAddr(strings.TrimSpace(parts[1]))
	if errA != nil || errB != nil || start.Is4In6() || end.Is4In6() {
		return nil
	}

	return rangeToCIDR(start, end)
}

// rangeToCIDR converts an inclusive address range to the minimal set of CIDR prefixes.
func rangeToCIDR(start, end netip.Addr) []netip.Prefix {
	if !start.IsValid() || !end.IsValid() || start.Is4() != end.Is4() || start.Compare(end) > 0 {
		return nil
	}

	bits := ipv4Bits
	if start.Is6() {
		bits = ipv6Bits
	}

	var out []netip.Prefix
	for start.Compare(end) <= 0 {
		mask := bits
		for mask > 0 {
			tryMask := mask - 1
			prefix := netip.PrefixFrom(start, tryMask).Masked()
			if prefix.Addr() != start || lastAddr(prefix).Compare(end) > 0 {
				break
			}
			mask = tryMask
		}
		prefix := netip.PrefixFrom(start, mask).Masked()
		out = append(out, prefix)
		nextStart := lastAddr(prefix).Next()
		if !nextStart.IsValid() {
			break
		}
		start = nextStart
	}

	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	if p.Addr().Is4() {
		b := p.Addr().As4()
		shift := min(max(0, p.Bits()), ipv4Bits)
		var hostMask uint32
		if shift < ipv4Bits {
			hostMask = ^uint32(0) >> shift
		}
		binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|hostMask)

		return netip.AddrFrom4(b)
	}
	b := p.Addr().As16()
	bits := min(max(0, p.Bits()), ipv6Bits)
	var hiMask, loMask uint64
	if bits < uint64Bits {
		hiMask = ^uint64(0) >> bits
		loMask = ^uint64(0)
	} else if bits < ipv6Bits {
		loMask = ^uint64(0) >> (bits - uint64Bits)
	}
	hi := binary.BigEndian.Uint64(b[:ipv6HalfBytes]) | hiMask
	lo := binary.BigEndian.Uint64(b[ipv6HalfBytes:]) | loMask
	binary.BigEndian.PutUint64(b[:ipv6HalfBytes], hi)
	binary.BigEndian.PutUint64(b[ipv6HalfBytes:], lo)

	return netip.AddrFrom16(b)
}

func aggregate(in []netip.Prefix) []netip.Prefix {
	return cover.Aggregate(in)
}

func canMerge(a, b netip.Prefix) bool {
	return cover.CanMerge(a, b)
}

func renderNetworks(ps []netip.Prefix, routeMap string) string {
	if len(ps) == 0 {
		return ""
	}

	var sb strings.Builder
	for _, p := range ps {
		_, _ = fmt.Fprintf(&sb, "  network %s route-map %s\n", p.String(), routeMap)
	}

	return strings.TrimRight(sb.String(), "\n")
}

func splice(cfg, begin, end, body string) (string, error) {
	bIdx := strings.Index(cfg, begin)
	if bIdx < 0 {
		return "", fmt.Errorf("%w: %q", errBeginMissing, begin)
	}
	eIdx := strings.Index(cfg, end)
	if eIdx < 0 || eIdx < bIdx {
		return "", fmt.Errorf("%w: %q", errEndMissing, end)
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

// atomicWrite writes data to a unique temp file in the same directory as
// path, preserves existing permissions and ownership when replacing a file,
// fsyncs the descriptor, and atomically renames it into place.
func atomicWrite(path string, data []byte) error {
	mode, preserveOwner, uid, gid := detectExistingFileMeta(path)

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		closeBestEffort(tmp)
		removeBestEffort(tmpName)
	}

	_, err = tmp.Write(data)
	if err != nil {
		cleanup()

		return fmt.Errorf("write tmp: %w", err)
	}
	err = tmp.Chmod(mode)
	if err != nil {
		cleanup()

		return fmt.Errorf("chmod tmp: %w", err)
	}
	if preserveOwner {
		if chownErr := tmp.Chown(uid, gid); chownErr != nil {
			slog.Debug("preserve owner skipped", slog.String("path", path))
		}
	}
	err = tmp.Sync()
	if err != nil {
		cleanup()

		return fmt.Errorf("sync tmp: %w", err)
	}
	err = tmp.Close()
	if err != nil {
		removeBestEffort(tmpName)

		return fmt.Errorf("close tmp: %w", err)
	}
	err = os.Rename(tmpName, path)
	if err != nil {
		removeBestEffort(tmpName)

		return fmt.Errorf("rename: %w", err)
	}

	return nil
}

func detectExistingFileMeta(path string) (os.FileMode, bool, int, int) {
	info, err := os.Stat(path)
	if err != nil {
		return os.FileMode(configFileMode), false, 0, 0
	}
	mode := info.Mode().Perm()
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return mode, true, int(st.Uid), int(st.Gid)
	}

	return mode, false, 0, 0
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))

	return hex.EncodeToString(sum[:])
}

func printSample(logger *slog.Logger, label, block string, infoLevel bool) {
	lines := strings.SplitN(block, "\n", sampleLines+1)
	if len(lines) > sampleLines {
		lines = lines[:sampleLines]
	}
	body := strings.Join(lines, "\n")
	if infoLevel {
		logger.Info("sample", slog.String("label", label), slog.String("body", body))

		return
	}
	logger.Debug("sample", slog.String("label", label), slog.String("body", body))
}

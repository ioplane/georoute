// Package iosxe renders Cisco IOS XE dual-stack prefix-lists, static routes, VRF leak
// route-maps, and BGP redistribute-static configuration, and applies them over
// host-key-verified SSH with fail-closed postcheck verification.
package iosxe

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/cover"
)

const (
	// ModeRender writes the IOS XE CLI candidate without connecting over SSH.
	ModeRender = "render"
	// ModeApply applies the IOS XE CLI candidate over SSH and verifies show output.
	ModeApply = "apply"
	// DefaultSeqStep is the sequence increment between ip prefix-list entries.
	DefaultSeqStep = 10
	// DefaultRouteMapSeq is the default route-map permit sequence number.
	DefaultRouteMapSeq = 10
	// DefaultVRFLeakRouteMapSeq is the default VRF leak route-map permit sequence.
	DefaultVRFLeakRouteMapSeq = 20
	// DefaultDenySeq is the default explicit trailing route-map deny sequence.
	DefaultDenySeq = 9999
	// DefaultApplyMaxPrefixes caps live SSH apply prefix counts by default.
	DefaultApplyMaxPrefixes = 100
	// DefaultRevertTimerMinutes sets the router rollback window.
	DefaultRevertTimerMinutes = 5
	// MinRevertTimerMinutes is the shortest accepted rollback window.
	MinRevertTimerMinutes = 1
	// MaxRevertTimerMinutes is the longest accepted rollback window.
	MaxRevertTimerMinutes = 120
	// DefaultSSHPort is the default TCP port for IOS XE SSH sessions.
	DefaultSSHPort = 22
	// DefaultSSHTimeout bounds a single IOS XE SSH dial + command script run.
	DefaultSSHTimeout = 30 * time.Second
	// PrefixListBase formats country-derived default prefix-list names.
	PrefixListBase = "PL-GEOROUTE-%s-V4"
	// RouteMapBase formats country-derived default outbound route-map names.
	RouteMapBase = "RM-GEOROUTE-%s-OUT"
	// StaticRouteMapBase formats country-derived static-redistribution route-map names.
	StaticRouteMapBase = "RM-GEOROUTE-%s-STATIC"
	// StaticRouteNameBase formats country-derived static route labels.
	StaticRouteNameBase = "GEOROUTE_%s"

	// PrefixListV6Base formats IPv6 prefix-list names.
	PrefixListV6Base = "PL-GEOROUTE-%s-V6"
	// RouteMapV6Base formats IPv6 outbound route-map names.
	RouteMapV6Base = "RM-GEOROUTE-%s-V6-OUT"
	// StaticRouteMapV6Base formats IPv6 redistribution route-map names.
	StaticRouteMapV6Base = "RM-GEOROUTE-%s-V6-STATIC"
	// StaticRouteNameV6Base formats IPv6 static route labels.
	StaticRouteNameV6Base = "GEOROUTE_%s_V6"

	iosxeDenyTailSeq = 999999
	iosxeDenyTail    = "deny 0.0.0.0/0 le 32"
	maxTCPPort       = 65535
	ipv4Bits         = 32
	asnDecimalBase   = 10
	asnBitSize       = 32
)

var (
	// ErrUnsupportedMode reports an unsupported mode for target "iosxe".
	ErrUnsupportedMode = errors.New("unsupported target mode")
	// ErrApplyPrefixLimit reports that live apply prefixes exceed ApplyMaxPrefixes.
	ErrApplyPrefixLimit = errors.New("iosxe apply prefix limit exceeded")
	// ErrApplyConfig reports missing SSH host, user, key, known_hosts, or port parameters.
	ErrApplyConfig = errors.New("iosxe apply configuration incomplete")
	// ErrConfig reports invalid IOS XE object identifiers, next-hop, ASN, or sequences.
	ErrConfig = errors.New("invalid iosxe configuration")

	identPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// Config holds Cisco IOS XE rendering and SSH apply options.
type Config struct {
	Family             string
	PrefixListV6       string
	RouteMapV6         string
	StaticNextHopV6    string
	StaticRouteMapV6   string
	StaticRouteNameV6  string
	VRFLeakRouteMapV6  string
	ExcludeFile        string
	MgmtCIDRs          string
	Exchange           SSHExchange
	BeforeApply        func() error
	TargetMode         string
	PrefixList         string
	RouteMap           string
	StaticNextHop      string
	StaticRouteMap     string
	StaticRouteName    string
	BGPAS              string
	VRFLeakRouteMap    string
	SSHHost            string
	SSHUser            string
	SSHKeyFile         string
	KnownHostsFile     string
	SSHTimeout         time.Duration
	SSHPort            int
	RouteMapSeq        int
	RouteMapDenySeq    int
	VRFLeakRouteMapSeq int
	StaticTag          int
	ApplyMaxPrefixes   int
	RevertTimerMinutes int
	SaveConfig         bool
	ReplacePrefixList  bool

	AllowUnsafeNoRevert bool
}

// ApplyCountryDefaults populates country-derived IOS XE defaults when unset.
func ApplyCountryDefaults(cfg *Config, countryUpper string, isIOSXETarget bool) {
	cfg.Family = cfg.effectiveFamily()
	if cfg.PrefixListV6 == "" {
		cfg.PrefixListV6 = fmt.Sprintf(PrefixListV6Base, countryUpper)
	}
	if cfg.RouteMapV6 == "" {
		cfg.RouteMapV6 = fmt.Sprintf(RouteMapV6Base, countryUpper)
	}
	if cfg.PrefixList == "" {
		cfg.PrefixList = fmt.Sprintf(PrefixListBase, countryUpper)
	}
	if isIOSXETarget {
		if cfg.StaticRouteMapV6 == "" {
			cfg.StaticRouteMapV6 = fmt.Sprintf(StaticRouteMapV6Base, countryUpper)
		}
		if cfg.StaticRouteNameV6 == "" {
			cfg.StaticRouteNameV6 = fmt.Sprintf(StaticRouteNameV6Base, countryUpper)
		}
		if cfg.StaticRouteMap == "" {
			cfg.StaticRouteMap = fmt.Sprintf(StaticRouteMapBase, countryUpper)
		}
		if cfg.StaticRouteName == "" {
			cfg.StaticRouteName = fmt.Sprintf(StaticRouteNameBase, countryUpper)
		}
	}
	if cfg.RouteMap == "" {
		cfg.RouteMap = fmt.Sprintf(RouteMapBase, countryUpper)
	}
	if cfg.RouteMapSeq == 0 {
		cfg.RouteMapSeq = DefaultRouteMapSeq
	}
	if cfg.RouteMapDenySeq == 0 {
		cfg.RouteMapDenySeq = DefaultDenySeq
	}
	if cfg.VRFLeakRouteMapSeq == 0 {
		cfg.VRFLeakRouteMapSeq = DefaultVRFLeakRouteMapSeq
	}
	applySSHDefaults(cfg)
}

func applySSHDefaults(cfg *Config) {
	if !cfg.AllowUnsafeNoRevert && cfg.RevertTimerMinutes == 0 {
		cfg.RevertTimerMinutes = DefaultRevertTimerMinutes
	}
	if cfg.SSHTimeout == 0 {
		cfg.SSHTimeout = DefaultSSHTimeout
	}
	if cfg.SSHPort == 0 {
		cfg.SSHPort = DefaultSSHPort
	}
}

func (cfg Config) validateTimer() error {
	if cfg.AllowUnsafeNoRevert {
		if cfg.RevertTimerMinutes != 0 {
			return fmt.Errorf("%w: --iosxe-revert-timer conflicts with --iosxe-unsafe-no-revert-timer", ErrConfig)
		}
	} else if cfg.RevertTimerMinutes < MinRevertTimerMinutes || cfg.RevertTimerMinutes > MaxRevertTimerMinutes {
		return fmt.Errorf("%w: --iosxe-revert-timer must be in 1..120", ErrConfig)
	}
	return nil
}

// Validate checks IOS XE mode, object syntax, sequences, and apply SSH prerequisites.
func Validate(cfg Config) error {
	if cfg.TargetMode != ModeRender && cfg.TargetMode != ModeApply {
		return fmt.Errorf("%w: target %q supports %q or %q",
			ErrUnsupportedMode, "iosxe", ModeRender, ModeApply)
	}
	if cfg.TargetMode == ModeApply {
		return ValidateApplyGuard(cfg, 0)
	}
	if err := cfg.validateTimer(); err != nil {
		return err
	}
	return cfg.validateObjects()
}

func (cfg Config) validateObjects() error {
	if err := cfg.checkFamily(); err != nil {
		return err
	}
	return validateObjectSyntax(cfg)
}

func validateObjectSyntax(cfg Config) error {
	if cfg.Family != cover.FamilyIPv6 && (cfg.PrefixList == "" || cfg.RouteMap == "") {
		return fmt.Errorf("%w: invalid prefix-list or route-map name", ErrConfig)
	}
	if err := cfg.validateIPv6(); err != nil {
		return err
	}
	for _, optionalIdent := range []string{
		cfg.PrefixList, cfg.RouteMap, cfg.StaticRouteMap, cfg.StaticRouteName, cfg.VRFLeakRouteMap,
		cfg.PrefixListV6, cfg.RouteMapV6, cfg.StaticRouteMapV6, cfg.StaticRouteNameV6, cfg.VRFLeakRouteMapV6,
	} {
		if optionalIdent != "" && !identPattern.MatchString(optionalIdent) {
			return fmt.Errorf("%w: invalid IOS XE identifier %q", ErrConfig, optionalIdent)
		}
	}
	if cfg.StaticNextHop != "" {
		nh, err := netip.ParseAddr(cfg.StaticNextHop)
		if err != nil || !nh.Is4() {
			return fmt.Errorf("%w: --iosxe-static-next-hop %q must be an IPv4 address", ErrConfig, cfg.StaticNextHop)
		}
	}
	if cfg.BGPAS != "" {
		asn, err := strconv.ParseUint(cfg.BGPAS, asnDecimalBase, asnBitSize)
		if err != nil || asn == 0 {
			return fmt.Errorf("%w: --iosxe-bgp-as %q must be a positive 32-bit ASN", ErrConfig, cfg.BGPAS)
		}
	}

	return validateSequences(cfg)
}

func validNextHopV6(addr netip.Addr) bool {
	return addr.Is6() && !addr.Is4In6() && addr.IsGlobalUnicast() && addr.Zone() == ""
}

func (cfg Config) validateIPv6() error {
	if cfg.effectiveFamily() != cover.FamilyIPv4 && (cfg.PrefixListV6 == "" || cfg.RouteMapV6 == "") {
		return fmt.Errorf("%w: missing IPv6 prefix-list or route-map", ErrConfig)
	}
	if cfg.StaticNextHopV6 != "" {
		addr, err := netip.ParseAddr(cfg.StaticNextHopV6)
		if err != nil || !validNextHopV6(addr) {
			return fmt.Errorf("%w: invalid --iosxe-static-next-hop-v6", ErrConfig)
		}
	}
	if cfg.Family == cover.FamilyAll && cfg.conflictingNames() {
		return fmt.Errorf("%w: conflicting IPv4 and IPv6 object names", ErrConfig)
	}
	return nil
}

func (cfg Config) conflictingNames() bool {
	static := cfg.StaticNextHop != "" || cfg.StaticNextHopV6 != ""
	return cfg.PrefixList == cfg.PrefixListV6 || mapsOverlap(ipv4Target(cfg), ipv6Target(cfg)) ||
		static && cfg.StaticRouteName != "" && cfg.StaticRouteName == cfg.StaticRouteNameV6 ||
		(static || cfg.BGPAS != "") && cfg.StaticRouteMap != "" && cfg.StaticRouteMap == cfg.StaticRouteMapV6
}

func mapsOverlap(v4, v6 FamilyTarget) bool {
	for _, name := range []string{v4.RouteMap, v4.StaticRouteMap, v4.VRFLeakRouteMap} {
		if name != "" && (name == v6.RouteMap || name == v6.StaticRouteMap || name == v6.VRFLeakRouteMap) {
			return true
		}
	}
	return false
}

func validateSequences(cfg Config) error {
	if cfg.RouteMapSeq <= 0 || cfg.RouteMapDenySeq <= 0 || cfg.RouteMapSeq >= cfg.RouteMapDenySeq {
		return fmt.Errorf("%w: route-map permit sequence must be positive and less than deny sequence", ErrConfig)
	}
	if cfg.VRFLeakRouteMapSeq <= 0 {
		return fmt.Errorf("%w: --iosxe-vrf-leak-route-map-seq must be positive", ErrConfig)
	}
	return validateStaticSequence(cfg)
}

func validateStaticSequence(cfg Config) error {
	if cfg.RouteMapDenySeq <= DefaultRouteMapSeq &&
		(cfg.renderedStaticMap() != "" || ipv6Target(cfg).StaticRouteMap != "") {
		return fmt.Errorf("%w: static route-map deny sequence must exceed %d", ErrConfig, DefaultRouteMapSeq)
	}
	return nil
}

// ValidateApplyGuard enforces prefix count limits and SSH endpoint parameters before live apply.
func ValidateApplyGuard(cfg Config, prefixCount int) error {
	if cfg.TargetMode != ModeApply {
		return fmt.Errorf("%w: target %q does not support %q", ErrUnsupportedMode, "iosxe", cfg.TargetMode)
	}
	if err := cfg.checkFamily(); err != nil {
		return err
	}
	if err := cfg.validateTimer(); err != nil {
		return err
	}
	if cfg.ApplyMaxPrefixes > 0 && prefixCount > cfg.ApplyMaxPrefixes {
		return fmt.Errorf("%w: prefixes=%d max=%d", ErrApplyPrefixLimit, prefixCount, cfg.ApplyMaxPrefixes)
	}
	if err := validateObjectSyntax(cfg); err != nil {
		return err
	}
	if cfg.SSHHost == "" {
		return fmt.Errorf("%w: --iosxe-ssh-host is required", ErrApplyConfig)
	}
	if cfg.SSHUser == "" {
		return fmt.Errorf("%w: --iosxe-ssh-user is required", ErrApplyConfig)
	}
	if cfg.SSHKeyFile == "" {
		return fmt.Errorf("%w: --iosxe-ssh-key-file is required", ErrApplyConfig)
	}
	if cfg.KnownHostsFile == "" {
		return fmt.Errorf("%w: --iosxe-known-hosts-file is required", ErrApplyConfig)
	}
	if cfg.SSHPort < 0 || cfg.SSHPort > maxTCPPort {
		return fmt.Errorf("%w: invalid --iosxe-ssh-port %d", ErrApplyConfig, cfg.SSHPort)
	}

	return nil
}

// RenderPrefixList renders numbered IOS XE IPv4 `ip prefix-list` permit lines and an explicit tail deny.
func RenderPrefixList(name string, prefixes []netip.Prefix, seqStep int) string {
	return renderPrefixList("ip", iosxeDenyTail, name, prefixes, seqStep)
}

// RenderPrefixListV6 emits numbered IPv6 permits followed by the explicit deny.
func RenderPrefixListV6(name string, prefixes []netip.Prefix, seqStep int) string {
	return renderPrefixList("ipv6", denyTailV6(), name, prefixes, seqStep)
}

func denyTailV6() string {
	return "deny " + netip.PrefixFrom(netip.IPv6Unspecified(), 0).String() + " le 128"
}

func renderPrefixList(ip, tail, name string, prefixes []netip.Prefix, seqStep int) string {
	if len(prefixes) == 0 {
		return ""
	}
	if seqStep <= 0 {
		seqStep = DefaultSeqStep
	}

	var sb strings.Builder
	for i, p := range prefixes {
		sb.WriteString(ip + " prefix-list " + name + " seq " + strconv.Itoa((i+1)*seqStep) + " permit " + p.String() + "\n")
	}
	sb.WriteString(ip + " prefix-list " + name + " seq " + strconv.Itoa(iosxeDenyTailSeq) + " " + tail)

	return sb.String()
}

// RenderRouteMap renders an IOS XE permit + explicit deny route-map stanza matching prefixList.
func RenderRouteMap(name, prefixList string, permitSeq, denySeq int) string {
	return renderMap("ip", name, prefixList, permitSeq, denySeq)
}

// RenderRouteMapV6 emits the IPv6 permit and deny clauses.
func RenderRouteMapV6(name, prefixList string, permitSeq, denySeq int) string {
	return renderMap("ipv6", name, prefixList, permitSeq, denySeq)
}

func renderMap(ip, name, prefixList string, permitSeq, denySeq int) string {
	if name == "" || prefixList == "" {
		return ""
	}
	if permitSeq <= 0 {
		permitSeq = DefaultRouteMapSeq
	}
	if denySeq <= 0 {
		denySeq = DefaultDenySeq
	}

	return fmt.Sprintf("%s\nroute-map %s deny %d", renderPermit(ip, name, prefixList, permitSeq), name, denySeq)
}

// RenderRouteMapPermit renders a single IOS XE permit clause without modifying trailing clauses.
func RenderRouteMapPermit(name, prefixList string, permitSeq int) string {
	return renderPermit("ip", name, prefixList, permitSeq)
}

// RenderRouteMapPermitV6 emits only the managed IPv6 permit clause.
func RenderRouteMapPermitV6(name, prefixList string, permitSeq int) string {
	return renderPermit("ipv6", name, prefixList, permitSeq)
}

func renderPermit(ip, name, prefixList string, permitSeq int) string {
	if name == "" || prefixList == "" {
		return ""
	}
	if permitSeq <= 0 {
		permitSeq = DefaultVRFLeakRouteMapSeq
	}

	return fmt.Sprintf("route-map %s permit %d\n match %s address prefix-list %s",
		name, permitSeq, ip, prefixList)
}

// RenderStaticRoutes renders IOS XE `ip route` statements for IPv4 prefixes.
func RenderStaticRoutes(prefixes []netip.Prefix, nextHop, routeName string, tag int) string {
	return renderRoutes("ip", prefixes, nextHop, routeName, tag)
}

// RenderStaticRoutesV6 emits IPv6 static routes in CIDR notation.
func RenderStaticRoutesV6(prefixes []netip.Prefix, nextHop, routeName string, tag int) string {
	return renderRoutes("ipv6", prefixes, nextHop, routeName, tag)
}

func renderRoutes(ip string, prefixes []netip.Prefix, nextHop, routeName string, tag int) string {
	if len(prefixes) == 0 || nextHop == "" {
		return ""
	}

	var sb strings.Builder
	for _, p := range prefixes {
		if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Is4() != (ip == "ip") {
			continue
		}
		network := p.Masked().String()
		if p.Addr().Is4() {
			network = p.Masked().Addr().String() + " " + ipv4MaskDotted(p.Bits())
		}
		sb.WriteString(ip + " route " + network + " " + nextHop)
		if tag > 0 {
			sb.WriteString(" tag " + strconv.Itoa(tag))
		}
		if routeName != "" {
			sb.WriteString(" name " + routeName)
		}
		sb.WriteByte('\n')
	}

	return strings.TrimRight(sb.String(), "\n")
}

// RenderBGPRedistributeStatic renders an IOS XE BGP IPv4 `redistribute static route-map` stanza.
func RenderBGPRedistributeStatic(asn, routeMap string) string {
	return RenderBGPRedistributeStaticFamilies(asn, routeMap, "")
}

// RenderBGPRedistributeStaticFamilies groups both address families under one router.
func RenderBGPRedistributeStaticFamilies(asn, staticMapV4, staticMapV6 string) string {
	if asn == "" || staticMapV4 == "" && staticMapV6 == "" {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(bgpCommand + asn)
	for _, af := range []struct{ family, name string }{{cover.FamilyIPv4, staticMapV4}, {cover.FamilyIPv6, staticMapV6}} {
		if af.name != "" {
			sb.WriteString("\n address-family " + af.family + "\n  redistribute static route-map " +
				af.name + "\n exit-address-family")
		}
	}
	return sb.String()
}

func ipv4MaskDotted(bits int) string {
	clamped := min(max(0, bits), ipv4Bits)

	return net.IP(net.CIDRMask(clamped, ipv4Bits)).String()
}

func (cfg Config) renderedStaticMap() string {
	if cfg.StaticNextHop != "" || cfg.BGPAS != "" {
		return cfg.StaticRouteMap
	}

	return ""
}

// Render builds and renders a checked IPv4 candidate.
func Render(cfg Config, prefixes []netip.Prefix) (string, error) {
	return RenderDualStack(cfg, prefixes, nil)
}

// RenderDualStack builds and renders a checked candidate for the selected families.
func RenderDualStack(cfg Config, v4, v6 []netip.Prefix) (string, error) {
	state, err := BuildDesiredState(cfg, v4, v6)
	if err != nil {
		return "", err
	}
	return renderState(cfg.BGPAS, state), nil
}

// RenderDesiredState rejects edits that would redirect a validated cover.
func RenderDesiredState(cfg Config, state DesiredState) (string, error) {
	if err := cfg.validatePrefixes(state.IPv4.Prefixes, state.IPv6.Prefixes); err != nil {
		return "", err
	}
	if len(state.IPv4.Prefixes) > 0 && state.IPv4.Target != ipv4Target(cfg) ||
		len(state.IPv6.Prefixes) > 0 && state.IPv6.Target != ipv6Target(cfg) {
		return "", fmt.Errorf("%w: target differs from configuration", ErrConfig)
	}
	return renderState(cfg.BGPAS, state), nil
}

func renderState(asn string, state DesiredState) string {
	var parts []string
	var map4, map6 string
	if len(state.IPv4.Prefixes) > 0 {
		parts = append(parts, renderFamily("ip", iosxeDenyTail, state.IPv4))
		map4 = state.IPv4.Target.StaticRouteMap
	}
	if len(state.IPv6.Prefixes) > 0 {
		parts = append(parts, renderFamily("ipv6", denyTailV6(), state.IPv6))
		map6 = state.IPv6.Target.StaticRouteMap
	}
	if bgp := RenderBGPRedistributeStaticFamilies(asn, map4, map6); bgp != "" {
		parts = append(parts, bgp)
	}
	return strings.Join(parts, "\n")
}

func renderFamily(ip, tail string, family FamilyState) string {
	t := family.Target
	var parts []string
	if t.ReplacePrefixList && t.PrefixList != "" {
		parts = append(parts, "no "+ip+" prefix-list "+t.PrefixList)
	}
	parts = append(parts,
		renderPrefixList(ip, tail, t.PrefixList, family.Prefixes, DefaultSeqStep),
		renderRoutes(ip, family.Prefixes, t.StaticNextHop, t.StaticRouteName, t.StaticTag),
		renderMap(ip, t.StaticRouteMap, t.PrefixList, DefaultRouteMapSeq, t.RouteMapDenySeq),
		renderPermit(ip, t.VRFLeakRouteMap, t.PrefixList, t.VRFLeakRouteMapSeq),
		renderMap(ip, t.RouteMap, t.PrefixList, t.RouteMapSeq, t.RouteMapDenySeq))
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), "\n")
}

// RenderApplyScript wraps the candidate and ordered removals in configuration mode.
func RenderApplyScript(cfg Config, candidate string, current, want ManagedState) string {
	removals := ipv4Removals(cfg, current.ipv4, want.ipv4)
	const fixedLines = 5
	commands := make([]string, 0, len(removals)+fixedLines)
	begin := "configure terminal"
	if !cfg.AllowUnsafeNoRevert {
		begin += " revert timer " + strconv.Itoa(cfg.RevertTimerMinutes)
	}
	commands = append(commands, "terminal length 0", begin)
	commands = append(commands, removals...)
	commands = append(commands, candidate, "end", "exit")

	return strings.Join(commands, "\n") + "\n"
}

func ipv4Removals(cfg Config, current, want managedFamily) []string {
	var commands []string
	if !cfg.ReplacePrefixList {
		for seq, entry := range current.prefixes {
			if want.prefixes[seq] != entry {
				commands = append(commands, "no ip prefix-list "+cfg.PrefixList)

				break
			}
		}
	}

	var removals []string
	for route := range current.routes {
		if _, keep := want.routes[route]; !keep {
			removals = append(removals, "no "+route)
		}
	}
	slices.Sort(removals)

	return append(commands, removals...)
}

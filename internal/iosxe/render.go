// Package iosxe renders Cisco IOS XE IPv4 prefix-lists, static routes, VRF leak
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
	SaveConfig         bool
	ReplacePrefixList  bool
}

// ApplyCountryDefaults populates country-derived IOS XE defaults when unset.
func ApplyCountryDefaults(cfg *Config, countryUpper string, isIOSXETarget bool) {
	if cfg.PrefixList == "" {
		cfg.PrefixList = fmt.Sprintf(PrefixListBase, countryUpper)
	}
	if isIOSXETarget {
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
	if cfg.SSHTimeout == 0 {
		cfg.SSHTimeout = DefaultSSHTimeout
	}
	if cfg.SSHPort == 0 {
		cfg.SSHPort = DefaultSSHPort
	}
}

// Validate checks IOS XE mode, object syntax, sequences, and apply SSH prerequisites.
func Validate(cfg Config) error {
	if cfg.TargetMode != ModeRender && cfg.TargetMode != ModeApply {
		return fmt.Errorf("%w: target %q supports %q or %q",
			ErrUnsupportedMode, "iosxe", ModeRender, ModeApply)
	}
	if err := validateObjectSyntax(cfg); err != nil {
		return err
	}
	if cfg.TargetMode == ModeApply {
		return ValidateApplyGuard(cfg, 0)
	}

	return nil
}

func validateObjectSyntax(cfg Config) error {
	if !identPattern.MatchString(cfg.PrefixList) || !identPattern.MatchString(cfg.RouteMap) {
		return fmt.Errorf("%w: invalid prefix-list or route-map name", ErrConfig)
	}
	for _, optionalIdent := range []string{cfg.StaticRouteMap, cfg.StaticRouteName, cfg.VRFLeakRouteMap} {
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

func validateSequences(cfg Config) error {
	if cfg.RouteMapSeq <= 0 || cfg.RouteMapDenySeq <= 0 || cfg.RouteMapSeq >= cfg.RouteMapDenySeq {
		return fmt.Errorf("%w: route-map permit sequence must be positive and less than deny sequence", ErrConfig)
	}
	if cfg.VRFLeakRouteMapSeq <= 0 {
		return fmt.Errorf("%w: --iosxe-vrf-leak-route-map-seq must be positive", ErrConfig)
	}

	return nil
}

// ValidateApplyGuard enforces prefix count limits and SSH endpoint parameters before live apply.
func ValidateApplyGuard(cfg Config, prefixCount int) error {
	if cfg.TargetMode != ModeApply {
		return fmt.Errorf("%w: target %q does not support %q", ErrUnsupportedMode, "iosxe", cfg.TargetMode)
	}
	if cfg.ApplyMaxPrefixes > 0 && prefixCount > cfg.ApplyMaxPrefixes {
		return fmt.Errorf("%w: prefixes=%d max=%d", ErrApplyPrefixLimit, prefixCount, cfg.ApplyMaxPrefixes)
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
	if len(prefixes) == 0 {
		return ""
	}
	if seqStep <= 0 {
		seqStep = DefaultSeqStep
	}

	var sb strings.Builder
	for i, p := range prefixes {
		_, _ = fmt.Fprintf(&sb, "ip prefix-list %s seq %d permit %s\n", name, (i+1)*seqStep, p.String())
	}
	sb.WriteString("ip prefix-list " + name + " seq " + strconv.Itoa(iosxeDenyTailSeq) + " " + iosxeDenyTail)

	return sb.String()
}

// RenderRouteMap renders an IOS XE permit + explicit deny route-map stanza matching prefixList.
func RenderRouteMap(name, prefixList string, permitSeq, denySeq int) string {
	if name == "" || prefixList == "" {
		return ""
	}
	if permitSeq <= 0 {
		permitSeq = DefaultRouteMapSeq
	}
	if denySeq <= 0 {
		denySeq = DefaultDenySeq
	}

	return fmt.Sprintf("route-map %s permit %d\n match ip address prefix-list %s\nroute-map %s deny %d",
		name, permitSeq, prefixList, name, denySeq)
}

// RenderRouteMapPermit renders a single IOS XE permit clause without modifying trailing clauses.
func RenderRouteMapPermit(name, prefixList string, permitSeq int) string {
	if name == "" || prefixList == "" {
		return ""
	}
	if permitSeq <= 0 {
		permitSeq = DefaultVRFLeakRouteMapSeq
	}

	return fmt.Sprintf("route-map %s permit %d\n match ip address prefix-list %s",
		name, permitSeq, prefixList)
}

// RenderStaticRoutes renders IOS XE `ip route` statements for IPv4 prefixes.
func RenderStaticRoutes(prefixes []netip.Prefix, nextHop, routeName string, tag int) string {
	if len(prefixes) == 0 || nextHop == "" {
		return ""
	}

	var sb strings.Builder
	for _, p := range prefixes {
		addr := p.Masked().Addr()
		if !addr.Is4() {
			continue
		}
		_, _ = fmt.Fprintf(&sb, "ip route %s %s %s", addr.String(), ipv4MaskDotted(p.Bits()), nextHop)
		if tag > 0 {
			_, _ = fmt.Fprintf(&sb, " tag %d", tag)
		}
		if routeName != "" {
			_, _ = fmt.Fprintf(&sb, " name %s", routeName)
		}
		_, _ = sb.WriteString("\n")
	}

	return strings.TrimRight(sb.String(), "\n")
}

// RenderBGPRedistributeStatic renders an IOS XE BGP IPv4 `redistribute static route-map` stanza.
func RenderBGPRedistributeStatic(asn, routeMap string) string {
	if asn == "" || routeMap == "" {
		return ""
	}

	return fmt.Sprintf(
		"router bgp %s\n address-family ipv4\n  redistribute static route-map %s\n exit-address-family",
		asn,
		routeMap,
	)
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
	state, err := BuildDesiredState(cfg, prefixes, nil)
	if err != nil {
		return "", err
	}

	return renderIPv4(state.IPv4), nil
}

// RenderDesiredState rejects edits that would redirect a validated cover.
func RenderDesiredState(cfg Config, state DesiredState) (string, error) {
	if err := validatePrefixes(state.IPv4.Prefixes, state.IPv6.Prefixes); err != nil {
		return "", err
	}
	if state.IPv4.Target != ipv4Target(cfg) {
		return "", fmt.Errorf("%w: IPv4 target differs from configuration", ErrConfig)
	}

	return renderIPv4(state.IPv4), nil
}

func renderIPv4(family FamilyState) string {
	target := family.Target
	prefixes := family.Prefixes
	staticRouteMap := target.StaticRouteMap
	parts := []string{
		RenderPrefixList(target.PrefixList, prefixes, DefaultSeqStep),
		RenderStaticRoutes(prefixes, target.StaticNextHop, target.StaticRouteName, target.StaticTag),
		RenderRouteMap(staticRouteMap, target.PrefixList, DefaultRouteMapSeq, target.RouteMapDenySeq),
		RenderRouteMapPermit(target.VRFLeakRouteMap, target.PrefixList, target.VRFLeakRouteMapSeq),
		RenderRouteMap(target.RouteMap, target.PrefixList, target.RouteMapSeq, target.RouteMapDenySeq),
		RenderBGPRedistributeStatic(target.BGPAS, staticRouteMap),
	}
	if target.ReplacePrefixList && target.PrefixList != "" {
		parts = append([]string{"no ip prefix-list " + target.PrefixList}, parts...)
	}
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			out = append(out, part)
		}
	}

	return strings.Join(out, "\n")
}

// RenderApplyScript wraps the candidate and ordered removals in configuration mode.
func RenderApplyScript(cfg Config, candidate string, current, want ManagedState) string {
	removals := ipv4Removals(cfg, current.ipv4, want.ipv4)
	const fixedLines = 5
	commands := make([]string, 0, len(removals)+fixedLines)
	commands = append(commands, "terminal length 0", "configure terminal")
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

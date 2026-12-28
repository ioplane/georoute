package iosxe

import (
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ioplane/georoute/internal/cover"
)

const showScript = "terminal length 0\n" +
	"show running-config | section ^(ip prefix-list |ip route |route-map |router bgp |end$)\nexit\n"

const (
	prefixCommand = "ip prefix-list "
	routeCommand  = "ip route "
	bgpCommand    = "router bgp "
	mapCommand    = "route-map "
)

// ManagedState tracks the prefix-list, static routes, route-maps and required policy clauses.
type ManagedState struct {
	ipv4 managedFamily
	ipv6 managedFamily
}

type managedFamily struct {
	prefixes         map[int]string
	routes           map[string]struct{}
	policy           map[string]struct{}
	outboundSections map[string]struct{}
	staticMap        []string
}

func targetState(cfg Config, candidate string) (ManagedState, error) {
	if cfg.StaticNextHop != "" && cfg.StaticRouteName == "" ||
		cfg.StaticNextHopV6 != "" && cfg.StaticRouteNameV6 == "" {
		return ManagedState{}, fmt.Errorf("%w: static route name required for apply", ErrConfig)
	}
	return VerifyCandidate(cfg, candidate)
}

// VerifyCandidate accepts only complete, reproducible managed configurations.
func VerifyCandidate(cfg Config, candidate string) (ManagedState, error) {
	if err := cfg.validateObjects(); err != nil {
		return ManagedState{}, err
	}
	state, err := parseState(cfg, candidate)
	if err != nil {
		return ManagedState{}, fmt.Errorf("parse candidate: %w", err)
	}
	v4, err := state.ipv4.permits(ipv4Target(cfg))
	if err != nil {
		return ManagedState{}, err
	}
	v6, err := state.ipv6.permits(ipv6Target(cfg))
	if err != nil {
		return ManagedState{}, err
	}
	rendered, err := RenderDualStack(cfg, v4, v6)
	if err != nil {
		return ManagedState{}, err
	}
	if rendered == "" || rendered != candidate {
		return ManagedState{}, fmt.Errorf("%w: incomplete or inconsistent candidate", ErrConfig)
	}
	return state, nil
}

func (s managedFamily) permits(target FamilyTarget) ([]netip.Prefix, error) {
	if len(s.prefixes) == 0 {
		return nil, nil
	}
	if target.BGPAS != "" && target.StaticRouteMap == "" {
		return nil, fmt.Errorf("%w: missing redistribution map", ErrConfig)
	}
	var ps []netip.Prefix
	for _, seq := range slices.Sorted(maps.Keys(s.prefixes)) {
		if seq == iosxeDenyTailSeq {
			continue
		}
		p, err := netip.ParsePrefix(strings.TrimPrefix(s.prefixes[seq], "permit "))
		if err != nil {
			return nil, fmt.Errorf("%w: expected permit: %w", ErrConfig, err)
		}
		ps = append(ps, p)
	}
	return ps, nil
}

// VerifyApplyOutput compares the independent running-config response with the rendered target.
func VerifyApplyOutput(cfg Config, want ManagedState, out string) error {
	got, err := runningState(cfg, out)
	if err != nil {
		return err
	}

	if len(want.ipv4.prefixes)+len(want.ipv6.prefixes) == 0 {
		return ErrPostcheckFailed
	}
	if diff := DiffManagedState(cfg, got, want); len(diff) > 0 {
		return fmt.Errorf("%w: %s", ErrPostcheckFailed, strings.Join(diff, ", "))
	}
	return nil
}

// DiffManagedState lists changed managed objects in family order.
func DiffManagedState(cfg Config, current, want ManagedState) []string {
	diff := familyDiff(ipv4Target(cfg), current.ipv4, want.ipv4)
	return append(diff, familyDiff(ipv6Target(cfg), current.ipv6, want.ipv6)...)
}

func familyDiff(target FamilyTarget, got, want managedFamily) []string {
	var diff []string
	if !maps.Equal(got.prefixes, want.prefixes) {
		diff = append(diff, "prefix-list "+target.PrefixList)
	}
	if !maps.Equal(got.routes, want.routes) {
		diff = append(diff, "static routes "+target.StaticRouteName)
	}
	if !slices.Equal(got.staticMap, want.staticMap) {
		diff = append(diff, "static route-map "+target.StaticRouteMap)
	}
	if !maps.Equal(got.outboundSections, want.outboundSections) || !got.hasPolicy(want) {
		diff = append(diff, "policy "+target.RouteMap)
	}
	return diff
}

func (s managedFamily) hasPolicy(want managedFamily) bool {
	for clause := range want.policy {
		if _, ok := s.policy[clause]; !ok {
			return false
		}
	}
	return true
}

func cliLine(raw string) (string, bool) {
	line := strings.TrimSpace(raw)
	if idx := strings.IndexAny(line, "#>"); idx >= 0 && !strings.ContainsAny(line[:idx], " \t%") {
		return strings.TrimSpace(line[idx+1:]), true
	}

	return line, false
}

var archiveScheme = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func validArchivePath(line string) bool {
	path, ok := strings.CutPrefix(line, "The next archive file will be named ")
	scheme, name, found := strings.Cut(path, ":")
	return ok && found && archiveScheme.MatchString(scheme) && name != "" &&
		utf8.ValidString(name) && !strings.ContainsFunc(name, invalidPathChar)
}

func verifyRevertProbe(out string) error {
	var limit, path bool
	for raw := range strings.SplitSeq(out, "\n") {
		line, _ := cliLine(raw) // fail-silent-ok: archive fields count with or without a prompt.
		switch {
		case strings.HasPrefix(line, "The maximum archive configurations"):
			if limit || !validArchiveLimit(line) {
				return ErrRevertUnsupported
			}
			limit = true
		case strings.HasPrefix(line, "The next archive file"):
			if path || !validArchivePath(line) {
				return ErrRevertUnsupported
			}
			path = true
		}
	}
	if !path || strings.Contains(out, "Archive feature not enabled") {
		return ErrRevertUnsupported
	}
	return verifyRollbackTimer(out)
}

func validArchiveLimit(line string) bool {
	value, ok := strings.CutPrefix(line, "The maximum archive configurations allowed is ")
	if !ok || !strings.HasSuffix(value, ".") {
		return false
	}
	n, err := strconv.ParseUint(strings.TrimSuffix(value, "."), 10, 64)
	return err == nil && n > 0
}

func invalidPathChar(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r)
}

func verifyRollbackTimer(out string) error {
	const idle = "%No Rollback Confirmed Change pending"
	var seen bool
	for raw := range strings.SplitSeq(out, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		switch line {
		case idle:
			if seen {
				return ErrRevertTimerBusy
			}
			seen = true
		default:
			if cliRejected(line) {
				return ErrRevertUnsupported
			}
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "Time configured(or reconfigured):") ||
				strings.HasPrefix(line, "Timer type:") || strings.HasPrefix(line, "Timer value:") ||
				strings.HasPrefix(line, "User:") || strings.HasPrefix(line, "Rollback Confirmed Change:") {
				return ErrRevertTimerBusy
			}
		}
	}
	if !seen {
		return ErrRevertTimerBusy
	}
	return nil
}

func cliRejected(out string) bool {
	for raw := range strings.SplitSeq(out, "\n") {
		line, _ := cliLine(raw) // fail-silent-ok: diagnostics count with or without a prompt.
		if strings.HasPrefix(line, "%") || strings.HasPrefix(line, "[Failed]") ||
			hasTokenPrefix(line, "Failed") || strings.HasPrefix(line, "Failed:") ||
			(strings.HasPrefix(line, "Building configuration") && strings.Contains(line, "[Failed]")) {
			return true
		}
	}

	return false
}

func echoed(line string) bool {
	return strings.HasPrefix(line, "show ") ||
		line == "terminal length 0" || line == "exit"
}

// VerifySaveOutput accepts an echo-free reply or a confirmation after the save command.
func VerifySaveOutput(out string) error {
	if cliRejected(out) {
		return ErrSaveRejected
	}
	var sawEcho, wrote, confirmed bool
	for raw := range strings.SplitSeq(out, "\n") {
		line, prompt := cliLine(raw)
		switch {
		case line == "write memory":
			if confirmed {
				return ErrSaveRejected
			}
			wrote = true
		case prompt || echoed(line):
			sawEcho = true
		case line == "":
			continue
		case confirmed:
			return ErrSaveRejected
		default:
			confirmed = line == "[OK]"
		}
	}
	if !confirmed || (sawEcho && !wrote) {
		return fmt.Errorf("%w: missing final confirmation", ErrSaveRejected)
	}

	return nil
}

func runningState(cfg Config, out string) (ManagedState, error) {
	if cliRejected(out) {
		return ManagedState{}, ErrApplyRejected
	}
	var config strings.Builder
	complete := false
	for raw := range strings.SplitSeq(out, "\n") {
		line, prompt := cliLine(raw)
		if prompt || line == "" || echoed(line) {
			continue
		}
		if complete || line == "configure terminal" {
			return ManagedState{}, fmt.Errorf("%w: unexpected configuration boundary", ErrPostcheckFailed)
		}
		if line == "end" {
			complete = true

			continue
		}
		config.WriteString(raw)
		config.WriteByte('\n')
	}
	if !complete {
		return ManagedState{}, fmt.Errorf("%w: missing running-config end", ErrPostcheckFailed)
	}

	return parseState(cfg, config.String())
}

func hasTokenPrefix(line, prefix string) bool {
	return line == prefix || strings.HasPrefix(line, prefix+" ")
}

func parseState(cfg Config, config string) (ManagedState, error) {
	if err := cfg.checkFamily(); err != nil {
		return ManagedState{}, err
	}
	var result ManagedState
	var err error
	if cfg.Family != cover.FamilyIPv6 {
		result.ipv4, err = parseFamily(ipv4Target(cfg), cover.FamilyIPv4, config)
		if err != nil {
			return ManagedState{}, err
		}
	}
	if cfg.effectiveFamily() != cover.FamilyIPv4 {
		result.ipv6, err = parseFamily(ipv6Target(cfg), cover.FamilyIPv6, config)
		if err != nil {
			return ManagedState{}, err
		}
	}
	return result, nil
}

func parseFamily(target FamilyTarget, family, config string) (managedFamily, error) {
	state := managedFamily{
		prefixes:         make(map[int]string),
		routes:           make(map[string]struct{}),
		policy:           make(map[string]struct{}),
		outboundSections: make(map[string]struct{}),
	}
	ip := "ip"
	if family == cover.FamilyIPv6 {
		ip = "ipv6"
	}
	list := ip + " prefix-list " + target.PrefixList
	staticMap := mapCommand + target.StaticRouteMap
	var section string
	for raw := range strings.SplitSeq(config, "\n") {
		line := strings.Join(strings.Fields(raw), " ")
		if line == "" {
			continue
		}
		indented := raw[0] == ' ' || raw[0] == '\t'
		if !indented {
			section = line
			if hasTokenPrefix(line, mapCommand+target.RouteMap) {
				state.outboundSections[line] = struct{}{}
			}
		}
		var err error
		switch {
		case hasTokenPrefix(line, list):
			err = state.addPrefix(strings.TrimPrefix(line, list+" "), family, indented)
		case target.StaticRouteMap != "" && (hasTokenPrefix(section, staticMap) || hasTokenPrefix(line, staticMap)):
			if indented {
				line = " " + line
			}
			state.staticMap = append(state.staticMap, line)
		case strings.HasPrefix(line, ip+" route "):
			err = state.addRoute(line, target, family)
		default:
			section = state.recordPolicy(section, line, target, family)
		}
		if err != nil {
			return managedFamily{}, err
		}
	}
	return state, nil
}

func (s managedFamily) addPrefix(entry, family string, indented bool) error {
	if indented {
		return fmt.Errorf("%w: nested prefix-list entry", ErrPostcheckFailed)
	}
	rest, ok := strings.CutPrefix(entry, "seq ")
	number, rule, _ := strings.Cut(rest, " ")
	seq, err := strconv.Atoi(number)
	if !ok || err != nil || seq <= 0 || int64(seq) > math.MaxUint32 || number != strconv.Itoa(seq) {
		return fmt.Errorf("%w: invalid prefix-list sequence", ErrPostcheckFailed)
	}
	if _, exists := s.prefixes[seq]; exists {
		return fmt.Errorf("%w: duplicate prefix-list sequence", ErrPostcheckFailed)
	}
	if !validPrefixRule(seq, rule, family) {
		return fmt.Errorf("%w: invalid prefix-list rule", ErrPostcheckFailed)
	}
	s.prefixes[seq] = rule

	return nil
}

func validPrefixRule(seq int, rule, family string) bool {
	if seq == iosxeDenyTailSeq {
		return family == cover.FamilyIPv4 && rule == iosxeDenyTail || family == cover.FamilyIPv6 && rule == denyTailV6()
	}
	action, cidr, _ := strings.Cut(rule, " ")
	prefix, err := netip.ParsePrefix(cidr)

	return (action == "permit" || action == "deny") && err == nil && !prefix.Addr().Is4In6() &&
		prefix.Addr().Is4() == (family == cover.FamilyIPv4) &&
		prefix.Bits() > 0 && prefix == prefix.Masked()
}

func (s managedFamily) recordPolicy(section, line string, t FamilyTarget, family string) string {
	if section == mapCommand+t.RouteMap+" permit "+strconv.Itoa(t.RouteMapSeq) ||
		section == mapCommand+t.RouteMap+" deny "+strconv.Itoa(t.RouteMapDenySeq) ||
		section == mapCommand+t.VRFLeakRouteMap+" permit "+strconv.Itoa(t.VRFLeakRouteMapSeq) {
		if line == section || strings.HasPrefix(line, "match ") {
			s.policy[section+" / "+line] = struct{}{}
		}
		return section
	}
	router := bgpCommand + t.BGPAS
	af := router + " / address-family " + family
	if section == router && line == "address-family "+family {
		return af
	}
	if section == af {
		if line == "exit-address-family" || strings.HasPrefix(line, "address-family ") {
			return router
		}
		if hasTokenPrefix(line, "redistribute static") {
			s.policy[section+" / "+line] = struct{}{}
		}
	}
	return section
}

func (s managedFamily) addRoute(line string, target FamilyTarget, family string) error {
	name := target.StaticRouteName
	if name == "" {
		if target.StaticNextHop == "" || strings.Contains(line, " name ") {
			return nil
		}
	} else if !strings.Contains(line+" ", " name "+name+" ") {
		return nil
	}
	route, err := parseRoute(line, name, family)
	if err != nil {
		return err
	}
	if _, ok := s.routes[route]; ok {
		return fmt.Errorf("%w: duplicate static route", ErrPostcheckFailed)
	}
	s.routes[route] = struct{}{}
	return nil
}

func parseRoute(line, name, family string) (string, error) {
	if family == cover.FamilyIPv6 {
		fields := strings.Fields(strings.TrimPrefix(line, "ipv6 route "))
		const minFields = 2
		if len(fields) < minFields {
			return "", fmt.Errorf("%w: incomplete IPv6 route", ErrPostcheckFailed)
		}
		p, err := netip.ParsePrefix(fields[0])
		hop, hopErr := netip.ParseAddr(fields[1])
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() == 0 || p != p.Masked() ||
			hopErr != nil || !validNextHopV6(hop) {
			return "", fmt.Errorf("%w: invalid IPv6 route", ErrPostcheckFailed)
		}
		tag, err := routeTag(strings.Join(fields[2:], " "), name)
		if err != nil {
			return "", err
		}
		return RenderStaticRoutesV6([]netip.Prefix{p}, hop.String(), name, tag), nil
	}
	return parseRouteV4(line, name)
}

func parseRouteV4(line, name string) (string, error) {
	fields := strings.Fields(strings.TrimPrefix(line, routeCommand))
	const minFields = 3 // Network, mask and next hop.
	if len(fields) < minFields {
		return "", fmt.Errorf("%w: incomplete IPv4 route", ErrPostcheckFailed)
	}
	addr, addrErr := netip.ParseAddr(fields[0])
	mask, maskErr := netip.ParseAddr(fields[1])
	hop, hopErr := netip.ParseAddr(fields[2])
	if addrErr != nil || maskErr != nil || hopErr != nil || !addr.Is4() || !mask.Is4() || !hop.Is4() {
		return "", fmt.Errorf("%w: invalid static route address", ErrPostcheckFailed)
	}
	bits, width := net.IPMask(mask.AsSlice()).Size()
	prefix := netip.PrefixFrom(addr, bits)
	if width != ipv4Bits || bits == 0 || prefix != prefix.Masked() {
		return "", fmt.Errorf("%w: invalid static route network", ErrPostcheckFailed)
	}
	tag, err := routeTag(strings.Join(fields[3:], " "), name)
	if err != nil {
		return "", err
	}
	return RenderStaticRoutes([]netip.Prefix{prefix}, hop.String(), name, tag), nil
}

func routeTag(options, name string) (int, error) {
	label := "name " + name
	if options == label || name == "" && options == "" {
		return 0, nil
	}
	if rest, found := strings.CutPrefix(options, label+" "); found {
		options = rest
	} else {
		options = strings.TrimSuffix(options, " "+label)
	}
	value, ok := strings.CutPrefix(options, "tag ")
	tag, err := strconv.Atoi(value)
	if !ok || err != nil || tag <= 0 || int64(tag) > math.MaxUint32 || value != strconv.Itoa(tag) {
		return 0, fmt.Errorf("%w: invalid static route options", ErrPostcheckFailed)
	}

	return tag, nil
}

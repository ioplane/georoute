package iosxe

import (
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const showScript = "terminal length 0\n" +
	"show running-config | section ^(ip prefix-list |ip route |route-map |router bgp |end$)\nexit\n"

const (
	prefixCommand = "ip prefix-list "
	routeCommand  = "ip route "
	bgpCommand    = "router bgp "
	mapCommand    = "route-map "
)

// ManagedState tracks the full prefix-list, named routes, static map and required policy clauses.
type ManagedState struct {
	ipv4 managedFamily
}

type managedFamily struct {
	prefixes  map[int]string
	routes    map[string]struct{}
	policy    map[string]struct{}
	staticMap []string
}

func targetState(cfg Config, candidate string) (ManagedState, error) {
	if cfg.StaticNextHop != "" && cfg.StaticRouteName == "" {
		return ManagedState{}, fmt.Errorf("%w: static routes require a name for SSH apply", ErrConfig)
	}
	if cfg.BGPAS != "" && cfg.StaticRouteMap == "" {
		return ManagedState{}, fmt.Errorf("%w: BGP requires a static route-map", ErrConfig)
	}
	state, err := parseState(cfg, candidate)
	if err != nil {
		return ManagedState{}, fmt.Errorf("parse candidate: %w", err)
	}
	const minEntries = 2 // At least one permit and the explicit tail deny.
	if len(state.ipv4.prefixes) < minEntries || len(state.ipv4.policy) == 0 {
		return ManagedState{}, fmt.Errorf("%w: incomplete candidate", ErrConfig)
	}

	return state, nil
}

// VerifyApplyOutput compares the independent running-config response with the rendered target.
func VerifyApplyOutput(cfg Config, want ManagedState, out string) error {
	got, err := runningState(cfg, out)
	if err != nil {
		return err
	}

	return verifyFamily(ipv4Target(cfg), want.ipv4, got.ipv4)
}

func verifyFamily(target FamilyTarget, want, got managedFamily) error {
	if len(want.prefixes) == 0 || !maps.Equal(got.prefixes, want.prefixes) {
		return fmt.Errorf("%w: prefix-list %q differs", ErrPostcheckFailed, target.PrefixList)
	}
	if !maps.Equal(got.routes, want.routes) {
		return fmt.Errorf("%w: static routes named %q differ", ErrPostcheckFailed, target.StaticRouteName)
	}
	if len(want.staticMap) > 0 && !slices.Equal(got.staticMap, want.staticMap) {
		return fmt.Errorf("%w: static route-map %q differs", ErrPostcheckFailed, target.StaticRouteMap)
	}
	for clause := range want.policy {
		if _, ok := got.policy[clause]; !ok {
			return fmt.Errorf("%w: missing %q", ErrPostcheckFailed, clause)
		}
	}

	return nil
}

func cliLine(raw string) (string, bool) {
	line := strings.TrimSpace(raw)
	if idx := strings.IndexAny(line, "#>"); idx >= 0 && !strings.ContainsAny(line[:idx], " \t%") {
		return strings.TrimSpace(line[idx+1:]), true
	}

	return line, false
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
	state := managedFamily{
		prefixes: make(map[int]string),
		routes:   make(map[string]struct{}),
		policy:   make(map[string]struct{}),
	}
	list := prefixCommand + cfg.PrefixList
	staticMap := mapCommand + cfg.renderedStaticMap()
	var section string
	for raw := range strings.SplitSeq(config, "\n") {
		line := strings.Join(strings.Fields(raw), " ")
		if line == "" {
			continue
		}
		indented := raw[0] == ' ' || raw[0] == '\t'
		if !indented {
			section = line
		}
		var err error
		switch {
		case hasTokenPrefix(line, list):
			if indented {
				return ManagedState{}, fmt.Errorf("%w: nested prefix-list entry", ErrPostcheckFailed)
			}
			err = state.addPrefix(strings.TrimPrefix(line, list+" "))
		case hasTokenPrefix(section, staticMap) || hasTokenPrefix(line, staticMap):
			if indented {
				line = " " + line
			}
			state.staticMap = append(state.staticMap, line)
		case strings.HasPrefix(line, routeCommand) && cfg.StaticRouteName != "":
			err = state.addRoute(line, cfg.StaticRouteName)
		default:
			section = state.recordPolicy(section, line, cfg)
		}
		if err != nil {
			return ManagedState{}, err
		}
	}

	return ManagedState{ipv4: state}, nil
}

func (s managedFamily) addPrefix(entry string) error {
	rest, ok := strings.CutPrefix(entry, "seq ")
	number, rule, _ := strings.Cut(rest, " ")
	seq, err := strconv.Atoi(number)
	if !ok || err != nil || seq <= 0 || int64(seq) > math.MaxUint32 || number != strconv.Itoa(seq) {
		return fmt.Errorf("%w: invalid prefix-list sequence", ErrPostcheckFailed)
	}
	if _, exists := s.prefixes[seq]; exists {
		return fmt.Errorf("%w: duplicate prefix-list sequence", ErrPostcheckFailed)
	}
	if !validPrefixRule(seq, rule) {
		return fmt.Errorf("%w: invalid prefix-list rule", ErrPostcheckFailed)
	}
	s.prefixes[seq] = rule

	return nil
}

func validPrefixRule(seq int, rule string) bool {
	if seq == iosxeDenyTailSeq && rule == iosxeDenyTail {
		return true
	}
	action, cidr, _ := strings.Cut(rule, " ")
	prefix, err := netip.ParsePrefix(cidr)

	return (action == "permit" || action == "deny") && err == nil && prefix.Addr().Is4() &&
		prefix.Bits() > 0 && prefix == prefix.Masked()
}

func (s managedFamily) recordPolicy(section, line string, cfg Config) string {
	if strings.HasPrefix(section, mapCommand) {
		switch line {
		case section:
			s.policy[section] = struct{}{}
		case "match ip address prefix-list " + cfg.PrefixList:
			s.policy[section+" / "+line] = struct{}{}
		}

		return section
	}
	if section == bgpCommand+cfg.BGPAS && line == "address-family ipv4" {
		return section + " / " + line
	}
	if section == bgpCommand+cfg.BGPAS+" / address-family ipv4" {
		if line == "exit-address-family" || strings.HasPrefix(line, "address-family ") {
			return bgpCommand + cfg.BGPAS
		}
		if line == "redistribute static route-map "+cfg.StaticRouteMap {
			s.policy[section+" / "+line] = struct{}{}
		}
	}

	return section
}

func (s managedFamily) addRoute(line, name string) error {
	if !strings.Contains(line+" ", " name "+name+" ") {
		return nil
	}
	fields := strings.Fields(strings.TrimPrefix(line, routeCommand))
	const minFields = 5 // Network, mask, next hop, name keyword and value.
	if len(fields) < minFields {
		return fmt.Errorf("%w: incomplete named route", ErrPostcheckFailed)
	}
	addr, addrErr := netip.ParseAddr(fields[0])
	mask, maskErr := netip.ParseAddr(fields[1])
	hop, hopErr := netip.ParseAddr(fields[2])
	if addrErr != nil || maskErr != nil || hopErr != nil || !addr.Is4() || !mask.Is4() || !hop.Is4() {
		return fmt.Errorf("%w: invalid static route address", ErrPostcheckFailed)
	}
	bits, width := net.IPMask(mask.AsSlice()).Size()
	prefix := netip.PrefixFrom(addr, bits)
	if width != ipv4Bits || bits == 0 || prefix != prefix.Masked() {
		return fmt.Errorf("%w: invalid static route network", ErrPostcheckFailed)
	}
	tag, err := routeTag(strings.Join(fields[3:], " "), name)
	if err != nil {
		return err
	}
	route := RenderStaticRoutes([]netip.Prefix{prefix}, hop.String(), name, tag)
	if _, ok := s.routes[route]; ok {
		return fmt.Errorf("%w: duplicate static route", ErrPostcheckFailed)
	}
	s.routes[route] = struct{}{}

	return nil
}

func routeTag(options, name string) (int, error) {
	label := "name " + name
	if options == label {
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

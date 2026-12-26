package frr

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/ioplane/georoute/internal/cover"
)

const (
	networkFieldsCount = 4
	networkPrefixIdx   = 1
	networkKeywordIdx  = 2
	networkRouteMapIdx = 3
	asnDecimalBase     = 10
	asnBitSize         = 32
	asnPartBits        = 16
	minRouterBGPFields = 3
	bgpOptionFields    = 2
)

// ErrFeedBlock reports a malformed FRR marker block, foreign statement, or invalid BGP context.
var ErrFeedBlock = errors.New("invalid FRR feed block or BGP context")

const (
	ipv4 = iota
	ipv6
	familyCount
)

type (
	networks [familyCount][]netip.Prefix
	routers  [familyCount]string
)

func families() [familyCount]string {
	return [familyCount]string{"address-family ipv4 unicast", "address-family ipv6 unicast"}
}

func validPrefix(p netip.Prefix, v4 bool) bool {
	return p.IsValid() && p.Bits() > 0 && !p.Addr().Is4In6() && p.Addr().Is4() == v4 && p == p.Masked()
}

// FeedNetworks parses and validates existing `network <cidr> route-map <rm>` lines inside body.
func FeedNetworks(body, rm string, v4 bool) ([]netip.Prefix, error) {
	var old []netip.Prefix
	for line := range strings.SplitSeq(body, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != networkFieldsCount ||
			fields[0] != "network" ||
			fields[networkKeywordIdx] != "route-map" ||
			fields[networkRouteMapIdx] != rm {
			return nil, ErrFeedBlock
		}
		p, err := netip.ParsePrefix(fields[networkPrefixIdx])
		if err != nil || !validPrefix(p, v4) {
			return nil, ErrFeedBlock
		}
		old = append(old, p)
	}

	return old, nil
}

type bgpIdentity struct {
	vrf  string
	view string
	asn  uint32
}

type bgpScope struct {
	header string
	af     string
	id     bgpIdentity
}

// FRR accepts network directly under router bgp as IPv4 unicast.
func (s *bgpScope) networkFamily() string {
	if s.af == "" && s.header != "" {
		return families()[ipv4]
	}

	return s.af
}

func parseRouterASN(value string) (uint32, error) {
	high, low, dotted := strings.Cut(value, ".")
	if !dotted {
		asn, err := strconv.ParseUint(value, asnDecimalBase, asnBitSize)
		if err != nil || asn == 0 {
			return 0, ErrFeedBlock
		}

		return uint32(asn), nil
	}

	hi, err := strconv.ParseUint(high, asnDecimalBase, asnPartBits)
	if err != nil {
		return 0, ErrFeedBlock
	}
	lo, err := strconv.ParseUint(low, asnDecimalBase, asnPartBits)
	if err != nil || (hi == 0 && lo == 0) {
		return 0, ErrFeedBlock
	}

	return uint32(hi)<<asnPartBits | uint32(lo), nil
}

func parseRouterBGP(header string) (bgpIdentity, error) {
	fields := strings.Fields(header)
	if len(fields) < minRouterBGPFields || fields[0] != "router" || fields[1] != "bgp" {
		return bgpIdentity{}, ErrFeedBlock
	}
	asn, err := parseRouterASN(fields[2])
	if err != nil {
		return bgpIdentity{}, err
	}

	id := bgpIdentity{asn: asn}
	if !id.parseOptions(fields[minRouterBGPFields:]) {
		return bgpIdentity{asn: asn}, fmt.Errorf("%w: unsupported BGP header %q", ErrFeedBlock, header)
	}

	return id, nil
}

func (id *bgpIdentity) parseOptions(options []string) bool {
	var notation bool
	for len(options) >= bgpOptionFields {
		key, value := options[0], options[1]
		switch key {
		case "vrf", "view":
			if id.vrf != "" || id.view != "" || !frrName.MatchString(value) {
				return false
			}
			if key == "vrf" {
				id.vrf = value
			} else {
				id.view = value
			}
		case "as-notation":
			if notation || (value != "plain" && value != "dot" && value != "dot+") {
				return false
			}
			notation = true
		default:
			return false
		}
		options = options[bgpOptionFields:]
	}

	return len(options) == 0
}

// BGPContext returns the router header enclosing the requested address family.
func BGPContext(before, family string) (string, error) {
	var scope bgpScope
	for raw := range strings.SplitSeq(before, "\n") {
		if err := scope.advance(strings.TrimSpace(raw)); err != nil {
			return "", err
		}
	}
	if scope.header == "" || scope.af != family {
		return "", ErrFeedBlock
	}

	return scope.header, nil
}

func normalizeBGPHeader(line string) string {
	const keyword = "address-family"
	if strings.HasPrefix(line, "router") {
		return strings.Join(strings.Fields(line), " ")
	}
	if len(line) < len(keyword) || !strings.EqualFold(line[:len(keyword)], keyword) {
		return line
	}
	family := strings.ToLower(strings.Join(strings.Fields(line), " "))
	switch family {
	case "address-family ipv4":
		return families()[ipv4]
	case "address-family ipv6":
		return families()[ipv6]
	default:
		return family
	}
}

func (s *bgpScope) advance(line string, targets ...uint32) error {
	line = normalizeBGPHeader(line)
	switch {
	case line == "router bgp", strings.HasPrefix(line, "router bgp "):
		return s.enterRouter(line, targets)
	case strings.HasPrefix(line, "address-family "):
		s.af = line
	case line == "exit-address-family", line == "exit" && s.af != "":
		s.af = ""
	case line == "exit", line == "end", strings.HasPrefix(line, "router "),
		strings.HasPrefix(line, "route-map "), strings.HasPrefix(line, "interface "):
		*s = bgpScope{}
	}

	return nil
}

func (s *bgpScope) enterRouter(line string, targets []uint32) error {
	id, err := parseRouterBGP(line)
	if err != nil {
		if id.asn == 0 || slices.Contains(targets, id.asn) {
			return err
		}
		// During marker discovery an unsupported stanza cannot own a marker.
		// The full scan checks every stanza once both target ASNs are known.
		*s = bgpScope{}

		return nil
	}
	*s = bgpScope{header: line, id: id}

	return nil
}

// IncrementalBatch builds a make-before-break `vtysh -f` command batch transforming
// the marker blocks in cfgText into v4 and v6.
func IncrementalBatch(cfgText string, cfg Config, v4, v6 []netip.Prefix) (string, error) {
	if !frrName.MatchString(cfg.RouteMap) || !frrName.MatchString(cfg.MarkerPrefix) {
		return "", ErrFeedBlock
	}
	r, old, err := markerNetworks(cfgText, cfg)
	if err != nil {
		return "", err
	}

	next := networks{v4, v6}
	if err := next.validate(); err != nil {
		return "", err
	}

	return r.batch(cfg.RouteMap, old, next, cfg.Force), nil
}

func (n networks) validate() error {
	for i, ps := range n {
		for _, p := range ps {
			if !validPrefix(p, i == ipv4) {
				return ErrFeedBlock
			}
		}
	}

	return nil
}

func markerNetworks(text string, cfg Config) (routers, networks, error) {
	b4, e4, b6, e6 := Markers(cfg.MarkerPrefix)
	begin, end := [familyCount]string{b4, b6}, [familyCount]string{e4, e6}
	var r routers
	var old networks
	for i, family := range families() {
		before, body, err := CutStrictMarkerBlock(text, begin[i], end[i])
		if err != nil {
			return routers{}, networks{}, err
		}
		r[i], err = BGPContext(before, family)
		if err != nil {
			return routers{}, networks{}, err
		}
		old[i], err = FeedNetworks(body, cfg.RouteMap, i == ipv4)
		if err != nil {
			return routers{}, networks{}, err
		}
	}
	if err := r.checkOutsideMarkers(text, cfg.RouteMap, begin, end); err != nil {
		return routers{}, networks{}, err
	}

	return r, old, nil
}

// A full reload applies the entire file, but rollback checks coverage only for the marker blocks.
func (r routers) checkOutsideMarkers(text, routeMap string, begin, end [familyCount]string) error {
	afs := families()
	var ids [familyCount]bgpIdentity
	for i, header := range r {
		id, err := parseRouterBGP(header)
		if err != nil {
			return err
		}
		ids[i] = id
	}
	var scope bgpScope
	var inside bool
	for raw := range strings.SplitSeq(text, "\n") {
		switch raw {
		case begin[ipv4], begin[ipv6]:
			inside = true
		case end[ipv4], end[ipv6]:
			inside = false
		}
		if inside {
			continue
		}
		line := strings.TrimSpace(raw)
		if err := scope.advance(line, ids[ipv4].asn, ids[ipv6].asn); err != nil {
			return err
		}
		i := slices.Index(afs[:], scope.networkFamily())
		if i < 0 || ids[i] != scope.id {
			continue
		}
		fields := strings.Fields(line)
		if networkUsesRouteMap(fields, routeMap) {
			return fmt.Errorf("%w: network %q route-map %s outside managed markers in %s %s",
				ErrFeedBlock, fields[networkPrefixIdx], routeMap, scope.header, afs[i])
		}
	}

	return nil
}

func networkUsesRouteMap(fields []string, routeMap string) bool {
	if len(fields) < networkFieldsCount || fields[0] != "network" {
		return false
	}
	for i := networkKeywordIdx; i+1 < len(fields); i++ {
		if fields[i] == "route-map" && fields[i+1] == routeMap {
			return true
		}
	}

	return false
}

func (r routers) batch(routeMap string, current, target networks, force bool) string {
	var batch strings.Builder
	for i, family := range families() {
		add, del := cover.PrefixDiff(current[i], target[i])
		if force {
			add = slices.Clone(target[i])
			slices.SortFunc(add, netip.Prefix.Compare)
		}
		if len(add)+len(del) == 0 {
			continue
		}
		batch.WriteString(r[i] + "\n " + family + "\n")
		for _, p := range add {
			batch.WriteString("  network " + p.String() + " route-map " + routeMap + "\n")
		}
		for _, p := range del {
			batch.WriteString("  no network " + p.String() + " route-map " + routeMap + "\n")
		}
		batch.WriteString(" exit-address-family\nexit\n")
	}

	return batch.String()
}

// CutStrictMarkerBlock extracts the prefix before begin and the body between
// unique line-aligned begin and end markers.
func CutStrictMarkerBlock(cfg, begin, end string) (string, string, error) {
	before, tail, ok := strings.Cut(cfg, begin+"\n")
	body, after, found := strings.Cut(tail, end)
	if !ok || !found || !strings.HasSuffix(before, "\n") {
		return "", "", ErrFeedBlock
	}
	if (body != "" && !strings.HasSuffix(body, "\n")) || (after != "" && !strings.HasPrefix(after, "\n")) {
		return "", "", ErrFeedBlock
	}
	if strings.Count(cfg, strings.TrimSpace(begin)) != 1 || strings.Count(cfg, strings.TrimSpace(end)) != 1 {
		return "", "", ErrFeedBlock
	}

	return before, body, nil
}

func (tx *transaction) readRuntime(ctx context.Context, target networks) (networks, error) {
	raw, err := tx.frrCommand(ctx, tx.vtysh(), "-c", "show running-config")
	if err != nil {
		return networks{}, fmt.Errorf("show running-config: %w", err)
	}

	return tx.routers.parseRuntime(string(raw), tx.cfg.RouteMap, target)
}

func (r routers) parseRuntime(text, routeMap string, target networks) (networks, error) {
	if !strings.HasSuffix(strings.TrimSpace(text), "\nend") {
		return networks{}, fmt.Errorf("%w: incomplete running configuration", ErrFeedBlock)
	}
	var result networks
	for i, family := range families() {
		id, err := parseRouterBGP(r[i])
		if err != nil {
			return networks{}, err
		}
		ps, err := runtimeFamily(text, id, family, routeMap, target[i], i == ipv4)
		if err != nil {
			return networks{}, fmt.Errorf("read %s %s: %w", r[i], family, err)
		}
		result[i] = ps
	}

	return result, nil
}

func runtimeFamily(
	text string, wantRouter bgpIdentity, family, routeMap string, target []netip.Prefix, v4 bool,
) ([]netip.Prefix, error) {
	var scope bgpScope
	var found bool
	var result []netip.Prefix
	wanted := make(map[netip.Prefix]bool, len(target))
	for _, p := range target {
		wanted[p] = true
	}
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if err := scope.advance(line, wantRouter.asn); err != nil {
			return nil, err
		}
		if scope.id != wantRouter {
			continue
		}
		found = true
		if scope.networkFamily() != family {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "network" {
			continue
		}
		p, managed, err := runtimeNetwork(fields, routeMap, v4)
		if err != nil {
			return nil, err
		}
		if managed {
			result = append(result, p)
		} else if wanted[p] {
			return nil, fmt.Errorf("%w: conflicting network %s", ErrFeedBlock, p)
		}
	}
	if !found {
		return nil, ErrFeedBlock
	}

	return result, nil
}

func runtimeNetwork(fields []string, routeMap string, v4 bool) (netip.Prefix, bool, error) {
	if len(fields) <= networkPrefixIdx {
		return netip.Prefix{}, false, ErrFeedBlock
	}
	p, err := netip.ParsePrefix(fields[networkPrefixIdx])
	if err != nil || p.Addr().Is4() != v4 || p.Addr().Is4In6() || p != p.Masked() {
		return netip.Prefix{}, false, ErrFeedBlock
	}
	if len(fields) == networkFieldsCount && fields[networkKeywordIdx] == "route-map" &&
		fields[networkRouteMapIdx] == routeMap && p.Bits() > 0 {
		return p, true, nil
	}
	if slices.Contains(fields, routeMap) {
		return netip.Prefix{}, false, ErrFeedBlock
	}

	return p, false, nil
}

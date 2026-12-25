package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	gobgpFamilyAll     = "all"
	gobgpFamilyIPv4    = "ipv4"
	gobgpFamilyIPv6    = "ipv6"
	communityHalfBits  = 16
	localPrefBits      = 32
	int64Bits          = 64
	maxSourceEpochUnix = int64(253402300799)
)

var (
	errFeed      = errors.New("invalid GoBGP feed")
	errEmptyFeed = errors.New("empty GoBGP feed")
)

type goBGPCounts struct {
	IPv4 int `json:"ipv4"`
	IPv6 int `json:"ipv6"`
}

//nolint:govet // Schema 1 wire contract fixes JSON field declaration order.
type goBGPFeed struct {
	Schema      int            `json:"schema_version"`
	Generated   string         `json:"generated_at_utc"`
	Country     string         `json:"country"`
	Communities []string       `json:"communities"`
	LocalPref   uint32         `json:"local_pref"`
	NextHop     netip.Addr     `json:"next_hop"`
	IPv4        []netip.Prefix `json:"ipv4_prefixes"`
	IPv6        []netip.Prefix `json:"ipv6_prefixes"`
	Counts      goBGPCounts    `json:"counts"`
	SHA256      string         `json:"sha256"`
}

func registerFeedFlags(fs *flag.FlagSet, f *cliFlags) {
	f.registerArtifacts(fs)
	fs.StringVar(&f.targetMode, "target-mode", "", "alias for --mode")
	fs.StringVar(&f.gobgpCommunity, "gobgp-community", "", "comma-separated standard BGP communities")
	fs.StringVar(&f.gobgpLocalPref, "gobgp-local-pref", "", "decimal uint32 local preference")
	fs.StringVar(&f.gobgpNextHop, "gobgp-next-hop", "", "IPv4 or IPv6 next hop")
	fs.StringVar(&f.gobgpFamily, "gobgp-family", gobgpFamilyAll, "address family to emit: all|ipv4|ipv6")
	fs.StringVar(&f.gobgpExcludeFile, "gobgp-exclude-file", "", "protected CIDRs, one per line")
}

func feedAttributes(f cliFlags) (goBGPFeed, error) {
	var feed goBGPFeed
	if f.targetMode != targetModeRender {
		return feed, fmt.Errorf("%w: gobgp-feed requires render", errUnsupportedTargetMode)
	}
	if f.gobgpExcludeFile == "" {
		return feed, fmt.Errorf("%w: --gobgp-exclude-file is required", errFeed)
	}
	communities, err := parseGoBGPCommunities(f.gobgpCommunity)
	if err != nil {
		return feed, err
	}
	feed.Communities = communities

	pref, err := strconv.ParseUint(f.gobgpLocalPref, asnDecimalBase, localPrefBits)
	if err != nil {
		return feed, fmt.Errorf("--gobgp-local-pref: %w", err)
	}
	feed.LocalPref = uint32(pref)

	hop, err := parseGoBGPNextHop(f.gobgpNextHop, f.gobgpFamily)
	if err != nil {
		return feed, err
	}
	feed.NextHop = hop
	feed.Schema = 1
	feed.Country = strings.ToUpper(f.country)

	return feed, nil
}

func parseGoBGPCommunities(raw string) ([]string, error) {
	var communities []string
	for item := range strings.SplitSeq(raw, ",") {
		a, b, ok := strings.Cut(item, ":")
		high, e1 := strconv.ParseUint(a, asnDecimalBase, communityHalfBits)
		low, e2 := strconv.ParseUint(b, asnDecimalBase, communityHalfBits)
		canonical := fmt.Sprintf("%d:%d", high, low)
		if !ok || e1 != nil || e2 != nil || item != canonical {
			return nil, fmt.Errorf("%w: --gobgp-community %q", errFeed, item)
		}
		communities = append(communities, canonical)
	}
	slices.Sort(communities)
	for i := 1; i < len(communities); i++ {
		if communities[i] == communities[i-1] {
			return nil, fmt.Errorf("%w: duplicate --gobgp-community %q", errFeed, communities[i])
		}
	}

	return communities, nil
}

func parseGoBGPNextHop(rawNextHop, family string) (netip.Addr, error) {
	switch family {
	case gobgpFamilyAll, gobgpFamilyIPv4, gobgpFamilyIPv6:
	default:
		return netip.Addr{}, fmt.Errorf("%w: --gobgp-family %q (want all, ipv4 or ipv6)", errFeed, family)
	}
	hop, err := netip.ParseAddr(rawNextHop)
	if err != nil || hop.Zone() != "" || hop.Is4In6() {
		return netip.Addr{}, fmt.Errorf("%w: --gobgp-next-hop %q", errFeed, rawNextHop)
	}
	if family == gobgpFamilyIPv4 && !hop.Is4() {
		return netip.Addr{}, fmt.Errorf("%w: --gobgp-next-hop %q does not match --gobgp-family %s",
			errFeed, rawNextHop, family)
	}
	if family == gobgpFamilyIPv6 && !hop.Is6() {
		return netip.Addr{}, fmt.Errorf("%w: --gobgp-next-hop %q does not match --gobgp-family %s",
			errFeed, rawNextHop, family)
	}

	return hop, nil
}

func validateFeedResources(r ripeResources) error {
	for i, raw := range [][]string{r.IPv4, r.IPv6} {
		wantV4 := i == 0
		for _, entry := range raw {
			err := validateSingleFeedResource(entry, wantV4)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func validateSingleFeedResource(raw string, wantV4 bool) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("%w: empty RIPE resource", errFeed)
	}
	if strings.Contains(s, "-") {
		ps := parseRange(s)
		if len(ps) == 0 || ps[0].Addr().Is4() != wantV4 {
			return fmt.Errorf("%w: RIPE resource %q", errFeed, raw)
		}
		for _, p := range ps {
			if p.Bits() == 0 {
				return fmt.Errorf("%w: default route in RIPE range %q", errInvalidPrefix, raw)
			}
		}

		return nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p != p.Masked() || p.Addr().Is4In6() || p.Addr().Is4() != wantV4 {
		return fmt.Errorf("%w: RIPE resource %q", errFeed, raw)
	}
	if p.Bits() == 0 {
		return fmt.Errorf("%w: default route %q is forbidden", errInvalidPrefix, raw)
	}

	return nil
}

func loadExcluded(path string) ([]netip.Prefix, error) {
	out, err := readCIDRs(path)
	if err == nil && len(out) == 0 {
		return nil, fmt.Errorf("%w: empty exclusion file", errFeed)
	}

	return out, err
}

func readCIDRs(path string) ([]netip.Prefix, error) {
	data, err := readArtifact(path, extrasMaxFileBytes, false)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for i, line := range strings.Split(string(data), "\n") {
		content, _, _ := strings.Cut(line, "#")
		s := strings.TrimSpace(content)
		if s == "" {
			continue
		}
		p, parseErr := netip.ParsePrefix(s)
		if parseErr != nil || p != p.Masked() || p.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: %s:%d: invalid CIDR %q", errFeed, path, i+1, s)
		}
		out = append(out, p)
	}

	return out, nil
}

func canonicalInput(ps []netip.Prefix) ([]netip.Prefix, error) {
	for _, p := range ps {
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: noncanonical CIDR %s", errFeed, p)
		}
	}

	return aggregate(slices.Clone(ps)), nil
}

func subtractPrefixes(in, excluded []netip.Prefix) ([]netip.Prefix, error) {
	src, err := canonicalInput(in)
	if err != nil {
		return nil, err
	}
	cuts, err := canonicalInput(excluded)
	if err != nil {
		return nil, err
	}
	out := difference(src, cuts)
	if len(out) == 0 {
		return nil, errEmptyFeed
	}

	return out, nil
}

func difference(src, cuts []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0)
	// Both lists are sorted and disjoint. Keep a spanning cut for the next source interval.
	for _, p := range src {
		start, end := p.Addr(), lastAddr(p)
		for len(cuts) > 0 && cuts[0].Addr().Compare(end) <= 0 {
			cut := cuts[0]
			right := lastAddr(cut)
			if cut.Addr().Compare(start) > 0 {
				out = append(out, rangeToCIDR(start, cut.Addr().Prev())...)
			}
			if right.Compare(end) >= 0 {
				start = netip.Addr{}

				break
			}
			if right.Compare(start) >= 0 {
				start = right.Next()
			}
			cuts = cuts[1:]
		}
		if start == p.Addr() {
			out = append(out, p)
		} else if start.IsValid() {
			out = append(out, rangeToCIDR(start, end)...)
		}
	}

	return aggregate(out)
}

// VerifyMinimalCover checks maximal disjoint CIDRs in address order outside excluded space.
func VerifyMinimalCover(prefixes, excluded []netip.Prefix) error {
	if len(prefixes) == 0 {
		return errEmptyFeed
	}
	cuts, err := canonicalInput(excluded)
	if err != nil {
		return err
	}
	var prev netip.Prefix
	for _, p := range prefixes {
		if !isOrderedMinimalPrefix(prev, p) {
			return fmt.Errorf("%w: nonminimal cover at %s", errFeed, p)
		}
		for len(cuts) > 0 && lastAddr(cuts[0]).Less(p.Addr()) {
			cuts = cuts[1:]
		}
		if len(cuts) > 0 && cuts[0].Overlaps(p) {
			return fmt.Errorf("%w: %s overlaps %s", errFeed, p, cuts[0])
		}
		prev = p
	}

	return nil
}

func isOrderedMinimalPrefix(prev, cur netip.Prefix) bool {
	if !cur.IsValid() || cur != cur.Masked() || cur.Addr().Is4In6() {
		return false
	}
	if !prev.IsValid() {
		return true
	}

	return prev.Addr().Less(cur.Addr()) && !prev.Overlaps(cur) && !canMerge(prev, cur)
}

func filterPrefixesByFamily(ps []netip.Prefix, family string) []netip.Prefix {
	if family == gobgpFamilyAll {
		return ps
	}
	wantV4 := family == gobgpFamilyIPv4
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if !p.IsValid() || p.Addr().Is4() == wantV4 {
			out = append(out, p)
		}
	}

	return out
}

func resolveFeedTimestamp() (string, error) {
	now := time.Now()
	if epoch, set := os.LookupEnv("SOURCE_DATE_EPOCH"); set {
		seconds, parseErr := strconv.ParseInt(epoch, asnDecimalBase, int64Bits)
		if parseErr != nil || seconds < 0 || seconds > maxSourceEpochUnix {
			return "", fmt.Errorf("%w: SOURCE_DATE_EPOCH", errFeed)
		}
		now = time.Unix(seconds, 0)
	}

	return now.UTC().Format(time.RFC3339), nil
}

func renderGoBGPFeed(f cliFlags, ps []netip.Prefix) (string, error) {
	feed, err := feedAttributes(f)
	if err != nil {
		return "", err
	}
	excluded, err := loadExcluded(f.gobgpExcludeFile)
	if err != nil {
		return "", err
	}
	ps = filterPrefixesByFamily(ps, f.gobgpFamily)
	excluded = filterPrefixesByFamily(excluded, f.gobgpFamily)
	if len(excluded) == 0 {
		return "", fmt.Errorf("%w: no excluded prefixes match family %s", errFeed, f.gobgpFamily)
	}
	minimalCover, err := subtractPrefixes(ps, excluded)
	if err != nil {
		return "", err
	}
	err = VerifyMinimalCover(minimalCover, excluded)
	if err != nil {
		return "", err
	}
	feed.Generated, err = resolveFeedTimestamp()
	if err != nil {
		return "", err
	}

	n := 0
	for n < len(minimalCover) && minimalCover[n].Addr().Is4() {
		n++
	}
	feed.IPv4, feed.IPv6 = minimalCover[:n], minimalCover[n:]
	feed.Counts.IPv4, feed.Counts.IPv6 = n, len(minimalCover)-n
	feed.SHA256 = hashOf(renderPrefixLines(minimalCover))

	return marshalVerifiedGoBGPFeed(feed)
}

func marshalVerifiedGoBGPFeed(feed goBGPFeed) (string, error) {
	data, err := json.Marshal(feed)
	if err != nil {
		return "", fmt.Errorf("marshal feed: %w", err)
	}
	var decoded goBGPFeed
	err = json.Unmarshal(data, &decoded)
	if err != nil {
		return "", fmt.Errorf("decode feed: %w", err)
	}
	if decoded.SHA256 != hashOf(renderPrefixLines(slices.Concat(decoded.IPv4, decoded.IPv6))) {
		return "", fmt.Errorf("%w: SHA-256 mismatch", errFeed)
	}

	return string(data), nil
}

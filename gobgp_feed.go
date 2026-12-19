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
	gobgpFamilyAll  = "all"
	gobgpFamilyIPv4 = "ipv4"
	gobgpFamilyIPv6 = "ipv6"
)

var (
	errFeed      = errors.New("invalid GoBGP feed")
	errEmptyFeed = errors.New("empty GoBGP feed")
)

//nolint:govet,tagliatelle // Schema 1 fixes the JSON field order and snake_case keys.
type goBGPFeed struct {
	Schema      int            `json:"schema_version"`
	Generated   string         `json:"generated_at_utc"`
	Country     string         `json:"country"`
	Communities []string       `json:"communities"`
	LocalPref   uint32         `json:"local_pref"`
	NextHop     netip.Addr     `json:"next_hop"`
	IPv4        []netip.Prefix `json:"ipv4_prefixes"`
	IPv6        []netip.Prefix `json:"ipv6_prefixes"`
	Counts      struct {
		IPv4 int `json:"ipv4"`
		IPv6 int `json:"ipv6"`
	} `json:"counts"`
	SHA256 string `json:"sha256"`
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
	for item := range strings.SplitSeq(f.gobgpCommunity, ",") {
		a, b, ok := strings.Cut(item, ":")
		high, e1 := strconv.ParseUint(a, 10, 16)
		low, e2 := strconv.ParseUint(b, 10, 16)
		canonical := fmt.Sprintf("%d:%d", high, low)
		if !ok || e1 != nil || e2 != nil || item != canonical {
			return feed, fmt.Errorf("%w: --gobgp-community %q", errFeed, item)
		}
		feed.Communities = append(feed.Communities, canonical)
	}
	slices.Sort(feed.Communities)
	for i := 1; i < len(feed.Communities); i++ {
		if feed.Communities[i] == feed.Communities[i-1] {
			return feed, fmt.Errorf("%w: duplicate --gobgp-community %q", errFeed, feed.Communities[i])
		}
	}
	pref, err := strconv.ParseUint(f.gobgpLocalPref, 10, 32)
	if err != nil {
		return feed, fmt.Errorf("--gobgp-local-pref: %w", err)
	}
	feed.LocalPref = uint32(pref)
	switch f.gobgpFamily {
	case gobgpFamilyAll, gobgpFamilyIPv4, gobgpFamilyIPv6:
	default:
		return feed, fmt.Errorf("%w: --gobgp-family %q (want all, ipv4 or ipv6)", errFeed, f.gobgpFamily)
	}
	hop, err := netip.ParseAddr(f.gobgpNextHop)
	if err != nil || hop.Zone() != "" || hop.Is4In6() {
		return feed, fmt.Errorf("%w: --gobgp-next-hop %q", errFeed, f.gobgpNextHop)
	}
	if f.gobgpFamily == gobgpFamilyIPv4 && !hop.Is4() {
		return feed, fmt.Errorf("%w: --gobgp-next-hop %q does not match --gobgp-family %s", errFeed, f.gobgpNextHop, f.gobgpFamily)
	}
	if f.gobgpFamily == gobgpFamilyIPv6 && !hop.Is6() {
		return feed, fmt.Errorf("%w: --gobgp-next-hop %q does not match --gobgp-family %s", errFeed, f.gobgpNextHop, f.gobgpFamily)
	}
	feed.NextHop = hop
	feed.Schema = 1
	feed.Country = strings.ToUpper(f.country)
	return feed, nil
}

func validateFeedResources(r ripeResources) error {
	for i, raw := range [][]string{r.IPv4, r.IPv6} {
		for _, s := range raw {
			if strings.Contains(s, "-") {
				if ps := parseRange(s); len(ps) > 0 && ps[0].Addr().Is4() == (i == 0) {
					continue
				}
			}
			p, err := netip.ParsePrefix(s)
			if err == nil && p == p.Masked() && p.Addr().Is4() == (i == 0) {
				continue
			}
			return fmt.Errorf("%w: RIPE resource %q", errFeed, s)
		}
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
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() {
			return nil, fmt.Errorf("%w: %s:%d: invalid CIDR %q", errFeed, path, i+1, s)
		}
		out = append(out, p)
	}
	return out, nil
}

func canonicalInput(ps []netip.Prefix) ([]netip.Prefix, error) {
	for _, p := range ps {
		if !p.IsValid() || p != p.Masked() {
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
		// In sorted disjoint order any overlap or sibling pair first occurs at adjacent entries.
		if !p.IsValid() || p != p.Masked() || (prev.IsValid() && (!prev.Addr().Less(p.Addr()) || prev.Overlaps(p) || canMerge(prev, p))) {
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
	cover, err := subtractPrefixes(ps, excluded)
	if err != nil {
		return "", err
	}
	err = VerifyMinimalCover(cover, excluded)
	if err != nil {
		return "", err
	}
	now := time.Now()
	if epoch, set := os.LookupEnv("SOURCE_DATE_EPOCH"); set {
		seconds, parseErr := strconv.ParseInt(epoch, 10, 64)
		if parseErr != nil || seconds < 0 || seconds > 253402300799 {
			return "", fmt.Errorf("%w: SOURCE_DATE_EPOCH", errFeed)
		}
		now = time.Unix(seconds, 0)
	}
	feed.Generated = now.UTC().Format(time.RFC3339)
	n := 0
	for n < len(cover) && cover[n].Addr().Is4() {
		n++
	}
	feed.IPv4, feed.IPv6 = cover[:n], cover[n:]
	feed.Counts.IPv4, feed.Counts.IPv6 = n, len(cover)-n
	feed.SHA256 = hashOf(renderPrefixLines(cover))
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

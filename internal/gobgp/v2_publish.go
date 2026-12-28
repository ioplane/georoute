package gobgp

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
)

// ValidateV2 validates publisher options without reading exclusions.
func ValidateV2(cfg Config) (Attributes, map[string]*NextHops, error) {
	if cfg.TargetMode != ModeRender {
		return Attributes{}, nil, ErrUnsupportedMode
	}
	if cfg.Community != "" || cfg.NextHop != "" || cfg.ExcludeFile == "" || !validASN(cfg.CommunityASN) {
		return Attributes{}, nil, fmt.Errorf("%w: expected v2 community ASN, next hops and exclusion file", ErrFeed)
	}
	pref, err := strconv.ParseUint(cfg.LocalPref, decimalBase, localPrefBits)
	if err != nil {
		return Attributes{}, nil, fmt.Errorf("%w: --gobgp-local-pref: %w", ErrFeed, err)
	}
	a := Attributes{
		Schema: 2, Country: strings.ToUpper(cfg.Country), Family: cfg.Family, LocalPref: uint32(pref),
		NextHops: NextHops{cfg.NextHopV4, cfg.NextHopV6},
	}
	if err = a.NextHops.validate(a.Family, true); err != nil {
		return Attributes{}, nil, err
	}
	overrides, err := parseOverrides(cfg.PolicyNextHops, cfg.Family)
	return a, overrides, err
}

func parseOverrides(raw, family string) (map[string]*NextHops, error) {
	out := make(map[string]*NextHops)
	if raw == "" {
		return out, nil
	}
	for item := range strings.SplitSeq(raw, ",") {
		policy, value, _ := strings.Cut(item, "=")
		addr, err := netip.ParseAddr(value)
		if role(policy) == "" || err != nil {
			return nil, fmt.Errorf("%w: --gobgp-policy-next-hops %q", ErrFeed, item)
		}
		if out[policy] == nil {
			out[policy] = new(NextHops)
		}
		h := out[policy]
		field := &h.IPv6
		if addr.Is4() {
			field = &h.IPv4
		}
		if *field != "" {
			return nil, fmt.Errorf("%w: duplicate next hop %q", ErrFeed, item)
		}
		*field = value
		if err = h.validate(family, false); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func counts(ps []netip.Prefix) Counts {
	n := len(cover.FilterByFamily(ps, FamilyIPv4))
	return Counts{n, len(ps) - n}
}

// BuildFeedV2 subtracts protected prefixes from a selected, post-block partition.
func BuildFeedV2(cfg Config, groups map[string][]netip.Prefix, aggregate, blocked []netip.Prefix) (*FeedV2, error) {
	attrs, overrides, err := ValidateV2(cfg)
	if err != nil {
		return nil, err
	}
	cuts, err := loadExcluded(cfg.ExcludeFile)
	if err != nil {
		return nil, err
	}
	cuts = cover.Aggregate(cover.FilterByFamily(cuts, cfg.Family))
	blocked = cover.Aggregate(cover.FilterByFamily(blocked, cfg.Family))
	f := &FeedV2{Attributes: attrs}
	f.Generated, err = resolveTimestamp()
	if err != nil {
		return nil, err
	}
	aggregate = cover.FilterByFamily(aggregate, cfg.Family)
	partition, err := selectedPartition(groups, cfg.Family, aggregate, blocked)
	if err != nil {
		return nil, err
	}
	var removed []netip.Prefix
	for _, policy := range publicationPolicies() {
		ps, ok := partition[policy]
		if !ok {
			continue
		}
		published := cover.Difference(ps, cuts)
		removed = append(removed, cover.Difference(ps, published)...)
		g := PolicyGroup{
			Policy: policy, Role: role(policy), NextHops: overrides[policy],
			Communities: []string{cfg.CommunityASN + ":" + policy},
			IPv4:        cover.FilterByFamily(published, FamilyIPv4), IPv6: cover.FilterByFamily(published, FamilyIPv6),
			Counts: counts(published), SHA256: fsio.HashSHA256Hex(cover.RenderLines(published)),
		}
		f.Policies = append(f.Policies, g)
		f.Counts.IPv4 += g.Counts.IPv4
		f.Counts.IPv6 += g.Counts.IPv6
	}
	f.Counts.Blocked = counts(blocked)
	f.Counts.Excluded = counts(cover.Aggregate(removed))
	f.SHA256 = f.digest()
	if err = f.checkPublication(aggregate, cuts); err != nil {
		return nil, err
	}
	return f, nil
}

func publicationPolicies() []string {
	return []string{cover.BreakerPolicy201, cover.BreakerPolicy202, cover.BreakerPolicy203}
}

func selectedPartition(
	groups map[string][]netip.Prefix, family string, aggregate, blocked []netip.Prefix,
) (map[string][]netip.Prefix, error) {
	partition := make(map[string][]netip.Prefix, maxPolicies)
	var selected []netip.Prefix
	for _, policy := range publicationPolicies() {
		raw, ok := groups[policy]
		if !ok {
			continue
		}
		ps, err := cover.CanonicalInput(cover.FilterByFamily(raw, family))
		if err != nil {
			return nil, fmt.Errorf("policy cover: %w", err)
		}
		if len(ps) > 0 {
			if err = cover.VerifyMinimalCover(ps, slices.Concat(selected, blocked)); err != nil {
				return nil, fmt.Errorf("policy partition: %w", err)
			}
		}
		selected = append(selected, ps...)
		partition[policy] = ps
	}
	if len(groups) != len(partition) {
		return nil, fmt.Errorf("%w: unknown policy", ErrFeed)
	}
	expected, err := cover.CanonicalInput(aggregate)
	if err != nil {
		return nil, fmt.Errorf("aggregate cover: %w", err)
	}
	if err = cover.RejectZeroLength(expected, "aggregated source"); err != nil {
		return nil, fmt.Errorf("verify selection: %w", err)
	}
	if !slices.Equal(expected, cover.Aggregate(selected)) {
		return nil, fmt.Errorf("%w: policy partition before exclusions", ErrFeed)
	}
	return partition, nil
}

func (f *FeedV2) checkPublication(aggregate, cuts []netip.Prefix) error {
	for _, family := range []string{FamilyIPv4, FamilyIPv6} {
		expected, err := cover.SubtractAndVerifyFamily(
			cover.FilterByFamily(aggregate, family), cover.FilterByFamily(cuts, family))
		if err != nil {
			return fmt.Errorf("verify publication: %w", err)
		}
		var published []netip.Prefix
		for _, g := range f.Policies {
			if family == FamilyIPv4 {
				published = append(published, g.IPv4...)
			} else {
				published = append(published, g.IPv6...)
			}
		}
		if !slices.Equal(expected, cover.Aggregate(published)) {
			return fmt.Errorf("%w: publication partition", ErrFeed)
		}
	}
	return VerifyFeedV2(f)
}

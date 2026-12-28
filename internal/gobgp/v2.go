package gobgp

import (
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/fsio"
)

const (
	maxFeedBytes = 32 << 20
	maxPolicies  = 3
	maxSafeCount = 1<<53 - 1
)

// Attributes contains the fields shared by the JSON feed and NDJSON header.
type Attributes struct {
	Generated string   `json:"generated_at_utc"`
	Country   string   `json:"country"`
	Family    string   `json:"family"`
	NextHops  NextHops `json:"next_hops"`
	Schema    int      `json:"schema_version"`
	LocalPref uint32   `json:"local_pref"`
}

// NextHops supplies family defaults or a partial policy override.
type NextHops struct {
	IPv4 string `json:"ipv4,omitempty"`
	IPv6 string `json:"ipv6,omitempty"`
}

// PolicyGroup is one complete policy replacement, including withdrawals.
type PolicyGroup struct {
	NextHops    *NextHops      `json:"next_hops,omitempty"`
	Policy      string         `json:"policy"`
	Role        string         `json:"role"`
	SHA256      string         `json:"sha256"`
	Communities []string       `json:"communities"`
	IPv4        []netip.Prefix `json:"ipv4_prefixes"`
	IPv6        []netip.Prefix `json:"ipv6_prefixes"`
	Counts      Counts         `json:"counts"`
}

// Totals separates published prefix counts from both disjoint exclusions.
type Totals struct {
	Counts

	Blocked  Counts `json:"blocked"`
	Excluded Counts `json:"excluded"`
}

// FeedV2 holds the logical feed. SHA256 is the policy-qualified JSON digest.
//
//nolint:govet // Keep the shared wire attributes embedded before the payload.
type FeedV2 struct {
	Attributes

	SHA256   string        `json:"sha256"`
	Policies []PolicyGroup `json:"policies"`
	Counts   Totals        `json:"counts"`
}

func role(policy string) string {
	switch policy {
	case cover.BreakerPolicy201:
		return "access"
	case cover.BreakerPolicy202:
		return "cloud"
	case cover.BreakerPolicy203:
		return "cdn"
	default:
		return ""
	}
}

func validASN(raw string) bool {
	asn, err := strconv.ParseUint(raw, decimalBase, communityHalfBits)
	return err == nil && asn > 0 && asn < 1<<communityHalfBits-1 && strconv.FormatUint(asn, decimalBase) == raw
}

func (h NextHops) validate(family string, defaults bool) error {
	if family != FamilyAll && family != FamilyIPv4 && family != FamilyIPv6 || h == (NextHops{}) {
		return fmt.Errorf("%w: next hops for family %q", ErrFeed, family)
	}
	for key, value := range map[string]string{FamilyIPv4: h.IPv4, FamilyIPv6: h.IPv6} {
		allowed := family == FamilyAll || family == key
		if value == "" {
			if defaults && allowed {
				return fmt.Errorf("%w: missing %s next hop", ErrFeed, key)
			}
			continue
		}
		addr, err := parseNextHop(value, key)
		if !allowed || err != nil || addr.IsUnspecified() || addr.IsMulticast() {
			return fmt.Errorf("%w: invalid %s next hop", ErrFeed, key)
		}
	}
	return nil
}

func (a Attributes) validate() error {
	stamp, err := time.Parse(time.RFC3339, a.Generated)
	if err != nil || stamp.UTC().Format(time.RFC3339) != a.Generated || a.Schema != 2 ||
		len(a.Country) != 2 || strings.Trim(a.Country, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return fmt.Errorf("%w: schema, timestamp or country", ErrFeed)
	}
	return a.NextHops.validate(a.Family, true)
}

func (g PolicyGroup) validate(family, previous, asn string, seen []netip.Prefix) (string, error) {
	if g.Policy <= previous || g.Role == "" || role(g.Policy) != g.Role || len(g.Communities) != 1 {
		return "", fmt.Errorf("%w: policy group %q", ErrFeed, g.Policy)
	}
	high, low, _ := strings.Cut(g.Communities[0], ":")
	if !validASN(high) || low != g.Policy || asn != "" && asn != high {
		return "", fmt.Errorf("%w: policy community", ErrFeed)
	}
	if g.NextHops != nil {
		if err := g.NextHops.validate(family, false); err != nil {
			return "", err
		}
	}
	if err := verifyArray(g.IPv4, seen, family, FamilyIPv4); err != nil {
		return "", err
	}
	if err := verifyArray(g.IPv6, seen, family, FamilyIPv6); err != nil {
		return "", err
	}
	if g.Counts != (Counts{len(g.IPv4), len(g.IPv6)}) ||
		g.SHA256 != fsio.HashSHA256Hex(cover.RenderLines(slices.Concat(g.IPv4, g.IPv6))) {
		return "", fmt.Errorf("%w: policy counts or digest", ErrFeed)
	}
	return high, nil
}

func verifyArray(ps, seen []netip.Prefix, family, key string) error {
	if ps == nil || len(ps) > 0 && family != FamilyAll && family != key {
		return fmt.Errorf("%w: %s array", ErrFeed, key)
	}
	for _, p := range ps {
		if p.Bits() <= 0 || p.Addr().Is4() != (key == FamilyIPv4) {
			return fmt.Errorf("%w: %s prefix %s", ErrFeed, key, p)
		}
	}
	if len(ps) > 0 {
		if err := cover.VerifyMinimalCover(ps, seen); err != nil {
			return fmt.Errorf("%w: %w", ErrFeed, err)
		}
	}
	return nil
}

func (c Counts) valid(family string) bool {
	return min(c.IPv4, c.IPv6) >= 0 && max(c.IPv4, c.IPv6) <= maxSafeCount &&
		(family != FamilyIPv4 || c.IPv6 == 0) && (family != FamilyIPv6 || c.IPv4 == 0)
}

// VerifyFeedV2 checks the logical feed independently of the transport framing.
func VerifyFeedV2(f *FeedV2) error {
	if f == nil {
		return fmt.Errorf("%w: missing feed", ErrFeed)
	}
	if err := f.validate(); err != nil {
		return err
	}
	if len(f.Policies) < 1 || len(f.Policies) > maxPolicies ||
		!f.Counts.Blocked.valid(f.Family) || !f.Counts.Excluded.valid(f.Family) {
		return fmt.Errorf("%w: policy or subtraction counts", ErrFeed)
	}
	var previous, asn string
	var seen []netip.Prefix
	var totals Counts
	for _, g := range f.Policies {
		high, err := g.validate(f.Family, previous, asn, seen)
		if err != nil {
			return err
		}
		previous, asn = g.Policy, high
		seen = append(seen, g.IPv4...)
		seen = append(seen, g.IPv6...)
		totals.IPv4 += len(g.IPv4)
		totals.IPv6 += len(g.IPv6)
	}
	if len(seen) == 0 {
		return ErrEmptyFeed
	}
	if totals != f.Counts.Counts || f.SHA256 != f.digest() {
		return fmt.Errorf("%w: feed counts or digest", ErrFeed)
	}
	if err := cover.RejectZeroLength(cover.Aggregate(seen), "gobgp v2 feed"); err != nil {
		return fmt.Errorf("%w: %w", ErrFeed, err)
	}
	return nil
}

func (f *FeedV2) digest() string {
	var lines strings.Builder
	for _, g := range f.Policies {
		for _, ps := range [][]netip.Prefix{g.IPv4, g.IPv6} {
			for _, p := range ps {
				if lines.Len() > 0 {
					lines.WriteByte('\n')
				}
				lines.WriteString(g.Policy + " " + p.String())
			}
		}
	}
	return fsio.HashSHA256Hex(lines.String())
}

// PolicyChurn counts addresses that move between disjoint policy covers.
func PolicyChurn(prev, next map[string][]netip.Prefix) *big.Int {
	total := new(big.Int)
	for policy, ps := range prev {
		a := cover.Aggregate(ps)
		for other, qs := range next {
			if policy == other {
				continue
			}
			intersection := cover.Difference(a, cover.Difference(a, cover.Aggregate(qs)))
			for _, p := range intersection {
				total.Add(total, new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits())))
			}
		}
	}
	return total
}

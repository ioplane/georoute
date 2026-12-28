// Package gobgp renders and self-verifies versioned prefix feeds for GoBGP
// controllers with protected-prefix subtraction and reproducible timestamps.
package gobgp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/extras"
	"github.com/ioplane/georoute/internal/fsio"
)

const (
	// FamilyAll emits both IPv4 and IPv6 prefixes.
	FamilyAll = cover.FamilyAll
	// FamilyIPv4 emits only IPv4 prefixes.
	FamilyIPv4 = cover.FamilyIPv4
	// FamilyIPv6 emits only IPv6 prefixes.
	FamilyIPv6 = cover.FamilyIPv6
	// ModeRender is the only target mode supported by GoBGP JSON feeds.
	ModeRender = "render"

	decimalBase        = 10
	communityHalfBits  = 16
	localPrefBits      = 32
	int64Bits          = 64
	maxSourceEpochUnix = int64(253402300799)
)

var (
	// ErrFeed reports an invalid GoBGP feed flag, exclusion list, or integrity mismatch.
	ErrFeed = errors.New("invalid GoBGP feed")
	// ErrEmptyFeed aliases cover.ErrEmptyCover when exclusion leaves zero prefixes.
	ErrEmptyFeed = cover.ErrEmptyCover
	// ErrUnsupportedMode reports a target mode other than "render".
	ErrUnsupportedMode = errors.New("unsupported target mode")
)

// Config holds GoBGP JSON feed rendering parameters.
type Config struct {
	CommunityASN, NextHopV4, NextHopV6, PolicyNextHops string
	Country                                            string
	TargetMode                                         string
	Community                                          string
	LocalPref                                          string
	NextHop                                            string
	Family                                             string
	ExcludeFile                                        string
}

// Counts holds per-family prefix totals inside a schema-1 GoBGP JSON feed.
type Counts struct {
	IPv4 int `json:"ipv4"`
	IPv6 int `json:"ipv6"`
}

// Feed represents the schema-1 GoBGP JSON feed wire contract.
//
//nolint:govet // Schema 1 wire contract fixes JSON field declaration order.
type Feed struct {
	Schema      int            `json:"schema_version"`
	Generated   string         `json:"generated_at_utc"`
	Country     string         `json:"country"`
	Communities []string       `json:"communities"`
	LocalPref   uint32         `json:"local_pref"`
	NextHop     netip.Addr     `json:"next_hop"`
	IPv4        []netip.Prefix `json:"ipv4_prefixes"`
	IPv6        []netip.Prefix `json:"ipv6_prefixes"`
	Counts      Counts         `json:"counts"`
	SHA256      string         `json:"sha256"`
}

// Validate parses and validates GoBGP feed attributes without reading files.
func Validate(cfg Config) (Feed, error) {
	var feed Feed
	if cfg.TargetMode != ModeRender {
		return feed, fmt.Errorf("%w: gobgp-feed requires render", ErrUnsupportedMode)
	}
	if cfg.ExcludeFile == "" {
		return feed, fmt.Errorf("%w: --gobgp-exclude-file is required", ErrFeed)
	}
	communities, err := parseCommunities(cfg.Community)
	if err != nil {
		return feed, err
	}
	feed.Communities = communities

	pref, err := strconv.ParseUint(cfg.LocalPref, decimalBase, localPrefBits)
	if err != nil {
		return feed, fmt.Errorf("%w: --gobgp-local-pref: %w", ErrFeed, err)
	}
	feed.LocalPref = uint32(pref)

	hop, err := parseNextHop(cfg.NextHop, cfg.Family)
	if err != nil {
		return feed, err
	}
	feed.NextHop = hop
	feed.Schema = 1
	feed.Country = strings.ToUpper(cfg.Country)

	return feed, nil
}

func parseCommunities(raw string) ([]string, error) {
	var communities []string
	for item := range strings.SplitSeq(raw, ",") {
		a, b, ok := strings.Cut(item, ":")
		high, e1 := strconv.ParseUint(a, decimalBase, communityHalfBits)
		low, e2 := strconv.ParseUint(b, decimalBase, communityHalfBits)
		canonical := fmt.Sprintf("%d:%d", high, low)
		if !ok || e1 != nil || e2 != nil || item != canonical {
			return nil, fmt.Errorf("%w: --gobgp-community %q", ErrFeed, item)
		}
		communities = append(communities, canonical)
	}
	slices.Sort(communities)
	for i := 1; i < len(communities); i++ {
		if communities[i] == communities[i-1] {
			return nil, fmt.Errorf("%w: duplicate --gobgp-community %q", ErrFeed, communities[i])
		}
	}

	return communities, nil
}

func parseNextHop(rawNextHop, family string) (netip.Addr, error) {
	switch family {
	case FamilyAll, FamilyIPv4, FamilyIPv6:
	default:
		return netip.Addr{}, fmt.Errorf("%w: --gobgp-family %q (want all, ipv4 or ipv6)", ErrFeed, family)
	}
	hop, err := netip.ParseAddr(rawNextHop)
	if err != nil || hop.Zone() != "" || hop.Is4In6() {
		return netip.Addr{}, fmt.Errorf("%w: --gobgp-next-hop %q", ErrFeed, rawNextHop)
	}
	if family == FamilyIPv4 && !hop.Is4() {
		return netip.Addr{}, fmt.Errorf("%w: --gobgp-next-hop %q does not match --gobgp-family %s",
			ErrFeed, rawNextHop, family)
	}
	if family == FamilyIPv6 && !hop.Is6() {
		return netip.Addr{}, fmt.Errorf("%w: --gobgp-next-hop %q does not match --gobgp-family %s",
			ErrFeed, rawNextHop, family)
	}

	return hop, nil
}

func loadExcluded(path string) ([]netip.Prefix, error) {
	out, err := extras.LoadNonEmptyCanonicalCIDRs(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFeed, err)
	}

	return out, nil
}

func resolveTimestamp() (string, error) {
	now := time.Now()
	if epoch, set := os.LookupEnv("SOURCE_DATE_EPOCH"); set {
		seconds, parseErr := strconv.ParseInt(epoch, decimalBase, int64Bits)
		if parseErr != nil || seconds < 0 || seconds > maxSourceEpochUnix {
			return "", fmt.Errorf("%w: SOURCE_DATE_EPOCH", ErrFeed)
		}
		now = time.Unix(seconds, 0)
	}

	return now.UTC().Format(time.RFC3339), nil
}

// Render subtracts protected exclusions from ps, verifies the minimal cover,
// and returns a round-trip SHA-256 verified JSON feed line.
func Render(cfg Config, ps []netip.Prefix) (string, error) {
	data, _, err := RenderWithCover(cfg, ps)

	return data, err
}

// RenderWithCover returns the exact prefixes used for the verified feed.
func RenderWithCover(cfg Config, ps []netip.Prefix) (string, []netip.Prefix, error) {
	feed, err := Validate(cfg)
	if err != nil {
		return "", nil, err
	}
	excluded, err := loadExcluded(cfg.ExcludeFile)
	if err != nil {
		return "", nil, err
	}
	ps = cover.FilterByFamily(ps, cfg.Family)
	excluded = cover.FilterByFamily(excluded, cfg.Family)
	if len(excluded) == 0 {
		return "", nil, fmt.Errorf("%w: no excluded prefixes match family %s", ErrFeed, cfg.Family)
	}
	minimalCover, err := cover.SubtractPrefixes(ps, excluded)
	if err != nil {
		return "", nil, fmt.Errorf("subtract excluded prefixes: %w", err)
	}
	if err = cover.VerifyMinimalCover(minimalCover, excluded); err != nil {
		return "", nil, fmt.Errorf("verify minimal cover: %w", err)
	}
	feed.Generated, err = resolveTimestamp()
	if err != nil {
		return "", nil, err
	}

	n := 0
	for n < len(minimalCover) && minimalCover[n].Addr().Is4() {
		n++
	}
	feed.IPv4, feed.IPv6 = minimalCover[:n], minimalCover[n:]
	feed.Counts.IPv4, feed.Counts.IPv6 = n, len(minimalCover)-n
	feed.SHA256 = fsio.HashSHA256Hex(cover.RenderLines(minimalCover))

	data, err := marshalVerified(feed)
	if err != nil {
		return "", nil, err
	}

	return data, minimalCover, nil
}

func marshalVerified(feed Feed) (string, error) {
	data, err := json.Marshal(feed)
	if err != nil {
		return "", fmt.Errorf("marshal feed: %w", err)
	}
	var decoded Feed
	if err := json.Unmarshal(data, &decoded); err != nil {
		return "", fmt.Errorf("decode feed: %w", err)
	}
	if decoded.SHA256 != fsio.HashSHA256Hex(cover.RenderLines(slices.Concat(decoded.IPv4, decoded.IPv6))) {
		return "", fmt.Errorf("%w: SHA-256 mismatch", ErrFeed)
	}

	return string(data), nil
}

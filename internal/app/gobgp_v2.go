package app

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/extras"
	"github.com/ioplane/georoute/internal/gobgp"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/ripe"
)

const formatNDJSON = "ndjson"

func (f *Flags) validateSchemaFlags() error {
	if f.GoBGPSchemaVersion != "" && f.GoBGPSchemaVersion != "1" && f.GoBGPSchemaVersion != "2" ||
		f.GoBGPFormat != "" && f.GoBGPFormat != "json" && f.GoBGPFormat != formatNDJSON {
		return fmt.Errorf("%w: unsupported GoBGP schema or format", ErrInvalidStartup)
	}
	if f.GoBGPSchemaVersion == "2" {
		if f.GoBGPNextHop != "" || f.GoBGPCommunity != "" {
			return fmt.Errorf("%w: schema 2 forbids v1 community and next hop", ErrInvalidStartup)
		}
	} else if f.GoBGPCommunityASN != "" || f.GoBGPNextHopV4 != "" || f.GoBGPNextHopV6 != "" ||
		f.GoBGPPolicyNextHops != "" || f.GoBGPFormat == formatNDJSON {
		return fmt.Errorf("%w: expected --gobgp-schema-version=2", ErrInvalidStartup)
	}
	return nil
}

func (f *Flags) validateV2PolicyFilter() error {
	filter, err := parsePolicyFilter(f.Multi.GoBGPPolicyFilter)
	if err != nil {
		return err
	}
	if !IsMultiSourceMode(*f) && (f.ExtrasV4File != "" || f.ExtrasV6File != "" || f.BGPToolsMerge) &&
		len(filter) > 0 && !filter[provenance.Policy201] {
		return fmt.Errorf("%w: single-source extras require policy 201 in --gobgp-policy-filter", ErrInvalidStartup)
	}
	return nil
}

func (s *sourceSnapshot) addV2Extras(v4, v6 []netip.Prefix) {
	if s.policies == nil {
		// RIPE has no provider classification.
		s.policies = policyCovers{provenance.Policy201: slices.Concat(s.v4, s.v6, v4, v6)}
		return
	}
	if len(v4)+len(v6) == 0 {
		return
	}
	// Intersect extras with blocks and merge with the already blocked provider cover.
	s.blockedV4 = cover.Aggregate(slices.Concat(s.blockedV4, blockedCover(v4, cover.Aggregate(s.blocksV4))))
	s.blockedV6 = cover.Aggregate(slices.Concat(s.blockedV6, blockedCover(v6, cover.Aggregate(s.blocksV6))))
	extrasCover := cover.Aggregate(slices.Concat(v4, v6))
	assigned := cover.Aggregate(slices.Concat(s.v4, s.v6, s.filtered, s.blocksV4, s.blocksV6))
	s.policies[provenance.Policy201] = append(s.policies[provenance.Policy201], cover.Difference(extrasCover, assigned)...)
}

func (c targetCovers) selectedGroups(f *Flags) (map[string][]netip.Prefix, error) {
	filter, err := parsePolicyFilter(f.Multi.GoBGPPolicyFilter)
	if err != nil {
		return nil, err
	}
	groups := make(map[string][]netip.Prefix)
	for _, policy := range routablePolicies() {
		if len(filter) == 0 || filter[policy] {
			groups[string(policy)] = c.policies[policy]
		}
	}
	return groups, nil
}

func renderV2(f *Flags, c *targetCovers) (string, error) {
	groups, err := c.selectedGroups(f)
	if err != nil {
		return "", err
	}
	aggregate := slices.Concat(c.v4, c.v6)
	feed, err := gobgp.BuildFeedV2(f.GoBGPConfig(), groups, aggregate, slices.Concat(c.blockedV4, c.blockedV6))
	if err != nil {
		if errors.Is(err, gobgp.ErrEmptyFeed) {
			c.v4, c.v6, c.policies = nil, nil, policyCovers{}
		}
		return "", fmt.Errorf("build GoBGP v2: %w", err)
	}
	render, parse := gobgp.RenderFeedV2JSON, gobgp.ParseFeedV2JSON
	if f.GoBGPFormat == formatNDJSON {
		render, parse = gobgp.RenderFeedV2NDJSON, gobgp.ParseFeedV2NDJSON
	}
	raw, err := render(feed)
	if err != nil {
		return "", fmt.Errorf("render GoBGP v2: %w", err)
	}
	verified, err := parse(raw)
	if err != nil {
		return "", fmt.Errorf("verify GoBGP v2: %w", err)
	}
	c.policies = make(policyCovers)
	c.v4, c.v6 = nil, nil
	for _, g := range verified.Policies {
		c.policies[provenance.Policy(g.Policy)] = slices.Concat(g.IPv4, g.IPv6)
		c.v4 = append(c.v4, g.IPv4...)
		c.v6 = append(c.v6, g.IPv6...)
	}
	c.v4, c.v6 = cover.Aggregate(c.v4), cover.Aggregate(c.v6)
	return string(raw), nil
}

type diffInput struct {
	groups   map[string][]netip.Prefix
	prefixes []netip.Prefix
}

func readDiff(path string) (diffInput, error) {
	data, err := artifactReader(path, ripe.MaxBodyBytes)()
	if err != nil {
		return diffInput{}, err
	}
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		if len(data) > extras.MaxFileBytes {
			return diffInput{}, extras.ErrTooLarge
		}
		ps, e := extras.ParseCanonicalCIDRs(data, path)
		if e != nil {
			return diffInput{}, fmt.Errorf("parse CIDRs: %w", e)
		}
		return diffInput{prefixes: ps}, nil
	}
	first, _, _ := bytes.Cut(data, []byte{'\n'})
	parse := gobgp.ParseFeedV2JSON
	if bytes.Contains(first, []byte(`"record":"header"`)) {
		parse = gobgp.ParseFeedV2NDJSON
	}
	f, err := parse(data)
	if err != nil {
		return diffInput{}, fmt.Errorf("parse GoBGP v2: %w", err)
	}
	out := diffInput{groups: make(map[string][]netip.Prefix)}
	for _, g := range f.Policies {
		out.groups[g.Policy] = slices.Concat(g.IPv4, g.IPv6)
		out.prefixes = append(out.prefixes, out.groups[g.Policy]...)
	}
	return out, nil
}

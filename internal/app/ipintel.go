package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/provenance"
	"github.com/ioplane/georoute/internal/providers"
	"github.com/ioplane/georoute/internal/telemetry"
)

func runIPIntel(ctx context.Context, f Flags, logger *slog.Logger, m *telemetry.Metrics) error {
	fetchCtx, fetchLogger, end := f.fetchSpan(ctx, logger, SourceIPIntel)
	fetchLogger.Info("fetching IP intelligence snapshot")

	fetchStart := time.Now()
	snap, err := fetchIPIntel(fetchCtx, f)
	end(err)
	if m != nil {
		fetchResult := telemetry.ResultSuccess
		if err != nil {
			fetchResult = telemetry.ResultError
		}
		m.ObserveFetchContext(fetchCtx, SourceIPIntel, fetchResult, time.Since(fetchStart))
	}
	if err != nil {
		return fmt.Errorf("fetch ipintel: %w", err)
	}
	if len(snap.v4)+len(snap.v6) == 0 {
		// A valid snapshot lost every selected policy. Extras cannot replace the missing source.
		batch, evalErr := evaluateCovers(ctx, &f, logger, m, targetCovers{policies: snap.policies})
		defer batch.close()

		return errors.Join(cover.ErrEmptyCover, evalErr)
	}
	fetchLogger.Info("raw fetched",
		slog.Int("v4_count", len(snap.v4)),
		slog.Int("v6_count", len(snap.v6)),
		slog.Int("blocks_v4_count", len(snap.blocksV4)),
		slog.Int("blocks_v6_count", len(snap.blocksV6)),
		slog.String("source", SourceIPIntel),
		slog.Duration("duration", time.Since(fetchStart)))

	snap.rawV4, snap.rawV6 = len(snap.v4), len(snap.v6)

	return runSingleSource(ctx, f, logger, m, snap)
}

func fetchIPIntel(ctx context.Context, f Flags) (sourceSnapshot, error) {
	filter, err := parsePolicyFilter(f.Multi.GoBGPPolicyFilter)
	if err != nil {
		return sourceSnapshot{}, err
	}
	snap, blocks, err := ingestIPIntelProvider(ctx, f, strings.ToUpper(f.Country), nil, nil, nil)
	if err != nil {
		return sourceSnapshot{}, err
	}

	return splitIPIntelRecords(snap.Observations, blocks, filter, &f)
}

func splitIPIntelRecords(
	records []provenance.Observation,
	blocks []netip.Prefix,
	policyFilter map[provenance.Policy]bool,
	f *Flags,
) (sourceSnapshot, error) {
	policies := make(policyCovers)
	for _, rec := range records {
		switch rec.Policy {
		case provenance.PolicyBlock:
			blocks = append(blocks, rec.Prefix)
		case provenance.Policy201, provenance.Policy202, provenance.Policy203:
			if err := validateIPIntelPrefix(rec.Prefix, true); err != nil {
				return sourceSnapshot{}, err
			}
			policies[rec.Policy] = append(policies[rec.Policy], rec.Prefix)
		default:
			return sourceSnapshot{}, fmt.Errorf("%w: unexpected ipintel policy", providers.ErrFormat)
		}
	}
	for _, p := range blocks {
		if err := validateIPIntelPrefix(p, f.Target == TargetOcserv); err != nil {
			return sourceSnapshot{}, err
		}
	}
	var snap sourceSnapshot
	snap.blocksV4, snap.blocksV6 = appendCandidates(nil, nil, blocks)
	if err := snap.selectIPIntelPolicies(f, policies, policyFilter); err != nil {
		return sourceSnapshot{}, err
	}

	return snap, nil
}

func (s *sourceSnapshot) selectIPIntelPolicies(
	f *Flags,
	policies policyCovers,
	filter map[provenance.Policy]bool,
) error {
	cuts := s.ipIntelCuts(policies)
	verify := f.Target == TargetGoBGPFeed && f.GoBGPSchemaVersion == "2"
	if needsPolicyCovers(f) {
		s.policies = make(policyCovers)
	}
	var seen []netip.Prefix
	for _, policy := range routablePolicies() {
		raw := policies[policy]
		selected := len(filter) == 0 || filter[policy]
		if selected {
			// SubtractAndVerifyFamily must see the selected aggregate before blocks can hide a /0.
			s.v4, s.v6 = appendCandidates(s.v4, s.v6, raw)
		}
		if s.policies == nil || len(raw) == 0 || (!selected && !verify) {
			continue
		}
		ps := cover.Difference(cover.Aggregate(raw), cuts)
		if verify && len(ps) > 0 {
			if err := cover.VerifyMinimalCover(ps, seen); err != nil {
				return fmt.Errorf("ipintel policy %s: %w", policy, err)
			}
			seen = append(seen, ps...)
		}
		if selected {
			s.policies[policy] = ps
		} else {
			s.filtered = append(s.filtered, ps...)
		}
	}

	return nil
}

func (s *sourceSnapshot) ipIntelCuts(policies policyCovers) []netip.Prefix {
	// Policy selection cannot remove blocked addresses from the target country.
	cutsV4, cutsV6 := cover.Aggregate(s.blocksV4), cover.Aggregate(s.blocksV6)
	if len(cutsV4)+len(cutsV6) > 0 {
		var allV4, allV6 []netip.Prefix
		for _, prefixes := range policies {
			allV4, allV6 = appendCandidates(allV4, allV6, prefixes)
		}
		s.blockedV4 = blockedCover(allV4, cutsV4)
		s.blockedV6 = blockedCover(allV6, cutsV6)
	}

	return slices.Concat(cutsV4, cutsV6)
}

func blockedCover(target, cuts []netip.Prefix) []netip.Prefix {
	if len(cuts) == 0 {
		return nil
	}
	all := cover.Aggregate(target)

	return cover.Difference(all, cover.Difference(all, cuts))
}

func validateIPIntelPrefix(p netip.Prefix, routable bool) error {
	if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
		return fmt.Errorf("%w: %s", cover.ErrInvalidPrefix, p)
	}
	if routable && p.Bits() == 0 {
		return fmt.Errorf("%w: default route %s is forbidden", cover.ErrInvalidPrefix, p)
	}

	return nil
}

func buildIPIntelAggregates(
	snap sourceSnapshot,
	extrasV4, extrasV6 []netip.Prefix,
) ([]netip.Prefix, []netip.Prefix, error) {
	if err := cover.RejectZeroLength(extrasV4, "extras v4"); err != nil {
		return nil, nil, fmt.Errorf("validate extras v4: %w", err)
	}
	if err := cover.RejectZeroLength(extrasV6, "extras v6"); err != nil {
		return nil, nil, fmt.Errorf("validate extras v6: %w", err)
	}

	// Filtered policies also exclude extras, but do not count as blocked addresses.
	cutsV4, cutsV6 := appendCandidates(snap.blocksV4, snap.blocksV6, snap.filtered)
	v4Agg, err := cover.SubtractAndVerifyFamily(append(slices.Clone(snap.v4), extrasV4...), cutsV4)
	if err != nil {
		return nil, nil, fmt.Errorf("subtract v4: %w", err)
	}
	v6Agg, err := cover.SubtractAndVerifyFamily(append(slices.Clone(snap.v6), extrasV6...), cutsV6)
	if err != nil {
		return nil, nil, fmt.Errorf("subtract v6: %w", err)
	}

	return v4Agg, v6Agg, nil
}

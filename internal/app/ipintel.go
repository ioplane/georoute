package app

import (
	"context"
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
	logger.Info("fetching IP intelligence snapshot")

	fetchStart := time.Now()
	snap, err := fetchIPIntel(ctx, f)
	if m != nil {
		fetchResult := telemetry.ResultSuccess
		if err != nil {
			fetchResult = telemetry.ResultError
		}
		m.ObserveFetch(SourceIPIntel, fetchResult, time.Since(fetchStart))
	}
	if err != nil {
		return fmt.Errorf("fetch ipintel: %w", err)
	}
	logger.Info("raw fetched",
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

	return splitIPIntelRecords(snap.Observations, blocks, filter)
}

func splitIPIntelRecords(
	records []provenance.Observation,
	blocks []netip.Prefix,
	policyFilter map[provenance.Policy]bool,
) (sourceSnapshot, error) {
	var routable []netip.Prefix
	for _, rec := range records {
		switch rec.Policy {
		case provenance.PolicyBlock:
			blocks = append(blocks, rec.Prefix)
		case provenance.Policy201, provenance.Policy202, provenance.Policy203:
			if len(policyFilter) == 0 || policyFilter[rec.Policy] {
				routable = append(routable, rec.Prefix)
			}
		default:
			return sourceSnapshot{}, fmt.Errorf("%w: unexpected ipintel policy", providers.ErrFormat)
		}
	}
	if len(routable) == 0 {
		return sourceSnapshot{}, cover.ErrEmptyCover
	}
	v4, v6, err := partitionPrefixes(routable, true)
	if err != nil {
		return sourceSnapshot{}, err
	}
	blV4, blV6, err := partitionPrefixes(blocks, false)
	if err != nil {
		return sourceSnapshot{}, err
	}

	return sourceSnapshot{v4: v4, v6: v6, blocksV4: blV4, blocksV6: blV6}, nil
}

func partitionPrefixes(ps []netip.Prefix, rejectDefaultRoute bool) ([]netip.Prefix, []netip.Prefix, error) {
	var v4, v6 []netip.Prefix
	for _, p := range ps {
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			return nil, nil, fmt.Errorf("%w: %s", cover.ErrInvalidPrefix, p)
		}
		if rejectDefaultRoute && p.Bits() == 0 {
			return nil, nil, fmt.Errorf("%w: default route %s is forbidden", cover.ErrInvalidPrefix, p)
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}

	return v4, v6, nil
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

	v4Agg, err := cover.SubtractAndVerifyFamily(append(slices.Clone(snap.v4), extrasV4...), snap.blocksV4)
	if err != nil {
		return nil, nil, fmt.Errorf("subtract v4: %w", err)
	}
	v6Agg, err := cover.SubtractAndVerifyFamily(append(slices.Clone(snap.v6), extrasV6...), snap.blocksV6)
	if err != nil {
		return nil, nil, fmt.Errorf("subtract v6: %w", err)
	}

	return v4Agg, v6Agg, nil
}

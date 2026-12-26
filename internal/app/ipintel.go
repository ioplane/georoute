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
	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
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
	var snap sourceSnapshot
	blocklists, err := ipintel.ParseBlocklistNames(f.IPIntelBlocklists)
	if err != nil {
		return snap, fmt.Errorf("parse blocklists: %w", err)
	}
	policyFilter, err := parsePolicyFilter(f.Multi.GoBGPPolicyFilter)
	if err != nil {
		return snap, err
	}
	rootCAs, err := ipintel.LoadCertPool(f.IPIntelCAFile)
	if err != nil {
		return snap, fmt.Errorf("load CA bundle: %w", err)
	}
	tok, err := ipintel.LoadTokenFile(f.IPIntelTokenFile)
	if err != nil {
		return snap, fmt.Errorf("load IP intelligence token: %w", err)
	}
	defer tok.Zero()

	client, err := ipintel.NewClient(ipintel.Config{
		BaseURL: f.IPIntelURL,
		Token:   tok,
		RootCAs: rootCAs,
	})
	if err != nil {
		return snap, fmt.Errorf("init IP intelligence client: %w", err)
	}
	defer client.Close()

	return fetchIPIntelDataWithPolicy(ctx, client, strings.ToUpper(f.Country), blocklists, policyFilter)
}

func fetchIPIntelDataWithPolicy(
	ctx context.Context,
	client *ipintel.Client,
	country string,
	blocklists []string,
	policyFilter map[provenance.Policy]bool,
) (sourceSnapshot, error) {
	var snap sourceSnapshot
	records, err := client.FetchPrefixRecords(ctx, country)
	if err != nil {
		return snap, fmt.Errorf("fetch prefixes: %w", err)
	}
	routable, inlineBlocks := splitIPIntelRecords(records, policyFilter)
	if len(routable) == 0 {
		return snap, cover.ErrEmptyCover
	}
	snap.v4, snap.v6, err = partitionPrefixes(routable, true)
	if err != nil {
		return snap, err
	}
	inlineV4, inlineV6, err := partitionPrefixes(inlineBlocks, false)
	if err != nil {
		return snap, err
	}
	snap.blocksV4 = append(snap.blocksV4, inlineV4...)
	snap.blocksV6 = append(snap.blocksV6, inlineV6...)

	for _, name := range blocklists {
		bl, blErr := client.FetchBlocklists(ctx, name)
		if blErr != nil {
			return snap, fmt.Errorf("fetch blocklist %q: %w", name, blErr)
		}
		if len(bl) == 0 {
			return snap, fmt.Errorf("%w: %q", ipintel.ErrEmptyBlocklist, name)
		}
		blV4, blV6, partErr := partitionPrefixes(bl, false)
		if partErr != nil {
			return snap, fmt.Errorf("blocklist %q: %w", name, partErr)
		}
		snap.blocksV4 = append(snap.blocksV4, blV4...)
		snap.blocksV6 = append(snap.blocksV6, blV6...)
	}

	return snap, nil
}

func splitIPIntelRecords(
	records []ipintel.PrefixRecord,
	policyFilter map[provenance.Policy]bool,
) ([]netip.Prefix, []netip.Prefix) {
	var routable, blocked []netip.Prefix
	for _, rec := range records {
		pol := provenance.Policy(rec.Policy)
		switch pol {
		case provenance.PolicyBlock:
			blocked = append(blocked, rec.Prefix)
		case provenance.PolicyIgnore:
			continue
		case provenance.Policy201, provenance.Policy202, provenance.Policy203:
			if len(policyFilter) == 0 || policyFilter[pol] {
				routable = append(routable, rec.Prefix)
			}
		}
	}

	return routable, blocked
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

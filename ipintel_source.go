package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ioplane/georoute/internal/cover"
	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
)

const (
	sourceRIPE             = "ripe"
	sourceIPIntel          = "ipintel"
	maxCAFileBytes         = 1 << 20
	boundaryCandidateCount = 4
)

var (
	errInvalidSource  = errors.New("invalid --source value")
	errInvalidCountry = errors.New("invalid --country code")
	errInvalidIPIntel = errors.New("invalid IP intelligence flag configuration")
	errInvalidCAFile  = errors.New("invalid CA certificate bundle")
	errEmptyBlocklist = errors.New("empty IP intelligence blocklist")
	errInvalidPrefix  = errors.New("invalid IP intelligence prefix")
	errOracleMismatch = errors.New("difference oracle verification failed")

	asciiCountryPattern = regexp.MustCompile(`^[A-Za-z]{2}$`)
	blocklistPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}$`)
)

type ipintelSnapshot struct {
	v4       []netip.Prefix
	v6       []netip.Prefix
	blocksV4 []netip.Prefix
	blocksV6 []netip.Prefix
}

func validateCountry(country string) error {
	if !asciiCountryPattern.MatchString(country) {
		return fmt.Errorf("%w: %q (must match ^[A-Za-z]{2}$)", errInvalidCountry, country)
	}

	return nil
}

func validateSourceFlags(f cliFlags) error {
	if isMultiSourceMode(f) {
		return validateMultiSourceFlags(f)
	}
	switch f.source {
	case "", sourceRIPE:
		if f.ipintelURL != "" || f.ipintelTokenFile != "" || f.ipintelCAFile != "" || f.ipintelBlocklists != "" {
			return fmt.Errorf("%w: --ipintel-* flags require --source=%s", errInvalidIPIntel, sourceIPIntel)
		}

		return nil
	case sourceIPIntel:
		if f.ipintelURL == "" {
			return fmt.Errorf("%w: --ipintel-url is required", errInvalidIPIntel)
		}
		if f.ipintelTokenFile == "" {
			return fmt.Errorf("%w: --ipintel-token-file is required", errInvalidIPIntel)
		}
		if _, err := parsePolicyFilter(f.multi.gobgpPolicyFilter); err != nil {
			return err
		}
		_, err := parseBlocklistNames(f.ipintelBlocklists)

		return err
	default:
		return fmt.Errorf("%w: %q (want %s, %s, or %s)",
			errInvalidSource, f.source, sourceRIPE, sourceIPIntel, sourceMulti)
	}
}

func parseBlocklistNames(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, name := range parts {
		if !blocklistPattern.MatchString(name) {
			return nil, fmt.Errorf("%w: invalid blocklist name %q", errInvalidIPIntel, name)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("%w: duplicate blocklist name %q", errInvalidIPIntel, name)
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}

	return out, nil
}

func loadCertPool(path string) (*x509.CertPool, error) {
	data, err := readCABundleBytes(path)
	if err != nil {
		return nil, err
	}

	return parseStrictPEMCertPool(data, path)
}

func readCABundleBytes(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %w", errInvalidCAFile, path, err)
	}
	defer closeBestEffort(file)

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat %s: %w", errInvalidCAFile, path, err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxCAFileBytes {
		return nil, fmt.Errorf("%w: %s must be a regular file <= %d bytes", errInvalidCAFile, path, maxCAFileBytes)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxCAFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %w", errInvalidCAFile, path, err)
	}
	if int64(len(data)) > maxCAFileBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", errInvalidCAFile, path, maxCAFileBytes)
	}

	return data, nil
}

func parseStrictPEMCertPool(data []byte, path string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := data
	count := 0
	for {
		trimmed := bytes.TrimLeft(rest, " \t\r\n")
		if len(trimmed) == 0 {
			break
		}
		if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
			return nil, fmt.Errorf("%w: unexpected non-PEM data in %s", errInvalidCAFile, path)
		}
		var block *pem.Block
		block, rest = pem.Decode(trimmed)
		if block == nil {
			return nil, fmt.Errorf("%w: malformed PEM block in %s", errInvalidCAFile, path)
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, fmt.Errorf("%w: unexpected PEM block %q in %s", errInvalidCAFile, block.Type, path)
		}
		cert, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: parse certificate in %s: %w", errInvalidCAFile, path, parseErr)
		}
		pool.AddCert(cert)
		count++
	}
	if count == 0 {
		return nil, fmt.Errorf("%w: no certificates in %s", errInvalidCAFile, path)
	}

	return pool, nil
}

func loadOptionalCertPool(path string, errOut *error) *x509.CertPool {
	if path == "" {
		return nil
	}
	pool, err := loadCertPool(path)
	if err != nil {
		*errOut = err

		return nil
	}

	return pool
}

// fetchIPIntel loads the bearer token inside the per-cycle call so daemon ticks
// pick up rotated files without a restart.
func fetchIPIntel(ctx context.Context, f cliFlags) (ipintelSnapshot, error) {
	var snap ipintelSnapshot
	blocklists, err := parseBlocklistNames(f.ipintelBlocklists)
	if err != nil {
		return snap, err
	}
	policyFilter, err := parsePolicyFilter(f.multi.gobgpPolicyFilter)
	if err != nil {
		return snap, err
	}
	rootCAs := loadOptionalCertPool(f.ipintelCAFile, &err)
	if err != nil {
		return snap, err
	}
	tok, err := ipintel.LoadTokenFile(f.ipintelTokenFile)
	if err != nil {
		return snap, fmt.Errorf("load IP intelligence token: %w", err)
	}
	defer tok.Zero()

	client, err := ipintel.NewClient(ipintel.Config{
		BaseURL: f.ipintelURL,
		Token:   tok,
		RootCAs: rootCAs,
	})
	if err != nil {
		return snap, fmt.Errorf("init IP intelligence client: %w", err)
	}
	defer client.Close()

	return fetchIPIntelDataWithPolicy(ctx, client, strings.ToUpper(f.country), blocklists, policyFilter)
}

func fetchIPIntelDataWithPolicy(
	ctx context.Context,
	client *ipintel.Client,
	country string,
	blocklists []string,
	policyFilter map[provenance.Policy]bool,
) (ipintelSnapshot, error) {
	var snap ipintelSnapshot
	records, err := client.FetchPrefixRecords(ctx, country)
	if err != nil {
		return snap, fmt.Errorf("fetch prefixes: %w", err)
	}
	routable, inlineBlocks := splitIPIntelRecords(records, policyFilter)
	if len(routable) == 0 {
		return snap, errEmptyFeed
	}
	snap.v4, snap.v6, err = partitionIPIntelPrefixes(routable, true)
	if err != nil {
		return snap, err
	}
	inlineV4, inlineV6, err := partitionIPIntelPrefixes(inlineBlocks, false)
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
			return snap, fmt.Errorf("%w: %q", errEmptyBlocklist, name)
		}
		blV4, blV6, partErr := partitionIPIntelPrefixes(bl, false)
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

func partitionIPIntelPrefixes(ps []netip.Prefix, rejectDefaultRoute bool) ([]netip.Prefix, []netip.Prefix, error) {
	var v4, v6 []netip.Prefix
	for _, p := range ps {
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			return nil, nil, fmt.Errorf("%w: %s", errInvalidPrefix, p)
		}
		if rejectDefaultRoute && p.Bits() == 0 {
			return nil, nil, fmt.Errorf("%w: default route %s is forbidden", errInvalidPrefix, p)
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}

	return v4, v6, nil
}

func rejectZeroLengthPrefixes(ps []netip.Prefix, label string) error {
	for _, p := range ps {
		if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
			return fmt.Errorf("%w: %s: %s", errInvalidPrefix, label, p)
		}
		if p.Bits() == 0 {
			return fmt.Errorf("%w: %s: default route %s is forbidden", errInvalidPrefix, label, p)
		}
	}

	return nil
}

func subtractAndVerifyFamily(src, blocks []netip.Prefix) ([]netip.Prefix, error) {
	srcAgg := cover.Aggregate(slices.Clone(src))
	blocksAgg := cover.Aggregate(slices.Clone(blocks))
	err := validateSameFamily(srcAgg, blocksAgg)
	if err != nil {
		return nil, err
	}
	err = rejectZeroLengthPrefixes(srcAgg, "aggregated source")
	if err != nil {
		return nil, err
	}
	out := difference(srcAgg, blocksAgg)
	err = rejectZeroLengthPrefixes(out, "output")
	if err != nil {
		return nil, err
	}
	if len(out) > 0 {
		err = VerifyMinimalCover(out, blocksAgg)
		if err != nil {
			return nil, err
		}
	}
	err = verifyDifferenceOracle(srcAgg, blocksAgg, out)
	if err != nil {
		return nil, err
	}

	return out, nil
}

func validateSameFamily(a, b []netip.Prefix) error {
	var (
		hasFamily bool
		wantV4    bool
	)
	for _, group := range [][]netip.Prefix{a, b} {
		for _, p := range group {
			if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
				return fmt.Errorf("%w: %s", errInvalidPrefix, p)
			}
			if !hasFamily {
				hasFamily = true
				wantV4 = p.Addr().Is4()
			} else if p.Addr().Is4() != wantV4 {
				return fmt.Errorf("%w: mixed address families at %s", errInvalidPrefix, p)
			}
		}
	}

	return nil
}

// verifyDifferenceOracle checks out == src \ blocks at every boundary point
// {first(p), last(p), first(p)-1, last(p)+1} within the same address family
// for all p in src U blocks U out (Boundary-Point Completeness Theorem).
func verifyDifferenceOracle(src, blocks, out []netip.Prefix) error {
	for _, group := range [][]netip.Prefix{src, blocks, out} {
		for _, p := range group {
			err := verifyPrefixBoundaries(src, blocks, out, p)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func verifyPrefixBoundaries(src, blocks, out []netip.Prefix, p netip.Prefix) error {
	is4 := p.Addr().Is4()
	first := p.Addr()
	last := lastAddr(p)
	candidates := [boundaryCandidateCount]netip.Addr{first, last, first.Prev(), last.Next()}
	for _, addr := range candidates {
		if !addr.IsValid() || addr.Is4() != is4 {
			continue
		}
		got := containsAddrSorted(out, addr)
		want := containsAddrSorted(src, addr) && !containsAddrSorted(blocks, addr)
		if got != want {
			return fmt.Errorf("%w: %s (got=%t want=%t)", errOracleMismatch, addr, got, want)
		}
	}

	return nil
}

func containsAddrSorted(ps []netip.Prefix, addr netip.Addr) bool {
	idx := sort.Search(len(ps), func(i int) bool {
		return lastAddr(ps[i]).Compare(addr) >= 0
	})

	return idx < len(ps) && ps[idx].Contains(addr)
}

func runIPIntel(ctx context.Context, f cliFlags, logger *slog.Logger, m *metrics) error {
	logger.Info("fetching IP intelligence snapshot")

	fetchStart := time.Now()
	snap, err := fetchIPIntel(ctx, f)
	if m != nil {
		fetchResult := metricResultSuccess
		if err != nil {
			fetchResult = metricResultError
		}
		m.observeFetch(sourceIPIntel, fetchResult, time.Since(fetchStart))
	}
	if err != nil {
		return fmt.Errorf("fetch ipintel: %w", err)
	}
	logger.Info("raw fetched",
		slog.Int("v4_count", len(snap.v4)),
		slog.Int("v6_count", len(snap.v6)),
		slog.Int("blocks_v4_count", len(snap.blocksV4)),
		slog.Int("blocks_v6_count", len(snap.blocksV6)),
		slog.String("source", sourceIPIntel),
		slog.Duration("duration", time.Since(fetchStart)))

	v4Agg, v6Agg, extrasV4Count, extrasV6Count, err := buildIPIntelAggregates(ctx, f, logger, snap)
	if err != nil {
		return err
	}

	if m != nil {
		m.setPrefixCount("v4", sourceIPIntel, len(snap.v4))
		m.setPrefixCount("v6", sourceIPIntel, len(snap.v6))
		m.setPrefixCount("v4", "extras", extrasV4Count)
		m.setPrefixCount("v6", "extras", extrasV6Count)
		m.setPrefixCount("v4", "merged", len(v4Agg))
		m.setPrefixCount("v6", "merged", len(v6Agg))
	}

	return dispatchTarget(ctx, f, logger, m, v4Agg, v6Agg)
}

func buildIPIntelAggregates(
	ctx context.Context,
	f cliFlags,
	logger *slog.Logger,
	snap ipintelSnapshot,
) ([]netip.Prefix, []netip.Prefix, int, int, error) {
	extrasV4, extrasV6, err := loadAndLogExtras(f, logger)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	candidates, err := bgpToolsExtras(ctx, f, snap.v4, snap.v6)
	if err != nil {
		return nil, nil, 0, 0, fmt.Errorf("bgp.tools: %w", err)
	}
	extrasV4, extrasV6 = appendCandidates(extrasV4, extrasV6, candidates)

	err = rejectZeroLengthPrefixes(extrasV4, "extras v4")
	if err != nil {
		return nil, nil, 0, 0, err
	}
	err = rejectZeroLengthPrefixes(extrasV6, "extras v6")
	if err != nil {
		return nil, nil, 0, 0, err
	}

	v4Agg, err := subtractAndVerifyFamily(append(slices.Clone(snap.v4), extrasV4...), snap.blocksV4)
	if err != nil {
		return nil, nil, 0, 0, fmt.Errorf("subtract v4: %w", err)
	}
	v6Agg, err := subtractAndVerifyFamily(append(slices.Clone(snap.v6), extrasV6...), snap.blocksV6)
	if err != nil {
		return nil, nil, 0, 0, fmt.Errorf("subtract v6: %w", err)
	}
	if len(v4Agg)+len(v6Agg) == 0 {
		return nil, nil, 0, 0, errEmptyFeed
	}
	if f.target != targetFRR && f.target != targetGoBGPFeed && len(v4Agg) == 0 {
		return nil, nil, 0, 0, errEmptyFeed
	}
	logger.Info("aggregated",
		slog.Int("v4_count", len(v4Agg)),
		slog.Int("v6_count", len(v6Agg)))

	return v4Agg, v6Agg, len(extrasV4), len(extrasV6), nil
}

package providers

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/provenance"
)

const (
	geofeedCacheTTL    = 6 * time.Hour
	maxGeofeedLines    = 1_000_000
	maxGeofeedRowLen   = 4096
	geofeedCountryCols = 2
)

// GeofeedConfig configures RFC 8805 CSV geofeed ingestion from files or HTTPS URLs.
type GeofeedConfig struct {
	TargetCountry string
	Sources       []string
	CacheTTL      time.Duration
}

// FetchGeofeeds loads one or more RFC 8805 CSV feeds into a Snapshot.
func FetchGeofeeds(ctx context.Context, fetcher *Fetcher, cfg GeofeedConfig) (*Snapshot, error) {
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = geofeedCacheTTL
	}
	snap := NewSnapshot()
	loaded := 0
	for _, rawSrc := range cfg.Sources {
		src := strings.TrimSpace(rawSrc)
		if src == "" {
			continue
		}
		spec := RequestSpec{URLOrPath: src, CacheKey: "geofeed", CacheTTL: ttl}
		sub, parseErr := fetchParsed(ctx, fetcher, spec, OpenMaybeGzipFile, func(r io.Reader) (*Snapshot, error) {
			return parseGeofeedCSV(r, cfg.TargetCountry, fetcher.Passes)
		})
		if parseErr != nil {
			return nil, parseErr
		}
		snap.Merge(sub)
		loaded++
	}
	if loaded == 0 {
		return nil, fmt.Errorf("%w: no geofeed sources provided", ErrConfig)
	}

	return snap, nil
}

// ParseGeofeedCSV parses an RFC 8805 self-published geofeed CSV stream
// (ip_prefix,alpha2code,region,city,postal_code). Blank alpha2code rows emit
// PolicyIgnore so they suppress lower-authority GeoIP claims per RFC 8805 §2.1.1.
func ParseGeofeedCSV(r io.Reader, targetCountry string) (*Snapshot, error) {
	return parseGeofeedCSV(r, targetCountry, nil)
}

func parseGeofeedCSV(r io.Reader, targetCountry string, passes *Passes) (*Snapshot, error) {
	snap := NewStreamSnapshot(passes)
	seen := make(map[netip.Prefix]struct{})
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, maxGeofeedRowLen+2), maxGeofeedRowLen+2)

	lineNo := 0
	entries := 0
	for scanner.Scan() {
		lineNo++
		if lineNo > maxGeofeedLines {
			return nil, fmt.Errorf("%w: geofeed exceeds %d lines", ErrFormat, maxGeofeedLines)
		}
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		obs, err := parseGeofeedLine(line, targetCountry, seen)
		if err != nil {
			return nil, fmt.Errorf("geofeed line %d: %w", lineNo, err)
		}
		if err = snap.Observe(obs); err != nil {
			return nil, err
		}
		entries++
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: scan geofeed: %w", ErrFormat, err)
	}
	if entries == 0 {
		return nil, fmt.Errorf("%w: geofeed contains zero prefix entries", ErrFormat)
	}

	return snap, nil
}

func parseGeofeedLine(
	line, targetCountry string,
	seen map[netip.Prefix]struct{},
) (provenance.Observation, error) {
	rec, err := csv.NewReader(strings.NewReader(line)).Read()
	if err != nil || len(rec) == 0 {
		return provenance.Observation{}, fmt.Errorf("%w: malformed CSV record", ErrFormat)
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(rec[0]))
	if err != nil || p != p.Masked() || p.Addr().Is4In6() || p.Bits() == 0 {
		return provenance.Observation{}, fmt.Errorf("%w: invalid geofeed prefix %q", ErrFormat, rec[0])
	}
	if _, dup := seen[p]; dup {
		return provenance.Observation{}, fmt.Errorf("%w: duplicate geofeed prefix %s", ErrFormat, p)
	}
	seen[p] = struct{}{}

	rawCC := ""
	if len(rec) >= geofeedCountryCols {
		rawCC = strings.TrimSpace(rec[1])
	}
	if rawCC == "" {
		return provenance.Observation{
			Prefix: p,
			Source: provenance.SourceGeofeed,
			Policy: provenance.PolicyIgnore,
		}, nil
	}

	effCC, ok := EffectiveCountry(rawCC, targetCountry)
	if !ok {
		return provenance.Observation{}, fmt.Errorf("%w: invalid ISO-3166 alpha-2 code %q", ErrFormat, rawCC)
	}

	return provenance.Observation{
		Prefix:  p,
		Source:  provenance.SourceGeofeed,
		Country: effCC,
		Policy:  provenance.Policy201,
	}, nil
}

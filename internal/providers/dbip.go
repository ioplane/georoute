package providers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/provenance"
)

const (
	// DefaultDBIPBaseURL is DB-IP's free CC BY 4.0 monthly archive directory.
	DefaultDBIPBaseURL = "https://download.db-ip.com/free"
	dbipCacheTTL       = 7 * 24 * time.Hour
	dbipCountryCols    = 3
	dbipCityMinCols    = 6
	dbipASNMinCols     = 4
)

// DBIPConfig configures DB-IP Lite Country/City and ASN ingestion.
type DBIPConfig struct {
	Now           time.Time
	CountryURL    string
	ASNURL        string
	BaseURL       string
	TargetCountry string
	CacheTTL      time.Duration
}

// FetchDBIP downloads (with previous-month HEAD fallback, matching IoSigil) and
// parses DB-IP Lite ASN and Country/City CSV.GZ feeds.
func FetchDBIP(ctx context.Context, fetcher *Fetcher, cfg DBIPConfig) (*Snapshot, error) {
	now := cfg.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = dbipCacheTTL
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultDBIPBaseURL
	}

	snap := NewSnapshot()
	asnSrc := strings.TrimSpace(cfg.ASNURL)
	if asnSrc == "" {
		var err error
		asnSrc, err = resolveMonthlyDBIPURL(ctx, fetcher, base, "dbip-asn-lite", now)
		if err != nil {
			return nil, err
		}
	}
	if err := loadDBIPASN(ctx, fetcher, asnSrc, ttl, snap); err != nil {
		return nil, err
	}

	countrySrc := strings.TrimSpace(cfg.CountryURL)
	if countrySrc == "" {
		var err error
		countrySrc, err = resolveMonthlyDBIPURL(ctx, fetcher, base, "dbip-country-lite", now)
		if err != nil {
			return nil, err
		}
	}
	if err := loadDBIPCountry(ctx, fetcher, countrySrc, ttl, cfg.TargetCountry, snap); err != nil {
		return nil, err
	}

	return snap, nil
}

func resolveMonthlyDBIPURL(
	ctx context.Context,
	fetcher *Fetcher,
	baseURL, prefix string,
	now time.Time,
) (string, error) {
	curMonth := now.UTC().Format("2006-01")
	curURL := fmt.Sprintf("%s/%s-%s.csv.gz", baseURL, prefix, curMonth)
	exists, err := fetcher.ProbeHEAD(ctx, curURL)
	if err != nil {
		return "", err
	}
	if exists {
		return curURL, nil
	}
	prevMonth := now.UTC().AddDate(0, -1, 0).Format("2006-01")

	return fmt.Sprintf("%s/%s-%s.csv.gz", baseURL, prefix, prevMonth), nil
}

func loadDBIPASN(ctx context.Context, fetcher *Fetcher, src string, ttl time.Duration, snap *Snapshot) error {
	path, cleanupFile, err := fetcher.Open(ctx, RequestSpec{
		URLOrPath: src,
		CacheKey:  "dbip-asn-lite.csv.gz",
		CacheTTL:  ttl,
	})
	if err != nil {
		return err
	}
	defer cleanupFile()

	r, closeStream, err := OpenMaybeGzipFile(path)
	if err != nil {
		return err
	}
	defer closeStream()

	return ParseDBIPASNCSV(r, snap)
}

func loadDBIPCountry(
	ctx context.Context,
	fetcher *Fetcher,
	src string,
	ttl time.Duration,
	targetCountry string,
	snap *Snapshot,
) error {
	path, cleanupFile, err := fetcher.Open(ctx, RequestSpec{
		URLOrPath: src,
		CacheKey:  "dbip-country-lite.csv.gz",
		CacheTTL:  ttl,
	})
	if err != nil {
		return err
	}
	defer cleanupFile()

	r, closeStream, err := OpenMaybeGzipFile(path)
	if err != nil {
		return err
	}
	defer closeStream()

	return ParseDBIPGeoCSV(r, targetCountry, snap)
}

// ParseDBIPASNCSV parses DB-IP ASN Lite rows (ip_start,ip_end,asn,org).
func ParseDBIPASNCSV(r io.Reader, snap *Snapshot) error {
	cr := NewStreamingCSVReader(r)
	rows := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: dbip asn row %d: %w", ErrFormat, rows+1, err)
		}
		rows++
		if len(rec) < dbipASNMinCols {
			return fmt.Errorf("%w: dbip ASN row %d has %d columns", ErrFormat, rows, len(rec))
		}
		asn, asnErr := ParseASNCatalogOptional(rec[2])
		if asnErr != nil {
			return fmt.Errorf("dbip asn row %d: %w", rows, asnErr)
		}
		if asn == 0 {
			continue
		}
		org := strings.TrimSpace(rec[3])
		pt := provenance.ClassifyProvider(org, org, "")
		if _, exists := snap.ASNs[asn]; !exists {
			snap.ASNs[asn] = ASNMeta{Org: org, Provider: pt}
		}
	}
	if rows == 0 {
		return fmt.Errorf("%w: empty dbip ASN CSV", ErrFormat)
	}

	return nil
}

// ParseDBIPGeoCSV parses both 3-column dbip-country-lite (ip_start,ip_end,country)
// and 8+-column dbip-city-lite (ip_start,ip_end,continent,country,region,city,...) streams.
func ParseDBIPGeoCSV(r io.Reader, targetCountry string, snap *Snapshot) error {
	cr := NewStreamingCSVReader(r)
	rows := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: dbip geo row %d: %w", ErrFormat, rows+1, err)
		}
		rows++
		var rawCC string
		switch {
		case len(rec) == dbipCountryCols:
			rawCC = rec[2]
		case len(rec) >= dbipCityMinCols:
			rawCC = rec[3]
		default:
			return fmt.Errorf("%w: unexpected dbip column count %d at row %d", ErrFormat, len(rec), rows)
		}

		// Skip unallocated / bogon rows ("ZZ", "OT") before decomposing range into CIDRs.
		effCC, ok := EffectiveCountry(rawCC, targetCountry)
		if !ok {
			continue
		}
		ps, pErr := ParseNetworkOrRange("", rec[0], rec[1])
		if pErr != nil {
			return pErr
		}
		for _, p := range ps {
			snap.Observations = append(snap.Observations, provenance.Observation{
				Prefix:  p,
				Source:  provenance.SourceDBIP,
				Country: effCC,
				Policy:  provenance.Policy201,
			})
		}
	}
	if rows == 0 {
		return fmt.Errorf("%w: empty dbip geo CSV", ErrFormat)
	}

	return nil
}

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
	dbipCityCols       = 8
	dbipASNCols        = 4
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

// FetchDBIP parses DB-IP Lite ASN and Country/City CSV.GZ feeds. A missing
// monthly archive triggers a previous-month lookup. Dry runs also check the
// previous month when the current archive has expired, without contacting DB-IP.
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
	asn := RequestSpec{URLOrPath: strings.TrimSpace(cfg.ASNURL), CacheKey: "dbip-asn", CacheTTL: ttl}
	if err := loadDBIP(ctx, fetcher, asn, base, now, func(r io.Reader) error {
		return ParseDBIPASNCSV(r, snap)
	}); err != nil {
		return nil, err
	}
	country := RequestSpec{URLOrPath: strings.TrimSpace(cfg.CountryURL), CacheKey: "dbip-country", CacheTTL: ttl}
	if err := loadDBIP(ctx, fetcher, country, base, now, func(r io.Reader) error {
		return ParseDBIPGeoCSV(r, cfg.TargetCountry, snap)
	}); err != nil {
		return nil, err
	}

	return snap, nil
}

func loadDBIP(
	ctx context.Context, fetcher *Fetcher, spec RequestSpec, base string, now time.Time, parse func(io.Reader) error,
) error {
	if spec.URLOrPath != "" {
		return fetchStream(ctx, fetcher, spec, OpenMaybeGzipFile, parse)
	}
	month := now.UTC()
	archive := func(date time.Time) string {
		return fmt.Sprintf("%s/%s-lite-%s.csv.gz", base, spec.CacheKey, date.Format("2006-01"))
	}
	spec.URLOrPath = archive(month)
	spec.probe = true
	err := fetchStream(ctx, fetcher, spec, OpenMaybeGzipFile, parse)
	if !errors.Is(err, errProbeMissing) {
		return err
	}
	spec.probe = false
	spec.URLOrPath = archive(month.AddDate(0, 0, -month.Day()))

	return fetchStream(ctx, fetcher, spec, OpenMaybeGzipFile, parse)
}

// ParseDBIPASNCSV parses DB-IP ASN Lite rows (ip_start,ip_end,asn,org).
func ParseDBIPASNCSV(r io.Reader, snap *Snapshot) error {
	cr := NewStreamingCSVReader(r)
	cr.FieldsPerRecord = dbipASNCols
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
		if _, rangeErr := ParseNetworkOrRange("", rec[0], rec[1]); rangeErr != nil {
			return fmt.Errorf("dbip asn row %d: %w", rows, rangeErr)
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
		snap.RecordASNInfo(asn, ASNMeta{Org: org, Provider: pt})
	}
	if len(snap.ASNs) == 0 {
		return fmt.Errorf("%w: empty dbip ASN CSV", ErrFormat)
	}

	return nil
}

// ParseDBIPGeoCSV parses both 3-column dbip-country-lite (ip_start,ip_end,country)
// and 8-column dbip-city-lite (ip_start,ip_end,continent,country,region,city,...) streams.
func ParseDBIPGeoCSV(r io.Reader, targetCountry string, snap *Snapshot) error {
	cr := NewStreamingCSVReader(r)
	cr.FieldsPerRecord = 0
	observations := snap.Observations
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
		switch len(rec) {
		case dbipCountryCols:
			rawCC = rec[2]
		case dbipCityCols:
			rawCC = rec[3]
		default:
			return fmt.Errorf("%w: unexpected dbip column count %d at row %d", ErrFormat, len(rec), rows)
		}

		ps, pErr := ParseNetworkOrRange("", rec[0], rec[1])
		if pErr != nil {
			return pErr
		}
		if strings.TrimSpace(rawCC) == provenance.UnallocatedCountry {
			continue
		}
		effCC, ok := EffectiveCountry(rawCC, targetCountry)
		if !ok {
			return fmt.Errorf("%w: invalid dbip country at row %d", ErrFormat, rows)
		}
		for _, p := range ps {
			observations = append(observations, provenance.Observation{
				Prefix:  p,
				Source:  provenance.SourceDBIP,
				Country: effCC,
				Policy:  provenance.Policy201,
			})
		}
	}
	if len(observations) == len(snap.Observations) {
		return fmt.Errorf("%w: empty dbip geo CSV", ErrFormat)
	}
	snap.Observations = observations

	return nil
}

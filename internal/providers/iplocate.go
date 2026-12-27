package providers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
)

const (
	// DefaultIPLocateOpenCountryURL is IPLocate's daily CC BY 4.0 IP-to-Country ZIP archive.
	DefaultIPLocateOpenCountryURL = "https://media.githubusercontent.com/media/iplocate/" +
		"ip-address-databases/main/ip-to-country/ip-to-country.csv.zip"
	// DefaultIPLocateOpenASNURL is IPLocate's daily CC BY 4.0 IP-to-ASN ZIP archive.
	DefaultIPLocateOpenASNURL = "https://media.githubusercontent.com/media/iplocate/" +
		"ip-address-databases/main/ip-to-asn/ip-to-asn.csv.zip"
	// DefaultIPLocateAuthCountryURL is IPLocate's commercial/account download endpoint for IP-to-Country.
	DefaultIPLocateAuthCountryURL = "https://www.iplocate.io/download/ip-to-country.csv.zip?variant=daily"
	// DefaultIPLocateAuthASNURL is IPLocate's commercial/account download endpoint for IP-to-ASN.
	DefaultIPLocateAuthASNURL = "https://www.iplocate.io/download/ip-to-asn.csv.zip?variant=daily"

	iplocateCacheTTL      = 24 * time.Hour
	iplocateCountryCols   = 3
	iplocateASNMinCols    = 5
	iplocateASNDomainCols = 6
)

// IPLocateConfig configures IPLocate Country + ASN ingestion (authenticated or open).
type IPLocateConfig struct {
	Token          *ipintel.Token
	CountryURLPath string
	ASNURLPath     string
	TargetCountry  string
	CacheTTL       time.Duration
	AllowOpen      bool
}

// FetchIPLocate loads IPLocate ASN and Country databases and merges them into a Snapshot.
func FetchIPLocate(ctx context.Context, fetcher *Fetcher, cfg IPLocateConfig) (*Snapshot, error) {
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = iplocateCacheTTL
	}
	countryURL, asnURL, useAuth := resolveIPLocateSources(cfg)

	snap := NewStreamSnapshot(fetcher.Passes)
	if asnURL != "" {
		err := loadIPLocateASNArchive(ctx, fetcher, asnURL, cfg.Token, useAuth, ttl, cfg.AllowOpen, snap)
		if err != nil {
			return nil, redactProviderError(err, cfg.Token)
		}
	}
	err := loadIPLocateCountryArchive(
		ctx, fetcher, countryURL, cfg.Token, useAuth, ttl, cfg.AllowOpen, cfg.TargetCountry, snap,
	)
	if err != nil {
		return nil, redactProviderError(err, cfg.Token)
	}

	return snap, nil
}

func resolveIPLocateSources(cfg IPLocateConfig) (string, string, bool) {
	cSrc := strings.TrimSpace(cfg.CountryURLPath)
	aSrc := strings.TrimSpace(cfg.ASNURLPath)
	if cSrc != "" {
		return cSrc, aSrc, cfg.Token != nil && isHTTPURL(cSrc)
	}
	if cfg.Token != nil {
		if aSrc == "" {
			aSrc = DefaultIPLocateAuthASNURL
		}

		return DefaultIPLocateAuthCountryURL, aSrc, true
	}
	if aSrc == "" {
		aSrc = DefaultIPLocateOpenASNURL
	}

	return DefaultIPLocateOpenCountryURL, aSrc, false
}

func fetchIPLocateArchive(
	ctx context.Context,
	fetcher *Fetcher,
	spec RequestSpec,
	fallbackURL string,
	parse func(io.Reader) error,
) error {
	if spec.Token != nil && isHTTPURL(spec.URLOrPath) {
		src, err := attachQueryToken(spec.URLOrPath, "apikey", spec.Token)
		if err != nil {
			return err
		}
		spec.URLOrPath = src
	}
	err := fetchStream(ctx, fetcher, spec, csvOpener(spec.URLOrPath), parse)
	if fallbackURL != "" && isUnauthorizedDownloadErr(err) {
		spec.URLOrPath = fallbackURL
		spec.Token = nil

		return fetchStream(ctx, fetcher, spec, csvOpener(fallbackURL), parse)
	}

	return err
}

func loadIPLocateASNArchive(
	ctx context.Context,
	fetcher *Fetcher,
	src string,
	tok *ipintel.Token,
	useAuth bool,
	ttl time.Duration,
	allowOpenFallback bool,
	snap *Snapshot,
) error {
	fallback := ""
	if useAuth && allowOpenFallback && src == DefaultIPLocateAuthASNURL {
		fallback = DefaultIPLocateOpenASNURL
	}
	spec := RequestSpec{URLOrPath: src, CacheKey: "iplocate-asn", CacheTTL: ttl}
	if useAuth {
		spec.Token = tok
	}

	return fetchIPLocateArchive(ctx, fetcher, spec, fallback, snapshotParser(snap, ParseIPLocateASNCSV))
}

func loadIPLocateCountryArchive(
	ctx context.Context,
	fetcher *Fetcher,
	src string,
	tok *ipintel.Token,
	useAuth bool,
	ttl time.Duration,
	allowOpenFallback bool,
	targetCountry string,
	snap *Snapshot,
) error {
	fallback := ""
	if useAuth && allowOpenFallback && src == DefaultIPLocateAuthCountryURL {
		fallback = DefaultIPLocateOpenCountryURL
	}
	spec := RequestSpec{URLOrPath: src, Token: tok, CacheKey: "iplocate-country", CacheTTL: ttl}

	parse := snapshotParser(snap, func(r io.Reader, dst *Snapshot) error {
		return ParseIPLocateCountryCSV(r, targetCountry, dst)
	})

	return fetchIPLocateArchive(ctx, fetcher, spec, fallback, parse)
}

// ParseIPLocateASNCSV populates snap.ASNs from IPLocate's ip-to-asn CSV stream
// (columns: network,asn,country_code,name,org,domain).
func ParseIPLocateASNCSV(r io.Reader, snap *Snapshot) error {
	cr := NewStreamingCSVReader(r)
	first := true
	rows := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: iplocate asn row %d: %w", ErrFormat, rows+1, err)
		}
		if first {
			first = false
			if len(rec) > 0 && strings.EqualFold(strings.TrimPrefix(rec[0], "\ufeff"), "network") {
				continue
			}
		}
		rows++
		if err := consumeIPLocateASNRow(rec, snap); err != nil {
			return fmt.Errorf("iplocate asn row %d: %w", rows, err)
		}
	}
	if len(snap.ASNs) == 0 && !snap.seenASN {
		return fmt.Errorf("%w: empty iplocate ASN CSV", ErrFormat)
	}

	return nil
}

func consumeIPLocateASNRow(rec []string, snap *Snapshot) error {
	if len(rec) < iplocateASNMinCols {
		return fmt.Errorf("%w: iplocate ASN row has %d columns", ErrFormat, len(rec))
	}
	if _, err := ParseNetworkOrRange(rec[0], "", ""); err != nil {
		return err
	}
	asn, err := ParseASNCatalogOptional(rec[1])
	if err != nil {
		return err
	}
	cc, err := ipLocateCountry(rec[2], "")
	if err != nil || asn == 0 {
		return err
	}
	name := strings.TrimSpace(rec[3])
	org := strings.TrimSpace(rec[4])
	domain := ""
	if len(rec) >= iplocateASNDomainCols {
		domain = strings.TrimSpace(rec[5])
	}
	pt := provenance.ClassifyProvider(org, name, domain)

	return snap.recordStreamASN(asn, ASNMeta{Country: cc, Org: org, Domain: domain, Provider: pt})
}

func ipLocateCountry(raw, target string) (string, error) {
	cc := strings.TrimSpace(raw)
	if cc == provenance.UnallocatedCountry || cc == "-" {
		return "", nil
	}
	effective, ok := EffectiveCountry(cc, target)
	if !ok {
		return "", fmt.Errorf("%w: invalid iplocate country", ErrFormat)
	}

	return effective, nil
}

// ParseIPLocateCountryCSV appends country CIDR observations from IPLocate's
// ip-to-country CSV stream (supports both network,continent_code,country_code,country_name
// and network,country,country_code,continent_code header orderings).
func ParseIPLocateCountryCSV(r io.Reader, targetCountry string, snap *Snapshot) error {
	cr := NewStreamingCSVReader(r)
	ccIdx := 2
	first := true
	rows := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: iplocate country row %d: %w", ErrFormat, rows+1, err)
		}
		if first {
			first = false
			if len(rec) > 0 && strings.EqualFold(strings.TrimPrefix(rec[0], "\ufeff"), "network") {
				ccIdx = detectCountryCodeIndex(rec, 2)

				continue
			}
		}
		rows++
		if rowErr := consumeIPLocateCountryRow(rec, ccIdx, rows, targetCountry, snap); rowErr != nil {
			return rowErr
		}
	}
	if snap.observationCount() == 0 {
		return fmt.Errorf("%w: empty iplocate country CSV", ErrFormat)
	}

	return nil
}

func consumeIPLocateCountryRow(rec []string, ccIdx, row int, targetCountry string, snap *Snapshot) error {
	if len(rec) < iplocateCountryCols || ccIdx >= len(rec) {
		return fmt.Errorf("%w: malformed iplocate country row %d", ErrFormat, row)
	}
	ps, err := ParseNetworkOrRange(rec[0], "", "")
	if err != nil {
		return err
	}
	effCC, err := ipLocateCountry(rec[ccIdx], targetCountry)
	if err != nil {
		return fmt.Errorf("iplocate country row %d: %w", row, err)
	}
	if effCC == "" {
		return nil
	}

	return snap.Observe(provenance.Observation{
		Prefix:  ps[0],
		Source:  provenance.SourceIPLocate,
		Country: effCC,
		Policy:  provenance.Policy201,
	})
}

func detectCountryCodeIndex(header []string, fallback int) int {
	for idx, col := range header {
		if strings.EqualFold(strings.TrimSpace(col), "country_code") {
			return idx
		}
	}

	return fallback
}

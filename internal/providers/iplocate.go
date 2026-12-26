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

	snap := NewSnapshot()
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

func openIPLocateReader(
	ctx context.Context,
	fetcher *Fetcher,
	src string,
	tok *ipintel.Token,
	useAuth bool,
	cacheKey string,
	ttl time.Duration,
	fallbackURL string,
) (io.Reader, func(), error) {
	fetchURL := src
	if useAuth && tok != nil && isHTTPURL(src) {
		var err error
		fetchURL, err = attachQueryToken(src, "apikey", tok)
		if err != nil {
			return nil, nil, err
		}
	}
	primaryKey := "iplocate-open-" + cacheKey
	if useAuth {
		primaryKey = "iplocate-auth-" + cacheKey
	}
	path, cleanupFile, err := fetcher.Open(ctx, RequestSpec{
		URLOrPath: fetchURL,
		Token:     tok,
		CacheKey:  primaryKey,
		CacheTTL:  ttl,
	})
	if err != nil && fallbackURL != "" && isUnauthorizedDownloadErr(err) {
		// An IPLocate lookup-API key without a commercial data-feed subscription
		// receives HTTP 401/403 on /download/; when AllowOpen is enabled, fall back
		// to IPLocate's official daily CC BY 4.0 archive.
		path, cleanupFile, err = fetcher.Open(ctx, RequestSpec{
			URLOrPath: fallbackURL,
			CacheKey:  "iplocate-open-" + cacheKey,
			CacheTTL:  ttl,
		})
	}
	if err != nil {
		return nil, nil, err
	}

	var (
		r           io.Reader
		closeStream func()
	)
	if strings.HasSuffix(strings.ToLower(path), ".csv") || strings.HasSuffix(strings.ToLower(path), ".csv.gz") {
		r, closeStream, err = OpenMaybeGzipFile(path)
	} else {
		r, closeStream, err = OpenZipSingleCSV(path)
	}
	if err != nil {
		cleanupFile()

		return nil, nil, err
	}

	return r, func() {
		closeStream()
		cleanupFile()
	}, nil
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
	r, cleanup, err := openIPLocateReader(ctx, fetcher, src, tok, useAuth, "asn.zip", ttl, fallback)
	if err != nil {
		return err
	}
	defer cleanup()

	return ParseIPLocateASNCSV(r, snap)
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
	r, cleanup, err := openIPLocateReader(ctx, fetcher, src, tok, useAuth, "country.zip", ttl, fallback)
	if err != nil {
		return err
	}
	defer cleanup()

	return ParseIPLocateCountryCSV(r, targetCountry, snap)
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
	if rows == 0 {
		return fmt.Errorf("%w: empty iplocate ASN CSV", ErrFormat)
	}

	return nil
}

func consumeIPLocateASNRow(rec []string, snap *Snapshot) error {
	if len(rec) < iplocateASNMinCols {
		return fmt.Errorf("%w: iplocate ASN row has %d columns", ErrFormat, len(rec))
	}
	asn, err := ParseASNCatalogOptional(rec[1])
	if err != nil {
		return err
	}
	if asn == 0 {
		return nil
	}
	if _, exists := snap.ASNs[asn]; exists {
		return nil
	}
	cc := strings.ToUpper(strings.TrimSpace(rec[2]))
	if !IsExternalCountryCode(cc) {
		cc = ""
	}
	name := strings.TrimSpace(rec[3])
	org := strings.TrimSpace(rec[4])
	domain := ""
	if len(rec) >= iplocateASNDomainCols {
		domain = strings.TrimSpace(rec[5])
	}
	pt := provenance.ClassifyProvider(org, name, domain)
	snap.ASNs[asn] = ASNMeta{Country: cc, Org: org, Domain: domain, Provider: pt}

	return nil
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
		if len(rec) < iplocateCountryCols || ccIdx >= len(rec) {
			return fmt.Errorf("%w: malformed iplocate country row %d", ErrFormat, rows+1)
		}
		rows++
		ps, pErr := ParseNetworkOrRange(rec[0], "", "")
		if pErr != nil {
			return pErr
		}
		effCC, ok := EffectiveCountry(rec[ccIdx], targetCountry)
		if !ok {
			continue
		}
		snap.Observations = append(snap.Observations, provenance.Observation{
			Prefix:  ps[0],
			Source:  provenance.SourceIPLocate,
			Country: effCC,
			Policy:  provenance.Policy201,
		})
	}
	if rows == 0 {
		return fmt.Errorf("%w: empty iplocate country CSV", ErrFormat)
	}

	return nil
}

func detectCountryCodeIndex(header []string, fallback int) int {
	for idx, col := range header {
		if strings.EqualFold(strings.TrimSpace(col), "country_code") {
			return idx
		}
	}

	return fallback
}

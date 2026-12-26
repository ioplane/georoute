package providers

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
)

const (
	// DefaultIPInfoLiteURL is the official IPinfo Lite CIDR database endpoint.
	DefaultIPInfoLiteURL = "https://ipinfo.io/data/ipinfo_lite.csv.gz"
	ipinfoCacheTTL       = 24 * time.Hour
)

// IPInfoConfig configures IPinfo database retrieval (Lite, Country+ASN, ASN, Core, or Plus).
type IPInfoConfig struct {
	Token         *ipintel.Token
	URLOrPath     string
	TargetCountry string
	CacheTTL      time.Duration
}

// FetchIPInfo downloads or opens an IPinfo CSV/CSV.GZ or JSONL/JSON.GZ database
// using Bearer authentication first (falling back to ?token= on 401/403 mirrors)
// and parses it into provenance observations and ASN metadata.
func FetchIPInfo(ctx context.Context, fetcher *Fetcher, cfg IPInfoConfig) (*Snapshot, error) {
	src := strings.TrimSpace(cfg.URLOrPath)
	if src == "" {
		src = DefaultIPInfoLiteURL
	}
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = ipinfoCacheTTL
	}

	path, cleanup, err := openIPInfoArtifact(ctx, fetcher, src, cfg.Token, ttl)
	if err != nil {
		return nil, redactProviderError(err, cfg.Token)
	}
	defer cleanup()

	r, closeStream, err := OpenMaybeGzipFile(path)
	if err != nil {
		return nil, redactProviderError(err, cfg.Token)
	}
	defer closeStream()

	br := bufio.NewReader(r)
	var snap *Snapshot
	if isJSONLStream(src, br) {
		snap, err = ParseIPInfoJSONL(br, cfg.TargetCountry)
	} else {
		snap, err = ParseIPInfoCSV(br, cfg.TargetCountry)
	}
	if err != nil {
		return nil, redactProviderError(err, cfg.Token)
	}

	return snap, nil
}

func openIPInfoArtifact(
	ctx context.Context,
	fetcher *Fetcher,
	src string,
	tok *ipintel.Token,
	ttl time.Duration,
) (string, func(), error) {
	if !isHTTPURL(src) {
		return fetcher.Open(ctx, RequestSpec{URLOrPath: src})
	}
	if tok == nil {
		if src == DefaultIPInfoLiteURL {
			return "", nil, fmt.Errorf("%w: ipinfo HTTP download requires --ipinfo-token-file", ErrConfig)
		}

		return fetcher.Open(ctx, RequestSpec{
			URLOrPath: src,
			CacheKey:  "ipinfo-custom.dat",
			CacheTTL:  ttl,
		})
	}
	cacheKey := "ipinfo-db.csv.gz"
	if strings.Contains(strings.ToLower(src), ".json") {
		cacheKey = "ipinfo-db.json.gz"
	}

	// Prefer Authorization: Bearer header (stripped across cross-host redirects to dl.ipinfo.io)
	// so the token stays out of URLs; fall back to ?token= only if an origin requires query auth.
	path, cleanup, err := fetcher.Open(ctx, RequestSpec{
		URLOrPath:  src,
		Token:      tok,
		BearerAuth: true,
		CacheKey:   cacheKey,
		CacheTTL:   ttl,
	})
	if err == nil || !isUnauthorizedDownloadErr(err) {
		return path, cleanup, err
	}

	queryURL, qErr := attachQueryToken(src, "token", tok)
	if qErr != nil {
		return "", nil, qErr
	}

	return fetcher.Open(ctx, RequestSpec{
		URLOrPath: queryURL,
		Token:     tok,
		CacheKey:  cacheKey,
		CacheTTL:  ttl,
	})
}

func isJSONLStream(src string, br *bufio.Reader) bool {
	lower := strings.ToLower(stripQuery(src))
	if strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".json.gz") ||
		strings.HasSuffix(lower, ".jsonl") || strings.HasSuffix(lower, ".jsonl.gz") {
		return true
	}
	peek, err := br.Peek(32)
	if err != nil && len(peek) == 0 {
		return false
	}
	trimmed := strings.TrimLeft(strings.TrimPrefix(string(peek), "\ufeff"), " \t\r\n")

	return strings.HasPrefix(trimmed, "{")
}

func attachQueryToken(rawURL, param string, tok *ipintel.Token) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("%w: invalid provider URL", ErrConfig)
	}
	q := u.Query()
	err = tok.WithSecret(func(secret string) error {
		q.Set(param, secret)

		return nil
	})
	if err != nil {
		return "", fmt.Errorf("%w: token unavailable: %w", ErrConfig, err)
	}
	u.RawQuery = q.Encode()

	return u.String(), nil
}

type ipinfoColumnMap struct {
	network     int
	startIP     int
	endIP       int
	countryCode int
	asn         int
	asName      int
	asDomain    int
	asType      int
	isAnonymous int
	isVPN       int
	isProxy     int
	isTor       int
	isRelay     int
	isHosting   int
	isAnycast   int
	isMobile    int
}

// ParseIPInfoCSV parses IPinfo Lite (CIDR network) and Country+ASN / Core / Plus
// (start_ip..end_ip + AS type + privacy/carrier flags) CSV streams.
func ParseIPInfoCSV(r io.Reader, targetCountry string) (*Snapshot, error) {
	cr := NewStreamingCSVReader(r)
	header, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("%w: read ipinfo header: %w", ErrFormat, err)
	}
	headerCols := len(header)
	cols, err := resolveIPInfoColumns(header)
	if err != nil {
		return nil, err
	}
	cr.FieldsPerRecord = headerCols

	snap := NewSnapshot()
	rows := 0
	for {
		rec, readErr := cr.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("%w: ipinfo row %d: %w", ErrFormat, rows+2, readErr)
		}
		if len(rec) != headerCols {
			return nil, fmt.Errorf("%w: ipinfo row %d has %d columns, want %d", ErrFormat, rows+2, len(rec), headerCols)
		}
		rows++
		if err := consumeIPInfoRow(rec, cols, targetCountry, snap); err != nil {
			return nil, fmt.Errorf("ipinfo row %d: %w", rows+1, err)
		}
	}
	if rows == 0 {
		return nil, fmt.Errorf("%w: empty ipinfo CSV", ErrFormat)
	}

	return snap, nil
}

func resolveIPInfoColumns(header []string) (ipinfoColumnMap, error) {
	cols := ipinfoColumnMap{
		network: -1, startIP: -1, endIP: -1, countryCode: -1,
		asn: -1, asName: -1, asDomain: -1, asType: -1,
		isAnonymous: -1, isVPN: -1, isProxy: -1, isTor: -1, isRelay: -1,
		isHosting: -1, isAnycast: -1, isMobile: -1,
	}
	seenNames := make(map[string]bool, len(header))
	for idx, raw := range header {
		name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff")))
		if name == "" {
			continue
		}
		if seenNames[name] {
			return cols, fmt.Errorf("%w: duplicate ipinfo CSV header column %q", ErrFormat, name)
		}
		seenNames[name] = true
		if err := assignIPInfoColumn(&cols, name, idx); err != nil {
			return cols, err
		}
	}
	hasNetwork := cols.network >= 0
	hasRange := cols.startIP >= 0 && cols.endIP >= 0
	if (!hasNetwork && !hasRange) || cols.countryCode < 0 {
		return cols, fmt.Errorf("%w: missing required ipinfo network/range or country_code columns", ErrFormat)
	}

	return cols, nil
}

func assignIPInfoColumn(cols *ipinfoColumnMap, name string, idx int) error {
	switch name {
	case "network", "range":
		return bindUniqueCol(&cols.network, name, idx)
	case "start_ip":
		return bindUniqueCol(&cols.startIP, name, idx)
	case "end_ip":
		return bindUniqueCol(&cols.endIP, name, idx)
	case "country_code":
		cols.countryCode = idx

		return nil
	case "country":
		if cols.countryCode < 0 {
			cols.countryCode = idx
		}

		return nil
	default:
		return assignIPInfoAttrColumn(cols, name, idx)
	}
}

func assignIPInfoAttrColumn(cols *ipinfoColumnMap, name string, idx int) error {
	switch name {
	case "asn":
		return bindUniqueCol(&cols.asn, name, idx)
	case "as_name", "name":
		return bindUniqueCol(&cols.asName, name, idx)
	case "as_domain", "domain":
		return bindUniqueCol(&cols.asDomain, name, idx)
	case "as_type", "type":
		return bindUniqueCol(&cols.asType, name, idx)
	default:
		return assignIPInfoFlagColumn(cols, name, idx)
	}
}

func assignIPInfoFlagColumn(cols *ipinfoColumnMap, name string, idx int) error {
	switch name {
	case "is_anonymous":
		return bindUniqueCol(&cols.isAnonymous, name, idx)
	case "is_vpn", "vpn":
		return bindUniqueCol(&cols.isVPN, name, idx)
	case "is_proxy", "proxy":
		return bindUniqueCol(&cols.isProxy, name, idx)
	case "is_tor", "tor":
		return bindUniqueCol(&cols.isTor, name, idx)
	case "is_relay", "relay":
		return bindUniqueCol(&cols.isRelay, name, idx)
	case "is_hosting", "hosting":
		return bindUniqueCol(&cols.isHosting, name, idx)
	case "is_anycast", "anycast":
		return bindUniqueCol(&cols.isAnycast, name, idx)
	case "is_mobile", "mobile":
		return bindUniqueCol(&cols.isMobile, name, idx)
	default:
		return nil
	}
}

func bindUniqueCol(slot *int, name string, idx int) error {
	if *slot >= 0 {
		return fmt.Errorf("%w: conflicting ipinfo CSV column alias %q", ErrFormat, name)
	}
	*slot = idx

	return nil
}

func consumeIPInfoRow(
	rec []string,
	cols ipinfoColumnMap,
	targetCountry string,
	snap *Snapshot,
) error {
	netCol := colAt(rec, cols.network)
	startCol := colAt(rec, cols.startIP)
	endCol := colAt(rec, cols.endIP)
	prefixes, err := ParseNetworkOrRange(netCol, startCol, endCol)
	if err != nil {
		return err
	}

	rawCC := strings.ToUpper(strings.TrimSpace(colAt(rec, cols.countryCode)))
	asn, asnErr := ParseASNOptional(colAt(rec, cols.asn))
	if asnErr != nil {
		return asnErr
	}
	asName := strings.TrimSpace(colAt(rec, cols.asName))
	asDomain := strings.TrimSpace(colAt(rec, cols.asDomain))
	anon := isCSVAnonymousRow(rec, cols)
	pt := classifyIPInfoProvider(asName, asDomain, rec, cols, anon)

	if asn != 0 && IsExternalCountryCode(rawCC) {
		if _, exists := snap.ASNs[asn]; !exists {
			snap.ASNs[asn] = ASNMeta{Country: rawCC, Org: asName, Domain: asDomain, Provider: pt}
		}
	}

	if anon {
		for _, p := range prefixes {
			snap.Observations = append(snap.Observations, provenance.Observation{
				Prefix:    p,
				Source:    provenance.SourceIPInfo,
				Policy:    provenance.PolicyBlock,
				Provider:  provenance.ProviderVPN,
				OriginASN: asn,
			})
		}

		return nil
	}

	effCC, ok := EffectiveCountry(rawCC, targetCountry)
	if !ok {
		return nil
	}
	for _, p := range prefixes {
		snap.Observations = append(snap.Observations, provenance.Observation{
			Prefix:    p,
			Source:    provenance.SourceIPInfo,
			Country:   effCC,
			Policy:    provenance.Policy201,
			Provider:  pt,
			OriginASN: asn,
		})
	}

	return nil
}

func isCSVAnonymousRow(rec []string, cols ipinfoColumnMap) bool {
	for _, idx := range []int{cols.isAnonymous, cols.isVPN, cols.isProxy, cols.isTor, cols.isRelay} {
		if strings.EqualFold(colAt(rec, idx), "true") {
			return true
		}
	}

	return false
}

func classifyIPInfoProvider(
	asName, asDomain string,
	rec []string,
	cols ipinfoColumnMap,
	anon bool,
) provenance.ProviderType {
	if anon {
		return provenance.ProviderVPN
	}
	if strings.EqualFold(colAt(rec, cols.isAnycast), "true") {
		return provenance.ProviderCDN
	}
	if strings.EqualFold(colAt(rec, cols.isMobile), "true") {
		return provenance.ProviderMobile
	}
	if strings.EqualFold(colAt(rec, cols.isHosting), "true") {
		return provenance.ProviderHosting
	}

	return classifyIPInfoTypeAndOrg(colAt(rec, cols.asType), asName, asDomain)
}

func colAt(rec []string, idx int) string {
	if idx < 0 || idx >= len(rec) {
		return ""
	}

	return rec[idx]
}

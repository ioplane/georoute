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

	if cfg.Token == nil && src == DefaultIPInfoLiteURL {
		return nil, fmt.Errorf("%w: ipinfo HTTP download requires --ipinfo-token-file", ErrConfig)
	}
	spec := RequestSpec{
		URLOrPath:         src,
		Token:             cfg.Token,
		BearerAuth:        cfg.Token != nil,
		CacheKey:          "ipinfo",
		CacheTTL:          ttl,
		queryAuthFallback: cfg.Token != nil,
	}
	parse := func(r io.Reader) (*Snapshot, error) {
		br := bufio.NewReader(r)
		if isJSONLStream(src, br) {
			return streamIPInfoJSONL(br, cfg.TargetCountry, maxDecompressedCSVBytes, fetcher.Passes)
		}

		return parseIPInfoCSV(br, cfg.TargetCountry, fetcher.Passes)
	}
	snap, err := fetchParsed(ctx, fetcher, spec, OpenMaybeGzipFile, parse)
	if spec.queryAuthFallback && isUnauthorizedDownloadErr(err) {
		queryURL, queryErr := attachQueryToken(src, tokenQueryParam, cfg.Token)
		if queryErr != nil {
			return nil, queryErr
		}
		spec.URLOrPath = queryURL
		spec.BearerAuth = false
		spec.queryAuthFallback = false
		snap, err = fetchParsed(ctx, fetcher, spec, OpenMaybeGzipFile, parse)
	}
	if err != nil {
		return nil, redactProviderError(err, cfg.Token)
	}

	return snap, nil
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
	u, err := queryTokenURL(rawURL, param, tok)
	if err != nil {
		return "", err
	}

	return u.String(), nil
}

func queryTokenURL(rawURL, param string, tok *ipintel.Token) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid provider URL", ErrConfig)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed provider query", ErrConfig)
	}
	err = tok.WithSecret(func(secret string) error {
		q.Set(param, secret)

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: token unavailable: %w", ErrConfig, err)
	}
	u.RawQuery = q.Encode()

	return u, nil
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
	return parseIPInfoCSV(r, targetCountry, nil)
}

func parseIPInfoCSV(r io.Reader, targetCountry string, passes *Passes) (*Snapshot, error) {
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
	cr.reader.FieldsPerRecord = headerCols

	snap := NewStreamSnapshot(passes)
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
	if snap.observationCount() == 0 && len(snap.ASNs) == 0 && !snap.seenASN {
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

	rawCC, err := parseOptionalCountry(colAt(rec, cols.countryCode))
	if err != nil {
		return err
	}
	asn, asnErr := ParseASNOptional(colAt(rec, cols.asn))
	if asnErr != nil {
		return asnErr
	}
	asName := strings.TrimSpace(colAt(rec, cols.asName))
	asDomain := strings.TrimSpace(colAt(rec, cols.asDomain))
	pt, err := parseIPInfoCSVFlags(rec, cols)
	if err != nil {
		return err
	}
	anon := pt == provenance.ProviderVPN
	if pt == provenance.ProviderUnknown {
		pt = classifyIPInfoTypeAndOrg(colAt(rec, cols.asType), asName, asDomain)
	}

	meta := ASNMeta{Country: rawCC, Org: asName, Domain: asDomain, Provider: pt}
	if err = snap.recordStreamASN(asn, meta); err != nil {
		return err
	}

	return appendIPInfoObservations(prefixes, rawCC, targetCountry, pt, asn, anon, snap)
}

func parseIPInfoCSVFlags(rec []string, cols ipinfoColumnMap) (provenance.ProviderType, error) {
	pt := provenance.ProviderUnknown
	// The first true flag wins, but every column must be valid.
	for _, flag := range [...]struct {
		provider provenance.ProviderType
		column   int
	}{
		{provenance.ProviderVPN, cols.isAnonymous},
		{provenance.ProviderVPN, cols.isVPN},
		{provenance.ProviderVPN, cols.isProxy},
		{provenance.ProviderVPN, cols.isTor},
		{provenance.ProviderVPN, cols.isRelay},
		{provenance.ProviderCDN, cols.isAnycast},
		{provenance.ProviderMobile, cols.isMobile},
		{provenance.ProviderHosting, cols.isHosting},
	} {
		switch strings.ToLower(strings.TrimSpace(colAt(rec, flag.column))) {
		case "", "false", "0":
			continue
		case "true", "1":
			if pt == provenance.ProviderUnknown {
				pt = flag.provider
			}
		default:
			return provenance.ProviderUnknown, fmt.Errorf("%w: invalid ipinfo boolean in column %d", ErrFormat, flag.column+1)
		}
	}

	return pt, nil
}

func colAt(rec []string, idx int) string {
	if idx < 0 || idx >= len(rec) {
		return ""
	}

	return rec[idx]
}

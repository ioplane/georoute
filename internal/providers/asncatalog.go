package providers

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/provenance"
)

const (
	vrpCacheTTL     = 15 * time.Minute
	catalogCacheTTL = 24 * time.Hour
	catalogMaxBytes = 64 << 20
	catMinCols      = 2
	catCol4         = 4
	isoAlpha2Len    = 2
)

// FetchVRPTable loads a Routinator or rpki-client JSON VRP export from a file or HTTPS URL.
func FetchVRPTable(
	ctx context.Context,
	fetcher *Fetcher,
	urlOrPath string,
	cacheTTL time.Duration,
) (*provenance.VRPTable, error) {
	ttl := cacheTTL
	if ttl <= 0 {
		ttl = vrpCacheTTL
	}
	spec := RequestSpec{URLOrPath: urlOrPath, CacheKey: "rpki-vrps", CacheTTL: ttl}
	table, err := fetchParsed(ctx, fetcher, spec, OpenMaybeGzipFile, provenance.ParseVRPJSON)
	if err != nil {
		return nil, fmt.Errorf("parse RPKI VRPs: %w", err)
	}

	return table, nil
}

// FetchASNCatalog loads an external ASN classification catalog (JSON array or CSV
// compatible with allvps.io, search_hostings, Stanford ASdb, or bgp.tools).
func FetchASNCatalog(
	ctx context.Context,
	fetcher *Fetcher,
	urlOrPath string,
	cacheTTL time.Duration,
) (*Snapshot, error) {
	ttl := cacheTTL
	if ttl <= 0 {
		ttl = catalogCacheTTL
	}
	spec := RequestSpec{URLOrPath: urlOrPath, CacheKey: "asn-catalog", CacheTTL: ttl}
	parse := ParseASNCatalogCSV
	if strings.HasSuffix(strings.TrimSuffix(strings.ToLower(stripQuery(urlOrPath)), ".gz"), ".json") {
		parse = ParseASNCatalogJSON
	}

	return fetchParsed(ctx, fetcher, spec, OpenMaybeGzipFile, parse)
}

// ParseASNCatalogJSON parses a JSON array of {"asn", "country", "provider_type", "org", "domain"}.
func ParseASNCatalogJSON(r io.Reader) (*Snapshot, error) {
	raw, err := io.ReadAll(io.LimitReader(r, catalogMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read ASN catalog JSON: %w", ErrFormat, err)
	}
	if len(raw) > catalogMaxBytes {
		return nil, fmt.Errorf("%w: ASN catalog exceeds %d bytes", ErrFormat, catalogMaxBytes)
	}
	var rows []struct {
		Country      string         `json:"country"`
		ProviderType string         `json:"provider_type"`
		Org          string         `json:"org"`
		Domain       string         `json:"domain"`
		ASN          jsontext.Value `json:"asn"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("%w: decode ASN catalog JSON: %w", ErrFormat, err)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%w: empty ASN catalog JSON", ErrFormat)
	}

	snap := NewSnapshot()
	for idx, item := range rows {
		asn, asnErr := parseAnyASN(item.ASN)
		if asnErr != nil {
			return nil, fmt.Errorf("ASN catalog JSON item %d: %w", idx, asnErr)
		}
		cc, countryErr := parseOptionalCountry(item.Country)
		if countryErr != nil {
			return nil, fmt.Errorf("ASN catalog JSON item %d: %w", idx, countryErr)
		}
		if asn == 0 {
			continue
		}
		pt := resolveCatalogProvider(item.ProviderType, item.Org, item.Domain)
		snap.RecordASNInfo(asn, ASNMeta{
			Country:  cc,
			Org:      strings.TrimSpace(item.Org),
			Domain:   strings.TrimSpace(item.Domain),
			Provider: pt,
		})
	}
	if len(snap.ASNs) == 0 {
		return nil, fmt.Errorf("%w: zero valid ASNs in catalog JSON", ErrFormat)
	}

	return snap, nil
}

func parseAnyASN(raw jsontext.Value) (uint32, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return 0, fmt.Errorf("%w: invalid JSON string ASN: %w", ErrFormat, err)
		}

		return ParseASNCatalogOptional(s)
	}
	for _, b := range trimmed {
		if b < '0' || b > '9' {
			return 0, fmt.Errorf("%w: invalid numeric ASN %q", ErrFormat, string(trimmed))
		}
	}
	n, err := strconv.ParseUint(string(trimmed), asnDecBase, asnBits32)
	if err != nil {
		return 0, fmt.Errorf("%w: numeric ASN %q overflows uint32: %w", ErrFormat, string(trimmed), err)
	}

	return uint32(n), nil
}

func resolveCatalogProvider(explicit, org, domain string) provenance.ProviderType {
	trimmed := strings.ToLower(strings.TrimSpace(explicit))
	switch trimmed {
	case "":
		return provenance.ClassifyProvider(org, org, domain)
	case "hosting and cloud provider", "computer and information technology":
		return provenance.ClassifyProvider(org+" hosting", org, domain)
	case "eyeball", "access":
		return provenance.ProviderISP
	case "content":
		return provenance.ProviderCDN
	default:
		pt, err := provenance.ParseProviderType(trimmed)
		if err == nil {
			return pt
		}

		return provenance.ClassifyProvider(org+" "+trimmed, org, domain)
	}
}

type catalogCSVHeaderMode uint8

const (
	catalogHeaderNoCountry catalogCSVHeaderMode = iota
	catalogHeaderWithCountry
	catalogInferredCountry
)

// ParseASNCatalogCSV parses CSV ASN catalogs (asn,country,provider_type,org,domain
// or Stanford ASdb / bgp.tools 3-column AS1234,Name,Category).
func ParseASNCatalogCSV(r io.Reader) (*Snapshot, error) {
	cr := NewStreamingCSVReader(r)
	snap := NewSnapshot()
	var headerMode catalogCSVHeaderMode
	cr.FieldsPerRecord = 0
	lineNo := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		lineNo++
		if err != nil {
			return nil, fmt.Errorf("%w: ASN catalog CSV row %d: %w", ErrFormat, lineNo, err)
		}
		if len(rec) < catMinCols {
			return nil, fmt.Errorf("%w: ASN catalog CSV row %d has %d columns", ErrFormat, lineNo, len(rec))
		}
		if lineNo == 1 {
			var isHeader bool
			headerMode, isHeader = detectCatalogHeaderMode(rec)
			if isHeader {
				continue
			}
		}
		asn, asnErr := ParseASNCatalogOptional(rec[0])
		if asnErr != nil {
			return nil, fmt.Errorf("ASN catalog CSV row %d: %w", lineNo, asnErr)
		}
		meta, metaErr := parseCatalogCSVColumns(rec, headerMode)
		if metaErr != nil {
			return nil, fmt.Errorf("ASN catalog CSV row %d: %w", lineNo, metaErr)
		}
		if asn != 0 {
			snap.RecordASNInfo(asn, meta)
		}
	}
	if len(snap.ASNs) == 0 {
		return nil, fmt.Errorf("%w: zero valid ASNs in catalog CSV", ErrFormat)
	}

	return snap, nil
}

func detectCatalogHeaderMode(rec []string) (catalogCSVHeaderMode, bool) {
	if strings.Contains(strings.ToLower(rec[0]), "asn") {
		switch strings.ToLower(strings.TrimSpace(rec[1])) {
		case "country", "country_code", "cc":
			return catalogHeaderWithCountry, true
		default:
			return catalogHeaderNoCountry, true
		}
	}
	if len(rec) >= catCol4 {
		return catalogInferredCountry, false
	}

	return catalogHeaderNoCountry, false
}

func parseCatalogCSVColumns(rec []string, headerMode catalogCSVHeaderMode) (ASNMeta, error) {
	second := strings.TrimSpace(rec[1])
	category := colAt(rec, 2)
	if headerMode == catalogHeaderNoCountry {
		// The bgp.tools and Stanford ASdb layouts put the organization in column two.
		return ASNMeta{Org: second, Provider: resolveCatalogProvider(category, second, "")}, nil
	}

	if headerMode == catalogInferredCountry && len(rec) > catCol4 &&
		strings.EqualFold(second, provenance.SyntheticForeignCountry) {
		second = ""
	}
	cc, err := parseOptionalCountry(second)
	if err != nil {
		return ASNMeta{}, err
	}
	org := strings.TrimSpace(colAt(rec, 3))
	domain := strings.TrimSpace(colAt(rec, 4))
	pt := resolveCatalogProvider(category, org, domain)

	return ASNMeta{Country: cc, Org: org, Domain: domain, Provider: pt}, nil
}

func isASCIIAlphaPair(s string) bool {
	if len(s) != isoAlpha2Len {
		return false
	}
	for i := range isoAlpha2Len {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}

	return true
}

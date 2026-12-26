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
	catCol3         = 3
	catCol4         = 4
	catCol5         = 5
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
	path, cleanupFile, err := fetcher.Open(ctx, RequestSpec{
		URLOrPath: urlOrPath,
		CacheKey:  "rpki-vrps.json",
		CacheTTL:  ttl,
	})
	if err != nil {
		return nil, err
	}
	defer cleanupFile()

	r, closeStream, err := OpenMaybeGzipFile(path)
	if err != nil {
		return nil, err
	}
	defer closeStream()

	table, err := provenance.ParseVRPJSON(r)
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
	path, cleanupFile, err := fetcher.Open(ctx, RequestSpec{
		URLOrPath: urlOrPath,
		CacheKey:  "asn-catalog.dat",
		CacheTTL:  ttl,
	})
	if err != nil {
		return nil, err
	}
	defer cleanupFile()

	r, closeStream, err := OpenMaybeGzipFile(path)
	if err != nil {
		return nil, err
	}
	defer closeStream()

	if strings.HasSuffix(strings.ToLower(strings.TrimSuffix(urlOrPath, ".gz")), ".json") {
		return ParseASNCatalogJSON(r)
	}

	return ParseASNCatalogCSV(r)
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
		if asn == 0 {
			continue
		}
		pt := resolveCatalogProvider(item.ProviderType, item.Org, item.Domain)
		cc := strings.ToUpper(strings.TrimSpace(item.Country))
		if !IsExternalCountryCode(cc) {
			cc = ""
		}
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
	catalogHeaderUnknown catalogCSVHeaderMode = iota
	catalogHeaderWithCountry
	catalogHeaderNoCountry
)

// ParseASNCatalogCSV parses CSV ASN catalogs (asn,country,provider_type,org,domain
// or Stanford ASdb / bgp.tools 3-column AS1234,Name,Category).
func ParseASNCatalogCSV(r io.Reader) (*Snapshot, error) {
	cr := NewStreamingCSVReader(r)
	snap := NewSnapshot()
	first := true
	headerMode := catalogHeaderUnknown
	lineNo := 0
	validRows := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		lineNo++
		if err != nil {
			return nil, fmt.Errorf("%w: ASN catalog CSV row %d: %w", ErrFormat, lineNo, err)
		}
		if first {
			first = false
			if mode, isHeader := detectCatalogHeaderMode(rec); isHeader {
				headerMode = mode
				cr.FieldsPerRecord = len(rec)

				continue
			}
		}
		if len(rec) < catMinCols {
			return nil, fmt.Errorf("%w: ASN catalog CSV row %d has %d columns", ErrFormat, lineNo, len(rec))
		}
		asn, asnErr := ParseASNCatalogOptional(rec[0])
		if asnErr != nil {
			return nil, fmt.Errorf("ASN catalog CSV row %d: %w", lineNo, asnErr)
		}
		if asn == 0 {
			continue
		}
		validRows++
		snap.RecordASNInfo(asn, parseCatalogCSVColumns(rec, headerMode))
	}
	if validRows == 0 {
		return nil, fmt.Errorf("%w: zero valid ASNs in catalog CSV", ErrFormat)
	}

	return snap, nil
}

func detectCatalogHeaderMode(rec []string) (catalogCSVHeaderMode, bool) {
	if len(rec) == 0 || !strings.Contains(strings.ToLower(rec[0]), "asn") {
		return catalogHeaderUnknown, false
	}
	if len(rec) >= catMinCols {
		switch strings.ToLower(strings.TrimSpace(rec[1])) {
		case "country", "country_code", "cc":
			return catalogHeaderWithCountry, true
		default:
			return catalogHeaderNoCountry, true
		}
	}

	return catalogHeaderNoCountry, true
}

func parseCatalogCSVColumns(rec []string, headerMode catalogCSVHeaderMode) ASNMeta {
	second := strings.TrimSpace(rec[1])
	upperSecond := strings.ToUpper(second)
	hasCountryCol := headerMode == catalogHeaderWithCountry ||
		(headerMode == catalogHeaderUnknown &&
			(isASCIIAlphaPair(second) || ((second == "" || second == "-") && len(rec) >= catCol4)))
	if hasCountryCol {
		cc := ""
		if IsExternalCountryCode(upperSecond) {
			cc = upperSecond
		}
		ptRaw := ""
		org := ""
		domain := ""
		if len(rec) >= catCol3 {
			ptRaw = rec[2]
		}
		if len(rec) >= catCol4 {
			org = strings.TrimSpace(rec[3])
		}
		if len(rec) >= catCol5 {
			domain = strings.TrimSpace(rec[4])
		}
		pt := resolveCatalogProvider(ptRaw, org, domain)

		return ASNMeta{Country: cc, Org: org, Domain: domain, Provider: pt}
	}

	// 3-column bgp.tools / Stanford ASdb layout: AS1234, OrgName, Category
	org := second
	cat := ""
	if len(rec) >= catCol3 {
		cat = rec[2]
	}
	pt := resolveCatalogProvider(cat, org, "")

	return ASNMeta{Org: org, Provider: pt}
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

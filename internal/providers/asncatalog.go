package providers

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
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
		ASN          any    `json:"asn"`
		Country      string `json:"country"`
		ProviderType string `json:"provider_type"`
		Org          string `json:"org"`
		Domain       string `json:"domain"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("%w: decode ASN catalog JSON: %w", ErrFormat, err)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%w: empty ASN catalog JSON", ErrFormat)
	}

	snap := NewSnapshot()
	for _, item := range rows {
		asn := parseAnyASN(item.ASN)
		if asn == 0 {
			continue
		}
		pt := resolveCatalogProvider(item.ProviderType, item.Org, item.Domain)
		cc := strings.ToUpper(strings.TrimSpace(item.Country))
		if len(cc) != isoAlpha2Len || cc == "ZZ" {
			cc = ""
		}
		snap.ASNs[asn] = ASNMeta{
			Country:  cc,
			Org:      strings.TrimSpace(item.Org),
			Domain:   strings.TrimSpace(item.Domain),
			Provider: pt,
		}
	}
	if len(snap.ASNs) == 0 {
		return nil, fmt.Errorf("%w: zero valid ASNs in catalog JSON", ErrFormat)
	}

	return snap, nil
}

func parseAnyASN(v any) uint32 {
	switch val := v.(type) {
	case string:
		return ParseASNOptional(val)
	case float64:
		if val > 0 && val <= float64(^uint32(0)) && val == float64(uint64(val)) {
			return uint32(val)
		}

		return 0
	default:
		return 0
	}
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

// ParseASNCatalogCSV parses CSV ASN catalogs (asn,country,provider_type,org,domain
// or Stanford ASdb / bgp.tools 3-column AS1234,Name,Category).
func ParseASNCatalogCSV(r io.Reader) (*Snapshot, error) {
	cr := NewStreamingCSVReader(r)
	snap := NewSnapshot()
	first := true
	rows := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: ASN catalog CSV row %d: %w", ErrFormat, rows+1, err)
		}
		if first {
			first = false
			if len(rec) > 0 && strings.Contains(strings.ToLower(rec[0]), "asn") {
				continue
			}
		}
		if len(rec) < catMinCols {
			continue
		}
		asn := ParseASNOptional(rec[0])
		if asn == 0 {
			continue
		}
		rows++
		snap.ASNs[asn] = parseCatalogCSVColumns(rec)
	}
	if rows == 0 {
		return nil, fmt.Errorf("%w: zero valid ASNs in catalog CSV", ErrFormat)
	}

	return snap, nil
}

func parseCatalogCSVColumns(rec []string) ASNMeta {
	second := strings.TrimSpace(rec[1])
	if len(second) == isoAlpha2Len && strings.ToUpper(second) != "ZZ" && isASCIIAlphaPair(second) {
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

		return ASNMeta{Country: strings.ToUpper(second), Org: org, Domain: domain, Provider: pt}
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

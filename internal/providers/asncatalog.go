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

	"github.com/ioplane/georoute/internal/ipintel"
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

// StreamVRPs validates a complete export before publishing its cache reference.
func StreamVRPs(ctx context.Context, f *Fetcher, source string, visit func(provenance.VRP) error) error {
	spec := RequestSpec{URLOrPath: source, CacheKey: "rpki-vrps", CacheTTL: vrpCacheTTL}

	return fetchStream(ctx, f, spec, OpenMaybeGzipFile, func(r io.Reader) error {
		if err := provenance.StreamVRPJSON(r, visit); err != nil {
			return fmt.Errorf("parse RPKI VRPs: %w", err)
		}

		return nil
	})
}

// FetchASNCatalog loads an external ASN classification catalog (JSON array or CSV
// compatible with allvps.io, search_hostings, Stanford ASdb, or bgp.tools).
func FetchASNCatalog(
	ctx context.Context,
	fetcher *Fetcher,
	urlOrPath string,
	cacheTTL time.Duration,
) (*Snapshot, error) {
	return FetchCatalogSubset(ctx, fetcher, urlOrPath, cacheTTL, nil)
}

// FetchCatalogSubset retains selected ASNs after validating every catalog row.
func FetchCatalogSubset(
	ctx context.Context,
	fetcher *Fetcher,
	urlOrPath string,
	cacheTTL time.Duration,
	keep func(uint32, string) bool,
) (*Snapshot, error) {
	ttl := cacheTTL
	if ttl <= 0 {
		ttl = catalogCacheTTL
	}
	spec := RequestSpec{URLOrPath: urlOrPath, CacheKey: "asn-catalog", CacheTTL: ttl}
	parse := parseCatalogCSV
	if strings.HasSuffix(strings.TrimSuffix(strings.ToLower(stripQuery(urlOrPath)), ".gz"), ".json") {
		parse = parseCatalogJSON
	}

	if keep == nil {
		return fetchParsed(ctx, fetcher, spec, OpenMaybeGzipFile, func(r io.Reader) (*Snapshot, error) {
			return parse(r, nil, nil)
		})
	}
	// A late country row can select an earlier classification. Rebuild full
	// metadata only for those IDs, keeping the strict class index intact.
	f := *fetcher
	if f.Passes == nil {
		f.Passes = &Passes{}
	}
	var result *Snapshot
	err := fetchStream(ctx, &f, spec, OpenMaybeGzipFile, func(r io.Reader) error {
		var parseErr error
		result, parseErr = parse(r, keep, f.Passes)

		return parseErr
	})
	if err == nil {
		selected := result.ASNs
		keep = func(asn uint32, _ string) bool {
			_, ok := selected[asn]

			return ok
		}
		pin := &f.Passes.files[len(f.Passes.files)-1]
		err = pin.check(true)
		pin.parse = nil
	}
	if fetcher.Passes == nil {
		err = errors.Join(err, f.Passes.Close())
	}
	if err != nil {
		return nil, err
	}

	return result, nil
}

// ParseASNCatalogJSON parses a JSON array of {"asn", "country", "provider_type", "org", "domain"}.
func ParseASNCatalogJSON(r io.Reader) (*Snapshot, error) {
	return parseCatalogJSON(r, nil, nil)
}

type catalogSelection struct {
	snap  *Snapshot
	keep  func(uint32, string) bool
	valid bool
}

func (c *catalogSelection) record(asn uint32, meta ASNMeta) error {
	if asn == 0 {
		return nil
	}
	c.valid = true
	if c.keep == nil {
		c.snap.RecordASNInfo(asn, meta)

		return nil
	}
	if err := c.snap.passes.recordClass(asn, meta); err != nil {
		return err
	}
	if !c.keep(asn, meta.Country) {
		return nil
	}

	return c.snap.recordCompactASN(asn, meta)
}

func parseCatalogJSON(
	r io.Reader,
	keep func(uint32, string) bool,
	passes *Passes,
) (*Snapshot, error) {
	input := &io.LimitedReader{R: r, N: catalogMaxBytes + 1}
	catalog := catalogSelection{snap: NewStreamSnapshot(passes), keep: keep}
	idx := 0
	err := ipintel.VisitArray(input, func(raw jsontext.Value) error {
		if err := catalog.jsonRow(raw); err != nil {
			return err
		}
		idx++

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: ASN catalog JSON item %d: %w", ErrFormat, idx, err)
	}
	if input.N == 0 {
		return nil, fmt.Errorf("%w: oversized ASN catalog", ErrFormat)
	}
	if !catalog.valid {
		return nil, fmt.Errorf("%w: zero valid ASNs in catalog JSON", ErrFormat)
	}

	return catalog.snap, nil
}

func (c *catalogSelection) jsonRow(raw jsontext.Value) error {
	if raw.Kind() != '{' {
		return fmt.Errorf("%w: expected ASN catalog object", ErrFormat)
	}
	var item struct {
		Country      string         `json:"country"`
		ProviderType string         `json:"provider_type"`
		Org          string         `json:"org"`
		Domain       string         `json:"domain"`
		ASN          jsontext.Value `json:"asn"`
	}
	if err := json.Unmarshal(raw, &item); err != nil {
		return fmt.Errorf("%w: decode ASN catalog JSON: %w", ErrFormat, err)
	}
	asn, err := parseAnyASN(item.ASN)
	if err != nil {
		return err
	}
	cc, err := parseOptionalCountry(item.Country)
	if err != nil {
		return err
	}

	return c.record(asn, ASNMeta{
		Country:  cc,
		Org:      strings.TrimSpace(item.Org),
		Domain:   strings.TrimSpace(item.Domain),
		Provider: resolveCatalogProvider(item.ProviderType, item.Org, item.Domain),
	})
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
			// A short class token must not retain the entire CSV record.
			return provenance.ProviderType(strings.Clone(string(pt)))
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
	return parseCatalogCSV(r, nil, nil)
}

func parseCatalogCSV(
	r io.Reader,
	keep func(uint32, string) bool,
	passes *Passes,
) (*Snapshot, error) {
	catalog := catalogSelection{snap: NewStreamSnapshot(passes), keep: keep}
	cr := NewStreamingCSVReader(r)
	var headerMode catalogCSVHeaderMode
	cr.reader.FieldsPerRecord = 0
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
		if err = catalog.csvRow(rec, lineNo, &headerMode); err != nil {
			return nil, fmt.Errorf("ASN catalog CSV row %d: %w", lineNo, err)
		}
	}
	if !catalog.valid {
		return nil, fmt.Errorf("%w: zero valid ASNs in catalog CSV", ErrFormat)
	}

	return catalog.snap, nil
}

func (c *catalogSelection) csvRow(rec []string, line int, mode *catalogCSVHeaderMode) error {
	if len(rec) < catMinCols {
		return fmt.Errorf("%w: expected at least %d columns", ErrFormat, catMinCols)
	}
	if line == 1 {
		var header bool
		*mode, header = detectCatalogHeaderMode(rec)
		if header {
			return nil
		}
	}
	asn, err := ParseASNCatalogOptional(rec[0])
	if err != nil {
		return err
	}
	meta, err := parseCatalogCSVColumns(rec, *mode)
	if err != nil {
		return err
	}

	return c.record(asn, meta)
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

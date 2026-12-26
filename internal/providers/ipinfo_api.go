package providers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/ioplane/georoute/internal/ipintel"
	"github.com/ioplane/georoute/internal/provenance"
)

const (
	// DefaultIPInfoAPIBaseURL is the IPinfo REST API origin for /AS{asn} and /batch.
	DefaultIPInfoAPIBaseURL = "https://ipinfo.io"
	ipinfoBatchMaxSize      = 1000
	ipinfoMaxAPIBodyBytes   = 32 << 20
	ipinfoJSONScannerMaxBuf = 4 << 20
)

// IPInfoASNBatchConfig configures IPinfo REST ASN prefix lookups (/AS{asn} and /batch).
type IPInfoASNBatchConfig struct {
	Token             *ipintel.Token
	APIBaseURL        string
	TargetCountry     string
	ASNs              []uint32
	RejectRPKIInvalid bool
}

// IPInfoASNPrefix models one IPv4 or IPv6 netblock returned by IPinfo /AS{asn}.
type IPInfoASNPrefix struct {
	Netblock   string `json:"netblock"`
	ID         string `json:"id"`
	Name       string `json:"name"`
	Country    string `json:"country"`
	Size       string `json:"size"`
	Status     string `json:"status"`
	Domain     string `json:"domain"`
	RPKIStatus string `json:"rpki_status"`
}

// IPInfoASNDetails models the JSON payload returned by GET /AS{asn} and POST /batch.
type IPInfoASNDetails struct {
	ASN       string            `json:"asn"`
	Name      string            `json:"name"`
	Country   string            `json:"country"`
	Allocated string            `json:"allocated"`
	Registry  string            `json:"registry"`
	Domain    string            `json:"domain"`
	Type      string            `json:"type"`
	Prefixes  []IPInfoASNPrefix `json:"prefixes"`
	Prefixes6 []IPInfoASNPrefix `json:"prefixes6"`
	NumIPs    uint64            `json:"num_ips"`
}

type ipinfoJSONLPrivacy struct {
	VPN     bool `json:"vpn"`
	Proxy   bool `json:"proxy"`
	Tor     bool `json:"tor"`
	Relay   bool `json:"relay"`
	Hosting bool `json:"hosting"`
}

type ipinfoJSONLRow struct {
	Privacy     *ipinfoJSONLPrivacy `json:"privacy"`
	Network     string              `json:"network"`
	StartIP     string              `json:"start_ip"`
	EndIP       string              `json:"end_ip"`
	CountryCode string              `json:"country_code"`
	Country     string              `json:"country"`
	ASN         string              `json:"asn"`
	ASName      string              `json:"as_name"`
	Name        string              `json:"name"`
	ASDomain    string              `json:"as_domain"`
	Domain      string              `json:"domain"`
	ASType      string              `json:"as_type"`
	Type        string              `json:"type"`
	Prefixes    []IPInfoASNPrefix   `json:"prefixes"`
	Prefixes6   []IPInfoASNPrefix   `json:"prefixes6"`
	IsAnonymous bool                `json:"is_anonymous"`
	IsAnycast   bool                `json:"is_anycast"`
	IsHosting   bool                `json:"is_hosting"`
	IsMobile    bool                `json:"is_mobile"`
	IsVPN       bool                `json:"is_vpn"`
	IsProxy     bool                `json:"is_proxy"`
	IsTor       bool                `json:"is_tor"`
	IsRelay     bool                `json:"is_relay"`
}

// FetchIPInfoASNBatch queries IPinfo's GET /AS{asn} (single ASN) or
// POST /batch?filter=1 (up to 1000 ASNs per chunk) using Bearer authentication,
// matching the github.com/ipinfo/go/v2 wire protocol with bounded memory,
// context cancellation, RPKI invalid:origin filtering, and token redaction.
func FetchIPInfoASNBatch(
	ctx context.Context,
	fetcher *Fetcher,
	cfg IPInfoASNBatchConfig,
) (*Snapshot, error) {
	if cfg.Token == nil {
		return nil, fmt.Errorf("%w: ipinfo ASN API requires --ipinfo-token-file", ErrConfig)
	}
	uniqueASNs := deduplicateASNs(cfg.ASNs)
	if len(uniqueASNs) == 0 {
		return nil, fmt.Errorf("%w: empty ipinfo ASN list", ErrConfig)
	}
	baseURL, err := resolveIPInfoAPIBase(cfg.APIBaseURL, fetcher.AllowInsecureLoopback)
	if err != nil {
		return nil, err
	}

	snap := NewSnapshot()
	if len(uniqueASNs) == 1 {
		details, getErr := fetchSingleIPInfoASN(ctx, fetcher, baseURL, cfg.Token, uniqueASNs[0])
		if getErr != nil {
			return nil, getErr
		}
		if err := consumeIPInfoASNDetails(details, cfg.TargetCountry, cfg.RejectRPKIInvalid, snap); err != nil {
			return nil, err
		}

		return snap, nil
	}

	for start := 0; start < len(uniqueASNs); start += ipinfoBatchMaxSize {
		end := min(start+ipinfoBatchMaxSize, len(uniqueASNs))
		batchMap, batchErr := fetchIPInfoBatchChunk(ctx, fetcher, baseURL, cfg.Token, uniqueASNs[start:end])
		if batchErr != nil {
			return nil, batchErr
		}
		if err := consumeIPInfoBatchMap(batchMap, cfg.TargetCountry, cfg.RejectRPKIInvalid, snap); err != nil {
			return nil, err
		}
	}

	return snap, nil
}

func deduplicateASNs(asns []uint32) []uint32 {
	seen := make(map[uint32]bool, len(asns))
	out := make([]uint32, 0, len(asns))
	for _, asn := range asns {
		if asn != 0 && !seen[asn] {
			seen[asn] = true
			out = append(out, asn)
		}
	}
	slices.Sort(out)

	return out
}

func resolveIPInfoAPIBase(raw string, allowLoopback bool) (*url.URL, error) {
	base := strings.TrimRight(strings.TrimSpace(raw), "/")
	if base == "" {
		base = DefaultIPInfoAPIBaseURL
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ipinfo API URL", ErrConfig)
	}
	if err := validateFetchURL(u, allowLoopback); err != nil {
		return nil, err
	}

	return u, nil
}

func fetchSingleIPInfoASN(
	ctx context.Context,
	fetcher *Fetcher,
	baseURL *url.URL,
	tok *ipintel.Token,
	asn uint32,
) (IPInfoASNDetails, error) {
	endpoint := baseURL.String() + fmt.Sprintf("/AS%d/json", asn)
	body, err := doIPInfoJSONRequest(ctx, fetcher, http.MethodGet, endpoint, nil, tok)
	if err != nil {
		return IPInfoASNDetails{}, err
	}
	var details IPInfoASNDetails
	if err := json.Unmarshal(body, &details); err != nil {
		return IPInfoASNDetails{}, fmt.Errorf("%w: decode ipinfo AS%d JSON: %w", ErrFormat, asn, err)
	}

	return details, nil
}

func fetchIPInfoBatchChunk(
	ctx context.Context,
	fetcher *Fetcher,
	baseURL *url.URL,
	tok *ipintel.Token,
	chunk []uint32,
) (map[string]json.RawMessage, error) {
	keys := make([]string, 0, len(chunk))
	for _, asn := range chunk {
		keys = append(keys, fmt.Sprintf("AS%d", asn))
	}
	payload, err := json.Marshal(keys)
	if err != nil {
		return nil, fmt.Errorf("%w: encode ipinfo batch request: %w", ErrFormat, err)
	}
	endpoint := baseURL.String() + "/batch?filter=1"
	body, err := doIPInfoJSONRequest(ctx, fetcher, http.MethodPost, endpoint, payload, tok)
	if err != nil {
		return nil, err
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(body, &rawMap); err != nil {
		return nil, fmt.Errorf("%w: decode ipinfo batch response: %w", ErrFormat, err)
	}

	return rawMap, nil
}

func doIPInfoJSONRequest(
	ctx context.Context,
	fetcher *Fetcher,
	method, endpoint string,
	payload []byte,
	tok *ipintel.Token,
) ([]byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("%w: build ipinfo API request", ErrDownload)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", fetcher.UserAgent)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	authErr := tok.WithSecret(func(secret string) error {
		req.Header.Set("Authorization", "Bearer "+secret)

		return nil
	})
	if authErr != nil {
		return nil, fmt.Errorf("%w: read ipinfo token: %w", ErrConfig, authErr)
	}

	resp, err := fetcher.httpClient().Do(req)
	if err != nil {
		return nil, sanitizeTransportError(err, tok)
	}
	defer closeQuietly(resp.Body)

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		discardLimited(resp.Body)

		return nil, fmt.Errorf("%w: ipinfo API HTTP %d", ErrDownload, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, ipinfoMaxAPIBodyBytes+1))
	if err != nil {
		return nil, sanitizeTransportError(err, tok)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty ipinfo API response", ErrFormat)
	}
	if len(raw) > ipinfoMaxAPIBodyBytes {
		return nil, fmt.Errorf("%w: ipinfo API response exceeds %d bytes", ErrDownload, ipinfoMaxAPIBodyBytes)
	}

	return raw, nil
}

func consumeIPInfoBatchMap(
	batchMap map[string]json.RawMessage,
	targetCountry string,
	rejectRPKIInvalid bool,
	snap *Snapshot,
) error {
	keys := make([]string, 0, len(batchMap))
	for k := range batchMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, key := range keys {
		if !strings.HasPrefix(strings.ToUpper(key), "AS") {
			continue
		}
		var details IPInfoASNDetails
		if err := json.Unmarshal(batchMap[key], &details); err != nil {
			return fmt.Errorf("%w: decode ipinfo batch entry %q: %w", ErrFormat, key, err)
		}
		if details.ASN == "" {
			details.ASN = key
		}
		if err := consumeIPInfoASNDetails(details, targetCountry, rejectRPKIInvalid, snap); err != nil {
			return err
		}
	}

	return nil
}

func consumeIPInfoASNDetails(
	d IPInfoASNDetails,
	targetCountry string,
	rejectRPKIInvalid bool,
	snap *Snapshot,
) error {
	asn := ParseASNOptional(d.ASN)
	if asn == 0 {
		return fmt.Errorf("%w: invalid ASN %q in ipinfo response", ErrFormat, d.ASN)
	}
	asnCC := strings.ToUpper(strings.TrimSpace(d.Country))
	pt := classifyIPInfoTypeAndOrg(d.Type, d.Name, d.Domain)
	if len(asnCC) == 2 && asnCC != "ZZ" {
		snap.ASNs[asn] = ASNMeta{
			Country:  asnCC,
			Org:      strings.TrimSpace(d.Name),
			Domain:   strings.TrimSpace(d.Domain),
			Provider: pt,
		}
	}

	for _, item := range slices.Concat(d.Prefixes, d.Prefixes6) {
		if err := appendIPInfoASNPrefix(item, asn, asnCC, pt, targetCountry, rejectRPKIInvalid, snap); err != nil {
			return err
		}
	}

	return nil
}

func appendIPInfoASNPrefix(
	item IPInfoASNPrefix,
	asn uint32,
	fallbackCC string,
	asnProvider provenance.ProviderType,
	targetCountry string,
	rejectRPKIInvalid bool,
	snap *Snapshot,
) error {
	rawNet := strings.TrimSpace(item.Netblock)
	if rawNet == "" {
		return nil
	}
	p, err := netip.ParsePrefix(rawNet)
	if err != nil {
		return fmt.Errorf("%w: invalid ipinfo ASN netblock %q: %w", ErrFormat, rawNet, err)
	}
	p = p.Masked()
	if p.Bits() == 0 || p.Addr().Is4In6() {
		return nil
	}
	if rejectRPKIInvalid && strings.HasPrefix(strings.ToLower(strings.TrimSpace(item.RPKIStatus)), "invalid") {
		return nil
	}

	rawCC := strings.ToUpper(strings.TrimSpace(item.Country))
	if rawCC == "" {
		rawCC = fallbackCC
	}
	effCC, ok := EffectiveCountry(rawCC, targetCountry)
	if !ok {
		return nil
	}
	pt := asnProvider
	if item.Name != "" || item.Domain != "" {
		specific := provenance.ClassifyProvider(item.Name, item.Name, item.Domain)
		if specific != provenance.ProviderUnknown {
			pt = specific
		}
	}
	snap.Observations = append(snap.Observations, provenance.Observation{
		Prefix:    p,
		Source:    provenance.SourceIPInfo,
		Country:   effCC,
		Policy:    provenance.Policy201,
		Provider:  pt,
		OriginASN: asn,
	})

	return nil
}

func classifyIPInfoTypeAndOrg(asType, asName, asDomain string) provenance.ProviderType {
	// Classify explicit VPN/CDN/Cloud/Mobile signals from org/domain first, then
	// fall back to IPinfo's coarse AS type ("isp", "hosting", "business", "education").
	byOrg := provenance.ClassifyProvider(asName, asName, asDomain)
	switch byOrg {
	case provenance.ProviderVPN,
		provenance.ProviderCDN,
		provenance.ProviderCloud,
		provenance.ProviderMobile:
		return byOrg
	case provenance.ProviderUnknown,
		provenance.ProviderISP,
		provenance.ProviderHosting,
		provenance.ProviderEnterprise,
		provenance.ProviderEducation:
	}

	switch strings.ToLower(strings.TrimSpace(asType)) {
	case "hosting":
		return provenance.ProviderHosting
	case "isp":
		return provenance.ProviderISP
	case "education":
		return provenance.ProviderEducation
	case "business":
		return provenance.ProviderEnterprise
	default:
		return byOrg
	}
}

// ParseIPInfoJSONL parses IPinfo newline-delimited JSON database downloads
// (ipinfo_lite.json.gz, country_asn.json.gz, ipinfo_asn.json.gz, Core/Plus JSONL).
func ParseIPInfoJSONL(r io.Reader, targetCountry string) (*Snapshot, error) {
	sc := bufio.NewScanner(io.LimitReader(r, maxDecompressedCSVBytes))
	sc.Buffer(make([]byte, 64<<10), ipinfoJSONScannerMaxBuf)

	snap := NewSnapshot()
	rows := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		rows++
		var row ipinfoJSONLRow
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, fmt.Errorf("%w: ipinfo JSONL line %d: %w", ErrFormat, rows, err)
		}
		if err := consumeIPInfoJSONLRow(&row, targetCountry, snap); err != nil {
			return nil, fmt.Errorf("ipinfo JSONL line %d: %w", rows, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: scan ipinfo JSONL: %w", ErrFormat, err)
	}
	if rows == 0 {
		return nil, fmt.Errorf("%w: empty ipinfo JSONL", ErrFormat)
	}

	return snap, nil
}

func consumeIPInfoJSONLRow(row *ipinfoJSONLRow, targetCountry string, snap *Snapshot) error {
	// ASN-level JSONL dump (ipinfo_asn.json.gz) carries prefixes/prefixes6 arrays.
	if row.Network == "" && row.StartIP == "" && (len(row.Prefixes) > 0 || len(row.Prefixes6) > 0) {
		details := IPInfoASNDetails{
			ASN:       row.ASN,
			Name:      firstNonEmpty(row.ASName, row.Name),
			Country:   firstNonEmpty(row.CountryCode, row.Country),
			Domain:    firstNonEmpty(row.ASDomain, row.Domain),
			Type:      firstNonEmpty(row.ASType, row.Type),
			Prefixes:  row.Prefixes,
			Prefixes6: row.Prefixes6,
		}

		return consumeIPInfoASNDetails(details, targetCountry, false, snap)
	}

	prefixes, err := ParseNetworkOrRange(row.Network, row.StartIP, row.EndIP)
	if err != nil {
		return err
	}
	rawCC := strings.ToUpper(strings.TrimSpace(firstNonEmpty(row.CountryCode, row.Country)))
	asn := ParseASNOptional(row.ASN)
	asName := strings.TrimSpace(firstNonEmpty(row.ASName, row.Name))
	asDomain := strings.TrimSpace(firstNonEmpty(row.ASDomain, row.Domain))
	asType := firstNonEmpty(row.ASType, row.Type)
	anon := isIPInfoRowAnonymous(row)
	pt := classifyIPInfoJSONLProvider(row, asType, asName, asDomain, anon)

	if asn != 0 && len(rawCC) == 2 && rawCC != "ZZ" {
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

func isIPInfoRowAnonymous(row *ipinfoJSONLRow) bool {
	if row.IsAnonymous || row.IsVPN || row.IsProxy || row.IsTor || row.IsRelay {
		return true
	}
	if row.Privacy != nil && (row.Privacy.VPN || row.Privacy.Proxy || row.Privacy.Tor || row.Privacy.Relay) {
		return true
	}

	return false
}

func classifyIPInfoJSONLProvider(
	row *ipinfoJSONLRow,
	asType, asName, asDomain string,
	anon bool,
) provenance.ProviderType {
	if anon {
		return provenance.ProviderVPN
	}
	if row.IsAnycast {
		return provenance.ProviderCDN
	}
	if row.IsMobile {
		return provenance.ProviderMobile
	}
	if row.IsHosting || (row.Privacy != nil && row.Privacy.Hosting) {
		return provenance.ProviderHosting
	}

	return classifyIPInfoTypeAndOrg(asType, asName, asDomain)
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}

	return b
}

func isUnauthorizedDownloadErr(err error) bool {
	if err == nil || !errors.Is(err, ErrDownload) {
		return false
	}
	msg := err.Error()

	return strings.Contains(msg, "HTTP 401") || strings.Contains(msg, "HTTP 403")
}

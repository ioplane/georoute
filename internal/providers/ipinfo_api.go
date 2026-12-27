package providers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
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
	"github.com/ioplane/georoute/internal/sourcehttp"
)

const (
	// DefaultIPInfoAPIBaseURL is the IPinfo REST API origin for /AS{asn} and /batch.
	DefaultIPInfoAPIBaseURL = "https://ipinfo.io"
	ipinfoBatchMaxSize      = 1000
	ipinfoMaxAPIBodyBytes   = 32 << 20
	ipinfoJSONScannerMaxBuf = maxCSVRecordBytes + 2 // Allow a trailing CRLF.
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
			return nil, sanitizeAPIError(getErr)
		}
		if err := consumeIPInfoASNDetails(details, cfg.TargetCountry, cfg.RejectRPKIInvalid, snap); err != nil {
			return nil, sanitizeAPIError(err)
		}

		return snap, nil
	}

	for start := 0; start < len(uniqueASNs); start += ipinfoBatchMaxSize {
		end := min(start+ipinfoBatchMaxSize, len(uniqueASNs))
		chunk := uniqueASNs[start:end]
		batchMap, batchErr := fetchIPInfoBatchChunk(ctx, fetcher, baseURL, cfg.Token, chunk)
		if batchErr != nil {
			return nil, sanitizeAPIError(batchErr)
		}
		if err := consumeIPInfoBatchMap(batchMap, chunk, cfg.TargetCountry, cfg.RejectRPKIInvalid, snap); err != nil {
			return nil, sanitizeAPIError(err)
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
	base := strings.TrimSpace(raw)
	if base == "" {
		base = DefaultIPInfoAPIBaseURL
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ipinfo API URL", ErrConfig)
	}
	if err := validateFetchURL(u, allowLoopback); err != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%w: invalid ipinfo API origin", ErrConfig)
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return nil, fmt.Errorf("%w: invalid ipinfo API query", ErrConfig)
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
	key := fmt.Sprintf("AS%d", asn)
	endpoint := baseURL.JoinPath(url.PathEscape(key), "json").String()
	body, err := doIPInfoJSONRequest(ctx, fetcher, http.MethodGet, endpoint, nil, tok)
	if err != nil {
		return IPInfoASNDetails{}, err
	}
	var details IPInfoASNDetails
	if err := jsonv2.Unmarshal(body, &details); err != nil {
		return IPInfoASNDetails{}, fmt.Errorf("%w: decode ipinfo AS%d JSON", ErrFormat, asn)
	}

	if details.ASN != key {
		return IPInfoASNDetails{}, &ipinfoASNMismatchError{wantASN: asn}
	}

	return details, nil
}

type ipinfoASNMismatchError struct {
	wantASN uint32
}

func (e *ipinfoASNMismatchError) Error() string {
	return fmt.Sprintf("%s: ipinfo ASN does not match AS%d", ErrFormat, e.wantASN)
}

func (e *ipinfoASNMismatchError) Unwrap() error {
	return ErrFormat
}

func fetchIPInfoBatchChunk(
	ctx context.Context,
	fetcher *Fetcher,
	baseURL *url.URL,
	tok *ipintel.Token,
	chunk []uint32,
) (map[string]jsontext.Value, error) {
	keys := make([]string, 0, len(chunk))
	for _, asn := range chunk {
		keys = append(keys, fmt.Sprintf("AS%d", asn))
	}
	payload, err := jsonv2.Marshal(keys)
	if err != nil {
		return nil, fmt.Errorf("%w: encode ipinfo batch request: %w", ErrFormat, err)
	}
	batchURL := baseURL.JoinPath("batch")
	query := batchURL.Query()
	query.Set("filter", "1")
	batchURL.RawQuery = query.Encode()
	body, err := doIPInfoJSONRequest(ctx, fetcher, http.MethodPost, batchURL.String(), payload, tok)
	if err != nil {
		return nil, err
	}
	var rawMap map[string]jsontext.Value
	if err := jsonv2.Unmarshal(body, &rawMap); err != nil {
		return nil, fmt.Errorf("%w: decode ipinfo batch response", ErrFormat)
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
	var body []byte
	err := fetcher.Policy.Retry.Do(ctx, func() error {
		var requestErr error
		body, requestErr = requestIPInfoJSON(ctx, fetcher, method, endpoint, payload, tok)

		return requestErr
	})
	if err != nil {
		return nil, fmt.Errorf("request ipinfo: %w", err)
	}

	return body, nil
}

func requestIPInfoJSON(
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
	ctx, classify := sourcehttp.TraceHandshake(ctx, ErrDownload)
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
		req.Header.Set(authorizationHeader, "Bearer "+secret)

		return nil
	})
	if authErr != nil {
		return nil, fmt.Errorf("%w: read ipinfo token: %w", ErrConfig, authErr)
	}

	resp, err := fetcher.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("ipinfo API: %w", classify(err))
	}
	defer closeQuietly(resp.Body)

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, statusError(resp, req.URL.Host)
	}
	if resp.ContentLength > ipinfoMaxAPIBodyBytes {
		return nil, fmt.Errorf("%w: declared ipinfo API response exceeds %d bytes", ErrDownload, ipinfoMaxAPIBodyBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, ipinfoMaxAPIBodyBytes+1))
	if len(raw) > ipinfoMaxAPIBodyBytes {
		return nil, fmt.Errorf("%w: ipinfo API response exceeds %d bytes", ErrDownload, ipinfoMaxAPIBodyBytes)
	}
	if err != nil {
		return nil, sanitizeTransportError(err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty ipinfo API response", ErrFormat)
	}

	return raw, nil
}

func consumeIPInfoBatchMap(
	batchMap map[string]jsontext.Value,
	requested []uint32,
	targetCountry string,
	rejectRPKIInvalid bool,
	snap *Snapshot,
) error {
	if len(batchMap) == 0 || len(batchMap) != len(requested) {
		return fmt.Errorf("%w: ipinfo batch returned %d entries for %d ASNs", ErrFormat, len(batchMap), len(requested))
	}

	// Equal size and a match for each unique request rule out extra keys.
	pending := NewSnapshot()
	for _, asn := range requested {
		key := fmt.Sprintf("AS%d", asn)
		raw, ok := batchMap[key]
		if !ok {
			return fmt.Errorf("%w: ipinfo batch missing %s", ErrFormat, key)
		}
		// A filtered batch may omit asn. An explicit empty or null value must fail.
		details := IPInfoASNDetails{ASN: key}
		if err := jsonv2.Unmarshal(raw, &details); err != nil {
			return fmt.Errorf("%w: decode ipinfo batch entry %s", ErrFormat, key)
		}
		if details.ASN != key {
			return &ipinfoASNMismatchError{wantASN: asn}
		}
		if err := consumeIPInfoASNDetails(details, targetCountry, rejectRPKIInvalid, pending); err != nil {
			return err
		}
	}
	snap.Merge(pending)

	return nil
}

func consumeIPInfoASNDetails(
	d IPInfoASNDetails,
	targetCountry string,
	rejectRPKIInvalid bool,
	snap *Snapshot,
) error {
	asn, err := ParseASNOptional(d.ASN)
	if err != nil || asn == 0 {
		return fmt.Errorf("%w: invalid ASN in ipinfo response", ErrFormat)
	}
	asnCC, err := parseOptionalCountry(d.Country)
	if err != nil {
		return err
	}
	pt := classifyIPInfoTypeAndOrg(d.Type, d.Name, d.Domain)
	pending := NewStreamSnapshot(snap.passes)
	pending.RecordASNInfo(asn, ASNMeta{
		Country:  asnCC,
		Org:      strings.TrimSpace(d.Name),
		Domain:   strings.TrimSpace(d.Domain),
		Provider: pt,
	})

	for _, item := range slices.Concat(d.Prefixes, d.Prefixes6) {
		if err := appendIPInfoASNPrefix(item, asn, asnCC, pt, targetCountry, rejectRPKIInvalid, pending); err != nil {
			return err
		}
	}
	if snap.passes != nil {
		return snap.recordStreamASN(asn, pending.ASNs[asn])
	}
	snap.Merge(pending)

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
	p, err := netip.ParsePrefix(rawNet)
	if err != nil || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() {
		return fmt.Errorf("%w: invalid ipinfo ASN netblock", ErrFormat)
	}
	rawCC, err := parseOptionalCountry(firstNonEmpty(item.Country, fallbackCC))
	if err != nil {
		return err
	}
	if rejectRPKIInvalid && strings.HasPrefix(strings.ToLower(strings.TrimSpace(item.RPKIStatus)), "invalid") {
		return nil
	}

	pt := asnProvider
	specific := provenance.ClassifyProvider(item.Name, item.Name, item.Domain)
	// Unmatched names default to enterprise and must not prevent ASN catalog enrichment.
	if specific != provenance.ProviderUnknown && specific != provenance.ProviderEnterprise {
		snap.RecordASNInfo(asn, ASNMeta{Provider: specific})
		if pt == provenance.ProviderUnknown {
			pt = specific
		}
	}

	effCC, ok := EffectiveCountry(rawCC, targetCountry)
	if !ok {
		return nil
	}

	return snap.Observe(provenance.Observation{
		Prefix:    p,
		Source:    provenance.SourceIPInfo,
		Country:   effCC,
		Policy:    provenance.Policy201,
		Provider:  pt,
		OriginASN: asn,
	})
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
	return parseIPInfoJSONLWithLimit(r, targetCountry, maxDecompressedCSVBytes)
}

func parseIPInfoJSONLWithLimit(r io.Reader, targetCountry string, maxBytes int64) (*Snapshot, error) {
	return streamIPInfoJSONL(r, targetCountry, maxBytes, nil)
}

func streamIPInfoJSONL(r io.Reader, targetCountry string, maxBytes int64, passes *Passes) (*Snapshot, error) {
	limited := &boundedReadVerifier{r: r, limit: maxBytes}
	sc := bufio.NewScanner(limited)
	sc.Buffer(make([]byte, ipinfoJSONScannerMaxBuf), ipinfoJSONScannerMaxBuf)

	snap := NewStreamSnapshot(passes)
	rows := 0
	for sc.Scan() {
		if len(sc.Bytes()) > maxCSVRecordBytes {
			return nil, fmt.Errorf("%w: oversized ipinfo JSONL record", ErrFormat)
		}
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		rows++
		var row ipinfoJSONLRow
		if err := jsonv2.Unmarshal(line, &row); err != nil {
			return nil, fmt.Errorf("%w: ipinfo JSONL line %d: %w", ErrFormat, rows, err)
		}
		if err := consumeIPInfoJSONLRow(&row, targetCountry, snap); err != nil {
			return nil, fmt.Errorf("ipinfo JSONL line %d: %w", rows, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: scan ipinfo JSONL: %w", ErrFormat, err)
	}
	if snap.observationCount() == 0 && len(snap.ASNs) == 0 && !snap.seenASN {
		return nil, fmt.Errorf("%w: empty ipinfo JSONL", ErrFormat)
	}

	return snap, nil
}

func consumeIPInfoJSONLRow(row *ipinfoJSONLRow, targetCountry string, snap *Snapshot) error {
	// ASN-level JSONL dump (ipinfo_asn.json.gz) carries prefixes/prefixes6 arrays.
	if len(row.Prefixes) > 0 || len(row.Prefixes6) > 0 {
		if row.Network != "" || row.StartIP != "" || row.EndIP != "" {
			return fmt.Errorf("%w: ambiguous ipinfo JSONL record", ErrFormat)
		}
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
	rawCC, err := parseOptionalCountry(firstNonEmpty(row.CountryCode, row.Country))
	if err != nil {
		return err
	}
	asn, asnErr := ParseASNOptional(row.ASN)
	if asnErr != nil {
		return asnErr
	}
	asName := strings.TrimSpace(firstNonEmpty(row.ASName, row.Name))
	asDomain := strings.TrimSpace(firstNonEmpty(row.ASDomain, row.Domain))
	asType := firstNonEmpty(row.ASType, row.Type)
	anon := isIPInfoRowAnonymous(row)
	pt := classifyIPInfoJSONLProvider(row, asType, asName, asDomain, anon)

	meta := ASNMeta{Country: rawCC, Org: asName, Domain: asDomain, Provider: pt}
	if err = snap.recordStreamASN(asn, meta); err != nil {
		return err
	}

	return appendIPInfoObservations(prefixes, rawCC, targetCountry, pt, asn, anon, snap)
}

func appendIPInfoObservations(
	prefixes []netip.Prefix,
	rawCC, targetCountry string,
	pt provenance.ProviderType,
	asn uint32,
	anon bool,
	snap *Snapshot,
) error {
	if anon {
		for _, p := range prefixes {
			if emitErr := snap.Observe(provenance.Observation{
				Prefix:    p,
				Source:    provenance.SourceIPInfo,
				Policy:    provenance.PolicyBlock,
				Provider:  provenance.ProviderVPN,
				OriginASN: asn,
			}); emitErr != nil {
				return emitErr
			}
		}

		return nil
	}
	effCC, ok := EffectiveCountry(rawCC, targetCountry)
	if !ok {
		return nil
	}
	for _, p := range prefixes {
		if emitErr := snap.Observe(provenance.Observation{
			Prefix:    p,
			Source:    provenance.SourceIPInfo,
			Country:   effCC,
			Policy:    provenance.Policy201,
			Provider:  pt,
			OriginASN: asn,
		}); emitErr != nil {
			return emitErr
		}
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
	statusErr, ok := errors.AsType[*HTTPStatusError](err)
	if !ok {
		return false
	}

	return statusErr.StatusCode == http.StatusUnauthorized || statusErr.StatusCode == http.StatusForbidden
}

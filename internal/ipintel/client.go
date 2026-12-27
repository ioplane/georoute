// Package ipintel reads bounded edge IP intelligence snapshots.
package ipintel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/cover"
)

const (
	defaultMaxBodyBytes   = 4 << 20
	maxItemBytes          = 64 << 10
	defaultMaxPages       = 1000
	defaultPageLimit      = 1000
	defaultTLSHandshake   = 5 * time.Second
	defaultRespHdrTimeout = 10 * time.Second
	defaultIdleTimeout    = 30 * time.Second
	defaultClientTimeout  = 30 * time.Second
	decimalBase           = 10
	portBitSize           = 16
	maxPublicASN          = uint32(4294967294)
)

var (
	// ErrBodyTooLarge indicates a response beyond the configured byte limit.
	ErrBodyTooLarge = errors.New("response body too large")
	// ErrCursorCycle indicates a repeated continuation.
	ErrCursorCycle = errors.New("cursor cycle")
	// ErrMaxPagesExceeded indicates an incomplete snapshot.
	ErrMaxPagesExceeded = errors.New("page limit exceeded")
	errConfig           = errors.New("invalid IP intelligence configuration")
	errPage             = errors.New("invalid IP intelligence page")
	errRequest          = errors.New("IP intelligence request failed")
	countryCode         = regexp.MustCompile("^[A-Z]{2}$")
)

// PrefixRecord preserves the upstream provenance source and routing policy for
// a canonical prefix returned by /v1/prefixes.
type PrefixRecord struct {
	Prefix    netip.Prefix
	Country   string
	Source    string
	Policy    string
	OriginASN uint32
}

// ASNRecord holds an autonomous system organization mapping returned by /v1/asns.
type ASNRecord struct {
	Org string
	ASN uint32
}

// Config sets the origin, trust roots, credential and per-fetch limits.
type Config struct {
	Token                 *Token
	RootCAs               *x509.CertPool
	BaseURL               string
	MaxBodyBytes          int64
	MaxPages              int
	Limit                 int
	AllowInsecureLoopback bool
}

// Client reuses connections across requests.
type Client struct {
	http *http.Client
	cfg  Config
}

// NewClient accepts only HTTPS origins or explicitly enabled local HTTP.
func NewClient(cfg Config) (*Client, error) {
	normalizedURL, err := validateOrigin(cfg.BaseURL, cfg.AllowInsecureLoopback)
	if err != nil {
		return nil, err
	}
	cfg.BaseURL = normalizedURL
	if cfg.MaxBodyBytes < 0 || cfg.MaxBodyBytes == math.MaxInt64 || cfg.MaxPages < 0 || cfg.Limit < 0 {
		return nil, errConfig
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.MaxPages == 0 {
		cfg.MaxPages = defaultMaxPages
	}
	if cfg.Limit == 0 {
		cfg.Limit = defaultPageLimit
	}
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: cfg.RootCAs},
		TLSHandshakeTimeout:   defaultTLSHandshake,
		ResponseHeaderTimeout: defaultRespHdrTimeout,
		IdleConnTimeout:       defaultIdleTimeout,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   defaultClientTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Client{cfg: cfg, http: client}, nil
}

func validateOrigin(rawURL string, allowInsecureLoopback bool) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawPath != "" {
		return "", errConfig
	}
	if (u.Path != "" && u.Path != "/") || strings.ContainsAny(rawURL, "?#") || strings.HasSuffix(u.Host, ":") {
		return "", errConfig
	}
	if u.Port() != "" {
		port, parseErr := strconv.ParseUint(u.Port(), decimalBase, portBitSize)
		if parseErr != nil || port == 0 {
			return "", errConfig
		}
	}
	if u.Scheme != "https" {
		host, loopErr := validateLoopbackHost(u, allowInsecureLoopback)
		if loopErr != nil {
			return "", loopErr
		}
		u.Host = host
	}

	return u.Scheme + "://" + u.Host, nil
}

func validateLoopbackHost(u *url.URL, allow bool) (string, error) {
	if !allow || u.Scheme != "http" {
		return "", errConfig
	}
	switch u.Hostname() {
	case "localhost":
		return "127.0.0.1" + strings.TrimPrefix(u.Host, "localhost"), nil
	case "127.0.0.1", "::1":
		return u.Host, nil
	default:
		return "", errConfig
	}
}

// ProblemError carries RFC 9457 fields. Error omits server-controlled text.
type ProblemError struct {
	Type     string `json:"type"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Instance string `json:"instance"`
	Status   int    `json:"status"`
}

func (p *ProblemError) Error() string {
	return fmt.Sprintf("IP intelligence HTTP %d: %s", p.Status, http.StatusText(p.Status))
}

func parseProblem(resp *http.Response, body []byte, secret string) (ProblemError, bool) {
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "application/problem+json" {
		return ProblemError{}, false
	}
	var p ProblemError
	err = json.Unmarshal(body, &p)
	if err != nil {
		return ProblemError{}, false
	}
	if p.Status != 0 && p.Status != resp.StatusCode {
		return ProblemError{}, false
	}
	if p.Type == "" && p.Title == "" && p.Detail == "" {
		return ProblemError{}, false
	}
	if p.Status == 0 {
		p.Status = resp.StatusCode
	}
	if p.Type == "" {
		p.Type = "about:blank"
	}
	if secret != "" {
		for _, field := range []*string{&p.Type, &p.Title, &p.Detail, &p.Instance} {
			*field = strings.ReplaceAll(*field, secret, redaction)
		}
	}

	return p, true
}

func problem(resp *http.Response, body []byte, secret string) error {
	p, ok := parseProblem(resp, body, secret)
	if ok {
		return &p
	}
	// Only echo a standard reason phrase. Arbitrary bytes can contain credentials.
	snippet := http.StatusText(resp.StatusCode)
	if snippet == "" || !strings.HasPrefix(string(body), snippet) {
		snippet = redaction
	}

	return fmt.Errorf("%w: HTTP %d %.64s", errRequest, resp.StatusCode, snippet)
}

// Close releases idle connections held by the underlying HTTP transport.
func (c *Client) Close() {
	c.http.CloseIdleConnections()
}

// Healthz checks process health without credentials.
func (c *Client) Healthz(ctx context.Context) error {
	_, err := c.get(ctx, "/healthz", nil)

	return err
}

// Readyz checks snapshot readiness without credentials.
func (c *Client) Readyz(ctx context.Context) error {
	_, err := c.get(ctx, "/readyz", nil)

	return err
}

// FetchPrefixes reads the routable country cover (excluding block/ignore rows).
func (c *Client) FetchPrefixes(ctx context.Context, country string) ([]netip.Prefix, error) {
	records, err := c.FetchPrefixRecords(ctx, country)
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(records))
	for _, rec := range records {
		if rec.Policy == "block" || rec.Policy == "ignore" {
			continue
		}
		prefixes = append(prefixes, rec.Prefix)
	}

	return cover.Aggregate(prefixes), nil
}

// FetchPrefixRecords reads all prefix records for country with their provenance
// source and policy intact.
func (c *Client) FetchPrefixRecords(ctx context.Context, country string) ([]PrefixRecord, error) {
	if !countryCode.MatchString(country) {
		return nil, errConfig
	}
	var out []PrefixRecord
	err := c.paginate(ctx, "/v1/prefixes", url.Values{"country": {country}}, func(item jsontext.Value) error {
		rec, parseErr := parsePrefixRecord(item, country)
		if parseErr != nil {
			return parseErr
		}
		out = append(out, rec)

		return nil
	})
	if err != nil {
		return nil, err
	}

	return out, nil
}

// FetchBlocklists reads the complete cover for a named list.
func (c *Client) FetchBlocklists(ctx context.Context, list string) ([]netip.Prefix, error) {
	const (
		batch  = 64 << 10
		growth = 2
	)
	next := batch
	var prefixes []netip.Prefix
	err := c.VisitBlocklist(ctx, list, func(p netip.Prefix) error {
		prefixes = append(prefixes, p)
		if len(prefixes) == next {
			// Compact duplicates without repeatedly sorting a large sparse cover.
			prefixes = cover.Aggregate(prefixes)
			next = max(batch, len(prefixes)*growth)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return cover.Aggregate(prefixes), nil
}

// VisitBlocklist forwards validated prefixes without retaining earlier pages.
func (c *Client) VisitBlocklist(ctx context.Context, list string, visit func(netip.Prefix) error) error {
	if strings.TrimSpace(list) == "" {
		return errConfig
	}

	return c.paginate(ctx, "/v1/blocklists", url.Values{"list": {list}}, func(item jsontext.Value) error {
		p, err := parseBarePrefix(item)
		if err != nil {
			return err
		}

		return visit(p)
	})
}

// FetchASNs reads the complete ASN catalog from /v1/asns.
func (c *Client) FetchASNs(ctx context.Context) ([]ASNRecord, error) {
	var records []ASNRecord
	err := c.paginate(ctx, "/v1/asns", url.Values{}, func(item jsontext.Value) error {
		rec, parseErr := parseASNRecord(item)
		if parseErr != nil {
			return parseErr
		}
		records = append(records, rec)

		return nil
	})
	if err != nil {
		return nil, err
	}

	return records, nil
}

func (c *Client) get(ctx context.Context, path string, q url.Values) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.BaseURL+path, nil)
	if err != nil {
		return nil, errRequest
	}
	var secret string
	if q != nil {
		tok := c.cfg.Token
		if tok == nil || tok.material == nil || len(tok.secret) == 0 {
			return nil, errToken
		}
		secret = string(tok.secret)
		req.URL.RawQuery = q.Encode()
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("request: %w", ctx.Err())
		}

		return nil, errRequest
	}
	defer closeBodyQuietly(resp.Body)
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.cfg.MaxBodyBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("request: %w", ctx.Err())
		}

		return nil, errRequest
	}
	if int64(len(body)) > c.cfg.MaxBodyBytes {
		return nil, fmt.Errorf("HTTP %d: %w", resp.StatusCode, ErrBodyTooLarge)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, problem(resp, body, secret)
	}

	return body, nil
}

//nolint:tagliatelle // External IP intelligence API wire schema uses nextCursor.
type page struct {
	Items jsontext.Value `json:"items"`
	Next  jsontext.Value `json:"nextCursor"`
}

// Decode one item at a time even when a server ignores the requested page size.
func (p *page) visitItems(visit func(jsontext.Value) error) error {
	return VisitArray(bytes.NewReader(p.Items), visit)
}

type arrayReader struct {
	window  io.LimitedReader
	between bool
}

func (r *arrayReader) Read(p []byte) (int, error) {
	for {
		if r.between {
			r.window.N = maxItemBytes
		}
		n, err := r.window.Read(p)
		if errors.Is(err, io.EOF) {
			return n, io.EOF
		}
		if err != nil {
			return 0, fmt.Errorf("read JSON array: %w", err)
		}
		// PeekKind retains separators. Drop only complete whitespace chunks between values.
		if !r.between || n == 0 || len(bytes.TrimLeft(p[:n], " \t\r\n")) != 0 {
			return n, nil
		}
	}
}

// VisitArray reads one JSON array from a size-limited source. Each value may
// occupy up to 64 KiB and is valid only during the call to visit.
func VisitArray(src io.Reader, visit func(jsontext.Value) error) error {
	input := &arrayReader{window: io.LimitedReader{R: src}, between: true}
	dec := jsontext.NewDecoder(input)
	if dec.PeekKind() != '[' {
		return errPage
	}
	if _, err := dec.ReadToken(); err != nil {
		return errPage
	}
	for dec.PeekKind() != ']' {
		buffered := bytes.TrimLeft(dec.UnreadBuffer(), ", \t\r\n")
		input.between = false
		input.window.N = maxItemBytes - int64(len(buffered))
		item, readErr := dec.ReadValue()
		if readErr != nil || len(item) > maxItemBytes {
			return errPage
		}
		if err := visit(item); err != nil {
			return err
		}
		input.between = true
	}
	if _, err := dec.ReadToken(); err != nil || dec.PeekKind() != 0 {
		return errPage
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return errPage
	}

	return nil
}

func (c *Client) paginate(
	ctx context.Context,
	path string,
	q url.Values,
	visit func(jsontext.Value) error,
) error {
	seen := make(map[[sha256.Size]byte]struct{})
	q.Set("limit", strconv.Itoa(c.cfg.Limit))
	for range c.cfg.MaxPages {
		body, err := c.get(ctx, path, q)
		if err != nil {
			return err
		}
		var p page
		err = json.Unmarshal(body, &p)
		if err != nil || p.Items == nil || len(p.Next) == 0 {
			return errPage
		}
		if err = p.visitItems(visit); err != nil {
			return err
		}
		if string(p.Next) == "null" {
			return nil
		}
		var cursor string
		err = json.Unmarshal(p.Next, &cursor)
		if err != nil || cursor == "" || strings.Contains(cursor, string(c.cfg.Token.secret)) {
			return errPage
		}
		key := sha256.Sum256([]byte(cursor))
		if _, ok := seen[key]; ok {
			return ErrCursorCycle
		}
		seen[key] = struct{}{}
		q.Set("cursor", cursor)
	}

	return ErrMaxPagesExceeded
}

func parsePrefixRecord(item jsontext.Value, country string) (PrefixRecord, error) {
	var row struct {
		Prefix  string         `json:"prefix"`
		Country string         `json:"country"`
		Source  string         `json:"source"`
		Policy  string         `json:"policy"`
		ASN     jsontext.Value `json:"asn"`
	}
	err := json.Unmarshal(item, &row)
	rec := PrefixRecord{Country: row.Country, Source: row.Source, Policy: row.Policy}
	if err != nil || row.Country != country || !rec.ValidMetadata() {
		return PrefixRecord{}, errPage
	}
	rec.Prefix, err = parseStrictPrefix(row.Prefix)
	if err != nil {
		return PrefixRecord{}, err
	}
	if rec.Prefix.Bits() == 0 {
		return PrefixRecord{}, fmt.Errorf("%w: default route in ipintel prefixes", cover.ErrInvalidPrefix)
	}
	if len(row.ASN) != 0 {
		err = json.Unmarshal(row.ASN, &rec.OriginASN)
		if err != nil || rec.OriginASN == 0 || rec.OriginASN > maxPublicASN {
			return PrefixRecord{}, errPage
		}
	}

	return rec, nil
}

func parseBarePrefix(item jsontext.Value) (netip.Prefix, error) {
	var raw string
	err := json.Unmarshal(item, &raw)
	if err != nil {
		return netip.Prefix{}, errPage
	}

	return parseStrictPrefix(raw)
}

func parseStrictPrefix(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil || p != p.Masked() || p.Addr().Is4In6() || p.String() != raw {
		return netip.Prefix{}, errPage
	}

	return p, nil
}

func parseASNRecord(item jsontext.Value) (ASNRecord, error) {
	var row struct {
		Org string `json:"org"`
		ASN uint32 `json:"asn"`
	}
	err := json.Unmarshal(item, &row)
	if err != nil || row.ASN == 0 || row.ASN > maxPublicASN || strings.TrimSpace(row.Org) == "" {
		return ASNRecord{}, errPage
	}

	return ASNRecord{
		ASN: row.ASN,
		Org: strings.TrimSpace(row.Org),
	}, nil
}

// ValidMetadata reports whether a remote source may assert the given policy.
func (r PrefixRecord) ValidMetadata() bool {
	switch r.Source {
	case "ip2location_proxy":
		return r.Policy == "block" || r.Policy == "ignore"
	case "rfc8805_geofeed",
		"bgp_rpki_irr",
		"rir_delegated",
		"ripestat",
		"ipinfo",
		"iplocate",
		"dbip_lite",
		"ip2location_lite":
	default:
		return false
	}
	switch r.Policy {
	case "201", "202", "203", "block", "ignore":
		return true
	default:
		return false
	}
}

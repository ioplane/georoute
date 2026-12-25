// Package ipintel reads bounded edge IP intelligence snapshots.
package ipintel

import (
	"context"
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
	defaultMaxPages       = 1000
	defaultPageLimit      = 1000
	defaultTLSHandshake   = 5 * time.Second
	defaultRespHdrTimeout = 10 * time.Second
	defaultIdleTimeout    = 30 * time.Second
	defaultClientTimeout  = 30 * time.Second
	decimalBase           = 10
	portBitSize           = 16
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

// FetchPrefixes reads the complete country cover.
func (c *Client) FetchPrefixes(ctx context.Context, country string) ([]netip.Prefix, error) {
	if !countryCode.MatchString(country) {
		return nil, errConfig
	}

	return c.fetch(ctx, "/v1/prefixes", url.Values{"country": {country}})
}

// FetchBlocklists reads the complete cover for a named list.
func (c *Client) FetchBlocklists(ctx context.Context, list string) ([]netip.Prefix, error) {
	if strings.TrimSpace(list) == "" {
		return nil, errConfig
	}

	return c.fetch(ctx, "/v1/blocklists", url.Values{"list": {list}})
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
	Items []jsontext.Value `json:"items"`
	Next  jsontext.Value   `json:"nextCursor"`
}

func (c *Client) fetch(ctx context.Context, path string, q url.Values) ([]netip.Prefix, error) {
	seen := make(map[string]struct{})
	var prefixes []netip.Prefix
	q.Set("limit", strconv.Itoa(c.cfg.Limit))
	for range c.cfg.MaxPages {
		body, err := c.get(ctx, path, q)
		if err != nil {
			return nil, err
		}
		var p page
		err = json.Unmarshal(body, &p)
		if err != nil || p.Items == nil || len(p.Next) == 0 {
			return nil, errPage
		}
		for _, item := range p.Items {
			prefix, parseErr := parseItem(item, q.Get("country"))
			if parseErr != nil {
				return nil, parseErr
			}
			prefixes = append(prefixes, prefix)
		}
		if string(p.Next) == "null" {
			return cover.Aggregate(prefixes), nil
		}
		var cursor string
		err = json.Unmarshal(p.Next, &cursor)
		if err != nil || cursor == "" || strings.Contains(cursor, string(c.cfg.Token.secret)) {
			return nil, errPage
		}
		if _, ok := seen[cursor]; ok {
			return nil, ErrCursorCycle
		}
		seen[cursor] = struct{}{}
		q.Set("cursor", cursor)
	}

	return nil, ErrMaxPagesExceeded
}

func parseItem(item jsontext.Value, country string) (netip.Prefix, error) {
	var raw string
	if country != "" {
		var row struct {
			Prefix  string `json:"prefix"`
			Country string `json:"country"`
			Source  string `json:"source"`
			Policy  string `json:"policy"`
		}
		err := json.Unmarshal(item, &row)
		if err != nil || row.Country != country || !validMetadata(row.Source, row.Policy) {
			return netip.Prefix{}, errPage
		}
		raw = row.Prefix
	} else {
		err := json.Unmarshal(item, &raw)
		if err != nil {
			return netip.Prefix{}, errPage
		}
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil || p != p.Masked() || p.Addr().Is4In6() || p.String() != raw {
		return netip.Prefix{}, errPage
	}

	return p, nil
}

func validMetadata(source, policy string) bool {
	switch source {
	case "operator_override", "rfc8805_geofeed", "bgp_rpki_irr", "iplocate", "dbip_lite", "ip2location_proxy":
	default:
		return false
	}
	switch policy {
	case "201", "202", "203", "block", "ignore":
		return true
	default:
		return false
	}
}

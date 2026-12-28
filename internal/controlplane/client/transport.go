package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

const maxResponse = 32 << 20

// Client owns the transport for one command.
type Client struct {
	web      *http.Client
	conn     *grpc.ClientConn
	endpoint string
	trace    string
	id       signer
}

func (*Client) String() string { return redacted }

// GoString hides credentials in diagnostics.
func (*Client) GoString() string { return redacted }

// ValidateEndpoint rejects ambiguous targets before credentials are loaded.
func ValidateEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.User != nil || strings.ContainsAny(endpoint, "?#") || u.Opaque != "" {
		return ErrInput
	}
	switch u.Scheme {
	case "unix":
		if runtime.GOOS == "windows" || u.Host != "" || !strings.HasPrefix(endpoint, "unix:///") || u.RawPath != "" {
			return ErrInput
		}
	case "grpcs", "https":
		if !validHost(u) {
			return ErrInput
		}
	default:
		return ErrInput
	}
	return nil
}

func validHost(u *url.URL) bool {
	if u.Hostname() == "" || u.Path != "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Port() == "" {
		return true
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port != 0
}

var tracePattern = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)

// New opens a pinned TLS transport or a restricted local socket.
func New(ctx context.Context, endpoint, trace string, id Identity, ca, cert, key []byte) (*Client, error) {
	c, err := openTransport(endpoint, trace, ca, cert, key)
	if err != nil {
		return nil, err
	}
	c.id.Identity = id
	if id.Master == nil && os.Getenv("SSH_AUTH_SOCK") == "" && id.ReadIdentity != nil {
		if err = c.id.unlock(ctx); err != nil {
			return nil, errors.Join(err, c.Close())
		}
	}
	return c, nil
}

func openTransport(endpoint, trace string, ca, cert, key []byte) (*Client, error) {
	if err := ValidateEndpoint(endpoint); err != nil {
		return nil, err
	}
	if trace == "" {
		trace = "00-" + randomHex(randomSize) + "-" + randomHex(randomSize/2) + "-01"
	}
	parts := tracePattern.FindStringSubmatch(trace)
	if parts == nil || strings.Trim(parts[1], "0") == "" || strings.Trim(parts[2], "0") == "" {
		return nil, ErrInput
	}
	c := &Client{endpoint: endpoint, trace: trace}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, ErrInput
	}
	var creds credentials.TransportCredentials
	target := endpoint
	if u.Scheme == "unix" {
		if err = checkSocket(u.Path); err != nil {
			return nil, err
		}
		creds = local.NewCredentials()
	} else {
		cfg, e := tlsConfig(u.Hostname(), ca, cert, key)
		if e != nil {
			return nil, e
		}
		if u.Scheme == "https" {
			c.web = &http.Client{
				Transport:     &http.Transport{TLSClientConfig: cfg, DisableCompression: true, DisableKeepAlives: true},
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}
			return c, nil
		}
		creds = credentials.NewTLS(cfg)
		target = "passthrough:///" + u.Host
	}
	c.conn, err = grpc.NewClient(target, grpc.WithTransportCredentials(creds), grpc.WithDisableRetry(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxResponse), grpc.ForceCodecV2(rawCodec{})))
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	return c, nil
}

func tlsConfig(host string, ca, cert, key []byte) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: host,
		RootCAs: x509.NewCertPool(),
	}
	if len(bytes.TrimSpace(ca)) == 0 {
		return nil, ErrInput
	}
	for len(bytes.TrimSpace(ca)) > 0 {
		ca = bytes.TrimSpace(ca)
		if !bytes.HasPrefix(ca, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, ErrInput
		}
		block, rest := pem.Decode(ca)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			bytes.Count(ca[:len(ca)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, ErrInput
		}
		root, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ErrInput
		}
		cfg.RootCAs.AddCert(root)
		ca = rest
	}
	if cert != nil || key != nil {
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return nil, ErrInput
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}

// Close releases the connection.
func (c *Client) Close() error {
	c.id.Close()
	if c.web != nil {
		c.web.CloseIdleConnections()
		return nil
	}
	if err := c.conn.Close(); err != nil {
		return fmt.Errorf("close RPC: %w", err)
	}
	return nil
}

type rawCodec struct{}

func (rawCodec) Name() string { return "proto" }
func (rawCodec) Marshal(v any) (mem.BufferSlice, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, ErrInput
	}
	return mem.BufferSlice{mem.SliceBuffer(b)}, nil
}

func (rawCodec) Unmarshal(data mem.BufferSlice, v any) error {
	dst, ok := v.(proto.Message)
	if !ok {
		return ErrResponse
	}
	if err := proto.Unmarshal(data.Materialize(), dst); err != nil {
		return fmt.Errorf("decode RPC: %w", err)
	}
	return nil
}

// Result contains REST field names for either wire protocol.
type Result map[string]any

type call struct {
	method, path, key string
	in, out           proto.Message
	body              []byte
}

func (c *Client) invoke(ctx context.Context, r call) (Result, error) {
	if c.web != nil {
		return c.rest(ctx, r)
	}
	body, err := (proto.MarshalOptions{Deterministic: true}).Marshal(r.in)
	if err != nil {
		return nil, fmt.Errorf("encode RPC: %w", err)
	}
	headers, err := c.id.headers(ctx, "POST "+r.method, body, r.key, c.trace)
	if err != nil {
		return nil, err
	}
	ctx = metadata.NewOutgoingContext(ctx, metadata.New(headers))
	if err = c.conn.Invoke(ctx, r.method, body, r.out); err != nil {
		return nil, rpcFailure(err)
	}
	return rpcResult(r.out)
}

func (c *Client) rest(ctx context.Context, r call) (Result, error) {
	method := http.MethodGet
	if r.key != "" {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+r.path, bytes.NewReader(r.body))
	if err != nil {
		return nil, ErrInput
	}
	headers, err := c.id.headers(ctx, method+" "+req.URL.RequestURI(), r.body, r.key, c.trace)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if r.key != "" {
		req.Header.Set("Content-Type", "application/json")
		req.GetBody = nil
	}
	resp, err := c.web.Do(req)
	if err != nil {
		return nil, fmt.Errorf("control request: %w", err)
	}
	defer resp.Body.Close()
	if resp.Header.Values("Content-Encoding") != nil || resp.ContentLength > maxResponse {
		return nil, ErrResponse
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(b) > maxResponse || !utf8.Valid(b) {
		return nil, ErrResponse
	}
	return decodeHTTP(resp.StatusCode, b, r.out)
}

func decodeHTTP(code int, b []byte, out proto.Message) (Result, error) {
	if code < http.StatusOK || code >= http.StatusMultipleChoices {
		var problem struct {
			Reason string `json:"reason"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(b, &problem) != nil || problem.Detail == "" {
			problem.Detail = http.StatusText(code)
		}
		return nil, &CommandError{Code: httpCode(code), Message: problem.Detail, Reason: problem.Reason}
	}
	var result Result
	if !validResponse(out, b) || json.Unmarshal(b, &result) != nil {
		return nil, ErrResponse
	}
	return result, nil
}

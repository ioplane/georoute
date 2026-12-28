package telemetry

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ioplane/georoute/internal/fsio"
)

// Default OTLP settings and credential size limits.
const (
	DefaultTimeout        = 5 * time.Second
	DefaultMetricInterval = 30 * time.Second
	DefaultQueueSize      = 256
	DefaultServiceName    = "georoute"
	DefaultProtocol       = "grpc"
	maxCertificateBytes   = 64 << 10
	maxCABytes            = 256 << 10
	maxHeaderBytes        = 4 << 10
)

var (
	errConfig  = errors.New("invalid OTLP configuration")
	headerName = regexp.MustCompile(`^[a-z0-9_.-]+$`)
	printable  = regexp.MustCompile(`^[ -~]+$`)
)

// OTLPConfig specifies an optional collector. An empty endpoint disables export.
type OTLPConfig struct {
	Endpoint, Protocol                                 string
	CAFile, ClientCertFile, ClientKeyFile, HeadersFile string
	ServiceName, ServiceVersion                        string
	Timeout, MetricInterval                            time.Duration
	QueueSize                                          int
	Insecure                                           bool
}

func (OTLPConfig) String() string { return "OTLPConfig{[REDACTED]}" }

// GoString hides configuration paths and endpoint details.
func (c OTLPConfig) GoString() string { return c.String() }

func (c OTLPConfig) defaults() OTLPConfig {
	if c.Protocol == "" {
		c.Protocol = DefaultProtocol
	}
	if c.ServiceName == "" {
		c.ServiceName = DefaultServiceName
	}
	if c.Timeout == 0 {
		c.Timeout = DefaultTimeout
	}
	if c.MetricInterval == 0 {
		c.MetricInterval = DefaultMetricInterval
	}
	if c.QueueSize == 0 {
		c.QueueSize = DefaultQueueSize
	}
	return c
}

// Validate checks local settings and credentials without dialing the collector.
func (c OTLPConfig) Validate() error {
	//nolint:dogsled // Validation discards all transport inputs.
	_, _, _, err := c.defaults().prepare()
	return err
}

func (c OTLPConfig) bounds() error {
	const (
		minQueue   = 16
		maxQueue   = 4096
		maxName    = 128
		minTimeout = 100 * time.Millisecond
	)
	switch {
	case c.Protocol != DefaultProtocol && c.Protocol != "http":
		return fmt.Errorf("%w: protocol", errConfig)
	case c.QueueSize < minQueue || c.QueueSize > maxQueue:
		return fmt.Errorf("%w: queue size", errConfig)
	case c.Timeout < minTimeout || c.Timeout > time.Minute:
		return fmt.Errorf("%w: timeout", errConfig)
	case c.MetricInterval < time.Second || c.MetricInterval > time.Hour:
		return fmt.Errorf("%w: metric interval", errConfig)
	case len(c.ServiceName) > maxName || !printable.MatchString(c.ServiceName):
		return fmt.Errorf("%w: service name", errConfig)
	case (c.ClientCertFile == "") != (c.ClientKeyFile == ""):
		return fmt.Errorf("%w: incomplete client key pair", errConfig)
	case c.Insecure && (c.CAFile != "" || c.ClientKeyFile != ""):
		return fmt.Errorf("%w: TLS files with plaintext", errConfig)
	}
	return nil
}

func (c OTLPConfig) prepare() (*url.URL, *tls.Config, map[string]string, error) {
	if err := c.bounds(); err != nil {
		return nil, nil, nil, err
	}
	if c.Endpoint == "" {
		if c.Insecure || c.HeadersFile != "" || c.CAFile != "" || c.ClientKeyFile != "" {
			return nil, nil, nil, fmt.Errorf("%w: missing endpoint", errConfig)
		}
		return nil, nil, nil, nil
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || !c.validURL(u) {
		return nil, nil, nil, fmt.Errorf("%w: endpoint or TLS mode", errConfig)
	}
	headers, err := readHeaders(c.HeadersFile)
	if err != nil {
		return nil, nil, nil, err
	}
	if c.Insecure {
		return u, nil, headers, nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ServerName: u.Hostname()}
	if c.CAFile != "" {
		cfg.RootCAs, err = readRoots(c.CAFile)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	if c.ClientKeyFile != "" {
		cert, keyErr := c.clientCertificate()
		if keyErr != nil {
			return nil, nil, nil, keyErr
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return u, cfg, headers, nil
}

func (c OTLPConfig) validURL(u *url.URL) bool {
	if u.Hostname() == "" || u.User != nil || strings.ContainsAny(c.Endpoint, "?#") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if c.Protocol == DefaultProtocol && u.Path != "" {
		return false
	}
	if u.Port() != "" {
		p, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || p == 0 {
			return false
		}
	}
	return u.Scheme == "https" && !c.Insecure || u.Scheme == "http" && c.Insecure
}

func (c OTLPConfig) clientCertificate() (tls.Certificate, error) {
	cert, err := fsio.ReadRegularBounded(c.ClientCertFile, maxCertificateBytes, false)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("OTLP client certificate: %w", err)
	}
	key, err := fsio.ReadRegularBounded(c.ClientKeyFile, maxCertificateBytes, true)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("OTLP client key: %w", err)
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%w: client key pair", errConfig)
	}
	return pair, nil
}

func readRoots(path string) (*x509.CertPool, error) {
	raw, err := fsio.ReadRegularBounded(path, maxCABytes, false)
	if err != nil {
		return nil, fmt.Errorf("OTLP CA: %w", err)
	}
	pool := x509.NewCertPool()
	for {
		raw = bytes.TrimSpace(raw)
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			!bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) ||
			bytes.Count(raw[:len(raw)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, fmt.Errorf("%w: CA bundle", errConfig)
		}
		cert, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("OTLP CA certificate: %w", parseErr)
		}
		pool.AddCert(cert)
		if len(bytes.TrimSpace(rest)) == 0 {
			return pool, nil
		}
		raw = rest
	}
}

func readHeaders(path string) (map[string]string, error) {
	headers := make(map[string]string)
	if path == "" {
		return headers, nil
	}
	raw, err := fsio.ReadRegularBounded(path, maxHeaderBytes, true)
	if err != nil {
		return nil, fmt.Errorf("OTLP headers: %w", err)
	}
	defer clear(raw)
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key = strings.ToLower(key)
		if !ok || !headerName.MatchString(key) || !printable.MatchString(value) || headers[key] != "" ||
			strings.HasPrefix(key, "grpc-") || strings.HasSuffix(key, "-bin") {
			return nil, fmt.Errorf("%w: header", errConfig)
		}
		headers[key] = value
	}
	return headers, nil
}

package telemetry

import (
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

type capture struct {
	trace   chan *tracepb.ExportTraceServiceRequest
	metrics chan *metricspb.ExportMetricsServiceRequest
	logs    chan *logspb.ExportLogsServiceRequest
}

func newCapture() *capture {
	return &capture{
		trace:   make(chan *tracepb.ExportTraceServiceRequest, 4),
		metrics: make(chan *metricspb.ExportMetricsServiceRequest, 4),
		logs:    make(chan *logspb.ExportLogsServiceRequest, 4),
	}
}

const testHeader = "x-collector"

func checkHeader(ctx context.Context, t *testing.T) {
	t.Helper()
	values := metadata.ValueFromIncomingContext(ctx, testHeader)
	if len(values) != 1 || values[0] != "opaque" {
		t.Error("missing collector metadata")
	}
}

type traceSink struct {
	tracepb.UnimplementedTraceServiceServer

	c *capture
	t *testing.T
}

func (s traceSink) Export(ctx context.Context, req *tracepb.ExportTraceServiceRequest) (*tracepb.ExportTraceServiceResponse, error) {
	checkHeader(ctx, s.t)
	s.c.trace <- req
	return &tracepb.ExportTraceServiceResponse{}, nil
}

type metricsSink struct {
	metricspb.UnimplementedMetricsServiceServer

	c *capture
	t *testing.T
}

func (s metricsSink) Export(ctx context.Context, req *metricspb.ExportMetricsServiceRequest) (*metricspb.ExportMetricsServiceResponse, error) {
	checkHeader(ctx, s.t)
	s.c.metrics <- req
	return &metricspb.ExportMetricsServiceResponse{}, nil
}

type logsSink struct {
	logspb.UnimplementedLogsServiceServer

	c *capture
	t *testing.T
}

func (s logsSink) Export(ctx context.Context, req *logspb.ExportLogsServiceRequest) (*logspb.ExportLogsServiceResponse, error) {
	checkHeader(ctx, s.t)
	s.c.logs <- req
	return &logspb.ExportLogsServiceResponse{}, nil
}

func fixture(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mutualTLS(t *testing.T, c *OTLPConfig) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	c.CAFile = fixture(t, ca)
	c.ClientCertFile = fixture(t, ca)
	c.ClientKeyFile = fixture(t, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}))
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("CA")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}
}

func (c *capture) grpcServer(t *testing.T, cfg *OTLPConfig) {
	t.Helper()
	lis, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var options []grpc.ServerOption
	cfg.Endpoint = "http://localhost:" + port
	if !cfg.Insecure {
		options = append(options, grpc.Creds(credentials.NewTLS(mutualTLS(t, cfg))))
		cfg.Endpoint = "https://localhost:" + port
	}
	server := grpc.NewServer(options...)
	tracepb.RegisterTraceServiceServer(server, traceSink{c: c, t: t})
	metricspb.RegisterMetricsServiceServer(server, metricsSink{c: c, t: t})
	logspb.RegisterLogsServiceServer(server, logsSink{c: c, t: t})
	t.Cleanup(server.Stop)
	go func() {
		if err := server.Serve(lis); err != nil {
			t.Error(err)
		}
	}()
}

func (c *capture) httpServer(t *testing.T, cfg *OTLPConfig) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Collector") != "opaque" || r.Header.Get("Content-Encoding") != "gzip" {
			t.Error("missing HTTP headers")
		}
		z, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		defer z.Close()
		raw, err := io.ReadAll(io.LimitReader(z, 1<<20))
		if err != nil {
			t.Error(err)
			return
		}
		switch r.URL.Path {
		case "/base/v1/traces":
			req := new(tracepb.ExportTraceServiceRequest)
			if err = proto.Unmarshal(raw, req); err != nil {
				t.Error(err)
				return
			}
			c.trace <- req
		case "/base/v1/metrics":
			req := new(metricspb.ExportMetricsServiceRequest)
			if err = proto.Unmarshal(raw, req); err != nil {
				t.Error(err)
				return
			}
			c.metrics <- req
		case "/base/v1/logs":
			req := new(logspb.ExportLogsServiceRequest)
			if err = proto.Unmarshal(raw, req); err != nil {
				t.Error(err)
				return
			}
			c.logs <- req
		default:
			t.Error(r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	if cfg.Insecure {
		srv.Start()
	} else {
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
		srv.StartTLS()
		cfg.CAFile = fixture(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	}
	t.Cleanup(srv.Close)
	cfg.Endpoint = srv.URL + "/base"
}

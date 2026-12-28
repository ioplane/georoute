package telemetry

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestOTLPDisabled(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := t.Context()
	o, err := NewOTLP(ctx, OTLPConfig{})
	if err != nil || o != nil || o.Shutdown(ctx) != nil || o.ForceFlush(ctx) != nil {
		t.Fatal("disabled OTLP")
	}
	if n := testing.AllocsPerRun(100, func() {
		span, end := o.StartSpan(ctx, "disabled")
		if span != ctx {
			t.Fatal("changed context")
		}
		end(nil)
	}); n != 0 {
		t.Fatal(n)
	}
}

func TestOTLPExport(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, p := range []string{"grpc", "http"} {
		for _, plain := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/plain=%t", p, plain), func(t *testing.T) {
				c := newCapture()
				cfg := OTLPConfig{
					Protocol: p, Insecure: plain, ServiceVersion: "test-version",
					HeadersFile: fixture(t, []byte("# collector\n\nx-collector=opaque\n")),
				}
				if p == "grpc" {
					c.grpcServer(t, &cfg)
				} else {
					c.httpServer(t, &cfg)
				}
				if err := cfg.Validate(); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				o, err := NewOTLP(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					if stopErr := o.Shutdown(ctx); stopErr != nil {
						t.Error(stopErr)
					}
				}()
				ctx = ContextWithTrace(ContextWithRunID(ctx, "cycle-id"), testTrace, testSpan)
				ctx, end := o.StartSpan(ctx, "georoute.cycle", SpanAttr{Key: "country", Value: "DE"})
				var buf bytes.Buffer
				logger, err := NewLoggerWithOTLP(LogFormatJSON, DefaultLogLevel, &buf, o)
				if err != nil {
					t.Fatal(err)
				}
				logger.With("password", "hidden").WithGroup("source").WarnContext(ctx,
					"auth Bearer hidden password=hidden", slog.Group("details", slog.String("token", "hidden")),
					slog.String("body", "-----BEGIN PRIVATE KEY-----hidden-----END PRIVATE KEY-----"))
				observeSignals(t, o, SpanIDFromContext(ctx), func(m *Metrics) { observeCycle(ctx, m) })
				end(nil)
				if err = o.ForceFlush(ctx); err != nil {
					t.Fatal(err)
				}
				c.verify(ctx, t, buf.String())
			})
		}
	}
}

func observeSignals(t *testing.T, o *OTLP, sid string, cycle func(*Metrics)) {
	t.Helper()
	server := newTestHealthServer(t, t.TempDir()+"/last", time.Hour)
	m := server.Metrics()
	m.AttachOTLP(o)
	cycle(m)
	m.IncSkippedOverlap()
	m.IncDegradedSource("ripe", "timeout")
	m.IncProviderCacheStale("rir")
	m.IncBreakerTrip("file", "v4", "isp", "cold_start")
	m.SetPrefixCount("v4", "ripe", 1)
	m.SetLastSuccess(time.Now())
	m.SetCacheAge(time.Second)
	m.ObserveControlPlaneAuthFailure("invalid")
	if !hasExemplar(scrapeMetrics(t, server, openMetrics), sid) {
		t.Fatal("missing exemplar")
	}
}

func take[T any](ctx context.Context, t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		panic("unreachable")
	}
}

func (c *capture) verify(ctx context.Context, t *testing.T, local string) {
	t.Helper()
	tr := take(ctx, t, c.trace)
	span := tr.GetResourceSpans()[0].GetScopeSpans()[0].GetSpans()[0]
	sid := SpanIDFromContext(ctx)
	if hex.EncodeToString(span.GetTraceId()) != testTrace || hex.EncodeToString(span.GetSpanId()) != sid ||
		hex.EncodeToString(span.GetParentSpanId()) != testSpan || span.GetName() != "georoute.cycle" ||
		span.GetAttributes()[0].GetValue().GetStringValue() != "DE" || !strings.Contains(tr.String(), "test-version") {
		t.Fatal("span correlation or resource mismatch")
	}
	logs := take(ctx, t, c.logs)
	rec := logs.GetResourceLogs()[0].GetScopeLogs()[0].GetLogRecords()[0]
	if !bytes.Equal(span.GetTraceId(), rec.GetTraceId()) || !bytes.Equal(span.GetSpanId(), rec.GetSpanId()) ||
		rec.GetSeverityText() != "WARN" || strings.Contains(logs.String()+local, "hidden") {
		t.Fatal("log correlation or redaction mismatch")
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(local), &fields); err != nil || fields[logAttrTraceID] != testTrace || fields[logAttrSpanID] != sid {
		t.Fatal("stderr correlation mismatch", err)
	}
	for _, v := range []string{testTrace, sid, "cycle-id", redacted} {
		if !strings.Contains(local, v) || !strings.Contains(logs.String(), v) {
			t.Fatal("missing field", v)
		}
	}
	metrics := take(ctx, t, c.metrics).GetResourceMetrics()[0].GetScopeMetrics()[0].GetMetrics()
	var sum, hist, gauge bool
	for _, m := range metrics {
		switch m.GetName() {
		case metricRunsTotal:
			sum = m.GetSum() != nil
		case metricRunDuration:
			hist = m.GetHistogram() != nil
		case metricPrefixesCount:
			gauge = m.GetGauge() != nil
		}
	}
	if !sum || !hist || !gauge || len(metrics) != 16 {
		t.Fatal("missing instruments", len(metrics))
	}
}

func TestOTLPValidation(t *testing.T) {
	const secure = "https://localhost"
	for _, url := range []string{
		"http://localhost", "https://", "https://:443", "https://user@localhost",
		"https://localhost/", "https://localhost?", "https://localhost#", "https://localhost:65536", "ftp://localhost", "%",
	} {
		if (OTLPConfig{Endpoint: url}).Validate() == nil {
			t.Fatal(url)
		}
	}
	for _, c := range []OTLPConfig{
		{Protocol: "bad"},
		{Timeout: time.Millisecond},
		{Timeout: 2 * time.Minute},
		{MetricInterval: time.Millisecond},
		{MetricInterval: 2 * time.Hour},
		{QueueSize: 15},
		{QueueSize: 4097},
		{ServiceName: "x\n"},
		{ServiceName: strings.Repeat("a", 129)},
		{Endpoint: secure, Insecure: true},
		{ClientKeyFile: "a"},
		{ClientCertFile: "a"},
		{Insecure: true, CAFile: "a"},
		{Endpoint: secure, CAFile: "missing"},
		{Endpoint: secure, HeadersFile: "missing"},
		{Insecure: true},
	} {
		if c.Validate() == nil {
			t.Fatal("invalid config accepted")
		}
	}
	for _, line := range []string{"bad key=value", "k=a\r", "k=\x00", "k", "k=", "k=a\nK=b", strings.Repeat("k", 4097)} {
		if (OTLPConfig{Endpoint: secure, HeadersFile: fixture(t, []byte(line))}).Validate() == nil {
			t.Fatal("invalid header")
		}
	}
	cfg := OTLPConfig{Endpoint: secure}
	mutualTLS(t, &cfg)
	cfg.HeadersFile = fixture(t, []byte("x=hidden"))
	for _, p := range []*string{&cfg.HeadersFile, &cfg.CAFile, &cfg.ClientKeyFile, &cfg.ClientCertFile} {
		orig := *p
		*p = orig + ".link"
		if err := os.Symlink(orig, *p); err != nil {
			t.Fatal(err)
		}
		if cfg.Validate() == nil {
			t.Fatal("symlink accepted")
		}
		*p = orig
	}
	if err := os.Chmod(cfg.HeadersFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if cfg.Validate() == nil {
		t.Fatal("public headers")
	}
	if strings.Contains(fmt.Sprintf("%v %#v", cfg, cfg), cfg.HeadersFile) {
		t.Fatal("configuration leak")
	}
	cfg.HeadersFile = ""
	cfg.ClientKeyFile = fixture(t, []byte("invalid key"))
	if cfg.Validate() == nil {
		t.Fatal("invalid key")
	}
	cfg.CAFile = fixture(t, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"))
	if cfg.Validate() == nil {
		t.Fatal("malformed certificate")
	}
}

func TestOTLPFailOpen(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, mode := range []string{"slow", "unavailable", "refused", "grpc"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if mode == "slow" {
					time.Sleep(300 * time.Millisecond)
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer srv.Close()
			if mode == "refused" || mode == "grpc" {
				srv.Close()
			}
			cfg := OTLPConfig{Endpoint: srv.URL, Insecure: true, Protocol: "http", Timeout: 100 * time.Millisecond, QueueSize: 16}
			if mode == "grpc" {
				cfg.Protocol = mode
			}
			o, err := NewOTLP(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			logger, err := NewLoggerWithOTLP(LogFormatText, DefaultLogLevel, io.Discard, o)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			for range 256 {
				ctx, end := o.StartSpan(t.Context(), "georoute.fetch")
				logger.InfoContext(ctx, "cycle")
				end(errOperation)
			}
			if time.Since(start) > time.Second {
				t.Error("blocked producers")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			if err = o.Shutdown(ctx); !errors.Is(err, errExport) && !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("missing export failure: %v", err)
			}
			if time.Since(start) > 2*time.Second {
				t.Error("shutdown timeout")
			}
		})
	}
}

// Hold both exporters while producers exceed queue capacity. After release,
// at most one in-flight batch and one queued batch per signal can arrive.
func TestOTLPQueueBounds(t *testing.T) {
	defer goleak.VerifyNone(t)
	var traces, logs atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/traces":
			traces.Add(1)
		case "/v1/logs":
			logs.Add(1)
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	o, err := NewOTLP(ctx, OTLPConfig{Endpoint: srv.URL, Protocol: "http", Insecure: true, QueueSize: 16})
	if err != nil {
		t.Fatal(err)
	}
	logger, err := NewLoggerWithOTLP(LogFormatJSON, DefaultLogLevel, io.Discard, o)
	if err != nil {
		t.Fatal(err)
	}
	for range 512 {
		span, end := o.StartSpan(ctx, "cycle")
		logger.InfoContext(span, "record")
		end(nil)
	}
	close(release)
	if err = o.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	for _, count := range []int32{traces.Load(), logs.Load()} {
		if count < 1 || count > 2 {
			t.Errorf("got %d batches for a 16-record queue", count)
		}
	}
}

func TestOTLPShutdownCancellation(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, mode := range []string{"canceled", "active"} {
		t.Run(mode, func(t *testing.T) {
			started := make(chan struct{}, 1)
			release := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					return
				}
				if r.URL.Path == "/v1/traces" {
					started <- struct{}{}
				}
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}))
			defer srv.Close()
			defer close(release)
			o, err := NewOTLP(t.Context(), OTLPConfig{
				Endpoint: srv.URL, Protocol: "http", Insecure: true, Timeout: 10 * time.Second, QueueSize: 16,
			})
			if err != nil {
				t.Fatal(err)
			}
			for range 16 {
				_, end := o.StartSpan(t.Context(), "test")
				end(nil)
			}
			if mode == "active" {
				wait, done := context.WithTimeout(t.Context(), 3*time.Second)
				defer done()
				take(wait, t, started)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "active" {
				timer := time.AfterFunc(50*time.Millisecond, cancel)
				defer timer.Stop()
			} else {
				cancel()
			}
			start := time.Now()
			if err = o.Shutdown(ctx); !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
				t.Fatalf("shutdown took %s: %v", time.Since(start), err)
			}
		})
	}
}

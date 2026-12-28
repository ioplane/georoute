package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	logpb "go.opentelemetry.io/proto/otlp/logs/v1"
	"go.uber.org/goleak"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/ioplane/georoute/internal/controlplane"
	"github.com/ioplane/georoute/internal/telemetry"
)

func TestOTLPFlags(t *testing.T) {
	for _, opt := range []string{
		"endpoint=http://localhost", "protocol=file", "queue-size=0", "timeout=0s",
		"metric-interval=500ms", "service-name=", "insecure=true", "client-key-file=missing", "headers-file=missing",
	} {
		if RunCLI(t.Context(), []string{"--otlp-" + opt, "--country=DE", "--dry-run"}, "test") != 2 {
			t.Fatal(opt)
		}
	}
	t.Setenv("GEOROUTE_OTLP_TIMEOUT", "99ms")
	if RunCLI(t.Context(), []string{"--country=DE", "--dry-run"}, "test") != 2 {
		t.Fatal("accepted short timeout")
	}
}

func routingArgs(t *testing.T, dir string) []string {
	t.Helper()
	feed := filepath.Join(dir, "feed.csv")
	if err := os.WriteFile(feed, []byte("192.0.2.0/24,DE,,,\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{
		"--country=DE", "--sources=geofeed", "--geofeed-sources=" + feed, "--target=file", "--mode=render",
		"--target-output=" + dir + "/routes", "--last-success-file=" + dir + "/success", "--sources-cache-dir=" + dir + "/cache",
		"--lock-file=" + dir + "/lock", "--otlp-timeout=200ms",
	}
}

func TestOTLPArtifactCollision(t *testing.T) {
	for _, name := range []string{"target-output", "last-success-file", "cache-file"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := dir + "/headers"
			const header = "x-test=value\n"
			if err := os.WriteFile(path, []byte(header), 0o600); err != nil {
				t.Fatal(err)
			}
			args := append(routingArgs(t, dir), "--otlp-headers-file="+path, "--otlp-endpoint=https://localhost:4317", "--"+name+"="+path)
			if code := RunCLI(t.Context(), args, "test"); code != 2 {
				t.Fatalf("exit %d", code)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != header {
				t.Fatal("headers changed", err)
			}
		})
	}
}

type fetchIDs struct {
	Trace string `json:"trace_id"`
	Span  string `json:"span_id"`
}

type routingCollector struct {
	fetch, ingested, parentID atomic.Value
	invalid                   atomic.Pointer[logpb.LogRecord]
	t                         *testing.T
	baseline                  *slog.Logger
	state, traceID            string
	wantSampled               uint32
	breaker, rendered         atomic.Bool
	traces, metrics, logs     atomic.Int32
}

func (c *routingCollector) checkTrace(id []byte) {
	if c.traceID != "" && hex.EncodeToString(id) != c.traceID {
		c.t.Errorf("unexpected trace %x, want %s", id, c.traceID)
	}
}

func (c *routingCollector) record(req any) proto.Message {
	switch v := req.(type) {
	case *tracepb.ExportTraceServiceRequest:
		for _, resource := range v.GetResourceSpans() {
			for _, scope := range resource.GetScopeSpans() {
				for _, span := range scope.GetSpans() {
					c.checkTrace(span.GetTraceId())
					if span.GetName() == "georoute.fetch" {
						c.fetch.Store(fetchIDs{hex.EncodeToString(span.GetTraceId()), hex.EncodeToString(span.GetSpanId())})
					}
					if span.GetName() == "georoute.cycle" {
						c.parentID.Store(hex.EncodeToString(span.GetParentSpanId()))
					}
					c.traces.Add(1)
				}
			}
		}
		return new(tracepb.ExportTraceServiceResponse)
	case *metricspb.ExportMetricsServiceRequest:
		for _, resource := range v.GetResourceMetrics() {
			for _, scope := range resource.GetScopeMetrics() {
				c.metrics.Add(int32(len(scope.GetMetrics())))
			}
		}
		return new(metricspb.ExportMetricsServiceResponse)
	case *logspb.ExportLogsServiceRequest:
		for _, resource := range v.GetResourceLogs() {
			for _, scope := range resource.GetScopeLogs() {
				for _, rec := range scope.GetLogRecords() {
					c.checkTrace(rec.GetTraceId())
					msg := rec.GetBody().GetStringValue()
					switch msg {
					case "aggregated", "target render summary", "provider ingested", "circuit breaker decision":
						if len(rec.GetTraceId()) != 16 || len(rec.GetSpanId()) != 8 {
							c.invalid.Store(rec)
						}
					}
					if len(rec.GetTraceId()) != 0 && rec.GetFlags()&1 != c.wantSampled {
						c.t.Errorf("%q flags=%x, want sampled=%d", msg, rec.GetFlags(), c.wantSampled)
					}
					switch msg {
					case "target render summary":
						c.rendered.Store(true)
					case "provider ingested":
						c.ingested.Store(fetchIDs{hex.EncodeToString(rec.GetTraceId()), hex.EncodeToString(rec.GetSpanId())})
					case "circuit breaker decision":
						c.breaker.Store(true)
					}
					c.logs.Add(1)
				}
			}
		}
		return new(logspb.ExportLogsServiceResponse)
	default:
		panic("unexpected signal")
	}
}

func (c *routingCollector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.baseline != nil && slog.Default() != c.baseline {
		c.t.Error("changed default logger during export")
	}
	req := map[string]proto.Message{
		"/v1/traces":  new(tracepb.ExportTraceServiceRequest),
		"/v1/metrics": new(metricspb.ExportMetricsServiceRequest),
		"/v1/logs":    new(logspb.ExportLogsServiceRequest),
	}[r.URL.Path]
	if req == nil {
		c.t.Error(r.URL.Path)
		return
	}
	z, err := gzip.NewReader(r.Body)
	if err != nil {
		c.t.Error(err)
		return
	}
	defer z.Close()
	body, err := io.ReadAll(io.LimitReader(z, 1<<20))
	if err != nil {
		c.t.Error(err)
		return
	}
	if err = proto.Unmarshal(body, req); err != nil {
		c.t.Error(err)
		return
	}
	c.record(req)
	switch c.state {
	case "slow":
		time.Sleep(350 * time.Millisecond)
	case "503":
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
}

func (c *routingCollector) start(protocol string) string {
	if protocol == "http" || c.state == "refused" {
		srv := httptest.NewServer(c)
		if c.state == "refused" {
			srv.Close()
		} else {
			c.t.Cleanup(srv.Close)
		}
		return srv.URL
	}
	lis, err := new(net.ListenConfig).Listen(c.t.Context(), "tcp", "localhost:0")
	if err != nil {
		c.t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(_ context.Context, req any, _ *grpc.UnaryServerInfo, _ grpc.UnaryHandler) (any, error) {
		res := c.record(req)
		if c.state == "unavailable" {
			return nil, status.Error(codes.Unavailable, "offline")
		}
		return res, nil
	}))
	tracepb.RegisterTraceServiceServer(srv, tracepb.UnimplementedTraceServiceServer{})
	metricspb.RegisterMetricsServiceServer(srv, metricspb.UnimplementedMetricsServiceServer{})
	logspb.RegisterLogsServiceServer(srv, logspb.UnimplementedLogsServiceServer{})
	c.t.Cleanup(srv.Stop)
	go func() {
		if serveErr := srv.Serve(lis); serveErr != nil {
			c.t.Error(serveErr)
		}
	}()
	return "http://" + lis.Addr().String()
}

func (c *routingCollector) run(protocol string, daemon bool) {
	t := c.t
	t.Helper()
	c.wantSampled = 1
	dir := t.TempDir()
	args := append(routingArgs(t, dir), "--otlp-endpoint="+c.start(protocol), "--otlp-protocol="+protocol, "--otlp-insecure")
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if daemon {
		args = append(args, "--refresh-interval=1h")
		timer := time.AfterFunc(500*time.Millisecond, cancel)
		defer timer.Stop()
	}
	if c.traceID != "" {
		ctx = telemetry.ContextWithTrace(ctx, c.traceID, telemetry.NewSpanID())
	}
	if code := RunCLI(ctx, args, "test"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	data, err := os.ReadFile(filepath.Join(dir, "routes"))
	if err != nil || !strings.Contains(string(data), "192.0.2.0/24") {
		t.Fatalf("routes %q: %v", data, err)
	}
	if c.state != "refused" && (c.traces.Load() == 0 || c.metrics.Load() == 0 || c.logs.Load() == 0) {
		t.Errorf("traces=%d metrics=%d logs=%d", c.traces.Load(), c.metrics.Load(), c.logs.Load())
	}
}

func (c *routingCollector) runCycle(flags string) (*telemetry.Server, *bytes.Buffer) {
	t := c.t
	t.Helper()
	ctx := t.Context()
	if flags != "" {
		c.traceID = testTrace
		ctx = controlParent(t, flags)
	}
	dir := t.TempDir()
	args := append(routingArgs(t, dir), "--log-format=json", "--otlp-protocol=http", "--otlp-insecure",
		"--otlp-endpoint="+c.start("http"), "--circuit-breaker", "--circuit-breaker-cold-start=seed",
		"--circuit-breaker-state-dir="+dir+"/breaker")
	var f Flags
	fs := flag.NewFlagSet("georoute", flag.ContinueOnError)
	RegisterMainFlags(fs, &f, new(bool))
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	f.ApplyDefaults()
	if err := validateStartup(&f, fs); err != nil {
		t.Fatal(err)
	}
	hs, err := telemetry.NewServer("localhost:0", f.LastSuccessFile, "de", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	f.otlp, err = telemetry.NewOTLP(ctx, f.OTLP)
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	logger, err := telemetry.NewLoggerWithOTLP(f.LogFormat, f.LogLevel, &stderr, f.otlp)
	if err != nil {
		t.Fatal(err)
	}
	var ok atomic.Bool
	buildCycleWork(f, "test", logger, hs, hs.Metrics(), &ok, func() { t.Error("rollback") })(ctx)
	if err = f.otlp.Shutdown(ctx); err != nil || !ok.Load() {
		t.Fatalf("cycle: %v %s", err, stderr.String())
	}
	if rec := c.invalid.Load(); rec != nil {
		t.Fatalf("%q trace_id=%x span_id=%x", rec.GetBody().GetStringValue(), rec.GetTraceId(), rec.GetSpanId())
	}
	if !c.breaker.Load() || c.ingested.Load() == nil || !c.rendered.Load() {
		t.Fatalf("breaker=%v ingested=%v render=%v", c.breaker.Load(), c.ingested.Load(), c.rendered.Load())
	}
	return hs, &stderr
}

func TestOTLPFetchCorrelation(t *testing.T) {
	c := routingCollector{t: t, wantSampled: 1}
	hs, stderr := c.runCycle("")
	ids, found := c.fetch.Load().(fetchIDs)
	if !found || !telemetry.ValidTraceID(ids.Trace) || !telemetry.ValidSpanID(ids.Span) || c.ingested.Load() != ids {
		t.Fatalf("fetch=%v ingested=%v", ids, c.ingested.Load())
	}
	checkFetchLogs(t, stderr, ids)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody)
	req.Header.Set("Accept", "application/openmetrics-text; version=1.0.0")
	rec := httptest.NewRecorder()
	hs.Handler().ServeHTTP(rec, req)
	for _, metric := range []string{"georoute_fetches_total", "georoute_fetch_duration_seconds_bucket"} {
		checkFetchExemplar(t, rec.Body.String(), metric, ids)
	}
}

func checkFetchLogs(t *testing.T, stderr *bytes.Buffer, ids fetchIDs) {
	t.Helper()
	dec := json.NewDecoder(stderr)
	for dec.More() {
		var entry struct {
			fetchIDs

			Msg string `json:"msg"`
		}
		if err := dec.Decode(&entry); err != nil {
			t.Fatal(err)
		}
		if entry.Msg == "provider ingested" {
			if entry.fetchIDs != ids {
				t.Errorf("stderr=%v fetch=%v", entry.fetchIDs, ids)
			}
			return
		}
	}
	t.Error("missing provider ingested on stderr")
}

func checkFetchExemplar(t *testing.T, body, metric string, ids fetchIDs) {
	t.Helper()
	for line := range strings.SplitSeq(body, "\n") {
		sample, exemplar, ok := strings.Cut(line, " # ")
		if ok && strings.HasPrefix(sample, metric+"{") && strings.Contains(sample, `source="geofeed"`) &&
			strings.Contains(exemplar, `trace_id="`+ids.Trace+`"`) && strings.Contains(exemplar, `span_id="`+ids.Span+`"`) {
			return
		}
	}
	t.Errorf("missing %s exemplar for %v", metric, ids)
}

func TestOTLPRouting(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, tc := range []struct{ protocol, state string }{
		{"http", "up"},
		{"http", "refused"},
		{"http", "503"},
		{"http", "slow"},
		{"grpc", "up"},
		{"grpc", "unavailable"},
		{"grpc", "refused"},
	} {
		t.Run(tc.protocol+"/"+tc.state, func(t *testing.T) {
			c := routingCollector{t: t, state: tc.state}
			c.run(tc.protocol, false)
		})
	}
	for _, state := range []string{"up", "refused"} {
		t.Run("daemon/"+state, func(t *testing.T) {
			c := routingCollector{t: t, state: state}
			c.run("http", true)
		})
	}
}

func TestOTLPConcurrentCLI(t *testing.T) {
	defer goleak.VerifyNone(t)
	before := slog.Default()
	t.Run("instances", func(t *testing.T) {
		for _, name := range []string{"first", "second"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				c := routingCollector{t: t, state: "up", traceID: telemetry.NewTraceID(), baseline: before}
				c.run("http", true)
				if slog.Default() != before {
					t.Error("changed default logger")
				}
			})
		}
	})
}

const (
	testTrace = "0123456789abcdef0123456789abcdef"
	testSpan  = "0123456789abcdef"
)

func TestControlTraceSampling(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, tc := range []struct {
		flags   string
		sampled uint32
	}{{"00", 0}, {"01", 1}, {"02", 0}, {"03", 1}, {"", 1}} {
		name, parentID := tc.flags, testSpan
		if tc.flags == "" {
			name, parentID = "local", ""
		}
		t.Run(name, func(t *testing.T) {
			c := routingCollector{t: t, wantSampled: tc.sampled}
			c.runCycle(tc.flags)
			if tc.sampled == 1 {
				if c.traces.Load() < 1 || c.parentID.Load() != parentID {
					t.Fatalf("spans=%d cycle parent=%v, want %q", c.traces.Load(), c.parentID.Load(), parentID)
				}
			} else if c.traces.Load() != 0 {
				t.Fatal("exported unsampled span")
			}
		})
	}
}

func controlParent(t *testing.T, flags string) context.Context {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir() + "/state"
	store, err := controlplane.OpenStore(dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	var traceID, spanID string
	var sampled bool
	hooks := controlplane.Hooks{
		Logger: slog.New(slog.DiscardHandler),
		AttachTrace: func(parent context.Context, tid, sid string, flagsSampled bool) context.Context {
			traceID, spanID, sampled = tid, sid, flagsSampled
			return telemetry.ContextWithTraceFlags(parent, tid, sid, sampled)
		},
	}
	svc, err := controlplane.NewService(ctx, controlplane.Authenticator{Store: store, Audience: "test"}, struct{ controlplane.Operations }{}, dir, hooks)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/health", http.NoBody)
	req.Header.Set("Traceparent", "00-"+testTrace+"-"+testSpan+"-"+flags)
	svc.ServeHTTP(httptest.NewRecorder(), req)
	if traceID != testTrace || spanID != testSpan {
		t.Fatal("missing trace hook")
	}
	return telemetry.ContextWithTraceFlags(ctx, traceID, spanID, sampled)
}

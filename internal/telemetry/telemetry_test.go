package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestLoggerFormatsLevelsAndRunID(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger, err := NewLogger("json", "info", &buf)
	if err != nil {
		t.Fatalf("NewLogger json: %v", err)
	}
	runID := NewRunID()
	logger = WithRunID(logger, runID)
	logger.Debug("dropped")
	logger.Info("hello", slog.String("country", "ru"))

	got := buf.String()
	if strings.Contains(got, "dropped") {
		t.Fatalf("debug leaked at level=info: %s", got)
	}
	var rec map[string]any
	if err = json.Unmarshal([]byte(got), &rec); err != nil {
		t.Fatalf("json decode: %v", err)
	}
	if rec["msg"] != "hello" || rec["country"] != "ru" || rec["run_id"] != runID {
		t.Fatalf("unexpected log record: %v", rec)
	}

	var textBuf bytes.Buffer
	textLogger, err := NewLogger("text", "debug", &textBuf)
	if err != nil {
		t.Fatalf("NewLogger text: %v", err)
	}
	PrintSample(textLogger, "v4-bgp", "a\nb\nc\nd\ne\nf", true)
	if !strings.Contains(textBuf.String(), "label=v4-bgp") {
		t.Fatalf("missing sample output: %s", textBuf.String())
	}

	if _, err = NewLogger("yaml", "info", &buf); !errors.Is(err, ErrInvalidLogFormat) {
		t.Fatalf("expected ErrInvalidLogFormat, got %v", err)
	}
	if _, err = NewLogger("json", "loud", &buf); !errors.Is(err, ErrInvalidLogLevel) {
		t.Fatalf("expected ErrInvalidLogLevel, got %v", err)
	}
}

func TestBreakerTripLabels(t *testing.T) {
	t.Parallel()
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg, "UZ")
	for _, reason := range []string{"none", "unknown", "empty_next", "empty_next"} {
		m.IncBreakerTrip("frr", "ipv6", "201", reason)
	}
	m.IncBreakerTrip("file", "ipv4", "aggregate", "cold_start")
	const (
		name = "georoute_circuit_breaker_trips_total"
		want = "# HELP " + name + " Circuit breaker trips by target, family, policy and reason, including overrides.\n" +
			"# TYPE " + name + " counter\n" +
			name + `{country="uz",family="ipv6",policy="201",reason="empty_next",target="frr"} 2` + "\n" +
			name + `{country="uz",family="ipv4",policy="aggregate",reason="cold_start",target="file"} 1` + "\n"
	)
	if err := testutil.GatherAndCompare(reg, strings.NewReader(want), name); err != nil {
		t.Fatal(err)
	}
}

func TestMetricsAndHealthServer(t *testing.T) {
	t.Parallel()

	reg := prometheus.NewRegistry()
	m := NewMetrics(reg, "ru")
	m.ObserveRun(ResultSuccess, 1250*time.Millisecond)
	m.ObserveRun(ResultError, -500*time.Millisecond)
	m.ObserveFetch("fresh", ResultSuccess, 200*time.Millisecond)
	m.ObserveNftApply(ResultSuccess, 50*time.Millisecond)
	m.ObserveFrrReload(ResultRolledBack, time.Second)
	m.SetPrefixCount("v4", "merged", 8626)
	m.SetLastSuccess(time.Unix(1_700_000_000, 0))
	m.SetCacheAge(45 * time.Second)

	if v := testutil.ToFloat64(m.runsTotal.WithLabelValues("ru", ResultSuccess)); v != 1 {
		t.Fatalf("runsTotal = %v, want 1", v)
	}
	if v := testutil.ToFloat64(m.prefixesCount.WithLabelValues("ru", "v4", "merged")); v != 8626 {
		t.Fatalf("prefixesCount = %v, want 8626", v)
	}
	assertRunDurationHistogram(t, reg)

	dir := t.TempDir()
	markerPath := filepath.Join(dir, "last-success-ru")
	if _, err := LastSuccessAge(markerPath); !errors.Is(err, ErrLastSuccessMissing) {
		t.Fatalf("expected ErrLastSuccessMissing, got %v", err)
	}

	hs := newTestHealthServer(t, markerPath, 24*time.Hour)
	assertProbeStatus(t, hs, http.StatusOK, http.StatusServiceUnavailable)

	if err := WriteLastSuccess(markerPath, nil, nil); err != nil {
		t.Fatalf("WriteLastSuccess: %v", err)
	}
	// A marker alone does not prove that this process completed a cycle.
	assertProbeStatus(t, hs, http.StatusOK, http.StatusServiceUnavailable)
	hs.SetCycleFailed(false)
	assertProbeStatus(t, hs, http.StatusOK, http.StatusOK)
	hs.SetCycleFailed(true)
	assertProbeStatus(t, hs, http.StatusOK, http.StatusServiceUnavailable)
	if err := hs.WriteLastSuccess(nil, nil); err != nil {
		t.Fatal(err)
	}
	assertProbeStatus(t, hs, http.StatusOK, http.StatusOK)

	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(markerPath, old, old); err != nil {
		t.Fatal(err)
	}
	assertProbeStatus(t, hs, http.StatusOK, http.StatusServiceUnavailable)

	// Default pprof must return 404; opt-in must return 200.
	rec := httptest.NewRecorder()
	hs.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/debug/pprof/", http.NoBody))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("default /debug/pprof/ = %d, want 404", rec.Code)
	}
	optInHS, err := NewServerOpts("127.0.0.1:0", markerPath, "ru", 24*time.Hour, true)
	if err != nil {
		t.Fatalf("NewServerOpts: %v", err)
	}
	t.Cleanup(optInHS.stopBackgroundLoop)
	rec = httptest.NewRecorder()
	optInHS.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/debug/pprof/", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("opt-in /debug/pprof/ = %d, want 200", rec.Code)
	}
}

func assertProbeStatus(t *testing.T, hs *Server, live, ready int) {
	t.Helper()
	for path, want := range map[string]int{"/live": live, "/ready": ready, "/readyz": ready} {
		rec := httptest.NewRecorder()
		hs.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody))
		if rec.Code != want {
			t.Errorf("%s: HTTP %d, want %d", path, rec.Code, want)
		}
	}
}

func TestPprofRequiresLoopback(t *testing.T) {
	t.Parallel()
	marker := filepath.Join(t.TempDir(), "last-success")
	for _, addr := range []string{
		"", ":9100", "0.0.0.0:9100", "[::]:9100", "192.0.2.1:9100", "example.invalid:9100",
		"localhost", "localhost:", "localhost:http", "127.0.0.1:65536", "[::1%lo]:0", "[::ffff:127.0.0.1]:0",
		"[localhost]:0", "[127.0.0.1]:0", "localhost:" + strings.Repeat("0", 64),
	} {
		hs, err := NewServerOpts(addr, marker, "ru", time.Hour, true)
		if hs != nil || !errors.Is(err, ErrPprofAddress) {
			t.Fatalf("NewServerOpts(%q) = %v, %v", addr, hs, err)
		}
	}
	for _, addr := range []string{
		"localhost:0", "127.0.0.1:0", "[::1]:0", "[0000:0000:0000:0000:0000:0000:0000:0001]:65535",
	} {
		hs, err := NewServerOpts(addr, marker, "ru", time.Hour, true)
		if err != nil {
			t.Fatalf("NewServerOpts(%q): %v", addr, err)
		}
		t.Cleanup(hs.stopBackgroundLoop)
		if addr == "localhost:0" && hs.addr != "127.0.0.1:0" {
			t.Fatalf("localhost resolved to %q", hs.addr)
		}
	}
}

func TestHealthServerServeFailure(t *testing.T) {
	t.Parallel()
	hs := newTestHealthServer(t, filepath.Join(t.TempDir(), "missing"), time.Hour)
	if err := hs.PreBind(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := hs.ln.Close(); err != nil {
		t.Fatal(err)
	}
	if err := hs.Start(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Start on closed listener: %v", err)
	}
	if err := hs.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestShutdownBeforeStart(t *testing.T) {
	t.Parallel()
	hs := newTestHealthServer(t, filepath.Join(t.TempDir(), "missing"), time.Hour)
	if err := hs.PreBind(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := hs.WriteLastSuccess(nil, nil); err != nil {
		t.Fatal(err)
	}
	assertProbeStatus(t, hs, http.StatusOK, http.StatusOK)
	if err := hs.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := hs.ln.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("listener still open after Shutdown: %v", err)
	}
	if err := hs.Start(t.Context()); err != nil {
		t.Fatalf("late Start: %v", err)
	}
	assertProbeStatus(t, hs, http.StatusServiceUnavailable, http.StatusServiceUnavailable)
}

func TestInterruptedShutdownClosesActiveRequest(t *testing.T) {
	t.Parallel()
	hs := newTestHealthServer(t, filepath.Join(t.TempDir(), "missing"), time.Hour)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan struct{})
	canceled := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	hs.srv.Handler = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		defer close(finished)
		close(started)
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-ctx.Done():
			return
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
	})
	if err := hs.PreBind(ctx); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- hs.Start(ctx) }()
	defer func() {
		if err := hs.Shutdown(ctx); err != nil {
			t.Error(err)
		}
		if err := <-served; err != nil {
			t.Error(err)
		}
	}()
	openLiveRequest(t, hs.Addr())
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	shutdownCtx, stop := context.WithCancel(ctx)
	stop()
	shutdown := make(chan error, 1)
	go func() {
		shutdownErr := hs.Shutdown(shutdownCtx)
		select {
		case <-finished:
		default:
			t.Error("Shutdown returned before the handler finished")
		}
		shutdown <- shutdownErr
	}()
	select {
	case <-canceled:
	case err := <-shutdown:
		close(release)
		t.Fatalf("Shutdown returned before handler cancellation: %v", err)
	case <-ctx.Done():
		t.Error("handler did not observe cancellation")
	}
	close(release)
	if err := <-shutdown; !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted shutdown: %v", err)
	}
}

func openLiveRequest(t *testing.T, addr string) {
	t.Helper()
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if _, err = io.WriteString(conn, "GET /live HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
}

func TestHealthServerStartShutdownLifecycle(t *testing.T) {
	t.Parallel()
	hs := newTestHealthServer(t, filepath.Join(t.TempDir(), "missing"), 24*time.Hour)

	if err := hs.PreBind(t.Context()); err != nil {
		t.Fatal(err)
	}
	addr := "http://" + hs.ln.Addr().String()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- hs.Start(t.Context())
	}()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, addr+"/live", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /live failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/live HTTP %d, want 200", resp.StatusCode)
	}

	shutdownCtx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := hs.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := <-doneCh; err != nil {
		t.Fatalf("Start returned %v, want nil", err)
	}
}

func TestRefreshLoopSemantics(t *testing.T) {
	t.Parallel()
	discard := slog.New(slog.DiscardHandler)

	// 1. Oneshot (interval == 0).
	var oneshotCount atomic.Int32
	if err := RefreshLoop(t.Context(), 0, func(context.Context) { oneshotCount.Add(1) }, nil, discard, nil); err != nil {
		t.Fatalf("oneshot RefreshLoop: %v", err)
	}
	if oneshotCount.Load() != 1 {
		t.Fatalf("oneshot invocations = %d, want 1", oneshotCount.Load())
	}

	// 2. Deterministic tick, overlap skip, and in-flight drain via testing/synctest (zero time.Sleep).
	synctest.Test(t, func(t *testing.T) {
		reg := prometheus.NewRegistry()
		m := NewMetrics(reg, "ru")

		var (
			started   atomic.Int32
			finished  atomic.Int32
			stopCount atomic.Int32
		)
		release := make(chan struct{})
		ch := make(chan time.Time)
		tf := func(time.Duration) (<-chan time.Time, func()) {
			return ch, func() { stopCount.Add(1) }
		}

		ctx, cancel := context.WithCancel(t.Context())
		doneCh := make(chan error, 1)
		go func() {
			doneCh <- RefreshLoop(ctx, time.Hour, func(context.Context) {
				started.Add(1)
				<-release
				finished.Add(1)
			}, tf, discard, m)
		}()

		synctest.Wait()
		if started.Load() != 1 {
			t.Fatalf("initial cycle not started: %d", started.Load())
		}

		// Fire an overlapping tick while release is still blocked.
		ch <- time.Now()
		synctest.Wait()
		if v := testutil.ToFloat64(m.skippedOverlapTotal.WithLabelValues("ru")); v != 1 {
			t.Fatalf("skippedOverlapTotal = %v, want 1", v)
		}

		// Cancel while in-flight: RefreshLoop must wait until release closes.
		cancel()
		synctest.Wait()
		select {
		case err := <-doneCh:
			t.Fatalf("RefreshLoop returned before in-flight work completed: %v", err)
		default:
		}

		close(release)
		synctest.Wait()
		if err := <-doneCh; err != nil {
			t.Fatalf("RefreshLoop error: %v", err)
		}
		if finished.Load() != 1 || stopCount.Load() != 1 {
			t.Fatalf("finished=%d stopCount=%d, want 1 and 1", finished.Load(), stopCount.Load())
		}
	})
}

func newTestHealthServer(t *testing.T, lastSuccessPath string, maxAge time.Duration) *Server {
	t.Helper()
	hs, err := NewServer("127.0.0.1:0", lastSuccessPath, "ru", maxAge)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(hs.stopBackgroundLoop)

	return hs
}

func assertRunDurationHistogram(t *testing.T, reg *prometheus.Registry) {
	t.Helper()

	wantBounds := []float64{0.1, 0.5, 1, 2, 5, 10, 30, 60, 120, 300}
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	var foundSuccess, foundError bool
	for _, fam := range families {
		if fam.GetName() != metricRunDuration {
			continue
		}
		for _, metric := range fam.GetMetric() {
			var countryLabel, resultLabel string
			for _, lp := range metric.GetLabel() {
				switch lp.GetName() {
				case metricLabelCountry:
					countryLabel = lp.GetValue()
				case metricLabelResult:
					resultLabel = lp.GetValue()
				}
			}
			if countryLabel != "ru" {
				t.Fatalf("country label = %q, want ru", countryLabel)
			}
			hist := metric.GetHistogram()
			if hist == nil || len(hist.GetBucket()) != len(wantBounds) {
				t.Fatalf("unexpected histogram buckets on georoute_run_duration_seconds: %+v", hist)
			}
			for i, b := range hist.GetBucket() {
				if b.GetUpperBound() != wantBounds[i] {
					t.Fatalf("bucket[%d] upper bound = %v, want %v", i, b.GetUpperBound(), wantBounds[i])
				}
			}
			verifyRunDurationSeries(t, resultLabel, hist, &foundSuccess, &foundError)
		}
	}
	if !foundSuccess || !foundError {
		t.Fatalf("missing georoute_run_duration_seconds series: success=%v error=%v", foundSuccess, foundError)
	}
}

func verifyRunDurationSeries(
	t *testing.T,
	resultLabel string,
	hist interface {
		GetSampleCount() uint64
		GetSampleSum() float64
	},
	foundSuccess, foundError *bool,
) {
	t.Helper()
	switch resultLabel {
	case ResultSuccess:
		*foundSuccess = true
		if hist.GetSampleCount() != 1 || hist.GetSampleSum() != 1.25 {
			t.Fatalf("success runDuration count=%d sum=%v, want 1 and 1.25", hist.GetSampleCount(), hist.GetSampleSum())
		}
	case ResultError:
		*foundError = true
		if hist.GetSampleCount() != 1 || hist.GetSampleSum() != 0 {
			t.Fatalf("clamped negative runDuration count=%d sum=%v, want 1 and 0", hist.GetSampleCount(), hist.GetSampleSum())
		}
	}
}

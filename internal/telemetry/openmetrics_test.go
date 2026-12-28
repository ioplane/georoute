package telemetry

import (
	"context"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	openMetrics = "application/openmetrics-text; version=1.0.0; charset=utf-8"
	classicText = "text/plain; version=0.0.4"
)

func scrapeMetrics(t *testing.T, server *Server, accept string) string {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody)
	req.Header.Set("Accept", accept)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	content := rec.Header().Get("Content-Type")
	media, params, err := mime.ParseMediaType(content)
	want, options, parseErr := mime.ParseMediaType(accept)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	if err != nil || rec.Code != http.StatusOK || media != want || params["version"] != options["version"] {
		t.Fatalf("Accept %q: status %d, content type %q, parse error %v", accept, rec.Code, content, err)
	}

	return rec.Body.String()
}

func observeCycle(ctx context.Context, m *Metrics) {
	m.ObserveRunContext(ctx, ResultSuccess, -time.Second)
	m.ObserveFetchContext(ctx, "fresh", ResultSuccess, -time.Second)
	m.ObserveNftApplyContext(ctx, ResultSuccess, -time.Second)
	m.ObserveFrrReloadContext(ctx, ResultRolledBack, -time.Second)
}

func TestOpenMetricsNegotiation(t *testing.T) {
	t.Parallel()
	server := newTestHealthServer(t, t.TempDir()+"/last-success", time.Hour)
	ctx := ContextWithTrace(t.Context(), testTrace, testSpan)
	observeCycle(ctx, nil)
	observeCycle(ctx, server.Metrics())

	body := scrapeMetrics(t, server, openMetrics)
	if !strings.HasSuffix(body, "# EOF\n") {
		t.Fatal("missing OpenMetrics terminator")
	}
	traceOnly := exemplarLabels(context.WithValue(t.Context(), correlationKey(logAttrTraceID), testTrace))
	if len(traceOnly) != 1 || traceOnly[logAttrTraceID] != testTrace {
		t.Fatal(traceOnly)
	}
	for _, name := range []string{
		"runs_total", "fetches_total", "nft_applies_total", "frr_reloads_total",
		"run_duration_seconds_bucket", "fetch_duration_seconds_bucket",
		"nft_apply_duration_seconds_bucket", "frr_reload_duration_seconds_bucket",
	} {
		found := false
		for line := range strings.SplitSeq(body, "\n") {
			if strings.HasPrefix(line, "georoute_"+name+"{") && hasExemplar(line, testSpan) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing exemplar for %s", name)
		}
	}
	classic := scrapeMetrics(t, server, classicText)
	if strings.Contains(classic, "trace_id") || strings.Contains(classic, "# EOF") {
		t.Fatal("classic exposition contains OpenMetrics extensions")
	}
	for _, name := range []string{"run", "fetch", "nft_apply", "frr_reload"} {
		_, rest, ok := strings.Cut(classic, "georoute_"+name+"_duration_seconds_sum{")
		line, _, _ := strings.Cut(rest, "\n")
		if !ok || !strings.HasSuffix(line, "} 0") {
			t.Errorf("expected zero duration for %s: %s", name, line)
		}
	}
}

func TestOpenMetricsWithoutTrace(t *testing.T) {
	t.Parallel()
	server := newTestHealthServer(t, t.TempDir()+"/last-success", time.Hour)
	observeCycle(t.Context(), server.Metrics())
	observeCycle(context.WithValue(t.Context(), correlationKey(logAttrTraceID), "invalid"), server.Metrics())
	body := scrapeMetrics(t, server, openMetrics)
	if strings.Contains(body, "trace_id") || !strings.Contains(body, `georoute_runs_total{country="ru",result="success"} 2`) {
		t.Fatal("expected two observations without exemplars")
	}
}

func hasExemplar(body, span string) bool {
	traceLabel := `trace_id="` + testTrace + `"`
	spanLabel := `span_id="` + span + `"`
	return strings.Contains(body, " # {"+traceLabel+","+spanLabel+"} ") ||
		strings.Contains(body, " # {"+spanLabel+","+traceLabel+"} ")
}

package telemetry

import (
	"context"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	metricFrrReloadDuration   = "georoute_frr_reload_duration_seconds"
	metricNftApplyDuration    = "georoute_nft_apply_duration_seconds"
	metricFetchDuration       = "georoute_fetch_duration_seconds"
	metricCacheAge            = "georoute_cache_age_seconds"
	metricLastSuccessUnix     = "georoute_last_success_unixtime"
	metricPrefixesCount       = "georoute_prefixes"
	metricBreakerTripsTotal   = "georoute_circuit_breaker_trips_total"
	metricProviderCacheStale  = "georoute_provider_cache_stale_total"
	metricSkippedOverlapTotal = "georoute_skipped_overlap_total"
	metricFrrReloadsTotal     = "georoute_frr_reloads_total"
	metricNftAppliesTotal     = "georoute_nft_applies_total"
	metricFetchesTotal        = "georoute_fetches_total"
	metricControlFailures     = "georoute_control_plane_auth_failures_total"
	// ResultSuccess labels a clean run, fetch, nft apply, or FRR reload.
	ResultSuccess = "success"
	// ResultError labels a failed operation.
	ResultError = "error"
	// ResultRolledBack labels a failed FRR reload whose backup restored cleanly.
	ResultRolledBack = "rolled_back"

	metricLabelCountry = "country"
	metricLabelResult  = "result"
	metricLabelSource  = "source"
	metricLabelFamily  = "family"
	metricLabelReason  = "reason"

	metricRunsTotal        = "georoute_runs_total"
	metricRunDuration      = "georoute_run_duration_seconds"
	metricDegradedSrcTotal = "georoute_degraded_sources_total"
)

// Metrics owns every Prometheus collector exposed by georoute.
type Metrics struct {
	otlp                 *OTLP
	controlFailures      *prometheus.CounterVec
	runsTotal            *prometheus.CounterVec
	fetchesTotal         *prometheus.CounterVec
	nftAppliesTotal      *prometheus.CounterVec
	frrReloadsTotal      *prometheus.CounterVec
	skippedOverlapTotal  *prometheus.CounterVec
	degradedSourcesTotal *prometheus.CounterVec
	providerCacheStale   *prometheus.CounterVec
	breakerTripsTotal    *prometheus.CounterVec

	prefixesCount   *prometheus.GaugeVec
	lastSuccessUnix *prometheus.GaugeVec
	cacheAge        *prometheus.GaugeVec

	runDuration       *prometheus.HistogramVec
	fetchDuration     *prometheus.HistogramVec
	nftApplyDuration  *prometheus.HistogramVec
	frrReloadDuration *prometheus.HistogramVec

	country string
}

// NewMetrics constructs all collectors and registers them with reg.
func NewMetrics(reg prometheus.Registerer, country string) *Metrics {
	m := &Metrics{
		controlFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricControlFailures,
			Help: "Failed control plane authentication attempts.",
		}, []string{"reason"}),
		country: strings.ToLower(country),
		runsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricRunsTotal,
			Help: "Number of full georoute runs by result.",
		}, []string{metricLabelCountry, metricLabelResult}),
		fetchesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricFetchesTotal,
			Help: "Prefix feed fetch attempts by source (fresh|cache|ipintel) and result (success|error).",
		}, []string{metricLabelCountry, metricLabelSource, metricLabelResult}),
		nftAppliesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricNftAppliesTotal,
			Help: "nft set replacement attempts by result.",
		}, []string{metricLabelCountry, metricLabelResult}),
		frrReloadsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricFrrReloadsTotal,
			Help: "FRR configuration apply/reload invocations by result (success|error|rolled_back).",
		}, []string{metricLabelCountry, metricLabelResult}),
		skippedOverlapTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricSkippedOverlapTotal,
			Help: "Refresh ticks dropped because the previous cycle was still running.",
		}, []string{metricLabelCountry}),
		degradedSourcesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricDegradedSrcTotal,
			Help: "Optional enrichment degradations tolerated without aborting the run.",
		}, []string{metricLabelCountry, metricLabelSource, metricLabelReason}),
		providerCacheStale: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricProviderCacheStale,
			Help: "Verified stale snapshots served after transient source failures.",
		}, []string{"provider"}),
		breakerTripsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricBreakerTripsTotal,
			Help: "Circuit breaker trips by target, family, policy and reason, including overrides.",
		}, []string{metricLabelCountry, "target", metricLabelFamily, "policy", metricLabelReason}),
		prefixesCount: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: metricPrefixesCount,
			Help: "Number of prefixes in the last aggregated set by family and source.",
		}, []string{metricLabelCountry, metricLabelFamily, metricLabelSource}),
		lastSuccessUnix: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: metricLastSuccessUnix,
			Help: "Unix timestamp of the last successful run.",
		}, []string{metricLabelCountry}),
		cacheAge: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: metricCacheAge,
			Help: "Age of the on-disk RIPE feed cache in seconds.",
		}, []string{metricLabelCountry}),
	}
	m.initDurationHistograms()
	m.register(reg)

	return m
}

func (m *Metrics) register(reg prometheus.Registerer) {
	for _, c := range []prometheus.Collector{
		m.controlFailures, m.runsTotal, m.fetchesTotal, m.nftAppliesTotal, m.frrReloadsTotal,
		m.skippedOverlapTotal, m.degradedSourcesTotal, m.providerCacheStale, m.breakerTripsTotal,
		m.prefixesCount, m.lastSuccessUnix, m.cacheAge,
		m.runDuration, m.fetchDuration, m.nftApplyDuration, m.frrReloadDuration,
	} {
		reg.MustRegister(c)
	}
}

func (m *Metrics) initDurationHistograms() {
	m.runDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    metricRunDuration,
		Help:    "End-to-end duration of a full georoute synchronization cycle in seconds by result.",
		Buckets: []float64{0.1, 0.5, 1, 2, 5, 10, 30, 60, 120, 300},
	}, []string{metricLabelCountry, metricLabelResult})
	m.fetchDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    metricFetchDuration,
		Help:    "Duration of the prefix feed fetch (including retries and cache fallback).",
		Buckets: []float64{0.1, 0.5, 1, 2, 5, 10, 30, 60, 120},
	}, []string{metricLabelCountry, metricLabelSource})
	m.nftApplyDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    metricNftApplyDuration,
		Help:    "Duration of the nft set replacement.",
		Buckets: []float64{0.01, 0.05, 0.1, 0.5, 1, 5, 30},
	}, []string{metricLabelCountry})
	m.frrReloadDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    metricFrrReloadDuration,
		Help:    "Duration of FRR reload or incremental vtysh invocation.",
		Buckets: []float64{0.5, 1, 2, 5, 10, 30, 60, 120, 180},
	}, []string{metricLabelCountry})
}

// ObserveRun records a completed georoute run counter and its wall-clock duration in seconds.
func (m *Metrics) ObserveRun(result string, dur time.Duration) {
	m.ObserveRunContext(context.Background(), result, dur)
}

// ObserveRunContext records the count and duration with an optional trace exemplar.
func (m *Metrics) ObserveRunContext(ctx context.Context, result string, dur time.Duration) {
	if m == nil {
		return
	}
	observe(ctx, m.runsTotal.WithLabelValues(m.country, result),
		m.runDuration.WithLabelValues(m.country, result), dur)
	if m.otlp != nil {
		m.otlp.runDuration.Record(ctx, max(0, dur.Seconds()), metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country), attribute.String(metricLabelResult, result)))
		m.otlp.runsTotal.Add(ctx, 1, metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country),
			attribute.String(metricLabelResult, result)))
	}
}

// ObserveFetch records a prefix feed fetch attempt.
func (m *Metrics) ObserveFetch(source, result string, dur time.Duration) {
	m.ObserveFetchContext(context.Background(), source, result, dur)
}

// ObserveFetchContext records the count and duration with an optional trace exemplar.
func (m *Metrics) ObserveFetchContext(ctx context.Context, source, result string, dur time.Duration) {
	if m == nil {
		return
	}
	observe(ctx, m.fetchesTotal.WithLabelValues(m.country, source, result),
		m.fetchDuration.WithLabelValues(m.country, source), dur)
	if m.otlp != nil {
		m.otlp.fetchDuration.Record(ctx, max(0, dur.Seconds()), metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country), attribute.String(metricLabelSource, source)))
		m.otlp.fetchesTotal.Add(ctx, 1, metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country),
			attribute.String(metricLabelSource, source),
			attribute.String(metricLabelResult, result)))
	}
}

// ObserveNftApply records an nft set replacement attempt.
func (m *Metrics) ObserveNftApply(result string, dur time.Duration) {
	m.ObserveNftApplyContext(context.Background(), result, dur)
}

// ObserveNftApplyContext records the count and duration with an optional trace exemplar.
func (m *Metrics) ObserveNftApplyContext(ctx context.Context, result string, dur time.Duration) {
	if m == nil {
		return
	}
	observe(ctx, m.nftAppliesTotal.WithLabelValues(m.country, result),
		m.nftApplyDuration.WithLabelValues(m.country), dur)
	if m.otlp != nil {
		m.otlp.nftApplyDuration.Record(ctx, max(0, dur.Seconds()), metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country)))
		m.otlp.nftAppliesTotal.Add(ctx, 1, metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country),
			attribute.String(metricLabelResult, result)))
	}
}

// ObserveFrrReload records an FRR reload or incremental apply invocation.
func (m *Metrics) ObserveFrrReload(result string, dur time.Duration) {
	m.ObserveFrrReloadContext(context.Background(), result, dur)
}

// ObserveFrrReloadContext records the count and duration with an optional trace exemplar.
func (m *Metrics) ObserveFrrReloadContext(ctx context.Context, result string, dur time.Duration) {
	if m == nil {
		return
	}
	observe(ctx, m.frrReloadsTotal.WithLabelValues(m.country, result),
		m.frrReloadDuration.WithLabelValues(m.country), dur)
	if m.otlp != nil {
		m.otlp.frrReloadDuration.Record(ctx, max(0, dur.Seconds()), metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country)))
		m.otlp.frrReloadsTotal.Add(ctx, 1, metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country),
			attribute.String(metricLabelResult, result)))
	}
}

func exemplarLabels(ctx context.Context) prometheus.Labels {
	if id := TraceIDFromContext(ctx); ValidTraceID(id) {
		labels := prometheus.Labels{logAttrTraceID: id}
		if span := SpanIDFromContext(ctx); ValidSpanID(span) {
			labels[logAttrSpanID] = span
		}
		return labels
	}

	return nil
}

func observe(ctx context.Context, counter prometheus.Counter, histogram prometheus.Observer, dur time.Duration) {
	labels := exemplarLabels(ctx)
	if adder, ok := counter.(prometheus.ExemplarAdder); ok && labels != nil {
		adder.AddWithExemplar(1, labels)
	} else {
		counter.Inc()
	}
	sec := max(0, dur.Seconds())
	if observer, ok := histogram.(prometheus.ExemplarObserver); ok && labels != nil {
		observer.ObserveWithExemplar(sec, labels)
	} else {
		histogram.Observe(sec)
	}
}

// IncSkippedOverlap increments the dropped-tick overlap counter.
func (m *Metrics) IncSkippedOverlap() {
	m.IncSkippedOverlapContext(context.Background())
}

// IncSkippedOverlapContext associates the observation with its active span.
func (m *Metrics) IncSkippedOverlapContext(ctx context.Context) {
	m.skippedOverlapTotal.WithLabelValues(m.country).Inc()
	if m.otlp != nil {
		m.otlp.skippedOverlapTotal.Add(ctx, 1, metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country)))
	}
}

// IncDegradedSource increments the degraded optional-enrichment counter.
func (m *Metrics) IncDegradedSource(source, reason string) {
	m.IncDegradedSourceContext(context.Background(), source, reason)
}

// IncDegradedSourceContext associates the observation with its active span.
func (m *Metrics) IncDegradedSourceContext(ctx context.Context, source, reason string) {
	m.degradedSourcesTotal.WithLabelValues(m.country, source, reason).Inc()
	if m.otlp != nil {
		m.otlp.degradedSourcesTotal.Add(ctx, 1, metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country),
			attribute.String(metricLabelSource, source),
			attribute.String(metricLabelReason, reason)))
	}
}

// IncBreakerTrip counts a blocked or overridden key once per cycle.
func (m *Metrics) IncBreakerTrip(target, family, policy, reason string) {
	m.IncBreakerTripContext(context.Background(), target, family, policy, reason)
}

// IncBreakerTripContext associates the observation with its active span.
func (m *Metrics) IncBreakerTripContext(ctx context.Context, target, family, policy, reason string) {
	switch reason {
	case "cold_start", "empty_next", "stale_baseline", "drop_ratio_exceeded", "churn_ratio_exceeded",
		"corrupt_baseline", "family_mismatch":
		m.breakerTripsTotal.WithLabelValues(m.country, target, family, policy, reason).Inc()
		if m.otlp != nil {
			m.otlp.breakerTripsTotal.Add(ctx, 1, metric.WithAttributes(
				attribute.String(metricLabelCountry, m.country),
				attribute.String("target", target),
				attribute.String(metricLabelFamily, family),
				attribute.String("policy", policy),
				attribute.String(metricLabelReason, reason)))
		}
	}
}

// SetPrefixCount sets the current number of prefixes for a family and source.
func (m *Metrics) SetPrefixCount(family, source string, count int) {
	m.SetPrefixCountContext(context.Background(), family, source, count)
}

// SetPrefixCountContext associates the observation with its active span.
func (m *Metrics) SetPrefixCountContext(ctx context.Context, family, source string, count int) {
	m.prefixesCount.WithLabelValues(m.country, family, source).Set(float64(count))
	if m.otlp != nil {
		m.otlp.prefixesCount.Record(ctx, float64(count), metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country),
			attribute.String(metricLabelFamily, family),
			attribute.String(metricLabelSource, source)))
	}
}

// SetLastSuccess records the Unix timestamp of the last successful run.
func (m *Metrics) SetLastSuccess(t time.Time) {
	m.SetLastSuccessContext(context.Background(), t)
}

// SetLastSuccessContext associates the observation with its active span.
func (m *Metrics) SetLastSuccessContext(ctx context.Context, t time.Time) {
	m.lastSuccessUnix.WithLabelValues(m.country).Set(float64(t.Unix()))
	if m.otlp != nil {
		m.otlp.lastSuccessUnix.Record(ctx, float64(t.Unix()), metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country)))
	}
}

// SetCacheAge records the current cache file age in seconds.
func (m *Metrics) SetCacheAge(age time.Duration) {
	m.SetCacheAgeContext(context.Background(), age)
}

// SetCacheAgeContext associates the observation with its active span.
func (m *Metrics) SetCacheAgeContext(ctx context.Context, age time.Duration) {
	m.cacheAge.WithLabelValues(m.country).Set(age.Seconds())
	if m.otlp != nil {
		m.otlp.cacheAge.Record(ctx, age.Seconds(), metric.WithAttributes(
			attribute.String(metricLabelCountry, m.country)))
	}
}

// IncProviderCacheStale groups adapter keys under a fixed set of provider names.
// Single-run commands can use this callback without a metrics registry.
func (m *Metrics) IncProviderCacheStale(key string) {
	if m == nil {
		return
	}
	switch key {
	case "dbip-asn", "dbip-country":
		key = "dbip"
	case "iplocate-asn", "iplocate-country":
		key = "iplocate"
	case "ip2proxy":
		key = "ip2location"
	case "ripe", "rir", "ipinfo", "ip2location", "dbip", "iplocate", "geofeed", "mrt", "bgptools",
		"rpki-vrps", "asn-catalog", "blocklist":
	default:
		key = "other"
	}
	m.providerCacheStale.WithLabelValues(key).Inc()
	if m.otlp != nil {
		m.otlp.providerCacheStale.Add(context.Background(), 1, metric.WithAttributes(
			attribute.String("provider", key)))
	}
}

// ObserveControlPlaneAuthFailure counts rejected signatures and replay attempts.
func (m *Metrics) ObserveControlPlaneAuthFailure(reason string) {
	m.controlFailures.WithLabelValues(reason).Inc()
	if m.otlp != nil {
		m.otlp.controlFailures.Add(context.Background(), 1, metric.WithAttributes(
			attribute.String("reason", reason)))
	}
}

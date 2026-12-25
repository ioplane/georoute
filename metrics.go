package main

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Reusable label / result constants to keep scrape-config writers honest
// about the cardinality each label introduces.
const (
	metricResultSuccess    = "success"
	metricResultError      = "error"
	metricResultRolledBack = "rolled_back"

	metricLabelCountry = "country"
	metricLabelResult  = "result"
	metricLabelSource  = "source"
	metricLabelFamily  = "family"

	metricRunsTotal = "georoute_runs_total"
)

// metrics owns every Prometheus collector the binary exposes.
type metrics struct {
	runsTotal           *prometheus.CounterVec
	fetchesTotal        *prometheus.CounterVec
	nftAppliesTotal     *prometheus.CounterVec
	frrReloadsTotal     *prometheus.CounterVec
	skippedOverlapTotal *prometheus.CounterVec

	prefixesCount   *prometheus.GaugeVec
	lastSuccessUnix *prometheus.GaugeVec
	cacheAge        *prometheus.GaugeVec

	fetchDuration     *prometheus.HistogramVec
	nftApplyDuration  *prometheus.HistogramVec
	frrReloadDuration *prometheus.HistogramVec

	country string
}

// newMetrics constructs every collector and registers it with reg.
func newMetrics(reg prometheus.Registerer, country string) *metrics {
	m := &metrics{
		country: country,
		runsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: metricRunsTotal,
			Help: "Number of full georoute runs by result.",
		}, []string{metricLabelCountry, metricLabelResult}),
		fetchesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "georoute_fetches_total",
			Help: "Prefix feed fetch attempts by source (fresh|cache|ipintel) and result (success|error).",
		}, []string{metricLabelCountry, metricLabelSource, metricLabelResult}),
		nftAppliesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "georoute_nft_applies_total",
			Help: "nft set replacement attempts by result.",
		}, []string{metricLabelCountry, metricLabelResult}),
		frrReloadsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "georoute_frr_reloads_total",
			Help: "FRR configuration apply/reload invocations by result (success|error|rolled_back).",
		}, []string{metricLabelCountry, metricLabelResult}),
		skippedOverlapTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "georoute_skipped_overlap_total",
			Help: "Refresh ticks dropped because the previous cycle was still running.",
		}, []string{metricLabelCountry}),
		prefixesCount: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "georoute_prefixes",
			Help: "Number of prefixes in the last aggregated set by family and source.",
		}, []string{metricLabelCountry, metricLabelFamily, metricLabelSource}),
		lastSuccessUnix: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "georoute_last_success_unixtime",
			Help: "Unix timestamp of the last successful run.",
		}, []string{metricLabelCountry}),
		cacheAge: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "georoute_cache_age_seconds",
			Help: "Age of the on-disk RIPE feed cache in seconds.",
		}, []string{metricLabelCountry}),
		fetchDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "georoute_fetch_duration_seconds",
			Help:    "Duration of the prefix feed fetch (including retries and cache fallback).",
			Buckets: []float64{0.1, 0.5, 1, 2, 5, 10, 30, 60, 120},
		}, []string{metricLabelCountry, metricLabelSource}),
		nftApplyDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "georoute_nft_apply_duration_seconds",
			Help:    "Duration of the nft set replacement.",
			Buckets: []float64{0.01, 0.05, 0.1, 0.5, 1, 5, 30},
		}, []string{metricLabelCountry}),
		frrReloadDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "georoute_frr_reload_duration_seconds",
			Help:    "Duration of FRR reload or incremental vtysh invocation.",
			Buckets: []float64{0.5, 1, 2, 5, 10, 30, 60, 120, 180},
		}, []string{metricLabelCountry}),
	}

	for _, c := range []prometheus.Collector{
		m.runsTotal, m.fetchesTotal, m.nftAppliesTotal, m.frrReloadsTotal, m.skippedOverlapTotal,
		m.prefixesCount, m.lastSuccessUnix, m.cacheAge,
		m.fetchDuration, m.nftApplyDuration, m.frrReloadDuration,
	} {
		reg.MustRegister(c)
	}

	return m
}

// observeRun records a completed georoute run.
func (m *metrics) observeRun(result string, _ time.Duration) {
	m.runsTotal.WithLabelValues(m.country, result).Inc()
}

// observeFetch records a prefix feed fetch attempt.
func (m *metrics) observeFetch(source, result string, dur time.Duration) {
	m.fetchesTotal.WithLabelValues(m.country, source, result).Inc()
	m.fetchDuration.WithLabelValues(m.country, source).Observe(dur.Seconds())
}

// observeNftApply records an nft set replacement attempt.
func (m *metrics) observeNftApply(result string, dur time.Duration) {
	m.nftAppliesTotal.WithLabelValues(m.country, result).Inc()
	m.nftApplyDuration.WithLabelValues(m.country).Observe(dur.Seconds())
}

// observeFrrReload records an FRR reload or incremental apply invocation.
func (m *metrics) observeFrrReload(result string, dur time.Duration) {
	m.frrReloadsTotal.WithLabelValues(m.country, result).Inc()
	m.frrReloadDuration.WithLabelValues(m.country).Observe(dur.Seconds())
}

// setPrefixCount sets the current number of prefixes for a family.
func (m *metrics) setPrefixCount(family, source string, count int) {
	m.prefixesCount.WithLabelValues(m.country, family, source).Set(float64(count))
}

// setLastSuccess records the unix timestamp of the last successful run.
func (m *metrics) setLastSuccess(t time.Time) {
	m.lastSuccessUnix.WithLabelValues(m.country).Set(float64(t.Unix()))
}

// setCacheAge records the current cache file age in seconds.
func (m *metrics) setCacheAge(age time.Duration) {
	m.cacheAge.WithLabelValues(m.country).Set(age.Seconds())
}

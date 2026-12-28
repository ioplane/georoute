package telemetry

import (
	"fmt"

	"go.opentelemetry.io/otel/metric"
)

type instruments struct {
	runDuration       metric.Float64Histogram
	fetchDuration     metric.Float64Histogram
	nftApplyDuration  metric.Float64Histogram
	frrReloadDuration metric.Float64Histogram

	controlFailures      metric.Int64Counter
	runsTotal            metric.Int64Counter
	fetchesTotal         metric.Int64Counter
	nftAppliesTotal      metric.Int64Counter
	frrReloadsTotal      metric.Int64Counter
	skippedOverlapTotal  metric.Int64Counter
	degradedSourcesTotal metric.Int64Counter
	providerCacheStale   metric.Int64Counter
	breakerTripsTotal    metric.Int64Counter
	prefixesCount        metric.Float64Gauge
	lastSuccessUnix      metric.Float64Gauge
	cacheAge             metric.Float64Gauge
}

func (i *instruments) initMetrics(m metric.Meter) error {
	var err error
	i.controlFailures, err = m.Int64Counter(metricControlFailures)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricControlFailures, err)
	}
	i.runsTotal, err = m.Int64Counter(metricRunsTotal)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricRunsTotal, err)
	}
	i.fetchesTotal, err = m.Int64Counter(metricFetchesTotal)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricFetchesTotal, err)
	}
	i.nftAppliesTotal, err = m.Int64Counter(metricNftAppliesTotal)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricNftAppliesTotal, err)
	}
	i.frrReloadsTotal, err = m.Int64Counter(metricFrrReloadsTotal)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricFrrReloadsTotal, err)
	}
	i.skippedOverlapTotal, err = m.Int64Counter(metricSkippedOverlapTotal)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricSkippedOverlapTotal, err)
	}
	i.degradedSourcesTotal, err = m.Int64Counter(metricDegradedSrcTotal)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricDegradedSrcTotal, err)
	}
	i.providerCacheStale, err = m.Int64Counter(metricProviderCacheStale)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricProviderCacheStale, err)
	}
	i.breakerTripsTotal, err = m.Int64Counter(metricBreakerTripsTotal)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricBreakerTripsTotal, err)
	}
	return i.initMeasurements(m)
}

func (i *instruments) initMeasurements(m metric.Meter) error {
	var err error
	i.prefixesCount, err = m.Float64Gauge(metricPrefixesCount)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricPrefixesCount, err)
	}
	i.lastSuccessUnix, err = m.Float64Gauge(metricLastSuccessUnix)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricLastSuccessUnix, err)
	}
	i.cacheAge, err = m.Float64Gauge(metricCacheAge)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricCacheAge, err)
	}
	i.runDuration, err = m.Float64Histogram(metricRunDuration)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricRunDuration, err)
	}
	i.fetchDuration, err = m.Float64Histogram(metricFetchDuration)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricFetchDuration, err)
	}
	i.nftApplyDuration, err = m.Float64Histogram(metricNftApplyDuration)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricNftApplyDuration, err)
	}
	i.frrReloadDuration, err = m.Float64Histogram(metricFrrReloadDuration)
	if err != nil {
		return fmt.Errorf("instrument %s: %w", metricFrrReloadDuration, err)
	}
	return nil
}

// AttachOTLP installs a mirror before the first observation.
func (m *Metrics) AttachOTLP(o *OTLP) { m.otlp = o }

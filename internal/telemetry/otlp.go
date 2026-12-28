package telemetry

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

var errOperation = errors.New("operation failed")

// OTLP owns the providers and their shared transport.
type OTLP struct {
	instruments

	traces         *sdktrace.TracerProvider
	meters         *sdkmetric.MeterProvider
	logs           *sdklog.LoggerProvider
	logger         log.Logger
	closeTransport func() error
	stopExports    context.CancelFunc
	failed         atomic.Bool
}

func (*OTLP) String() string { return "OTLP{[REDACTED]}" }

// GoString prevents transport inspection.
func (o *OTLP) GoString() string { return o.String() }

// NewOTLP owns all three signals without installing global providers.
func NewOTLP(ctx context.Context, c OTLPConfig) (*OTLP, error) {
	c = c.defaults()
	u, cfg, headers, err := c.prepare()
	if err != nil || u == nil {
		return nil, err
	}
	o := new(OTLP)
	if c.Protocol == DefaultProtocol {
		err = o.startGRPC(ctx, c, u, cfg, headers)
	} else {
		err = o.startHTTP(ctx, c, cfg, headers)
	}
	if err != nil {
		if o.closeTransport != nil {
			err = errors.Join(err, o.closeTransport())
		}
		return nil, err
	}
	if err = o.initMetrics(o.meters.Meter(c.ServiceName)); err != nil {
		return nil, errors.Join(err, o.Shutdown(ctx))
	}
	return o, nil
}

func (o *OTLP) startGRPC(ctx context.Context, c OTLPConfig, u *url.URL, cfg *tls.Config, headers map[string]string,
) error {
	var creds credentials.TransportCredentials
	if c.Insecure {
		creds = insecure.NewCredentials()
	} else {
		creds = credentials.NewTLS(cfg)
	}
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "4317")
	}
	conn, err := grpc.NewClient("passthrough:///"+addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return errConfig
	}
	o.closeTransport = conn.Close
	traceExp, err := otlptracegrpc.New(ctx,
		otlptracegrpc.WithGRPCConn(conn), otlptracegrpc.WithCompressor("gzip"),
		otlptracegrpc.WithTimeout(c.Timeout), otlptracegrpc.WithHeaders(headers),
		otlptracegrpc.WithRetry(otlptracegrpc.RetryConfig{}))
	if err != nil {
		return errConfig
	}
	metricExp, err := otlpmetricgrpc.New(ctx,
		otlpmetricgrpc.WithGRPCConn(conn), otlpmetricgrpc.WithCompressor("gzip"),
		otlpmetricgrpc.WithTimeout(c.Timeout), otlpmetricgrpc.WithHeaders(headers),
		otlpmetricgrpc.WithRetry(otlpmetricgrpc.RetryConfig{}))
	if err != nil {
		return errors.Join(errConfig, traceExp.Shutdown(ctx))
	}
	logExp, err := otlploggrpc.New(ctx,
		otlploggrpc.WithGRPCConn(conn), otlploggrpc.WithCompressor("gzip"),
		otlploggrpc.WithTimeout(c.Timeout), otlploggrpc.WithHeaders(headers),
		otlploggrpc.WithRetry(otlploggrpc.RetryConfig{}))
	if err != nil {
		return errors.Join(errConfig, traceExp.Shutdown(ctx), metricExp.Shutdown(ctx))
	}
	o.start(ctx, c, traceExp, metricExp, logExp)
	return nil
}

func (o *OTLP) startHTTP(ctx context.Context, c OTLPConfig, cfg *tls.Config, headers map[string]string) error {
	// WithHTTPClient overrides exporter TLS options. Keep trust and redirects local.
	client := &http.Client{
		Timeout: c.Timeout, Transport: &http.Transport{TLSClientConfig: cfg},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	o.closeTransport = func() error { client.CloseIdleConnections(); return nil }
	traceExp, err := otlptracehttp.New(ctx,
		otlptracehttp.WithEndpointURL(strings.TrimSuffix(c.Endpoint, "/")+"/v1/traces"),
		otlptracehttp.WithHTTPClient(client), otlptracehttp.WithCompression(otlptracehttp.GzipCompression),
		otlptracehttp.WithTimeout(c.Timeout), otlptracehttp.WithHeaders(headers),
		otlptracehttp.WithRetry(otlptracehttp.RetryConfig{}))
	if err != nil {
		return errConfig
	}
	metricExp, err := otlpmetrichttp.New(ctx,
		otlpmetrichttp.WithEndpointURL(strings.TrimSuffix(c.Endpoint, "/")+"/v1/metrics"),
		otlpmetrichttp.WithHTTPClient(client), otlpmetrichttp.WithCompression(otlpmetrichttp.GzipCompression),
		otlpmetrichttp.WithTimeout(c.Timeout), otlpmetrichttp.WithHeaders(headers),
		otlpmetrichttp.WithRetry(otlpmetrichttp.RetryConfig{}))
	if err != nil {
		return errors.Join(errConfig, traceExp.Shutdown(ctx))
	}
	logExp, err := otlploghttp.New(ctx,
		otlploghttp.WithEndpointURL(strings.TrimSuffix(c.Endpoint, "/")+"/v1/logs"),
		otlploghttp.WithHTTPClient(client), otlploghttp.WithCompression(otlploghttp.GzipCompression),
		otlploghttp.WithTimeout(c.Timeout), otlploghttp.WithHeaders(headers),
		otlploghttp.WithRetry(otlploghttp.RetryConfig{}))
	if err != nil {
		return errors.Join(errConfig, traceExp.Shutdown(ctx), metricExp.Shutdown(ctx))
	}
	o.start(ctx, c, traceExp, metricExp, logExp)
	return nil
}

func (o *OTLP) start(ctx context.Context, c OTLPConfig,
	t sdktrace.SpanExporter, m sdkmetric.Exporter, l sdklog.Exporter,
) {
	life, cancel := context.WithCancel(context.WithoutCancel(ctx))
	o.stopExports = cancel
	// SDK background errors can contain collector responses. Report only a
	// generic failure at flush or shutdown, without changing the global handler.
	deliver := func(ctx context.Context, send func(context.Context) error) error {
		ctx, stop := context.WithCancel(ctx)
		defer stop()
		detach := context.AfterFunc(life, stop)
		defer detach()
		if life.Err() != nil || send(ctx) != nil {
			o.failed.Store(true)
		}
		return nil // fail-silent-ok: the caller receives the failure at flush or shutdown.
	}
	t = spanSink{t, deliver}
	m = metricSink{m, deliver}
	l = logSink{l, deliver}
	const maxBatch = 64
	size := min(maxBatch, c.QueueSize)
	interval := min(c.Timeout, 2*time.Second)
	attrs := []attribute.KeyValue{attribute.String("service.name", c.ServiceName)}
	if c.ServiceVersion != "" {
		attrs = append(attrs, attribute.String("service.version", c.ServiceVersion))
	}
	res := resource.NewSchemaless(attrs...)
	o.traces = sdktrace.NewTracerProvider(sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.AlwaysSample())), sdktrace.WithBatcher(t,
			sdktrace.WithMaxQueueSize(c.QueueSize), sdktrace.WithMaxExportBatchSize(size),
			sdktrace.WithExportTimeout(c.Timeout), sdktrace.WithBatchTimeout(interval)))
	o.meters = sdkmetric.NewMeterProvider(sdkmetric.WithResource(res), sdkmetric.WithReader(
		sdkmetric.NewPeriodicReader(m, sdkmetric.WithInterval(c.MetricInterval), sdkmetric.WithTimeout(c.Timeout))))
	o.logs = sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(sdklog.NewBatchProcessor(l,
		sdklog.WithMaxQueueSize(c.QueueSize), sdklog.WithExportMaxBatchSize(size),
		sdklog.WithExportTimeout(c.Timeout), sdklog.WithExportInterval(interval))))
	o.logger = o.logs.Logger(c.ServiceName)
}

// ForceFlush requests delivery of pending records.
func (o *OTLP) ForceFlush(ctx context.Context) error {
	if o == nil {
		return nil
	}
	return errors.Join(o.traces.ForceFlush(ctx), o.meters.ForceFlush(ctx), o.logs.ForceFlush(ctx), o.exportError())
}

// Shutdown drains all signals under a shared deadline.
func (o *OTLP) Shutdown(ctx context.Context) error {
	if o == nil {
		return nil
	}
	stopCancel := context.AfterFunc(ctx, o.stopExports)
	defer stopCancel()
	// Let SDK workers drain even when the caller has already canceled.
	// The shared export context interrupts in-flight transport calls.
	if ctx.Err() != nil {
		o.stopExports()
	}
	drain := context.WithoutCancel(ctx)
	results := make(chan error, 3)
	for _, stop := range []func(context.Context) error{o.traces.Shutdown, o.logs.Shutdown, o.meters.Shutdown} {
		go func() { results <- stop(drain) }()
	}
	var err error
	for range cap(results) {
		err = errors.Join(err, <-results)
	}
	o.stopExports()
	return errors.Join(ctx.Err(), err, o.closeTransport(), o.exportError())
}

// SpanAttr supplies a string attribute without exposing SDK types.
type SpanAttr struct{ Key, Value string }

func correlatedContext(ctx context.Context, tid, sid string) context.Context {
	t, err := trace.TraceIDFromHex(tid)
	s, spanErr := trace.SpanIDFromHex(sid)
	if err != nil || spanErr != nil {
		return ctx
	}
	var flags trace.TraceFlags
	if sampled, _ := TraceSampledFromContext(ctx); sampled {
		flags = trace.FlagsSampled
	}
	return trace.ContextWithRemoteSpanContext(ctx, trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: t, SpanID: s, TraceFlags: flags,
	}))
}

// StartSpan synchronizes native and local correlation identifiers.
func (o *OTLP) StartSpan(ctx context.Context, name string, attrs ...SpanAttr) (context.Context, func(error)) {
	if o == nil {
		return ctx, func(error) {}
	}
	if !trace.SpanContextFromContext(ctx).IsValid() {
		ctx = correlatedContext(ctx, TraceIDFromContext(ctx), SpanIDFromContext(ctx))
	}
	ctx, span := o.traces.Tracer(DefaultServiceName).Start(ctx, name)
	for _, a := range attrs {
		value := redactString(a.Value)
		if secretKey(a.Key) {
			value = redacted
		}
		span.SetAttributes(attribute.String(a.Key, value))
	}
	sc := span.SpanContext()
	return ContextWithTraceFlags(ctx, sc.TraceID().String(), sc.SpanID().String(), sc.IsSampled()), func(err error) {
		if err != nil {
			span.SetStatus(codes.Error, "operation failed")
			span.RecordError(errOperation)
		}
		span.End()
	}
}

var errExport = errors.New("OTLP delivery failed")

func (o *OTLP) exportError() error {
	if o.failed.Swap(false) {
		return errExport
	}
	return nil
}

type delivery func(context.Context, func(context.Context) error) error

type spanSink struct {
	sdktrace.SpanExporter

	deliver delivery
}

func (s spanSink) ExportSpans(ctx context.Context, data []sdktrace.ReadOnlySpan) error {
	return s.deliver(ctx, func(ctx context.Context) error { return s.SpanExporter.ExportSpans(ctx, data) })
}

type metricSink struct {
	sdkmetric.Exporter

	deliver delivery
}

func (s metricSink) Export(ctx context.Context, data *metricdata.ResourceMetrics) error {
	return s.deliver(ctx, func(ctx context.Context) error { return s.Exporter.Export(ctx, data) })
}

type logSink struct {
	sdklog.Exporter

	deliver delivery
}

func (s logSink) Export(ctx context.Context, data []sdklog.Record) error {
	return s.deliver(ctx, func(ctx context.Context) error { return s.Exporter.Export(ctx, data) })
}

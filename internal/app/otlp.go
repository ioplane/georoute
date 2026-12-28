package app

import (
	"context"
	"flag"
	"log/slog"
	"time"

	"github.com/ioplane/georoute/internal/telemetry"
)

func registerOTLP(fs *flag.FlagSet, c *telemetry.OTLPConfig) {
	fs.StringVar(&c.Endpoint, "otlp-endpoint", "", "OTLP collector URL (empty disables export)")
	fs.StringVar(&c.Protocol, "otlp-protocol", telemetry.DefaultProtocol, "OTLP transport (grpc or http)")
	fs.StringVar(&c.CAFile, "otlp-ca-file", "", "OTLP PEM trust bundle")
	fs.StringVar(&c.ClientCertFile, "otlp-client-cert-file", "", "OTLP client certificate chain")
	fs.StringVar(&c.ClientKeyFile, "otlp-client-key-file", "", "OTLP private client key (0600)")
	fs.StringVar(&c.HeadersFile, "otlp-headers-file", "", "OTLP key=value headers (0600)")
	fs.BoolVar(&c.Insecure, "otlp-insecure", false, "OTLP allow plaintext HTTP")
	fs.DurationVar(&c.Timeout, "otlp-timeout", telemetry.DefaultTimeout, "OTLP export timeout")
	fs.DurationVar(&c.MetricInterval, "otlp-metric-interval", telemetry.DefaultMetricInterval, "OTLP metric interval")
	fs.IntVar(&c.QueueSize, "otlp-queue-size", telemetry.DefaultQueueSize, "OTLP queue capacity per signal")
	fs.StringVar(&c.ServiceName, "otlp-service-name", telemetry.DefaultServiceName, "OTLP resource service name")
}

func (f *Flags) stopOTLP(parent context.Context, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), min(f.OTLP.Timeout, 5*time.Second))
	defer cancel()
	if err := f.otlp.Shutdown(ctx); err != nil {
		logger.Warn("OTLP export failed during shutdown")
	}
}

func (f *Flags) fetchSpan(ctx context.Context, logger *slog.Logger, source string,
) (context.Context, *slog.Logger, func(error)) {
	ctx, end := f.otlp.StartSpan(ctx, "georoute.fetch", telemetry.SpanAttr{Key: "source", Value: source})
	return ctx, f.spanLogger(ctx, logger), end
}

func (f *Flags) spanLogger(ctx context.Context, logger *slog.Logger) *slog.Logger {
	if f.otlp == nil {
		return logger
	}
	return telemetry.WithSpanID(logger, telemetry.SpanIDFromContext(ctx))
}

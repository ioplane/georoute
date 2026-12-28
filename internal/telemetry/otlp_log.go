package telemetry

import (
	"context"
	"fmt"
	"log/slog"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log"
)

func (h correlatingRedactingHandler) emit(ctx context.Context, out slog.Record, ids []slog.Attr) {
	var rec log.Record
	rec.SetTimestamp(out.Time)
	rec.SetSeverity(log.SeverityInfo + log.Severity(out.Level))
	rec.SetSeverityText(out.Level.String())
	rec.SetBody(attribute.StringValue(out.Message))
	var tid, sid, prefix string
	for _, a := range ids {
		switch a.Key {
		case logAttrTraceID:
			tid = a.Value.String()
		case logAttrSpanID:
			sid = a.Value.String()
		}
		rec.AddAttributes(attribute.String(a.Key, a.Value.String()))
	}
	for _, step := range h.steps {
		if step.group != "" {
			prefix += step.group + "."
		}
		for _, a := range step.attrs {
			addLogAttr(&rec, prefix, a)
		}
	}
	out.Attrs(func(a slog.Attr) bool { addLogAttr(&rec, prefix, a); return true })
	h.otlp.logger.Emit(correlatedContext(ctx, tid, sid), rec)
}

func addLogAttr(rec *log.Record, prefix string, a slog.Attr) {
	key := prefix + a.Key
	switch a.Value.Kind() {
	case slog.KindGroup:
		for _, child := range a.Value.Group() {
			addLogAttr(rec, key+".", child)
		}
	case slog.KindAny:
		rec.AddAttributes(attribute.String(key, redacted))
	default:
		rec.AddAttributes(attribute.String(key, a.Value.String()))
	}
}

// WithCycleSampling preserves the cycle decision for helpers that log without a context.
func (o *OTLP) WithCycleSampling(ctx context.Context, logger *slog.Logger) *slog.Logger {
	if sampled, _ := TraceSampledFromContext(ctx); o == nil || !sampled {
		return logger
	}
	return slog.New(sampledCycleHandler{logger.Handler()})
}

type sampledCycleHandler struct {
	slog.Handler
}

func (h sampledCycleHandler) Handle(ctx context.Context, r slog.Record) error {
	if _, ok := TraceSampledFromContext(ctx); !ok {
		ctx = context.WithValue(ctx, sampledKey{}, true)
	}
	if err := h.Handler.Handle(ctx, r); err != nil {
		return fmt.Errorf("log cycle: %w", err)
	}
	return nil
}

func (h sampledCycleHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.Handler = h.Handler.WithAttrs(attrs)
	return h
}

func (h sampledCycleHandler) WithGroup(name string) slog.Handler {
	h.Handler = h.Handler.WithGroup(name)
	return h
}

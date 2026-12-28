package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
)

type correlationKey string

const (
	logAttrTraceID = "trace_id"
	logAttrSpanID  = "span_id"
	traceBytes     = 16
	spanBytes      = 8
)

// NewTraceID returns a nonzero W3C trace identifier.
func NewTraceID() string {
	return randomID(traceBytes)
}

// NewSpanID returns a nonzero W3C span identifier.
func NewSpanID() string {
	return randomID(spanBytes)
}

func randomID(size int) string {
	buf := make([]byte, size)
	for {
		if _, err := rand.Read(buf); err != nil {
			panic(err)
		}
		for _, b := range buf {
			if b != 0 {
				return hex.EncodeToString(buf)
			}
		}
	}
}

// ValidTraceID checks the W3C trace identifier syntax.
func ValidTraceID(s string) bool {
	return validID(s, traceBytes)
}

// ValidSpanID checks the W3C span identifier syntax.
func ValidSpanID(s string) bool {
	return validID(s, spanBytes)
}

func validID(s string, size int) bool {
	if len(s) != hex.EncodedLen(size) {
		return false
	}
	nonzero := false
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
		nonzero = nonzero || c != '0'
	}

	return nonzero
}

func withID(ctx context.Context, key correlationKey, id string, valid bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if !valid {
		return ctx
	}

	return context.WithValue(ctx, key, id)
}

// ContextWithTrace attaches a consistent W3C trace and span pair atomically.
// If either identifier is invalid, the existing context pair stays unchanged.
func ContextWithTrace(ctx context.Context, traceID, spanID string) context.Context {
	return ContextWithTraceFlags(ctx, traceID, spanID, true)
}

type sampledKey struct{}

// TraceSampledFromContext reports the parent sampling decision and its presence.
func TraceSampledFromContext(ctx context.Context) (bool, bool) {
	if ctx == nil {
		return false, false
	}
	sampled, ok := ctx.Value(sampledKey{}).(bool)
	return sampled, ok
}

// ContextWithTraceFlags attaches a validated pair and its W3C sampling bit.
func ContextWithTraceFlags(ctx context.Context, traceID, spanID string, sampled bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if !ValidTraceID(traceID) || !ValidSpanID(spanID) {
		return ctx
	}
	ctx = context.WithValue(ctx, sampledKey{}, sampled)
	ctx = context.WithValue(ctx, correlationKey(logAttrTraceID), traceID)

	return context.WithValue(ctx, correlationKey(logAttrSpanID), spanID)
}

// ContextWithSpan changes the span without replacing the trace.
func ContextWithSpan(ctx context.Context, spanID string) context.Context {
	return withID(ctx, logAttrSpanID, spanID, ValidSpanID(spanID))
}

// ContextWithRunID attaches a nonempty cycle identifier.
func ContextWithRunID(ctx context.Context, runID string) context.Context {
	return withID(ctx, logAttrRunID, runID, runID != "")
}

func contextID(ctx context.Context, key correlationKey) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(key).(string)

	return id
}

// TraceIDFromContext returns the trace identifier or an empty string.
func TraceIDFromContext(ctx context.Context) string {
	return contextID(ctx, logAttrTraceID)
}

// SpanIDFromContext returns the span identifier or an empty string.
func SpanIDFromContext(ctx context.Context) string {
	return contextID(ctx, logAttrSpanID)
}

// RunIDFromContext returns the cycle identifier or an empty string.
func RunIDFromContext(ctx context.Context) string {
	return contextID(ctx, logAttrRunID)
}

// WithCycleCorrelation attaches the cycle identifiers to a child logger.
func WithCycleCorrelation(logger *slog.Logger, runID, traceID, spanID string) *slog.Logger {
	if runID != "" {
		logger = WithRunID(logger, runID)
	}
	if ValidTraceID(traceID) {
		logger = logger.With(slog.String(logAttrTraceID, traceID))
	}

	return WithSpanID(logger, spanID)
}

// WithSpanID tags a child logger with a valid span identifier.
func WithSpanID(logger *slog.Logger, spanID string) *slog.Logger {
	if !ValidSpanID(spanID) {
		return logger
	}

	return logger.With(slog.String(logAttrSpanID, spanID))
}

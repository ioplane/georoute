// Package telemetry implements structured slog logging, Prometheus metrics,
// loopback /live, /ready, and /metrics HTTP probes, and overlap-dropping daemon
// refresh loops.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/google/uuid"
)

const (
	// LogFormatText emits human-readable key=value slog records.
	LogFormatText = "text"
	// LogFormatJSON emits single-line JSON slog records.
	LogFormatJSON = "json"
	// DefaultLogLevel is the default minimum log level ("info").
	DefaultLogLevel = "info"

	logAttrRunID = "run_id"
	sampleLines  = 5
)

var (
	// ErrInvalidLogFormat reports an unknown --log-format value.
	ErrInvalidLogFormat = errors.New("invalid log format")
	// ErrInvalidLogLevel reports an unknown --log-level value.
	ErrInvalidLogLevel = errors.New("invalid log level")
)

// NewLogger constructs a *slog.Logger writing to w with the requested format
// ("text" or "json") and minimum level.
func NewLogger(format, level string, w io.Writer) (*slog.Logger, error) {
	return NewLoggerWithOTLP(format, level, w, nil)
}

// NewLoggerWithOTLP mirrors sanitized records after writing the local log.
func NewLoggerWithOTLP(format, level string, w io.Writer, o *OTLP) (*slog.Logger, error) {
	lvl, err := ParseLogLevel(level)
	if err != nil {
		return nil, err
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var handler slog.Handler
	switch format {
	case LogFormatText:
		handler = slog.NewTextHandler(w, opts)
	case LogFormatJSON:
		handler = slog.NewJSONHandler(w, opts)
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidLogFormat, format)
	}

	return slog.New(correlatingRedactingHandler{Handler: handler, otlp: o}), nil
}

// ParseLogLevel maps debug, info, warn/warning, and error to slog.Level.
func ParseLogLevel(s string) (slog.Level, error) {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("%w: %q (want debug|info|warn|error)", ErrInvalidLogLevel, s)
	}
}

// NewRunID generates a fresh UUIDv4 per-cycle identifier.
func NewRunID() string {
	return uuid.NewString()
}

// WithRunID returns a child logger tagging every record with run_id.
func WithRunID(logger *slog.Logger, id string) *slog.Logger {
	return logger.With(slog.String(logAttrRunID, id))
}

// PrintSample logs up to five preview lines of block at Info (when infoLevel) or Debug.
func PrintSample(logger *slog.Logger, label, block string, infoLevel bool) {
	lines := strings.SplitN(block, "\n", sampleLines+1)
	if len(lines) > sampleLines {
		lines = lines[:sampleLines]
	}
	body := strings.Join(lines, "\n")
	if infoLevel {
		logger.Info("sample", slog.String("label", label), slog.String("body", body))

		return
	}
	logger.Debug("sample", slog.String("label", label), slog.String("body", body))
}

const (
	runField = iota
	traceField
	spanField
	fieldCount
)

type handlerStep struct {
	group string
	attrs []slog.Attr
}

type correlatingRedactingHandler struct {
	slog.Handler

	otlp *OTLP

	ids    [fieldCount]slog.Attr
	steps  []handlerStep
	secret bool
}

// Inline groups share the enclosing scope and can supply correlation fields.
func collectCorrelation(ids *[fieldCount]slog.Attr, a slog.Attr, secret bool, emit func(slog.Attr)) {
	if a.Key == "" && a.Value.Kind() == slog.KindGroup {
		for _, member := range a.Value.Group() {
			collectCorrelation(ids, member, secret, emit)
		}

		return
	}
	switch a.Key {
	case logAttrRunID:
		ids[runField] = redactAttr(a, false)
	case logAttrTraceID:
		ids[traceField] = redactAttr(a, false)
	case logAttrSpanID:
		ids[spanField] = redactAttr(a, false)
	default:
		emit(redactAttr(a, secret))
	}
}

func appendStep(prev []handlerStep, step handlerStep) []handlerStep {
	next := make([]handlerStep, len(prev)+1)
	copy(next, prev)
	next[len(prev)] = step

	return next
}

func (h correlatingRedactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	child := h
	clean := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		collectCorrelation(&child.ids, a, h.secret, func(attr slog.Attr) {
			clean = append(clean, attr)
		})
	}
	if len(clean) > 0 {
		child.steps = appendStep(h.steps, handlerStep{attrs: clean})
	}

	return child
}

func (h correlatingRedactingHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	child := h
	child.steps = appendStep(h.steps, handlerStep{group: name})
	child.secret = h.secret || secretKey(name)

	return child
}

func (h correlatingRedactingHandler) Handle(ctx context.Context, record slog.Record) error {
	out := slog.NewRecord(record.Time, record.Level, redactString(record.Message), record.PC)
	current := h.ids
	record.Attrs(func(a slog.Attr) bool {
		collectCorrelation(&current, a, h.secret, func(attr slog.Attr) {
			out.AddAttrs(attr)
		})

		return true
	})

	idAttrs := make([]slog.Attr, 0, fieldCount)
	for i, key := range [...]string{logAttrRunID, logAttrTraceID, logAttrSpanID} {
		if a := current[i]; a.Key != "" {
			idAttrs = append(idAttrs, a)
		} else if id := contextID(ctx, correlationKey(key)); id != "" {
			idAttrs = append(idAttrs, slog.String(key, redactString(id)))
		}
	}

	target := h.Handler
	if len(idAttrs) > 0 {
		target = target.WithAttrs(idAttrs)
	}
	for _, step := range h.steps {
		if step.group != "" {
			target = target.WithGroup(step.group)
		} else if len(step.attrs) > 0 {
			target = target.WithAttrs(step.attrs)
		}
	}
	if err := target.Handle(ctx, out); err != nil {
		return fmt.Errorf("write log record: %w", err)
	}

	if h.otlp != nil {
		h.emit(ctx, out, idAttrs)
	}
	return nil
}

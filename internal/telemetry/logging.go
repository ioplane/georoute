// Package telemetry implements structured slog logging, Prometheus metrics,
// loopback /live, /ready, and /metrics HTTP probes, and overlap-dropping daemon
// refresh loops.
package telemetry

import (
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

	return slog.New(handler), nil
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

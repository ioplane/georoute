package controlplane

import (
	"context"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
)

// Hooks connects daemon telemetry without importing its implementation.
type Hooks struct {
	AttachTrace   func(context.Context, string, string, bool) context.Context
	OnAuthFailure func(string)
	Logger        *slog.Logger
}

var tracePattern = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$`)

func (h Hooks) trace(ctx context.Context, parent string) (context.Context, *slog.Logger) {
	logger := h.Logger
	if logger == nil {
		logger = slog.Default()
	}
	parts := tracePattern.FindStringSubmatch(parent)
	if parts == nil || strings.Trim(parts[1], "0") == "" || strings.Trim(parts[2], "0") == "" {
		return ctx, logger
	}
	if h.AttachTrace != nil {
		flags, err := strconv.ParseUint(parts[3], 16, 8)
		if err != nil {
			return ctx, logger
		}
		ctx = h.AttachTrace(ctx, parts[1], parts[2], flags&1 != 0)
	}
	return ctx, logger.With("trace_id", parts[1], "span_id", parts[2])
}

// Package sourcehttp defines transport and revalidation policy for source downloads.
package sourcehttp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Retry limits source requests within the parent run deadline.
type Retry struct {
	Now       func() time.Time
	Sleep     func(context.Context, time.Duration) error
	BaseDelay time.Duration
	Attempts  int
}

type transientError struct {
	cause error
	after string
}

func (e *transientError) Error() string { return e.cause.Error() }

func (e *transientError) Unwrap() error { return e.cause }

// Transient reports only failures classified at the HTTP boundary.
func Transient(err error) bool {
	_, ok := errors.AsType[*transientError](err)

	return ok
}

// Status preserves the adapter's typed status without exposing response headers.
func Status(resp *http.Response, cause error) error {
	const endServerErrors = 600
	code := resp.StatusCode
	if code == http.StatusRequestTimeout || code == http.StatusTooManyRequests ||
		(code >= http.StatusInternalServerError && code < endServerErrors) {
		return &transientError{cause: cause, after: resp.Header.Get("Retry-After")}
	}

	return cause
}

// TraceHandshake returns a request context and an error classifier for one HTTP attempt.
func TraceHandshake(ctx context.Context, category error) (context.Context, func(error) error) {
	var handshake atomic.Bool
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { handshake.Store(true) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			handshake.Store(err != nil)
		},
	}

	return httptrace.WithClientTrace(ctx, trace), func(err error) error {
		if handshake.Load() && !errors.Is(err, context.Canceled) {
			return fmt.Errorf("%w: TLS handshake failed", category)
		}

		return Transport(err, category)
	}
}

// Transport discards URLs and remote error strings. Unknown failures, including
// certificate errors and TLS alerts, are permanent.
func Transport(err, category error) error {
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w: %w", category, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &transientError{cause: fmt.Errorf("%w: %w", category, context.DeadlineExceeded)}
	}
	network, ok := errors.AsType[net.Error](err)
	if (ok && network.Timeout()) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return &transientError{cause: fmt.Errorf("%w: network unavailable", category)}
	}

	return fmt.Errorf("%w: HTTP transfer failed", category)
}

// Do retries only transient failures. A wait that cannot fit the budget leaves
// the original error eligible for stale fallback while the parent is active.
func (r Retry) Do(ctx context.Context, request func() error) error {
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("before request: %w", err)
		}
		err := request()
		if cancelErr := ctx.Err(); cancelErr != nil {
			return fmt.Errorf("during request: %w", cancelErr)
		}
		failure, ok := errors.AsType[*transientError](err)
		if !ok || attempt >= r.Attempts {
			return err
		}
		now := time.Now()
		if r.Now != nil {
			now = r.Now()
		}
		delay, delayErr := r.delay(attempt, failure.after, now)
		if delayErr != nil {
			return delayErr
		}
		if !fitsBudget(ctx, now, delay) {
			return err
		}
		Logger(ctx).InfoContext(ctx, "fetch retry", slog.Int("attempt", attempt+1), slog.Duration("backoff", delay))
		if waitErr := r.wait(ctx, delay); waitErr != nil {
			return fmt.Errorf("retry wait: %w", waitErr)
		}
	}
}

func fitsBudget(ctx context.Context, now time.Time, delay time.Duration) bool {
	if deadline, ok := ctx.Deadline(); ok {
		return delay < deadline.Sub(now)
	}
	const maxUnboundedWait = 24 * time.Hour

	return delay <= maxUnboundedWait
}

func (r Retry) wait(ctx context.Context, delay time.Duration) error {
	if r.Sleep != nil {
		return r.Sleep(ctx, delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("backoff: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

func (r Retry) delay(attempt int, header string, now time.Time) (time.Duration, error) {
	const jitterMillis = 256
	random, err := rand.Int(rand.Reader, big.NewInt(jitterMillis))
	if err != nil {
		return 0, fmt.Errorf("retry jitter: %w", err)
	}
	jitter := (time.Duration(random.Int64()) + 1) * time.Millisecond
	if r.BaseDelay > math.MaxInt64/time.Duration(attempt) {
		return math.MaxInt64, nil
	}
	delay := max(time.Duration(attempt)*r.BaseDelay, retryAfter(header, now))
	if delay > math.MaxInt64-jitter {
		return math.MaxInt64, nil
	}

	return delay + jitter, nil
}

func retryAfter(header string, now time.Time) time.Duration {
	if header == "" {
		return 0
	}
	if strings.Trim(header, "0123456789") == "" {
		const decimal, bits = 10, 64
		seconds, err := strconv.ParseInt(header, decimal, bits)
		if err != nil || seconds > math.MaxInt64/int64(time.Second) {
			return math.MaxInt64
		}

		return time.Duration(seconds) * time.Second
	}
	date, err := http.ParseTime(header)
	if err != nil {
		date, err = time.Parse(time.RFC1123, header)
	}
	if err != nil {
		return 0 // fail-silent-ok: ignore invalid advisory headers and use local backoff
	}

	return max(0, date.Sub(now))
}

type loggerKey struct{}

// WithLogger scopes source diagnostics to the calling runtime.
func WithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	return context.WithValue(ctx, loggerKey{}, logger)
}

// Logger returns the runtime logger or the default for standalone callers.
func Logger(ctx context.Context) *slog.Logger {
	if logger, ok := ctx.Value(loggerKey{}).(*slog.Logger); ok {
		return logger
	}
	return slog.Default()
}

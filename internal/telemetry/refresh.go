package telemetry

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// TickerFactory abstracts time.NewTicker so unit tests drive RefreshLoop with
// deterministic channels instead of wall-clock sleeps.
type TickerFactory func(d time.Duration) (<-chan time.Time, func())

// DefaultTickerFactory wraps time.NewTicker for production use.
func DefaultTickerFactory(d time.Duration) (<-chan time.Time, func()) {
	t := time.NewTicker(d)

	return t.C, t.Stop
}

// RefreshLoop runs work once immediately, then on every tick from tf until ctx
// is cancelled. Overlapping ticks are dropped and counted via Metrics.
func RefreshLoop(
	ctx context.Context,
	interval time.Duration,
	work func(context.Context),
	tf TickerFactory,
	logger *slog.Logger,
	m *Metrics,
) error {
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	runOnce := func() {
		if !mu.TryLock() {
			if m != nil {
				m.IncSkippedOverlapContext(ctx)
			}
			logger.Warn("skip overlap — previous cycle still running")

			return
		}
		defer mu.Unlock()
		work(ctx)
	}
	if interval == 0 {
		runOnce()

		return nil
	}
	dispatch := func() {
		wg.Go(runOnce)
	}
	dispatch()
	ch, stop := tf(interval)
	defer stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()

			return nil
		case <-ch:
			dispatch()
		}
	}
}

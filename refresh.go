package main

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// tickerFactory abstracts time.NewTicker so tests can drive the loop
// with a hand-pushed channel and avoid wall-clock waits. Returned
// stop func reclaims the ticker; callers must call it once.
type tickerFactory func(d time.Duration) (<-chan time.Time, func())

// defaultTickerFactory wraps time.NewTicker for production use.
func defaultTickerFactory(d time.Duration) (<-chan time.Time, func()) {
	t := time.NewTicker(d)

	return t.C, t.Stop
}

// refreshLoop runs the work function once immediately, then (if
// interval > 0) on every tick from tf until ctx is cancelled. A tick
// that arrives while a previous cycle is still running is dropped and
// counted via metrics.skippedOverlapTotal.
func refreshLoop(
	ctx context.Context,
	interval time.Duration,
	work func(context.Context),
	tf tickerFactory,
	logger *slog.Logger,
	m *metrics,
) error {
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	runOnce := func() {
		if !mu.TryLock() {
			if m != nil {
				m.skippedOverlapTotal.WithLabelValues(m.country).Inc()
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

package controlplane

import (
	"sync"
	"time"
)

const requestsPerSecond = 20

type bucket struct {
	last   time.Time
	tokens float64
}

type limiter struct {
	byPrincipal map[string]bucket
	mu          sync.Mutex
}

func (l *limiter) allow(id string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.byPrincipal[id]
	if !ok {
		b.tokens = requestsPerSecond
	} else {
		b.tokens = min(requestsPerSecond, b.tokens+max(0, now.Sub(b.last).Seconds())*requestsPerSecond)
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	b.last = now
	l.byPrincipal[id] = b
	return true
}

package ratelimit

import (
	"sync"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
)

const DefaultMaxEntries = 20000

type key struct {
	srcIP    string
	protocol string
	engine   string
	ruleID   string
}

type entry struct {
	lastEmitted time.Time
	suppressed  int
}

// Limiter deduplicates repeated events per (src_ip, protocol, engine, rule_id)
// within a configurable time window and tracks suppressed counts.
type Limiter struct {
	window     time.Duration
	maxEntries int
	now        func() time.Time

	mu      sync.Mutex
	entries map[key]*entry
	lastGC  time.Time
}

// New creates a Limiter. A non-positive window disables suppression.
func New(window time.Duration, maxEntries int) *Limiter {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	return &Limiter{
		window:     window,
		maxEntries: maxEntries,
		now:        time.Now,
		entries:    make(map[key]*entry),
		lastGC:     time.Now(),
	}
}

// Allow decides whether ev should be emitted now.
// When allowed is true, suppressed contains the count of events suppressed since the previous emission.
func (l *Limiter) Allow(ev event.Event) (allowed bool, suppressed int) {
	if l.window <= 0 {
		return true, 0
	}

	now := l.now()
	k := key{
		srcIP:    ev.SrcIP,
		protocol: ev.Protocol,
		engine:   ev.Engine,
		ruleID:   ev.RuleID,
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeGC(now)

	e, ok := l.entries[k]
	if !ok {
		if len(l.entries) >= l.maxEntries {
			l.evictExpiredOrOldest(now)
		}
		l.entries[k] = &entry{lastEmitted: now}
		return true, 0
	}

	if now.Sub(e.lastEmitted) >= l.window {
		sup := e.suppressed
		e.suppressed = 0
		e.lastEmitted = now
		return true, sup
	}

	e.suppressed++
	return false, 0
}

// Len returns the current number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

func (l *Limiter) maybeGC(now time.Time) {
	gcInterval := l.window * 2
	if gcInterval < time.Minute {
		gcInterval = time.Minute
	}
	if now.Sub(l.lastGC) < gcInterval {
		return
	}
	l.lastGC = now
	cutoff := now.Add(-gcInterval)
	for k, e := range l.entries {
		if e.lastEmitted.Before(cutoff) {
			delete(l.entries, k)
		}
	}
}

func (l *Limiter) evictExpiredOrOldest(now time.Time) {
	cutoff := now.Add(-l.window)
	for k, e := range l.entries {
		if e.lastEmitted.Before(cutoff) {
			delete(l.entries, k)
		}
	}
	if len(l.entries) < l.maxEntries {
		return
	}
	// Evict oldest entry to guarantee bounded memory.
	var oldestKey key
	var oldestTime time.Time
	first := true
	for k, e := range l.entries {
		if first || e.lastEmitted.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.lastEmitted
			first = false
		}
	}
	if !first {
		delete(l.entries, oldestKey)
	}
}

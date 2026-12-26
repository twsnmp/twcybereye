package reporter

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
)

const DefaultQueueSize = 2048

// Sink delivers normalized events to a single destination.
type Sink interface {
	Send(ctx context.Context, ev event.Event) error
	Close() error
}

// MultiReporter fans out events asynchronously to all configured Sinks.
type MultiReporter struct {
	sinks     []Sink
	ch        chan event.Event
	wg        sync.WaitGroup
	closeOnce sync.Once
	closed    atomic.Bool
	dropped   atomic.Uint64
	mu        sync.RWMutex
}

// NewMultiReporter creates a buffered asynchronous fan-out reporter.
func NewMultiReporter(queueSize int, sinks ...Sink) *MultiReporter {
	if queueSize <= 0 {
		queueSize = DefaultQueueSize
	}
	filtered := make([]Sink, 0, len(sinks))
	for _, s := range sinks {
		if s != nil {
			filtered = append(filtered, s)
		}
	}
	r := &MultiReporter{
		sinks: filtered,
		ch:    make(chan event.Event, queueSize),
	}
	r.wg.Add(1)
	go r.worker()
	return r
}

// Emit enqueues an event without blocking the caller.
func (r *MultiReporter) Emit(ev event.Event) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed.Load() {
		return
	}
	ev.Normalize()
	select {
	case r.ch <- ev:
	default:
		r.dropped.Add(1)
	}
}

// Dropped returns the number of events dropped due to a full queue.
func (r *MultiReporter) Dropped() uint64 {
	return r.dropped.Load()
}

func (r *MultiReporter) worker() {
	defer r.wg.Done()
	for ev := range r.ch {
		for _, s := range r.sinks {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = s.Send(ctx, ev)
			cancel()
		}
	}
}

// Close flushes all queued events and closes every registered Sink.
func (r *MultiReporter) Close() error {
	var firstErr error
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed.Store(true)
		close(r.ch)
		r.mu.Unlock()

		r.wg.Wait()
		for _, s := range r.sinks {
			if err := s.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

package sensor

import (
	"context"
	"fmt"
	"sync"
)

// Runner represents a protocol sensor managed by Manager.
type Runner interface {
	Run(ctx context.Context) error
}

type namedRunner struct {
	name   string
	runner Runner
}

// Manager coordinates concurrent startup and graceful shutdown of protocol sensors.
type Manager struct {
	runners []namedRunner
}

// NewManager creates an empty sensor Manager.
func NewManager() *Manager {
	return &Manager{}
}

// Add registers a named sensor runner.
func (m *Manager) Add(name string, r Runner) {
	if r == nil {
		return
	}
	m.runners = append(m.runners, namedRunner{name: name, runner: r})
}

// Run starts all registered sensors and waits until ctx is canceled or a sensor returns an error.
func (m *Manager) Run(ctx context.Context) error {
	if len(m.runners) == 0 {
		<-ctx.Done()
		return nil
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)

	for _, nr := range m.runners {
		wg.Add(1)
		go func(item namedRunner) {
			defer wg.Done()
			if err := item.runner.Run(runCtx); err != nil {
				errOnce.Do(func() {
					firstErr = fmt.Errorf("sensor %s: %w", item.name, err)
					cancel()
				})
			}
		}(nr)
	}

	wg.Wait()
	return firstErr
}

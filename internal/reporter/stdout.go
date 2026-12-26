package reporter

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/twsnmp/twcybereye/internal/event"
)

// StdoutSink writes one line per event (JSON or KV) to a writer.
type StdoutSink struct {
	w      io.Writer
	format string
	mu     sync.Mutex
}

// NewStdoutSink creates a StdoutSink writing to w (defaults to os.Stdout).
func NewStdoutSink(w io.Writer, format string) *StdoutSink {
	if w == nil {
		w = os.Stdout
	}
	if format == "" {
		format = "json"
	}
	return &StdoutSink{w: w, format: format}
}

func (s *StdoutSink) Send(_ context.Context, ev event.Event) error {
	line, err := formatPayload(ev, s.format)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = fmt.Fprintf(s.w, "%s\n", line)
	return err
}

func (s *StdoutSink) Close() error {
	return nil
}

func formatPayload(ev event.Event, format string) (string, error) {
	if format == "kv" {
		return ev.ToKV(), nil
	}
	b, err := ev.ToJSON()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

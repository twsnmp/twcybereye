package enrich

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
)

type mockPTRResolver struct {
	calls atomic.Int32
	delay time.Duration
	name  string
}

func (m *mockPTRResolver) LookupAddr(ctx context.Context, _ string) ([]string, error) {
	m.calls.Add(1)
	if m.delay > 0 {
		select {
		case <-time.After(m.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if m.name == "" {
		return nil, nil
	}
	return []string{m.name}, nil
}

func TestEnricherCacheHit(t *testing.T) {
	resolver := &mockPTRResolver{name: "scanner.example.net."}
	out := make(chan event.Event, 4)

	enr, err := New(Options{
		EnablePTR:   true,
		PTRResolver: resolver,
		CacheSize:   100,
		CacheTTL:    time.Hour,
		Workers:     1,
		Next:        func(ev event.Event) { out <- ev },
	})
	if err != nil {
		t.Fatalf("New enricher failed: %v", err)
	}
	defer enr.Close()

	ev := event.New("ssh", 2222, "203.0.113.45", 50000)
	enr.Enqueue(ev)
	enr.Enqueue(ev)

	for i := range 2 {
		select {
		case got := <-out:
			if got.Attacker == nil || got.Attacker.PTR != "scanner.example.net" {
				t.Fatalf("event %d PTR = %+v, want scanner.example.net", i, got.Attacker)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for enriched event %d", i)
		}
	}

	if calls := resolver.calls.Load(); calls != 1 {
		t.Errorf("PTR lookup calls = %d, want 1 (cached)", calls)
	}
}

func TestEnricherTimeoutDoesNotBlock(t *testing.T) {
	resolver := &mockPTRResolver{delay: 500 * time.Millisecond, name: "slow.example.net."}
	out := make(chan event.Event, 2)

	enr, err := New(Options{
		EnablePTR:   true,
		PTRTimeout:  30 * time.Millisecond,
		PTRResolver: resolver,
		Workers:     1,
		Next:        func(ev event.Event) { out <- ev },
	})
	if err != nil {
		t.Fatalf("New enricher failed: %v", err)
	}
	defer enr.Close()

	start := time.Now()
	enr.Enqueue(event.New("http", 80, "198.51.100.1", 1234))

	select {
	case got := <-out:
		if time.Since(start) > 300*time.Millisecond {
			t.Errorf("enrichment took too long: %v", time.Since(start))
		}
		if got.Attacker != nil && got.Attacker.PTR != "" {
			t.Errorf("expected empty PTR on timeout, got %q", got.Attacker.PTR)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event")
	}
}

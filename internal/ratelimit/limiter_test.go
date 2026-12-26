package ratelimit

import (
	"testing"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
)

func TestLimiterDeduplicationAndSuppressedCount(t *testing.T) {
	now := time.Date(2026, 12, 27, 5, 0, 0, 0, time.UTC)
	lim := New(10*time.Second, 100)
	lim.now = func() time.Time { return now }

	ev := event.Event{
		SrcIP:    "203.0.113.10",
		Protocol: "ssh",
		Engine:   "honeypot",
		RuleID:   "ssh-password-auth",
	}

	if ok, sup := lim.Allow(ev); !ok || sup != 0 {
		t.Fatalf("first Allow = (%v, %d), want (true, 0)", ok, sup)
	}

	// Within 10s window: suppressed.
	now = now.Add(3 * time.Second)
	if ok, _ := lim.Allow(ev); ok {
		t.Fatal("expected second event within window to be suppressed")
	}
	now = now.Add(3 * time.Second)
	if ok, _ := lim.Allow(ev); ok {
		t.Fatal("expected third event within window to be suppressed")
	}

	// Different rule_id from same IP should not be suppressed.
	other := ev
	other.RuleID = "sigma-ssh-malware"
	if ok, sup := lim.Allow(other); !ok || sup != 0 {
		t.Fatalf("different rule Allow = (%v, %d), want (true, 0)", ok, sup)
	}

	// After window expires: allowed with suppressed=2.
	now = now.Add(5 * time.Second)
	if ok, sup := lim.Allow(ev); !ok || sup != 2 {
		t.Fatalf("post-window Allow = (%v, %d), want (true, 2)", ok, sup)
	}
}

func TestLimiterBoundedMaxEntries(t *testing.T) {
	lim := New(10*time.Second, 2)
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		lim.Allow(event.Event{SrcIP: ip, Protocol: "http", Engine: "coraza", RuleID: "r1"})
	}
	if lim.Len() > 2 {
		t.Errorf("Len() = %d, want <= 2", lim.Len())
	}
}

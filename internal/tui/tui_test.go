package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/twsnmp/twcybereye/internal/event"
)

func TestModelRingBufferFilterPauseAndDetail(t *testing.T) {
	m := newModel(Options{
		Version:   "v0.1.0",
		Ports:     []string{"443", "2222"},
		MaxEvents: 5,
	}, nil)

	// Push 8 events; ring buffer should cap at 5 while totalEvents tracks 8.
	for i := range 8 {
		ev := event.New("ssh", 2222, "203.0.113.45", 40000+i)
		ev.RuleID = "ssh-password-auth"
		ev.RuleTitle = "SSH Auth"
		ev.Severity = "high"
		ev.Attacker = &event.AttackerInfo{Country: "US", PTR: "scanner.example.net"}
		ev.Detail = map[string]any{"username": "root", "password": "secret"}
		updated, _ := m.Update(eventMsg(ev))
		m = updated.(Model)
	}

	if m.totalEvents != 8 {
		t.Errorf("totalEvents = %d, want 8", m.totalEvents)
	}
	if len(m.events) != 5 {
		t.Errorf("ring buffer len = %d, want 5", len(m.events))
	}

	// Render dashboard view (includes ntcharts sparkline).
	updated, _ := m.Update(tickMsg(time.Now()))
	m = updated.(Model)
	view := m.View()
	if !strings.Contains(view, "twCyberEye v0.1.0") || !strings.Contains(view, "203.0.113.45") {
		t.Errorf("unexpected dashboard view:\n%s", view)
	}

	// Open detail modal with Enter.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(Model)
	if !m.showDetail {
		t.Fatal("expected showDetail=true after Enter")
	}
	detailView := m.View()
	if !strings.Contains(detailView, "scanner.example.net") {
		t.Errorf("detail view missing PTR:\n%s", detailView)
	}

	// Close detail modal with Esc.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = updated.(Model)
	if m.showDetail {
		t.Fatal("expected showDetail=false after Esc")
	}

	// Toggle pause ('p') and verify new events don't alter displayed buffer while totalEvents increments.
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
	m = updated.(Model)
	if !m.paused {
		t.Fatal("expected paused=true")
	}
	httpEv := event.New("https", 443, "198.51.100.2", 55555)
	httpEv.RuleID = "coraza-942100"
	updated, _ = m.Update(eventMsg(httpEv))
	m = updated.(Model)
	if m.totalEvents != 9 {
		t.Errorf("totalEvents while paused = %d, want 9", m.totalEvents)
	}
	if m.events[0].Protocol == "https" {
		t.Errorf("paused buffer should not prepend new event")
	}

	// Clear ('c').
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m = updated.(Model)
	if m.totalEvents != 0 || len(m.events) != 0 {
		t.Errorf("expected empty state after clear, got total=%d len=%d", m.totalEvents, len(m.events))
	}
}

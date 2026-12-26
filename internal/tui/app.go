package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/twsnmp/twcybereye/internal/event"
)

const (
	DefaultMaxEvents = 2000
	rateWindowSlots  = 24
)

// Options configures the Bubble Tea TUI dashboard.
type Options struct {
	Version   string
	Ports     []string
	MaxEvents int
}

type eventMsg event.Event
type tickMsg time.Time

// Sink adapts the TUI event channel to reporter.Sink without writing to stdout/stderr.
type Sink struct {
	ch chan event.Event
}

// Send forwards an event to the TUI without blocking the reporter worker.
func (s *Sink) Send(_ context.Context, ev event.Event) error {
	select {
	case s.ch <- ev:
	default:
	}
	return nil
}

// Close satisfies reporter.Sink.
func (s *Sink) Close() error {
	return nil
}

// App manages the Bubble Tea program and its event channel.
type App struct {
	opts Options
	ch   chan event.Event
	sink *Sink
}

// NewApp initializes a TUI App and its non-blocking event Sink.
func NewApp(opts Options) *App {
	if opts.MaxEvents <= 0 {
		opts.MaxEvents = DefaultMaxEvents
	}
	ch := make(chan event.Event, 512)
	return &App{
		opts: opts,
		ch:   ch,
		sink: &Sink{ch: ch},
	}
}

// Sink returns a reporter.Sink that routes events into the TUI dashboard.
func (a *App) Sink() *Sink {
	return a.sink
}

// Run launches the interactive full-screen TUI and restores terminal state on exit.
func (a *App) Run(ctx context.Context) error {
	m := newModel(a.opts, a.ch)
	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithContext(ctx))
	_, err := p.Run()
	return err
}

// Model is the Bubble Tea state model for twCyberEye.
type Model struct {
	opts           Options
	evCh           <-chan event.Event
	startTime      time.Time
	now            time.Time
	width          int
	height         int
	events         []event.Event // newest first, bounded by opts.MaxEvents
	totalEvents    int
	protoCounts    map[string]int
	attackerCounts map[string]int
	ruleCounts     map[string]int
	rateBuckets    []float64
	currentBucket  int

	cursor     int
	paused     bool
	filtering  bool
	filterText string
	filterIn   textinput.Model
	showDetail bool
	detailVP   viewport.Model
	activePane int // 0 = events, 1 = stats
}

func newModel(opts Options, evCh <-chan event.Event) Model {
	if opts.MaxEvents <= 0 {
		opts.MaxEvents = DefaultMaxEvents
	}
	ti := textinput.New()
	ti.Placeholder = "protocol, IP, rule, user..."
	ti.CharLimit = 64
	ti.Width = 32

	vp := viewport.New(76, 18)

	now := time.Now()
	return Model{
		opts:           opts,
		evCh:           evCh,
		startTime:      now,
		now:            now,
		width:          100,
		height:         30,
		protoCounts:    make(map[string]int),
		attackerCounts: make(map[string]int),
		ruleCounts:     make(map[string]int),
		rateBuckets:    make([]float64, rateWindowSlots),
		filterIn:       ti,
		detailVP:       vp,
	}
}

func (m Model) Init() tea.Cmd {
	return tea.Batch(waitEventCmd(m.evCh), tickCmd())
}

func waitEventCmd(ch <-chan event.Event) tea.Cmd {
	if ch == nil {
		return nil
	}
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return tea.Quit()
		}
		return eventMsg(ev)
	}
}

func tickCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		vpW := max(40, m.width-10)
		vpH := max(10, m.height-8)
		m.detailVP.Width = vpW
		m.detailVP.Height = vpH
		return m, nil

	case tickMsg:
		m.now = time.Time(msg)
		// Shift rate sparkline buckets every tick.
		if len(m.rateBuckets) == rateWindowSlots {
			copy(m.rateBuckets, m.rateBuckets[1:])
			m.rateBuckets[rateWindowSlots-1] = float64(m.currentBucket)
			m.currentBucket = 0
		}
		return m, tickCmd()

	case eventMsg:
		ev := event.Event(msg)
		m.addEvent(ev)
		return m, waitEventCmd(m.evCh)

	case tea.KeyMsg:
		if m.filtering {
			switch msg.String() {
			case "enter":
				m.filtering = false
				m.filterText = strings.TrimSpace(m.filterIn.Value())
				m.filterIn.Blur()
				m.cursor = 0
				return m, nil
			case "esc":
				m.filtering = false
				m.filterIn.SetValue(m.filterText)
				m.filterIn.Blur()
				return m, nil
			}
			var cmd tea.Cmd
			m.filterIn, cmd = m.filterIn.Update(msg)
			m.filterText = strings.TrimSpace(m.filterIn.Value())
			m.cursor = 0
			return m, cmd
		}

		if m.showDetail {
			switch msg.String() {
			case "esc", "enter", "q":
				m.showDetail = false
				return m, nil
			case "ctrl+c":
				return m, tea.Quit
			default:
				var cmd tea.Cmd
				m.detailVP, cmd = m.detailVP.Update(msg)
				return m, cmd
			}
		}

		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "p":
			m.paused = !m.paused
			return m, nil
		case "c":
			m.clear()
			return m, nil
		case "tab":
			m.activePane = (m.activePane + 1) % 2
			return m, nil
		case "/":
			m.filtering = true
			m.filterIn.Focus()
			return m, textinput.Blink
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
			return m, nil
		case "down", "j":
			filtered := m.filteredEvents()
			if m.cursor < len(filtered)-1 {
				m.cursor++
			}
			return m, nil
		case "enter":
			filtered := m.filteredEvents()
			if len(filtered) > 0 && m.cursor >= 0 && m.cursor < len(filtered) {
				m.detailVP.SetContent(renderDetailContent(filtered[m.cursor]))
				m.detailVP.GotoTop()
				m.showDetail = true
			}
			return m, nil
		}
	}
	return m, nil
}

func (m *Model) addEvent(ev event.Event) {
	m.totalEvents++
	m.currentBucket++

	proto := strings.ToUpper(ev.Protocol)
	if proto == "" {
		proto = "UNKNOWN"
	}
	m.protoCounts[proto]++

	attackerKey := ev.SrcIP
	if ev.Attacker != nil && ev.Attacker.Country != "" {
		attackerKey = fmt.Sprintf("%s (%s)", ev.SrcIP, ev.Attacker.Country)
	}
	if attackerKey != "" {
		m.attackerCounts[attackerKey]++
	}

	ruleKey := ev.RuleID
	if u, ok := ev.Detail["username"].(string); ok && u != "" {
		if p, ok2 := ev.Detail["password"].(string); ok2 && p != "" {
			ruleKey = u + " / " + p
		}
	}
	if ruleKey != "" {
		m.ruleCounts[ruleKey]++
	}

	if m.paused {
		return
	}

	// Prepend newest event while enforcing ring buffer cap.
	m.events = append([]event.Event{ev}, m.events...)
	if len(m.events) > m.opts.MaxEvents {
		m.events = m.events[:m.opts.MaxEvents]
	}
}

func (m *Model) clear() {
	m.events = nil
	m.totalEvents = 0
	m.currentBucket = 0
	m.protoCounts = make(map[string]int)
	m.attackerCounts = make(map[string]int)
	m.ruleCounts = make(map[string]int)
	for i := range m.rateBuckets {
		m.rateBuckets[i] = 0
	}
	m.cursor = 0
}

func (m Model) filteredEvents() []event.Event {
	if m.filterText == "" {
		return m.events
	}
	needle := strings.ToLower(m.filterText)
	out := make([]event.Event, 0, len(m.events))
	for _, ev := range m.events {
		if matchesFilter(ev, needle) {
			out = append(out, ev)
		}
	}
	return out
}

func matchesFilter(ev event.Event, needle string) bool {
	if strings.Contains(strings.ToLower(ev.Protocol), needle) ||
		strings.Contains(strings.ToLower(ev.SrcIP), needle) ||
		strings.Contains(strings.ToLower(ev.RuleID), needle) ||
		strings.Contains(strings.ToLower(ev.RuleTitle), needle) ||
		strings.Contains(strings.ToLower(ev.Severity), needle) {
		return true
	}
	if ev.Attacker != nil && strings.Contains(strings.ToLower(ev.Attacker.Country), needle) {
		return true
	}
	for _, v := range ev.Detail {
		if strings.Contains(strings.ToLower(fmt.Sprint(v)), needle) {
			return true
		}
	}
	return false
}

package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/NimbleMarkets/ntcharts/sparkline"
	"github.com/charmbracelet/lipgloss"
	"github.com/twsnmp/twcybereye/internal/event"
)

var (
	headerStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#00E5FF")).
			Background(lipgloss.Color("#1A1E2E")).
			Padding(0, 1)

	footerStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#A6ACCD")).
			Background(lipgloss.Color("#1A1E2E")).
			Padding(0, 1)

	panelStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#3B4261")).
			Padding(0, 1)

	activePanelStyle = lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(lipgloss.Color("#00E5FF")).
				Padding(0, 1)

	sectionTitleStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("#7AA2F7"))

	selectedRowStyle = lipgloss.NewStyle().
				Bold(true).
				Background(lipgloss.Color("#283457")).
				Foreground(lipgloss.Color("#FFFFFF"))

	sevCriticalStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#F7768E"))
	sevHighStyle     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FF9E64"))
	sevMediumStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#E0AF68"))
	sevLowStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("#7DCFFF"))
	sevInfoStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#C0CAF5"))
)

// View renders the full-screen twlogeye/twsla-style dashboard or detail modal.
func (m Model) View() string {
	if m.showDetail {
		return renderDetailModal(m.detailVP, m.width)
	}

	w := max(80, m.width)
	h := max(20, m.height)

	header := m.renderHeader(w)
	footer := m.renderFooter(w)

	bodyHeight := max(10, h-4)
	leftWidth := 30
	if w < 90 {
		leftWidth = 26
	}
	rightWidth := max(40, w-leftWidth-4)

	leftStyle := panelStyle
	rightStyle := activePanelStyle
	if m.activePane == 1 {
		leftStyle = activePanelStyle
		rightStyle = panelStyle
	}

	leftPane := leftStyle.Width(leftWidth).Height(bodyHeight).Render(m.renderStatsPane(leftWidth - 4))
	rightPane := rightStyle.Width(rightWidth).Height(bodyHeight).Render(m.renderEventsPane(rightWidth-4, bodyHeight-2))

	body := lipgloss.JoinHorizontal(lipgloss.Top, leftPane, rightPane)
	return lipgloss.JoinVertical(lipgloss.Left, header, body, footer)
}

func (m Model) renderHeader(width int) string {
	up := m.now.Sub(m.startTime).Truncate(time.Second)
	mins := m.now.Sub(m.startTime).Minutes()
	ratePerMin := 0
	if mins > 0.05 {
		ratePerMin = int(float64(m.totalEvents) / mins)
	} else {
		ratePerMin = m.totalEvents
	}
	ports := strings.Join(m.opts.Ports, ",")
	if ports == "" {
		ports = "-"
	}
	status := ""
	if m.paused {
		status = " [PAUSED]"
	}
	text := fmt.Sprintf("twCyberEye %s | Up: %s | Ports: %s | %d evt (%d/m)%s",
		m.opts.Version, formatDuration(up), ports, m.totalEvents, ratePerMin, status)
	return headerStyle.Width(width).Render(truncate(text, width-2))
}

func (m Model) renderFooter(width int) string {
	if m.filtering {
		return footerStyle.Width(width).Render("Filter: " + m.filterIn.View() + "  (Enter:Apply  Esc:Cancel)")
	}
	extra := ""
	if m.filterText != "" {
		extra = fmt.Sprintf("  | Filter=%q", m.filterText)
	}
	help := "[q]Quit  [Enter]Detail  [/]Filter  [p]Pause  [c]Clear  [Tab]Pane" + extra
	return footerStyle.Width(width).Render(truncate(help, width-2))
}

func (m Model) renderStatsPane(innerW int) string {
	var b strings.Builder

	// Event rate sparkline via ntcharts.
	b.WriteString(sectionTitleStyle.Render("[Event Rate]"))
	b.WriteByte('\n')
	sl := sparkline.New(max(10, innerW), 2)
	sl.PushAll(m.rateBuckets)
	sl.Draw()
	b.WriteString(sl.View())
	b.WriteString("\n\n")

	// Protocols
	b.WriteString(sectionTitleStyle.Render("[Protocols]"))
	b.WriteByte('\n')
	for _, kv := range topN(m.protoCounts, 5) {
		fmt.Fprintf(&b, " %-7s: %5d\n", truncate(kv.k, 7), kv.v)
	}
	if len(m.protoCounts) == 0 {
		b.WriteString(" (none)\n")
	}

	b.WriteByte('\n')
	b.WriteString(sectionTitleStyle.Render("[Top Attackers]"))
	b.WriteByte('\n')
	for _, kv := range topN(m.attackerCounts, 5) {
		fmt.Fprintf(&b, " %-*s %4d\n", max(8, innerW-6), truncate(kv.k, max(8, innerW-6)), kv.v)
	}
	if len(m.attackerCounts) == 0 {
		b.WriteString(" (none)\n")
	}

	b.WriteByte('\n')
	b.WriteString(sectionTitleStyle.Render("[Top Rules / Creds]"))
	b.WriteByte('\n')
	for _, kv := range topN(m.ruleCounts, 5) {
		fmt.Fprintf(&b, " %-*s %4d\n", max(8, innerW-6), truncate(kv.k, max(8, innerW-6)), kv.v)
	}
	if len(m.ruleCounts) == 0 {
		b.WriteString(" (none)\n")
	}

	return b.String()
}

func (m Model) renderEventsPane(innerW, maxRows int) string {
	var b strings.Builder
	b.WriteString(sectionTitleStyle.Render("[Realtime Attack Events] (↑/↓:Select Enter:Detail)"))
	b.WriteByte('\n')
	b.WriteString(fmt.Sprintf("%-8s %-6s %-19s %-5s %s\n", "TIME", "PROTO", "SRC_IP (CC)", "SEV", "SUMMARY"))

	filtered := m.filteredEvents()
	visibleRows := max(1, maxRows-2)
	start := 0
	if m.cursor >= visibleRows {
		start = m.cursor - visibleRows + 1
	}
	end := min(len(filtered), start+visibleRows)

	summaryW := max(10, innerW-42)
	for i := start; i < end; i++ {
		ev := filtered[i]
		ts := ev.Timestamp.Local().Format("15:04:05")
		proto := strings.ToUpper(truncate(ev.Protocol, 6))
		ipCol := ev.SrcIP
		if ev.Attacker != nil && ev.Attacker.Country != "" {
			ipCol = fmt.Sprintf("%s %s", ev.SrcIP, ev.Attacker.Country)
		}
		sevStr := shortSev(ev.Severity)
		summary := truncate(eventSummary(ev), summaryW)

		line := fmt.Sprintf("%-8s %-6s %-19s %-5s %s", ts, proto, truncate(ipCol, 19), sevStr, summary)
		if i == m.cursor {
			b.WriteString(selectedRowStyle.Width(innerW).Render(line))
		} else {
			styledSev := colorSeverity(ev.Severity).Render(fmt.Sprintf("%-5s", sevStr))
			b.WriteString(fmt.Sprintf("%-8s %-6s %-19s %s %s", ts, proto, truncate(ipCol, 19), styledSev, summary))
		}
		if i < end-1 {
			b.WriteByte('\n')
		}
	}
	if len(filtered) == 0 {
		b.WriteString("(waiting for events...)")
	}
	return b.String()
}

type kvPair struct {
	k string
	v int
}

func topN(m map[string]int, n int) []kvPair {
	pairs := make([]kvPair, 0, len(m))
	for k, v := range m {
		pairs = append(pairs, kvPair{k: k, v: v})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].v != pairs[j].v {
			return pairs[i].v > pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	if len(pairs) > n {
		return pairs[:n]
	}
	return pairs
}

func eventSummary(ev event.Event) string {
	if cmd, ok := ev.Detail["command"].(string); ok && cmd != "" {
		return cmd
	}
	if u, ok := ev.Detail["username"].(string); ok && u != "" {
		if p, ok2 := ev.Detail["password"].(string); ok2 && p != "" {
			return u + "/" + p
		}
		return "user=" + u
	}
	if ev.RuleTitle != "" {
		return ev.RuleTitle
	}
	return ev.RuleID
}

func shortSev(sev string) string {
	switch event.NormalizeSeverity(sev) {
	case "critical":
		return "CRIT"
	case "high":
		return "HIGH"
	case "medium":
		return "MED"
	case "low":
		return "LOW"
	default:
		return "INFO"
	}
}

func colorSeverity(sev string) lipgloss.Style {
	switch event.NormalizeSeverity(sev) {
	case "critical":
		return sevCriticalStyle
	case "high":
		return sevHighStyle
	case "medium":
		return sevMediumStyle
	case "low":
		return sevLowStyle
	default:
		return sevInfoStyle
	}
}

func formatDuration(d time.Duration) string {
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}

func truncate(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	if maxLen <= 2 {
		return s[:maxLen]
	}
	return s[:maxLen-2] + ".."
}

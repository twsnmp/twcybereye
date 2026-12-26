package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/lipgloss"
	"github.com/twsnmp/twcybereye/internal/event"
)

func renderDetailModal(vp viewport.Model, width int) string {
	title := sectionTitleStyle.Render(" Event Detail (↑/↓:Scroll  Esc/Enter/q:Close) ")
	box := activePanelStyle.Width(max(50, width-4)).Render(title + "\n\n" + vp.View())
	return lipgloss.NewStyle().Padding(1, 2).Render(box)
}

func renderDetailContent(ev event.Event) string {
	var b strings.Builder

	fmt.Fprintf(&b, "Timestamp : %s\n", ev.Timestamp.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "Protocol  : %s (dst_port=%d)\n", ev.Protocol, ev.DstPort)
	fmt.Fprintf(&b, "Engine    : %s | Action: %s | Severity: %s\n", ev.Engine, ev.Action, ev.Severity)
	fmt.Fprintf(&b, "Rule      : %s - %s\n", ev.RuleID, ev.RuleTitle)
	if len(ev.Tags) > 0 {
		fmt.Fprintf(&b, "Tags      : %s\n", strings.Join(ev.Tags, ", "))
	}
	fmt.Fprintf(&b, "Source    : %s:%d (suppressed=%d)\n", ev.SrcIP, ev.SrcPort, ev.Suppressed)

	if ev.Attacker != nil {
		b.WriteString("\n--- Attacker Enrichment ---\n")
		if ev.Attacker.PTR != "" {
			fmt.Fprintf(&b, "PTR       : %s\n", ev.Attacker.PTR)
		}
		if ev.Attacker.Country != "" || ev.Attacker.City != "" {
			fmt.Fprintf(&b, "Location  : %s %s\n", ev.Attacker.Country, ev.Attacker.City)
		}
		if ev.Attacker.ASN > 0 || ev.Attacker.Org != "" {
			fmt.Fprintf(&b, "ASN / Org : AS%d %s\n", ev.Attacker.ASN, ev.Attacker.Org)
		}
		if ev.Attacker.RDAPName != "" {
			fmt.Fprintf(&b, "RDAP      : %s\n", ev.Attacker.RDAPName)
		}
		if ev.Attacker.AbusePct > 0 {
			fmt.Fprintf(&b, "AbuseIPDB : %d%%\n", ev.Attacker.AbusePct)
		}
	}

	if len(ev.Detail) > 0 {
		b.WriteString("\n--- Event Detail / Payload ---\n")
		keys := make([]string, 0, len(ev.Detail))
		for k := range ev.Detail {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%-16s: %v\n", k, ev.Detail[k])
		}
	}

	return b.String()
}

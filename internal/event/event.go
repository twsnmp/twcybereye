package event

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const DefaultSensorName = "twCyberEye"

// AttackerInfo holds enrichment metadata for the source IP.
type AttackerInfo struct {
	PTR      string `json:"ptr,omitempty"`
	Country  string `json:"country,omitempty"`
	City     string `json:"city,omitempty"`
	ASN      uint   `json:"asn,omitempty"`
	Org      string `json:"org,omitempty"`
	RDAPName string `json:"rdap_name,omitempty"`
	AbusePct int    `json:"abuse_confidence,omitempty"`
}

// Event is the unified detection event schema across all protocols.
type Event struct {
	Timestamp  time.Time      `json:"timestamp"`
	Sensor     string         `json:"sensor"`
	Protocol   string         `json:"protocol"`
	DstPort    int            `json:"dst_port"`
	Engine     string         `json:"engine"`
	Action     string         `json:"action"`
	Severity   string         `json:"severity"`
	RuleID     string         `json:"rule_id"`
	RuleTitle  string         `json:"rule_title"`
	Tags       []string       `json:"tags,omitempty"`
	SrcIP      string         `json:"src_ip"`
	SrcPort    int            `json:"src_port,omitempty"`
	Attacker   *AttackerInfo  `json:"attacker,omitempty"`
	Detail     map[string]any `json:"detail,omitempty"`
	Suppressed int            `json:"suppressed"`
}

// New creates a normalized Event with UTC timestamp and default sensor name.
func New(protocol string, dstPort int, srcIP string, srcPort int) Event {
	return Event{
		Timestamp: time.Now().UTC(),
		Sensor:    DefaultSensorName,
		Protocol:  strings.ToLower(strings.TrimSpace(protocol)),
		DstPort:   dstPort,
		Action:    "detect",
		Severity:  "info",
		SrcIP:     srcIP,
		SrcPort:   srcPort,
		Detail:    make(map[string]any),
	}
}

// NormalizeSeverity maps engine/CRS/Sigma severity strings into canonical levels.
func NormalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "crit", "emergency", "alert", "0", "1", "2":
		return "critical"
	case "high", "error", "err", "3":
		return "high"
	case "medium", "med", "warning", "warn", "4":
		return "medium"
	case "low", "notice", "5":
		return "low"
	case "info", "informational", "debug", "6", "7", "":
		return "info"
	default:
		return "info"
	}
}

// Normalize fills default fields and canonicalizes severity.
func (e *Event) Normalize() {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	} else {
		e.Timestamp = e.Timestamp.UTC()
	}
	if e.Sensor == "" {
		e.Sensor = DefaultSensorName
	}
	if e.Action == "" {
		e.Action = "detect"
	}
	e.Severity = NormalizeSeverity(e.Severity)
}

// ToJSON marshals the event as a single-line JSON byte slice.
func (e Event) ToJSON() ([]byte, error) {
	e.Normalize()
	b, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("marshal event json: %w", err)
	}
	return b, nil
}

// ToKV formats the event as a single-line Key-Value string suitable for TWSNMP Syslog.
func (e Event) ToKV() string {
	e.Normalize()
	var parts []string
	add := func(k, v string) {
		if v == "" {
			return
		}
		parts = append(parts, k+"="+formatKVValue(v))
	}

	add("timestamp", e.Timestamp.Format(time.RFC3339))
	add("sensor", e.Sensor)
	add("protocol", e.Protocol)
	parts = append(parts, "dst_port="+strconv.Itoa(e.DstPort))
	add("engine", e.Engine)
	add("action", e.Action)
	add("severity", e.Severity)
	add("rule_id", e.RuleID)
	add("rule_title", e.RuleTitle)
	if len(e.Tags) > 0 {
		add("tags", strings.Join(e.Tags, ","))
	}
	add("src_ip", e.SrcIP)
	if e.SrcPort > 0 {
		parts = append(parts, "src_port="+strconv.Itoa(e.SrcPort))
	}
	if e.Attacker != nil {
		add("attacker_ptr", e.Attacker.PTR)
		add("attacker_country", e.Attacker.Country)
		add("attacker_city", e.Attacker.City)
		if e.Attacker.ASN > 0 {
			parts = append(parts, "attacker_asn="+strconv.FormatUint(uint64(e.Attacker.ASN), 10))
		}
		add("attacker_org", e.Attacker.Org)
		add("attacker_rdap", e.Attacker.RDAPName)
	}
	if len(e.Detail) > 0 {
		keys := make([]string, 0, len(e.Detail))
		for k := range e.Detail {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			add("detail_"+k, fmt.Sprint(e.Detail[k]))
		}
	}
	parts = append(parts, "suppressed="+strconv.Itoa(e.Suppressed))
	return strings.Join(parts, " ")
}

func formatKVValue(v string) string {
	v = strings.ReplaceAll(v, "\r", " ")
	v = strings.ReplaceAll(v, "\n", " ")
	if strings.ContainsAny(v, " \t=\"'") {
		return strconv.Quote(v)
	}
	return v
}

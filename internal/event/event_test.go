package event

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNormalizeSeverity(t *testing.T) {
	cases := map[string]string{
		"CRITICAL":  "critical",
		"2":         "critical",
		"ERROR":     "high",
		"3":         "high",
		"warn":      "medium",
		"4":         "medium",
		"notice":    "low",
		"5":         "low",
		"debug":     "info",
		"unknown":   "info",
		"":          "info",
		"  High  ":  "high",
		"Emergency": "critical",
	}
	for in, want := range cases {
		if got := NormalizeSeverity(in); got != want {
			t.Errorf("NormalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestToJSONAndKV(t *testing.T) {
	ev := Event{
		Timestamp: time.Date(2026, 12, 27, 4, 30, 0, 0, time.UTC),
		Protocol:  "ssh",
		DstPort:   2222,
		Engine:    "honeypot",
		Severity:  "HIGH",
		RuleID:    "ssh-auth",
		RuleTitle: "SSH Auth Attempt",
		Tags:      []string{"honeypot", "ssh"},
		SrcIP:     "203.0.113.45",
		SrcPort:   54321,
		Attacker: &AttackerInfo{
			PTR:     "scanner.example.net",
			Country: "US",
			ASN:     14061,
		},
		Detail: map[string]any{
			"username": "root",
			"command":  "uname -a\nwhoami",
		},
		Suppressed: 3,
	}

	b, err := ev.ToJSON()
	if err != nil {
		t.Fatalf("ToJSON failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if decoded["sensor"] != DefaultSensorName {
		t.Errorf("sensor = %v, want %s", decoded["sensor"], DefaultSensorName)
	}
	if decoded["severity"] != "high" {
		t.Errorf("severity = %v, want high", decoded["severity"])
	}
	if decoded["action"] != "detect" {
		t.Errorf("action = %v, want detect", decoded["action"])
	}

	kv := ev.ToKV()
	for _, want := range []string{
		"sensor=twCyberEye",
		"protocol=ssh",
		"dst_port=2222",
		`rule_title="SSH Auth Attempt"`,
		"src_ip=203.0.113.45",
		"attacker_country=US",
		"attacker_asn=14061",
		"detail_username=root",
		`detail_command="uname -a whoami"`,
		"suppressed=3",
	} {
		if !strings.Contains(kv, want) {
			t.Errorf("ToKV() missing %q in:\n%s", want, kv)
		}
	}
}

package waf

import (
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// Options configures the embedded Coraza WAF engine.
type Options struct {
	Mode            string // "detect" or "block"
	ParanoiaLevel   int    // 1..4
	MaxBodyBytes    int64
	CustomRulesPath string
}

// Result summarizes a single HTTP request inspection by Coraza.
type Result struct {
	Matched      bool
	Blocked      bool
	RuleIDs      []int
	PrimaryRule  int
	PrimaryTitle string
	Severity     string
	Tags         []string
	AnomalyScore int
}

// Engine wraps a compiled Coraza WAF instance.
type Engine struct {
	waf  coraza.WAF
	mode string
}

// New creates an embedded Coraza WAF engine using OWASP CRS v4.
func New(opts Options) (*Engine, error) {
	mode := opts.Mode
	if mode == "" {
		mode = "detect"
	}
	ruleEngine := "DetectionOnly"
	if mode == "block" {
		ruleEngine = "On"
	}
	paranoia := opts.ParanoiaLevel
	if paranoia < 1 || paranoia > 4 {
		paranoia = 1
	}
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 64 * 1024
	}

	baseDirectives := fmt.Sprintf(`
SecRuleEngine %s
SecRequestBodyAccess On
SecRequestBodyLimit %d
SecRequestBodyNoFilesLimit %d
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecAuditEngine Off
Include @crs-setup.conf.example
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"
Include @owasp_crs/*.conf
`, ruleEngine, maxBody, maxBody, paranoia)

	cfg := coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives(baseDirectives)

	if opts.CustomRulesPath != "" {
		customBytes, err := os.ReadFile(opts.CustomRulesPath)
		if err != nil {
			return nil, fmt.Errorf("read waf custom rules %q: %w", opts.CustomRulesPath, err)
		}
		cfg = cfg.WithDirectives(string(customBytes))
	}

	w, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, fmt.Errorf("init coraza waf: %w", err)
	}

	return &Engine{
		waf:  w,
		mode: mode,
	}, nil
}

// InspectRequest evaluates an HTTP request (headers + already-peeked body bytes).
func (e *Engine) InspectRequest(r *http.Request, clientIP string, clientPort int, serverPort int, body []byte) Result {
	tx := e.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	tx.ProcessConnection(clientIP, clientPort, "127.0.0.1", serverPort)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)

	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
	}
	if r.ContentLength > 0 && r.Header.Get("Content-Length") == "" {
		tx.AddRequestHeader("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}
	for k, vals := range r.Header {
		for _, v := range vals {
			tx.AddRequestHeader(k, v)
		}
	}

	interruption := tx.ProcessRequestHeaders()
	if interruption == nil && len(body) > 0 {
		if it, _, err := tx.WriteRequestBody(body); err == nil {
			interruption = it
		}
	}
	if interruption == nil {
		if it, err := tx.ProcessRequestBody(); err == nil {
			interruption = it
		}
	}

	matchedRules := tx.MatchedRules()
	res := Result{
		Blocked: interruption != nil && e.mode == "block",
	}
	if len(matchedRules) == 0 && !res.Blocked {
		return res
	}

	seenIDs := make(map[int]struct{}, len(matchedRules))
	seenTags := make(map[string]struct{})
	bestSevRank := 99

	for _, mr := range matchedRules {
		rule := mr.Rule()
		if rule == nil {
			continue
		}
		id := rule.ID()
		msg := strings.TrimSpace(mr.Message())
		// Skip OWASP CRS initialization/setup rules (900000-901999) and rules with no alert message.
		if msg == "" || (id >= 900000 && id < 902000) {
			continue
		}
		if _, ok := seenIDs[id]; !ok {
			seenIDs[id] = struct{}{}
			res.RuleIDs = append(res.RuleIDs, id)
		}

		sev := mapCorazaSeverity(rule.Severity())
		rank := severityRank(sev)

		// Prefer attack rules with non-empty messages over generic evaluation rules (949110).
		if msg != "" && (res.PrimaryRule == 0 || (res.PrimaryRule == 949110 && id != 949110) || (id != 949110 && rank < bestSevRank)) {
			res.PrimaryRule = id
			res.PrimaryTitle = msg
			res.Severity = sev
			bestSevRank = rank
		} else if res.PrimaryRule == 0 {
			res.PrimaryRule = id
			res.PrimaryTitle = msg
			res.Severity = sev
			bestSevRank = rank
		}

		for _, tag := range rule.Tags() {
			if tag == "" {
				continue
			}
			if _, ok := seenTags[tag]; !ok {
				seenTags[tag] = struct{}{}
				res.Tags = append(res.Tags, tag)
			}
		}

		// Accumulate approximate anomaly score from matched rule severity if CRS score isn't directly exposed.
		res.AnomalyScore += severityScore(sev)
	}

	if len(res.RuleIDs) > 0 {
		sort.Ints(res.RuleIDs)
		res.Matched = true
	}
	if len(res.Tags) > 0 {
		sort.Strings(res.Tags)
	}
	if res.Blocked && !res.Matched {
		res.Matched = true
		res.PrimaryRule = interruption.RuleID
		res.PrimaryTitle = "Coraza WAF blocked request"
		res.Severity = "high"
	}
	if res.PrimaryTitle == "" && res.PrimaryRule != 0 {
		res.PrimaryTitle = "Coraza rule " + strconv.Itoa(res.PrimaryRule)
	}
	if res.Severity == "" {
		res.Severity = "medium"
	}
	return res
}

func mapCorazaSeverity(s types.RuleSeverity) string {
	switch s {
	case types.RuleSeverityEmergency, types.RuleSeverityAlert, types.RuleSeverityCritical:
		return "critical"
	case types.RuleSeverityError:
		return "high"
	case types.RuleSeverityWarning:
		return "medium"
	case types.RuleSeverityNotice:
		return "low"
	default:
		return "info"
	}
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 1
	case "high":
		return 2
	case "medium":
		return 3
	case "low":
		return 4
	default:
		return 5
	}
}

func severityScore(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 0
	}
}

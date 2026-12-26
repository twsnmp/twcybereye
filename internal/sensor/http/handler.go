package httpsensor

import (
	"bytes"
	"embed"
	"io"
	"net/http"
	"strconv"

	"github.com/twsnmp/twcybereye/internal/event"
	"github.com/twsnmp/twcybereye/internal/sigma"
	"github.com/twsnmp/twcybereye/internal/waf"
)

//go:embed templates/*.html
var decoyTemplates embed.FS

// EventSink receives normalized security events from the HTTP sensor.
type EventSink func(event.Event)

// HandlerOptions configures the HTTP inspection and decoy handler.
type HandlerOptions struct {
	Protocol     string // "http" or "https"
	DstPort      int
	RealIPMode   string
	DecoyProfile string
	MaxBodyBytes int64
	WAF          *waf.Engine
	Sigma        *sigma.Engine
	Proxy        http.Handler
	Emit         EventSink
}

type decoyResponse struct {
	status  int
	headers map[string]string
	body    []byte
}

// Handler inspects HTTP requests with Coraza WAF and serves minimal decoy responses.
type Handler struct {
	opts  HandlerOptions
	decoy decoyResponse
}

// NewHandler creates an HTTP sensor handler with embedded decoy templates.
func NewHandler(opts HandlerOptions) *Handler {
	if opts.Protocol == "" {
		opts.Protocol = "http"
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 64 * 1024
	}
	return &Handler{
		opts:  opts,
		decoy: loadDecoy(opts.DecoyProfile),
	}
}

func loadDecoy(profile string) decoyResponse {
	switch profile {
	case "vuln-wp":
		body, _ := decoyTemplates.ReadFile("templates/vuln-wp.html")
		return decoyResponse{
			status: http.StatusOK,
			headers: map[string]string{
				"Content-Type": "text/html; charset=utf-8",
				"Server":       "Apache/2.4.49 (Unix)",
				"X-Powered-By": "PHP/7.2.34",
			},
			body: body,
		}
	case "vuln-router":
		body, _ := decoyTemplates.ReadFile("templates/vuln-router.html")
		return decoyResponse{
			status: http.StatusOK,
			headers: map[string]string{
				"Content-Type": "text/html; charset=utf-8",
				"Server":       "mini_httpd/1.19 19dec2003",
			},
			body: body,
		}
	case "vuln-iis":
		body, _ := decoyTemplates.ReadFile("templates/vuln-iis.html")
		return decoyResponse{
			status: http.StatusNotFound,
			headers: map[string]string{
				"Content-Type": "text/html; charset=utf-8",
				"Server":       "Microsoft-IIS/7.5",
				"X-Powered-By": "ASP.NET",
			},
			body: body,
		}
	default:
		body, _ := decoyTemplates.ReadFile("templates/404.html")
		return decoyResponse{
			status: http.StatusNotFound,
			headers: map[string]string{
				"Content-Type": "text/html; charset=utf-8",
			},
			body: body,
		}
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	srcIP, srcPort := ExtractClientIP(r, h.opts.RealIPMode)

	var peeked []byte
	if r.Body != nil {
		origBody := r.Body
		peeked, _ = io.ReadAll(io.LimitReader(origBody, h.opts.MaxBodyBytes))
		// Restore r.Body intact for downstream consumers (e.g., reverse proxy in Phase 3).
		r.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(peeked), origBody),
			Closer: origBody,
		}
	}

	var wafRes waf.Result
	if h.opts.WAF != nil {
		wafRes = h.opts.WAF.InspectRequest(r, srcIP, srcPort, h.opts.DstPort, peeked)
	}

	var sigmaMatches []sigma.Match
	if h.opts.Sigma != nil {
		sigmaMatches = h.opts.Sigma.Evaluate(map[string]any{
			"protocol":             h.opts.Protocol,
			"c-ip":                 srcIP,
			"dst_port":             h.opts.DstPort,
			"cs-method":            r.Method,
			"cs-host":              r.Host,
			"cs-uri-stem":          r.URL.Path,
			"cs-uri-query":         r.URL.RawQuery,
			"cs-uri":               r.URL.RequestURI(),
			"cs-User-Agent":        r.UserAgent(),
			"cs-Referer":           r.Referer(),
			"cs-body":              string(peeked),
			"coraza_matched":       wafRes.Matched,
			"coraza_rule_ids":      wafRes.RuleIDs,
			"coraza_anomaly_score": wafRes.AnomalyScore,
		})
	}

	if (wafRes.Matched || len(sigmaMatches) > 0) && h.opts.Emit != nil {
		ev := event.New(h.opts.Protocol, h.opts.DstPort, srcIP, srcPort)
		switch {
		case wafRes.Matched && len(sigmaMatches) > 0:
			ev.Engine = "coraza+sigma"
			ev.RuleID = "coraza-" + strconv.Itoa(wafRes.PrimaryRule)
			ev.RuleTitle = wafRes.PrimaryTitle
			ev.Severity = wafRes.Severity
			ev.Tags = append([]string(nil), wafRes.Tags...)
			for _, m := range sigmaMatches {
				ev.Tags = append(ev.Tags, m.Tags...)
				ev.Severity = higherSeverity(ev.Severity, m.Level)
			}
		case wafRes.Matched:
			ev.Engine = "coraza"
			ev.RuleID = "coraza-" + strconv.Itoa(wafRes.PrimaryRule)
			ev.RuleTitle = wafRes.PrimaryTitle
			ev.Severity = wafRes.Severity
			ev.Tags = wafRes.Tags
		default:
			ev.Engine = "sigma"
			ev.RuleID = sigmaMatches[0].RuleID
			ev.RuleTitle = sigmaMatches[0].Title
			ev.Severity = sigmaMatches[0].Level
			ev.Tags = sigmaMatches[0].Tags
		}
		if wafRes.Blocked {
			ev.Action = "block"
		} else {
			ev.Action = "detect"
		}
		ev.Detail = map[string]any{
			"method":          r.Method,
			"host":            r.Host,
			"uri":             r.URL.Path,
			"query":           r.URL.RawQuery,
			"ua":              r.UserAgent(),
			"anomaly_score":   wafRes.AnomalyScore,
			"coraza_rule_ids": wafRes.RuleIDs,
		}
		if len(sigmaMatches) > 0 {
			ids := make([]string, 0, len(sigmaMatches))
			for _, m := range sigmaMatches {
				ids = append(ids, m.RuleID)
			}
			ev.Detail["sigma_rule_ids"] = ids
		}
		h.opts.Emit(ev)
	}

	if wafRes.Blocked {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("403 Forbidden\n"))
		return
	}

	if h.opts.Proxy != nil {
		h.opts.Proxy.ServeHTTP(w, r)
		return
	}

	for k, v := range h.decoy.headers {
		w.Header().Set(k, v)
	}
	w.WriteHeader(h.decoy.status)
	_, _ = w.Write(h.decoy.body)
}

func higherSeverity(a, b string) string {
	na := event.NormalizeSeverity(a)
	nb := event.NormalizeSeverity(b)
	rank := func(s string) int {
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
	if rank(nb) < rank(na) {
		return nb
	}
	return na
}

package waf

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestEngineDetectsAttacks(t *testing.T) {
	eng, err := New(Options{
		Mode:          "detect",
		ParanoiaLevel: 1,
		MaxBodyBytes:  64 * 1024,
	})
	if err != nil {
		t.Fatalf("New waf engine failed: %v", err)
	}

	t.Run("benign request", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/index.html", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		res := eng.InspectRequest(req, "198.51.100.10", 12345, 80, nil)
		if res.Matched {
			t.Errorf("expected benign request not to match, got rules=%v title=%q", res.RuleIDs, res.PrimaryTitle)
		}
		if res.Blocked {
			t.Errorf("expected benign request not to be blocked")
		}
	})

	t.Run("sqli", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/search?id=1%20UNION%20SELECT%20username,password%20FROM%20users--", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		res := eng.InspectRequest(req, "198.51.100.10", 12345, 80, nil)
		if !res.Matched {
			t.Fatalf("expected SQLi to match Coraza CRS")
		}
		if res.Blocked {
			t.Errorf("expected detect mode not to block")
		}
		if len(res.RuleIDs) == 0 {
			t.Errorf("expected matched RuleIDs")
		}
	})

	t.Run("xss", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/comment?q=%3Cscript%3Ealert(1)%3C/script%3E", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		res := eng.InspectRequest(req, "198.51.100.10", 12345, 80, nil)
		if !res.Matched {
			t.Fatalf("expected XSS to match Coraza CRS")
		}
	})

	t.Run("path traversal", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/download?file=../../../../etc/passwd", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		res := eng.InspectRequest(req, "198.51.100.10", 12345, 80, nil)
		if !res.Matched {
			t.Fatalf("expected path traversal to match Coraza CRS")
		}
	})
}

func TestEngineBlockModeAndCustomRules(t *testing.T) {
	dir := t.TempDir()
	customPath := filepath.Join(dir, "custom.conf")
	// Add a custom rule that triggers on a specific header value.
	customRule := `SecRule REQUEST_HEADERS:X-Custom-Attack "@streq boom" "id:100001,phase:1,deny,status:403,severity:CRITICAL,msg:'Custom Attack Header'"`
	if err := os.WriteFile(customPath, []byte(customRule), 0o600); err != nil {
		t.Fatalf("write custom rules: %v", err)
	}

	eng, err := New(Options{
		Mode:            "block",
		ParanoiaLevel:   1,
		MaxBodyBytes:    64 * 1024,
		CustomRulesPath: customPath,
	})
	if err != nil {
		t.Fatalf("New waf engine failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/test", nil)
	req.Header.Set("X-Custom-Attack", "boom")
	res := eng.InspectRequest(req, "203.0.113.5", 44444, 443, nil)
	if !res.Matched || !res.Blocked {
		t.Fatalf("expected custom rule to match and block, got matched=%v blocked=%v", res.Matched, res.Blocked)
	}
	if res.PrimaryRule != 100001 {
		t.Errorf("PrimaryRule = %d, want 100001", res.PrimaryRule)
	}
}

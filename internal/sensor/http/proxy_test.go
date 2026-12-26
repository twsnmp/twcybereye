package httpsensor

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/twsnmp/twcybereye/internal/event"
	"github.com/twsnmp/twcybereye/internal/waf"
)

func TestReverseProxyForwardBlockAndLargeBodyIntact(t *testing.T) {
	var upstreamHits atomic.Int32
	var receivedBody []byte

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		receivedBody = b
		w.Header().Set("X-Backend", "ok")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend-response"))
	}))
	defer upstream.Close()

	rp, err := NewReverseProxy(upstream.URL, false)
	if err != nil {
		t.Fatalf("NewReverseProxy failed: %v", err)
	}
	wafEng, err := waf.New(waf.Options{Mode: "block", ParanoiaLevel: 1, MaxBodyBytes: 1024})
	if err != nil {
		t.Fatalf("waf.New failed: %v", err)
	}

	h := NewHandler(HandlerOptions{
		Protocol:     "http",
		DstPort:      8080,
		RealIPMode:   "remote",
		MaxBodyBytes: 1024, // 1KB inspection limit
		WAF:          wafEng,
		Proxy:        rp,
		Emit: func(ev event.Event) {
			t.Logf("waf event: rule=%s title=%q action=%s ids=%v", ev.RuleID, ev.RuleTitle, ev.Action, ev.Detail["coraza_rule_ids"])
		},
	})

	// 1. Benign large POST body (10KB > 1KB MaxBodyBytes) must be forwarded intact!
	largePayload := append([]byte("data="), bytes.Repeat([]byte("A"), 10*1024)...)
	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", bytes.NewReader(largePayload))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("benign proxy status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-Backend") != "ok" {
		t.Errorf("missing X-Backend header")
	}
	if !bytes.Equal(receivedBody, largePayload) {
		t.Fatalf("upstream received %d bytes, want %d bytes intact", len(receivedBody), len(largePayload))
	}

	// 2. SQLi attack in block mode must return 403 and NOT reach upstream.
	hitsBefore := upstreamHits.Load()
	attackReq := httptest.NewRequest(http.MethodGet, "http://example.com/item?id=1%20UNION%20SELECT%201,2,3--", nil)
	attackRec := httptest.NewRecorder()
	h.ServeHTTP(attackRec, attackReq)

	if attackRec.Code != http.StatusForbidden {
		t.Errorf("attack status = %d, want 403", attackRec.Code)
	}
	if upstreamHits.Load() != hitsBefore {
		t.Errorf("blocked attack reached upstream!")
	}
}

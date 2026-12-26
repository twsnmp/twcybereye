package httpsensor

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
	"github.com/twsnmp/twcybereye/internal/waf"
)

func TestExtractClientIP(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "10.0.0.5:54321"
	req.Header.Set("CF-Connecting-IP", "203.0.113.10")
	req.Header.Set("X-Forwarded-For", "198.51.100.20, 10.0.0.1")

	if ip, port := ExtractClientIP(req, "remote"); ip != "10.0.0.5" || port != 54321 {
		t.Errorf("remote = (%q, %d), want (10.0.0.5, 54321)", ip, port)
	}
	if ip, _ := ExtractClientIP(req, "cf"); ip != "203.0.113.10" {
		t.Errorf("cf = %q, want 203.0.113.10", ip)
	}
	if ip, _ := ExtractClientIP(req, "xff"); ip != "198.51.100.20" {
		t.Errorf("xff = %q, want 198.51.100.20", ip)
	}

	// Malformed header should fall back to remote IP.
	req.Header.Set("CF-Connecting-IP", "not-an-ip")
	if ip, _ := ExtractClientIP(req, "cf"); ip != "10.0.0.5" {
		t.Errorf("malformed cf = %q, want fallback 10.0.0.5", ip)
	}
}

func TestDecoyProfilesAndWAFDetection(t *testing.T) {
	wafEng, err := waf.New(waf.Options{Mode: "detect", ParanoiaLevel: 1, MaxBodyBytes: 64 * 1024})
	if err != nil {
		t.Fatalf("waf.New failed: %v", err)
	}

	var mu sync.Mutex
	var events []event.Event
	h := NewHandler(HandlerOptions{
		Protocol:     "https",
		DstPort:      8443,
		RealIPMode:   "remote",
		DecoyProfile: "vuln-wp",
		MaxBodyBytes: 64 * 1024,
		WAF:          wafEng,
		Emit: func(ev event.Event) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})

	req := httptest.NewRequest(http.MethodGet, "https://example.com/wp-login.php?id=1%20UNION%20SELECT%201,2,3--", nil)
	req.RemoteAddr = "198.51.100.99:44444"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Server"); !strings.Contains(got, "Apache/2.4.49") {
		t.Errorf("Server header = %q, want Apache/2.4.49", got)
	}
	if !strings.Contains(rec.Body.String(), "WordPress") {
		t.Errorf("body missing WordPress decoy content")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if events[0].SrcIP != "198.51.100.99" || events[0].Engine != "coraza" || events[0].Action != "detect" {
		t.Errorf("unexpected event: %+v", events[0])
	}
}

func TestSelfSignedTLSServer(t *testing.T) {
	wafEng, err := waf.New(waf.Options{Mode: "block", ParanoiaLevel: 1, MaxBodyBytes: 64 * 1024})
	if err != nil {
		t.Fatalf("waf.New failed: %v", err)
	}

	evCh := make(chan event.Event, 4)
	srv, err := NewServer(ServerOptions{
		ListenAddr:   "127.0.0.1:0",
		TLSMode:      "self",
		RealIPMode:   "remote",
		DecoyProfile: "404",
		MaxBodyBytes: 64 * 1024,
		MaxConns:     16,
		WAF:          wafEng,
		Emit:         func(ev event.Event) { evCh <- ev },
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- srv.Run(ctx)
	}()

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	resp, err := client.Get("https://" + srv.Addr().String() + "/?q=%3Cscript%3Ealert(1)%3C/script%3E")
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403 in block mode", resp.StatusCode)
	}

	select {
	case ev := <-evCh:
		if ev.Protocol != "https" || ev.Action != "block" {
			t.Errorf("unexpected event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WAF event")
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("server shutdown error: %v", err)
	}
}

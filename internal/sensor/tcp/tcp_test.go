package tcpsensor

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
)

func TestParseDecoySpecs(t *testing.T) {
	specs, err := ParseDecoySpecs("2121=ftp,3306=mysql")
	if err != nil {
		t.Fatalf("ParseDecoySpecs failed: %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("got %d specs, want 2", len(specs))
	}
	if specs[0].ListenAddr != ":2121" || specs[0].Service != "ftp" || !strings.Contains(specs[0].Banner, "vsFTPd 2.3.4") {
		t.Errorf("unexpected spec[0]: %+v", specs[0])
	}
}

func TestTCPDecoyBannerAndPayloadCapture(t *testing.T) {
	evCh := make(chan event.Event, 2)
	srv, err := NewServer(ServerOptions{
		Spec: DecoySpec{
			ListenAddr: "127.0.0.1:0",
			Service:    "ftp",
			Banner:     "220 (vsFTPd 2.3.4)\r\n",
		},
		MaxConns: 8,
		Emit:     func(ev event.Event) { evCh <- ev },
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Run(ctx) }()

	conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp decoy: %v", err)
	}
	buf := make([]byte, 128)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if !strings.Contains(string(buf[:n]), "vsFTPd 2.3.4") {
		t.Errorf("banner = %q, want vsFTPd 2.3.4", string(buf[:n]))
	}

	_, _ = conn.Write([]byte("USER backdoor:)\r\n"))
	_ = conn.Close()

	select {
	case ev := <-evCh:
		if ev.Protocol != "tcp" || ev.Detail["service"] != "ftp" {
			t.Errorf("unexpected event: %+v", ev)
		}
		if payload, _ := ev.Detail["payload"].(string); !strings.Contains(payload, "USER backdoor:)") {
			t.Errorf("payload = %q, want USER backdoor:)", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tcp decoy event")
	}
}

package rdpsensor

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
)

func buildTestRDPRequest(user string, protos uint32) []byte {
	cookie := []byte("Cookie: mstshash=" + user + "\r\n")
	neg := make([]byte, 8)
	neg[0] = 0x01
	binary.LittleEndian.PutUint16(neg[2:4], 8)
	binary.LittleEndian.PutUint32(neg[4:8], protos)

	x224Len := 6 + len(cookie) + len(neg)
	totalLen := 4 + 1 + x224Len
	pkt := make([]byte, 0, totalLen)
	pkt = append(pkt, 0x03, 0x00, byte(totalLen>>8), byte(totalLen))
	pkt = append(pkt, byte(x224Len), 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00)
	pkt = append(pkt, cookie...)
	pkt = append(pkt, neg...)
	return pkt
}

func TestParseX224AndServerConfirm(t *testing.T) {
	raw := buildTestRDPRequest("Administrator", 0x03)
	parsed, ok := ParseX224ConnectionRequest(raw)
	if !ok {
		t.Fatal("expected valid X.224 CR parse")
	}
	if parsed.Username != "Administrator" {
		t.Errorf("Username = %q, want Administrator", parsed.Username)
	}
	if !parsed.HasNegReq || parsed.RequestedProtocols != 0x03 {
		t.Errorf("NegReq = (%v, 0x%x), want (true, 0x3)", parsed.HasNegReq, parsed.RequestedProtocols)
	}

	evCh := make(chan event.Event, 2)
	srv, err := NewServer(ServerOptions{
		ListenAddr: "127.0.0.1:0",
		MaxConns:   8,
		Emit:       func(ev event.Event) { evCh <- ev },
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Run(ctx) }()

	conn, err := net.DialTimeout("tcp", srv.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial rdp: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write(raw); err != nil {
		t.Fatalf("write rdp request: %v", err)
	}

	resp := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(resp)
	if err != nil {
		t.Fatalf("read rdp confirm: %v", err)
	}
	if n < 11 || resp[0] != 0x03 || resp[5] != 0xD0 {
		t.Errorf("expected X.224 Connection Confirm (0xD0), got %x", resp[:n])
	}
	_ = conn.Close()

	select {
	case ev := <-evCh:
		if ev.Protocol != "rdp" || ev.Detail["username"] != "Administrator" {
			t.Errorf("unexpected rdp event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for rdp event")
	}
}

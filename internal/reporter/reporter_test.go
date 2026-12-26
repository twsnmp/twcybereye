package reporter_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
	"github.com/twsnmp/twcybereye/internal/reporter"
	httpsensor "github.com/twsnmp/twcybereye/internal/sensor/http"
	sshsensor "github.com/twsnmp/twcybereye/internal/sensor/ssh"
	"github.com/twsnmp/twcybereye/internal/waf"
	"golang.org/x/crypto/ssh"
)

func TestStdoutSinkJSONAndKV(t *testing.T) {
	var buf bytes.Buffer
	sink := reporter.NewStdoutSink(&buf, "json")
	ev := event.New("http", 80, "192.0.2.1", 12345)
	ev.Engine = "coraza"
	ev.RuleID = "coraza-942100"
	ev.Severity = "critical"

	if err := sink.Send(context.Background(), ev); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	var decoded event.Event
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &decoded); err != nil {
		t.Fatalf("invalid json output: %v (%s)", err, buf.String())
	}
	if decoded.RuleID != "coraza-942100" {
		t.Errorf("RuleID = %q, want coraza-942100", decoded.RuleID)
	}

	buf.Reset()
	kvSink := reporter.NewStdoutSink(&buf, "kv")
	if err := kvSink.Send(context.Background(), ev); err != nil {
		t.Fatalf("Send kv failed: %v", err)
	}
	if !strings.Contains(buf.String(), "rule_id=coraza-942100") {
		t.Errorf("kv output missing rule_id: %s", buf.String())
	}
}

func TestIntegrationHTTPAndSSHToMockUDPSyslog(t *testing.T) {
	// Start mock UDP Syslog server.
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpConn.Close()

	received := make(chan string, 16)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, _, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			received <- string(buf[:n])
		}
	}()

	syslogSink, err := reporter.NewSyslogSink("udp://"+udpConn.LocalAddr().String(), "json")
	if err != nil {
		t.Fatalf("NewSyslogSink failed: %v", err)
	}
	rep := reporter.NewMultiReporter(64, syslogSink)
	defer rep.Close()

	// Start HTTP sensor (plain HTTP for test simplicity) with Coraza WAF.
	wafEng, err := waf.New(waf.Options{Mode: "detect", ParanoiaLevel: 1, MaxBodyBytes: 64 * 1024})
	if err != nil {
		t.Fatalf("waf.New failed: %v", err)
	}
	httpSrv, err := httpsensor.NewServer(httpsensor.ServerOptions{
		ListenAddr:   "127.0.0.1:0",
		TLSMode:      "none",
		RealIPMode:   "remote",
		DecoyProfile: "404",
		MaxBodyBytes: 64 * 1024,
		MaxConns:     16,
		WAF:          wafEng,
		Emit:         rep.Emit,
	})
	if err != nil {
		t.Fatalf("httpsensor.NewServer failed: %v", err)
	}

	// Start SSH sensor.
	sshSrv, err := sshsensor.NewServer(sshsensor.ServerOptions{
		ListenAddr: "127.0.0.1:0",
		Mode:       "auth-only",
		MaxConns:   16,
		Emit:       rep.Emit,
	})
	if err != nil {
		t.Fatalf("sshsensor.NewServer failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = httpSrv.Run(ctx) }()
	go func() { _ = sshSrv.Run(ctx) }()

	// 1. Trigger HTTP SQLi detection.
	resp, err := http.Get("http://" + httpSrv.Addr().String() + "/item?id=1%20UNION%20SELECT%201,2,3--")
	if err != nil {
		t.Fatalf("http attack request failed: %v", err)
	}
	_ = resp.Body.Close()

	// 2. Trigger SSH auth detection.
	_, _ = ssh.Dial("tcp", sshSrv.Addr().String(), &ssh.ClientConfig{
		User:            "admin",
		Auth:            []ssh.AuthMethod{ssh.Password("123456")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	})

	gotHTTP := false
	gotSSH := false
	deadline := time.After(3 * time.Second)
	for !(gotHTTP && gotSSH) {
		select {
		case msg := <-received:
			idx := strings.Index(msg, "{")
			if idx < 0 {
				t.Fatalf("syslog message missing JSON body: %q", msg)
			}
			var ev event.Event
			if err := json.Unmarshal([]byte(msg[idx:]), &ev); err != nil {
				t.Fatalf("unmarshal syslog json failed: %v (%s)", err, msg)
			}
			switch ev.Protocol {
			case "http":
				gotHTTP = true
			case "ssh":
				if ev.Detail["username"] == "admin" && ev.Detail["password"] == "123456" {
					gotSSH = true
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for syslog events: gotHTTP=%v gotSSH=%v", gotHTTP, gotSSH)
		}
	}
}

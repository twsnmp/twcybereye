package sshsensor

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
	"golang.org/x/crypto/ssh"
)

func TestSSHPasswordCaptureAndBanner(t *testing.T) {
	evCh := make(chan event.Event, 4)
	banner := "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8"
	srv, err := NewServer(ServerOptions{
		ListenAddr: "127.0.0.1:0",
		Banner:     banner,
		Mode:       "auth-only",
		MaxConns:   8,
		Emit:       func(ev event.Event) { evCh <- ev },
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

	var seenServerVersion string
	clientCfg := &ssh.ClientConfig{
		User:          "root",
		ClientVersion: "SSH-2.0-TestScanner_1.0",
		Auth: []ssh.AuthMethod{
			ssh.Password("hunter2"),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		BannerCallback:  nil,
		Timeout:         3 * time.Second,
	}

	// Dialing will fail auth (expected in auth-only mode), while recording credentials and HASSH.
	conn, err := ssh.Dial("tcp", srv.Addr().String(), clientCfg)
	if err == nil {
		seenServerVersion = string(conn.ServerVersion())
		_ = conn.Close()
		t.Fatalf("expected auth failure in auth-only mode, got success (server=%q)", seenServerVersion)
	}
	t.Logf("ssh.Dial returned expected err: %v", err)
	_ = seenServerVersion

	select {
	case ev := <-evCh:
		if ev.Protocol != "ssh" || ev.RuleID != "ssh-password-auth" {
			t.Fatalf("unexpected event: %+v", ev)
		}
		if ev.Detail["username"] != "root" || ev.Detail["password"] != "hunter2" {
			t.Errorf("captured creds = (%v, %v), want (root, hunter2)", ev.Detail["username"], ev.Detail["password"])
		}
		if ev.Detail["client_banner"] != "SSH-2.0-TestScanner_1.0" {
			t.Errorf("client_banner = %v", ev.Detail["client_banner"])
		}
		hassh, _ := ev.Detail["hassh"].(string)
		if len(hassh) != 32 {
			t.Errorf("expected 32-char md5 hassh, got %q", hassh)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ssh auth event")
	}

	// Verify server banner directly on raw TCP read.
	rawConn, err := sshDialRawBanner(srv.Addr().String())
	if err != nil {
		t.Fatalf("banner check failed: %v", err)
	}
	if !strings.HasPrefix(rawConn, banner) {
		t.Errorf("server banner = %q, want prefix %q", rawConn, banner)
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("ssh server shutdown error: %v", err)
	}
}

func TestSSHFakeShellCapturesExecCommandSafely(t *testing.T) {
	evCh := make(chan event.Event, 8)
	srv, err := NewServer(ServerOptions{
		ListenAddr: "127.0.0.1:0",
		Mode:       "fake-shell",
		MaxConns:   8,
		Emit:       func(ev event.Event) { evCh <- ev },
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Run(ctx) }()

	client, err := ssh.Dial("tcp", srv.Addr().String(), &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("toor")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial fake-shell failed: %v", err)
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession failed: %v", err)
	}
	defer sess.Close()

	out, err := sess.CombinedOutput("uname -a")
	if err != nil {
		t.Fatalf("CombinedOutput failed: %v", err)
	}
	if !strings.Contains(string(out), "Linux server 4.4.0-210-generic") {
		t.Errorf("unexpected fake-shell output: %q", string(out))
	}

	var gotCmd bool
	deadline := time.After(2 * time.Second)
	for !gotCmd {
		select {
		case ev := <-evCh:
			if ev.RuleID == "ssh-fake-shell-cmd" && ev.Detail["command"] == "uname -a" {
				gotCmd = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for ssh-fake-shell-cmd event")
		}
	}
}

func sshDialRawBanner(addr string) (string, error) {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

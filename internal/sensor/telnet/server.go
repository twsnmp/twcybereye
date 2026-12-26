package telnetsensor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
)

// EventSink receives normalized security events from the Telnet sensor.
type EventSink func(event.Event)

// ServerOptions configures the Telnet honeypot listener.
type ServerOptions struct {
	ListenAddr string
	Banner     string
	MaxConns   int
	Emit       EventSink
}

// Server is a Pure Go embedded-Linux/router Telnet honeypot.
type Server struct {
	opts    ServerOptions
	ln      net.Listener
	dstPort int
	sem     chan struct{}
}

// NewServer creates and binds the Telnet honeypot listener.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.ListenAddr == "" {
		return nil, errors.New("telnet listen address is required")
	}
	if opts.Banner == "" {
		opts.Banner = "BusyBox v1.22.1 (Linux/mips) Built-in shell\r\n"
	}
	if opts.MaxConns <= 0 {
		opts.MaxConns = 256
	}
	ln, err := net.Listen("tcp", opts.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen telnet %q: %w", opts.ListenAddr, err)
	}
	dstPort := 0
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		dstPort = tcpAddr.Port
	}
	return &Server{
		opts:    opts,
		ln:      ln,
		dstPort: dstPort,
		sem:     make(chan struct{}, opts.MaxConns),
	}, nil
}

// Addr returns the bound listener address.
func (s *Server) Addr() net.Addr {
	return s.ln.Addr()
}

// Run accepts Telnet connections until ctx is canceled.
func (s *Server) Run(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			wg.Wait()
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept telnet: %w", err)
		}

		select {
		case s.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-s.sem }()
			s.handleConn(c)
		}(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	srcIP, srcPort := splitHostPort(conn.RemoteAddr().String())
	reader := bufio.NewReader(io.LimitReader(conn, 16*1024))

	_, _ = io.WriteString(conn, s.opts.Banner)
	_, _ = io.WriteString(conn, "login: ")
	username, err := readCleanLine(reader)
	if err != nil || username == "" {
		return
	}

	_, _ = io.WriteString(conn, "Password: ")
	password, err := readCleanLine(reader)
	if err != nil {
		return
	}

	if s.opts.Emit != nil {
		ev := event.New("telnet", s.dstPort, srcIP, srcPort)
		ev.Engine = "honeypot"
		ev.Action = "detect"
		ev.Severity = "medium"
		ev.RuleID = "telnet-auth"
		ev.RuleTitle = "Telnet Login Attempt"
		ev.Tags = []string{"honeypot", "telnet", "auth"}
		ev.Detail = map[string]any{
			"username": username,
			"password": password,
		}
		s.opts.Emit(ev)
	}

	// Simulate an embedded shell prompt to collect Mirai/botnet commands safely (zero OS execution).
	for range 20 {
		_, _ = io.WriteString(conn, "# ")
		cmd, err := readCleanLine(reader)
		if cmd != "" {
			if s.opts.Emit != nil {
				ev := event.New("telnet", s.dstPort, srcIP, srcPort)
				ev.Engine = "honeypot"
				ev.Action = "detect"
				ev.Severity = "high"
				ev.RuleID = "telnet-command"
				ev.RuleTitle = "Telnet Honeypot Command Captured"
				ev.Tags = []string{"honeypot", "telnet", "execution"}
				ev.Detail = map[string]any{
					"username": username,
					"command":  cmd,
				}
				s.opts.Emit(ev)
			}
			if cmd == "exit" || cmd == "quit" {
				return
			}
			_, _ = io.WriteString(conn, "sh: ok\r\n")
		}
		if err != nil {
			return
		}
	}
}

// readCleanLine reads up to '\n' and strips Telnet IAC (0xFF) negotiation sequences.
func readCleanLine(r *bufio.Reader) (string, error) {
	raw, err := r.ReadBytes('\n')
	clean := stripTelnetIAC(raw)
	s := strings.TrimSpace(strings.TrimRight(string(clean), "\r\n"))
	if len(s) > 2048 {
		s = s[:2048]
	}
	return s, err
}

func stripTelnetIAC(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == 0xFF { // IAC
			if i+1 < len(b) {
				cmd := b[i+1]
				if cmd >= 251 && cmd <= 254 && i+2 < len(b) { // WILL/WONT/DO/DONT + option
					i += 2
					continue
				}
				i++
				continue
			}
			continue
		}
		if b[i] == 0x00 {
			continue
		}
		out = append(out, b[i])
	}
	return out
}

func splitHostPort(addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return strings.TrimSpace(addr), 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}

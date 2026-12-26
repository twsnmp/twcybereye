package tcpsensor

import (
	"context"
	"encoding/hex"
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

// EventSink receives normalized security events from a generic TCP decoy sensor.
type EventSink func(event.Event)

// DecoySpec defines a single generic TCP decoy listener.
type DecoySpec struct {
	ListenAddr string
	Service    string
	Banner     string
}

// ParseDecoySpecs parses comma-separated specs such as "2121=ftp,3306=mysql" or "127.0.0.1:2525=smtp".
func ParseDecoySpecs(raw string) ([]DecoySpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	specs := make([]DecoySpec, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		addrPart, svcPart, ok := strings.Cut(p, "=")
		if !ok {
			addrPart, svcPart, ok = strings.Cut(p, ":")
			if !ok {
				return nil, fmt.Errorf("invalid tcp decoy spec %q: expected port=service", p)
			}
		}
		addrPart = strings.TrimSpace(addrPart)
		svcPart = strings.TrimSpace(svcPart)
		if addrPart == "" {
			return nil, fmt.Errorf("invalid tcp decoy spec %q: empty listen address", p)
		}
		if !strings.Contains(addrPart, ":") {
			addrPart = ":" + addrPart
		}
		banner, svcName := resolveDecoyBanner(svcPart)
		specs = append(specs, DecoySpec{
			ListenAddr: addrPart,
			Service:    svcName,
			Banner:     banner,
		})
	}
	return specs, nil
}

func resolveDecoyBanner(svc string) (banner, name string) {
	switch strings.ToLower(strings.TrimSpace(svc)) {
	case "ftp":
		return "220 (vsFTPd 2.3.4)\r\n", "ftp"
	case "smtp":
		return "220 mail.example.com ESMTP Postfix (Ubuntu)\r\n", "smtp"
	case "mysql":
		return "5.5.62-0ubuntu0.14.04.1\r\n", "mysql"
	case "redis":
		return "-ERR Authentication required.\r\n", "redis"
	case "smb":
		return "SMB1\r\n", "smb"
	default:
		if svc == "" {
			return "220 Service Ready\r\n", "tcp"
		}
		return svc, "custom"
	}
}

// ServerOptions configures a generic TCP decoy listener.
type ServerOptions struct {
	Spec     DecoySpec
	MaxConns int
	Emit     EventSink
}

// Server listens on an arbitrary TCP port, sends a decoy banner, and captures initial payload bytes.
type Server struct {
	opts    ServerOptions
	ln      net.Listener
	dstPort int
	sem     chan struct{}
}

// NewServer creates and binds a generic TCP decoy server.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Spec.ListenAddr == "" {
		return nil, errors.New("tcp decoy listen address is required")
	}
	if opts.MaxConns <= 0 {
		opts.MaxConns = 256
	}
	ln, err := net.Listen("tcp", opts.Spec.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen tcp decoy %q: %w", opts.Spec.ListenAddr, err)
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

// Run accepts TCP connections until ctx is canceled.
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
			return fmt.Errorf("accept tcp decoy: %w", err)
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

	if s.opts.Spec.Banner != "" {
		_, _ = io.WriteString(conn, s.opts.Spec.Banner)
	}

	// Capture up to 4KB of initial client payload with a short read timeout.
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	payload, _ := io.ReadAll(io.LimitReader(conn, 4096))

	if s.opts.Emit == nil {
		return
	}

	ev := event.New("tcp", s.dstPort, srcIP, srcPort)
	ev.Engine = "honeypot"
	ev.Action = "detect"
	ev.Severity = "low"
	ev.RuleID = "tcp-decoy-" + s.opts.Spec.Service
	ev.RuleTitle = fmt.Sprintf("TCP Decoy (%s) Connection Captured", s.opts.Spec.Service)
	ev.Tags = []string{"honeypot", "tcp", s.opts.Spec.Service}
	ev.Detail = map[string]any{
		"service":     s.opts.Spec.Service,
		"payload":     printableASCII(payload),
		"payload_hex": hex.EncodeToString(payload),
	}
	s.opts.Emit(ev)
}

func printableASCII(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 32 && c < 127 {
			sb.WriteByte(c)
		} else if c == '\r' || c == '\n' || c == '\t' {
			sb.WriteByte(' ')
		}
	}
	return strings.TrimSpace(sb.String())
}

func splitHostPort(addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return strings.TrimSpace(addr), 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}

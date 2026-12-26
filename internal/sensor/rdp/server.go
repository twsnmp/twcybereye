package rdpsensor

import (
	"bytes"
	"context"
	"encoding/binary"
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

// EventSink receives normalized security events from the RDP sensor.
type EventSink func(event.Event)

// ServerOptions configures the RDP honeypot listener.
type ServerOptions struct {
	ListenAddr string
	MaxConns   int
	Emit       EventSink
}

// ConnectionRequest holds parsed fields from a TPKT + X.224 Connection Request packet.
type ConnectionRequest struct {
	Username           string
	RequestedProtocols uint32
	HasNegReq          bool
	RawPayload         []byte
}

// Server is a Pure Go RDP honeypot sensor.
type Server struct {
	opts    ServerOptions
	ln      net.Listener
	dstPort int
	sem     chan struct{}
}

// NewServer creates and binds the RDP honeypot listener.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.ListenAddr == "" {
		return nil, errors.New("rdp listen address is required")
	}
	if opts.MaxConns <= 0 {
		opts.MaxConns = 256
	}
	ln, err := net.Listen("tcp", opts.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen rdp %q: %w", opts.ListenAddr, err)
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

// Run accepts RDP connections until ctx is canceled.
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
			return fmt.Errorf("accept rdp: %w", err)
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

	// Read initial TPKT + X.224 Connection Request (bounded to 4KB).
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return
	}
	pkt := buf[:n]

	req, ok := ParseX224ConnectionRequest(pkt)
	if ok {
		// Send Windows Server-like X.224 Connection Confirm (CC) response.
		cc := BuildX224ConnectionConfirm(req.HasNegReq, 0x00000000)
		_, _ = conn.Write(cc)

		// Optionally capture follow-up bytes (bounded to 1KB, short timeout).
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		follow, _ := io.ReadAll(io.LimitReader(conn, 1024))
		if len(follow) > 0 {
			req.RawPayload = append(req.RawPayload, follow...)
		}
	}

	if s.opts.Emit == nil {
		return
	}

	ev := event.New("rdp", s.dstPort, srcIP, srcPort)
	ev.Engine = "honeypot"
	ev.Action = "detect"
	ev.Severity = "medium"
	ev.RuleID = "rdp-connection-attempt"
	ev.RuleTitle = "RDP Connection Request Captured"
	ev.Tags = []string{"honeypot", "rdp"}
	ev.Detail = map[string]any{
		"username":            req.Username,
		"requested_protocols": protocolNames(req.RequestedProtocols),
		"payload_hex":         hex.EncodeToString(pkt),
	}
	if len(req.RawPayload) > 0 {
		ev.Detail["payload"] = printableASCII(req.RawPayload)
	}
	s.opts.Emit(ev)
}

// ParseX224ConnectionRequest parses a TPKT + X.224 CR packet and extracts mstshash and requestedProtocols.
func ParseX224ConnectionRequest(data []byte) (ConnectionRequest, bool) {
	// TPKT header: 4 bytes (version=3, reserved=0, length uint16 BE)
	// X.224 CR header: at least 7 bytes (LI, CR=0xE0, DST-REF(2), SRC-REF(2), CLASS(1))
	if len(data) < 11 || data[0] != 0x03 || data[5] != 0xE0 {
		return ConnectionRequest{RawPayload: data}, false
	}

	req := ConnectionRequest{
		RawPayload: append([]byte(nil), data...),
	}
	varPart := data[11:]

	// Extract "Cookie: mstshash=<username>\r\n"
	if idx := bytes.Index(varPart, []byte("mstshash=")); idx >= 0 {
		rest := varPart[idx+len("mstshash="):]
		if end := bytes.IndexAny(rest, "\r\n"); end >= 0 {
			req.Username = strings.TrimSpace(string(rest[:end]))
		} else {
			req.Username = strings.TrimSpace(string(rest))
		}
	}

	// Look for RDP Negotiation Request (8 bytes: type=0x01, flags, length=0x0008 LE, requestedProtocols uint32 LE)
	if len(varPart) >= 8 {
		tail := varPart[len(varPart)-8:]
		if tail[0] == 0x01 && binary.LittleEndian.Uint16(tail[2:4]) == 8 {
			req.HasNegReq = true
			req.RequestedProtocols = binary.LittleEndian.Uint32(tail[4:8])
		}
	}
	return req, true
}

// BuildX224ConnectionConfirm constructs a TPKT + X.224 Connection Confirm (0xD0) response.
func BuildX224ConnectionConfirm(includeNegRsp bool, selectedProtocol uint32) []byte {
	if !includeNegRsp {
		return []byte{
			0x03, 0x00, 0x00, 0x0b, // TPKT (len 11)
			0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, // X.224 CC
		}
	}
	resp := make([]byte, 19)
	resp[0] = 0x03 // TPKT version 3
	resp[1] = 0x00
	binary.BigEndian.PutUint16(resp[2:4], 19)
	resp[4] = 0x0e // X.224 LI (14)
	resp[5] = 0xd0 // X.224 CC
	resp[6] = 0x00
	resp[7] = 0x00
	resp[8] = 0x12
	resp[9] = 0x34
	resp[10] = 0x00
	// RDP_NEG_RSP (8 bytes)
	resp[11] = 0x02 // TYPE_RDP_NEG_RSP
	resp[12] = 0x00 // flags
	binary.LittleEndian.PutUint16(resp[13:15], 8)
	binary.LittleEndian.PutUint32(resp[15:19], selectedProtocol)
	return resp
}

func protocolNames(mask uint32) string {
	if mask == 0 {
		return "RDP"
	}
	var names []string
	if mask&0x01 != 0 {
		names = append(names, "TLS")
	}
	if mask&0x02 != 0 {
		names = append(names, "CredSSP")
	}
	if mask&0x04 != 0 {
		names = append(names, "RDSTLS")
	}
	if mask&0x08 != 0 {
		names = append(names, "CredSSP_EarlyUserAuth")
	}
	if len(names) == 0 {
		return fmt.Sprintf("0x%x", mask)
	}
	return strings.Join(names, "|")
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

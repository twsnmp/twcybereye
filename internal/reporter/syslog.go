package reporter

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
)

// SyslogSink sends normalized events over UDP or TCP Syslog (RFC 5424).
type SyslogSink struct {
	network  string
	addr     string
	format   string
	hostname string
	mu       sync.Mutex
	conn     net.Conn
}

// NewSyslogSink parses udp://host:port or tcp://host:port and prepares a SyslogSink.
func NewSyslogSink(target, format string) (*SyslogSink, error) {
	var network, addr string
	switch {
	case strings.HasPrefix(target, "udp://"):
		network = "udp"
		addr = strings.TrimPrefix(target, "udp://")
	case strings.HasPrefix(target, "tcp://"):
		network = "tcp"
		addr = strings.TrimPrefix(target, "tcp://")
	default:
		return nil, fmt.Errorf("invalid syslog target %q: must start with udp:// or tcp://", target)
	}
	if addr == "" {
		return nil, fmt.Errorf("invalid syslog target %q: empty address", target)
	}
	if format == "" {
		format = "json"
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "twcybereye"
	}

	s := &SyslogSink{
		network:  network,
		addr:     addr,
		format:   format,
		hostname: host,
	}
	return s, nil
}

func (s *SyslogSink) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	return d.DialContext(ctx, s.network, s.addr)
}

func (s *SyslogSink) Send(ctx context.Context, ev event.Event) error {
	payload, err := formatPayload(ev, s.format)
	if err != nil {
		return err
	}
	pri := 16*8 + syslogSeverity(ev.Severity) // local0 facility
	ts := ev.Timestamp.UTC().Format(time.RFC3339)
	msg := fmt.Sprintf("<%d>1 %s %s %s - - - %s", pri, ts, s.hostname, ev.Sensor, payload)
	if s.network == "tcp" {
		msg += "\n"
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.conn == nil {
		c, err := s.dial(ctx)
		if err != nil {
			return fmt.Errorf("dial syslog %s://%s: %w", s.network, s.addr, err)
		}
		s.conn = c
	}

	_ = s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := s.conn.Write([]byte(msg)); err != nil {
		// Reconnect once on write failure.
		_ = s.conn.Close()
		s.conn = nil
		c, dialErr := s.dial(ctx)
		if dialErr != nil {
			return fmt.Errorf("redial syslog %s://%s: %w", s.network, s.addr, dialErr)
		}
		s.conn = c
		_ = s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err2 := s.conn.Write([]byte(msg)); err2 != nil {
			_ = s.conn.Close()
			s.conn = nil
			return fmt.Errorf("write syslog: %w", err2)
		}
	}
	return nil
}

func (s *SyslogSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		err := s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}

func syslogSeverity(sev string) int {
	switch event.NormalizeSeverity(sev) {
	case "critical":
		return 2 // Critical
	case "high":
		return 3 // Error
	case "medium":
		return 4 // Warning
	case "low":
		return 5 // Notice
	default:
		return 6 // Informational
	}
}

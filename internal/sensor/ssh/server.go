package sshsensor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
	"golang.org/x/crypto/ssh"
)

// EventSink receives normalized security events from the SSH sensor.
type EventSink func(event.Event)

// ServerOptions configures the SSH honeypot listener.
type ServerOptions struct {
	ListenAddr  string
	Banner      string
	HostKeyPath string
	Mode        string // "auth-only" (Phase 1), "fake-shell" (Phase 2)
	MaxConns    int
	Emit        EventSink
}

// Server is a Pure Go SSH honeypot sensor.
type Server struct {
	opts    ServerOptions
	ln      net.Listener
	hostKey ssh.Signer
	dstPort int
	sem     chan struct{}
}

// NewServer prepares the SSH honeypot listener and host key.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.ListenAddr == "" {
		return nil, errors.New("ssh listen address is required")
	}
	if opts.Banner == "" {
		opts.Banner = "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8"
	}
	if opts.Mode == "" {
		opts.Mode = "auth-only"
	}
	if opts.MaxConns <= 0 {
		opts.MaxConns = 256
	}

	signer, err := loadOrGenerateHostKey(opts.HostKeyPath)
	if err != nil {
		return nil, fmt.Errorf("ssh host key: %w", err)
	}

	ln, err := net.Listen("tcp", opts.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen ssh %q: %w", opts.ListenAddr, err)
	}

	dstPort := 0
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		dstPort = tcpAddr.Port
	}

	return &Server{
		opts:    opts,
		ln:      ln,
		hostKey: signer,
		dstPort: dstPort,
		sem:     make(chan struct{}, opts.MaxConns),
	}, nil
}

// Addr returns the bound listener address.
func (s *Server) Addr() net.Addr {
	return s.ln.Addr()
}

// Run accepts SSH connections until ctx is canceled.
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
			return fmt.Errorf("accept ssh: %w", err)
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

func (s *Server) handleConn(rawConn net.Conn) {
	defer rawConn.Close()
	deadline := 30 * time.Second
	if s.opts.Mode == "fake-shell" {
		deadline = 60 * time.Second
	}
	_ = rawConn.SetDeadline(time.Now().Add(deadline))

	srcIP, srcPort := splitHostPort(rawConn.RemoteAddr().String())
	sniffer := newKexSniffConn(rawConn, 8192)

	cfg := &ssh.ServerConfig{
		ServerVersion: s.opts.Banner,
		MaxAuthTries:  6,
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			s.emitAuthEvent(srcIP, srcPort, string(c.ClientVersion()), sniffer.HASSH(), "ssh-password-auth", "SSH Password Authentication Attempt", map[string]any{
				"username": c.User(),
				"password": string(pass),
			})
			if s.opts.Mode == "fake-shell" {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("permission denied")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.emitAuthEvent(srcIP, srcPort, string(c.ClientVersion()), sniffer.HASSH(), "ssh-pubkey-auth", "SSH Public Key Authentication Attempt", map[string]any{
				"username":           c.User(),
				"pubkey_type":        key.Type(),
				"pubkey_fingerprint": ssh.FingerprintSHA256(key),
			})
			return nil, errors.New("permission denied")
		},
	}
	cfg.AddHostKey(s.hostKey)

	serverConn, chans, reqs, err := ssh.NewServerConn(sniffer, cfg)
	if err != nil {
		return
	}
	defer serverConn.Close()
	go ssh.DiscardRequests(reqs)

	if s.opts.Mode == "fake-shell" {
		s.serveFakeShell(chans, srcIP, srcPort, serverConn.User(), string(serverConn.ClientVersion()), sniffer.HASSH())
		return
	}

	for newChan := range chans {
		_ = newChan.Reject(ssh.Prohibited, "disabled")
	}
}

func (s *Server) emitAuthEvent(srcIP string, srcPort int, clientBanner, hassh, ruleID, title string, extra map[string]any) {
	if s.opts.Emit == nil {
		return
	}
	ev := event.New("ssh", s.dstPort, srcIP, srcPort)
	ev.Engine = "honeypot"
	ev.Action = "detect"
	ev.Severity = "medium"
	ev.RuleID = ruleID
	ev.RuleTitle = title
	ev.Tags = []string{"honeypot", "ssh", "auth"}
	ev.Detail = map[string]any{
		"client_banner": clientBanner,
	}
	if hassh != "" {
		ev.Detail["hassh"] = hassh
	}
	for k, v := range extra {
		ev.Detail[k] = v
	}
	s.opts.Emit(ev)
}

func loadOrGenerateHostKey(path string) (ssh.Signer, error) {
	if path != "" {
		pemBytes, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read host key %q: %w", path, err)
		}
		signer, err := ssh.ParsePrivateKey(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("parse host key %q: %w", path, err)
		}
		return signer, nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 host key: %w", err)
	}
	return ssh.NewSignerFromKey(priv)
}

func splitHostPort(addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return strings.TrimSpace(addr), 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}

// kexSniffConn passively copies the initial client bytes (bounded by maxBuf)
// so we can parse SSH_MSG_KEXINIT and compute the client HASSH fingerprint.
type kexSniffConn struct {
	net.Conn
	mu     sync.Mutex
	buf    []byte
	maxBuf int
	hassh  string
	parsed bool
}

func newKexSniffConn(c net.Conn, maxBuf int) *kexSniffConn {
	return &kexSniffConn{
		Conn:   c,
		maxBuf: maxBuf,
	}
}

func (k *kexSniffConn) Read(p []byte) (int, error) {
	n, err := k.Conn.Read(p)
	if n > 0 {
		k.mu.Lock()
		if !k.parsed && len(k.buf) < k.maxBuf {
			rem := k.maxBuf - len(k.buf)
			take := n
			if take > rem {
				take = rem
			}
			k.buf = append(k.buf, p[:take]...)
			if h, ok := parseHASSH(k.buf); ok {
				k.hassh = h
				k.parsed = true
				k.buf = nil
			}
		}
		k.mu.Unlock()
	}
	return n, err
}

func (k *kexSniffConn) HASSH() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.hassh
}

// parseHASSH extracts the client's SSH_MSG_KEXINIT from the captured stream and computes MD5(kex;enc_c2s;mac_c2s;comp_c2s).
func parseHASSH(stream []byte) (string, bool) {
	// Skip client identification string ending with \n (RFC 4253).
	idx := bytes.IndexByte(stream, '\n')
	if idx < 0 {
		return "", false
	}
	pkt := stream[idx+1:]
	if len(pkt) < 6 {
		return "", false
	}
	pktLen := int(binary.BigEndian.Uint32(pkt[:4]))
	if pktLen < 22 || pktLen > 32768 {
		return "", false
	}
	if len(pkt) < 4+pktLen {
		return "", false
	}
	padLen := int(pkt[4])
	payloadEnd := 4 + pktLen - padLen
	if payloadEnd <= 5 || payloadEnd > len(pkt) {
		return "", false
	}
	payload := pkt[5:payloadEnd]
	if len(payload) < 17 || payload[0] != 20 { // SSH_MSG_KEXINIT == 20
		return "", false
	}

	// Skip msg type (1) + cookie (16).
	pos := 17
	readNameList := func() (string, bool) {
		if pos+4 > len(payload) {
			return "", false
		}
		l := int(binary.BigEndian.Uint32(payload[pos : pos+4]))
		pos += 4
		if l < 0 || pos+l > len(payload) {
			return "", false
		}
		s := string(payload[pos : pos+l])
		pos += l
		return s, true
	}

	kex, ok := readNameList()
	if !ok {
		return "", false
	}
	if _, ok := readNameList(); !ok { // server_host_key_algorithms
		return "", false
	}
	encC2S, ok := readNameList()
	if !ok {
		return "", false
	}
	if _, ok := readNameList(); !ok { // encryption_algorithms_server_to_client
		return "", false
	}
	macC2S, ok := readNameList()
	if !ok {
		return "", false
	}
	if _, ok := readNameList(); !ok { // mac_algorithms_server_to_client
		return "", false
	}
	compC2S, ok := readNameList()
	if !ok {
		return "", false
	}

	raw := kex + ";" + encC2S + ";" + macC2S + ";" + compC2S
	sum := md5.Sum([]byte(raw))
	return hex.EncodeToString(sum[:]), true
}

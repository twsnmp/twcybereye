package httpsensor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
	"github.com/twsnmp/twcybereye/internal/sigma"
	"github.com/twsnmp/twcybereye/internal/waf"
	"golang.org/x/crypto/acme/autocert"
)

// ServerOptions configures the HTTP/HTTPS listener.
type ServerOptions struct {
	ListenAddr       string
	TLSMode          string // "self", "cert", "acme", "none"
	CertFile         string
	KeyFile          string
	ACMECacheDir     string
	RealIPMode       string
	DecoyProfile     string
	Upstream         string
	UpstreamInsecure bool
	MaxBodyBytes     int64
	MaxConns         int
	WAF              *waf.Engine
	Sigma            *sigma.Engine
	Emit             EventSink
}

// Server is an HTTP/HTTPS honeypot sensor.
type Server struct {
	opts     ServerOptions
	ln       net.Listener
	httpSrv  *http.Server
	protocol string
	dstPort  int
}

// NewServer prepares the HTTP/HTTPS listener, TLS config, and Coraza handler.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.ListenAddr == "" {
		return nil, errors.New("http listen address is required")
	}
	if opts.MaxConns <= 0 {
		opts.MaxConns = 256
	}

	rawLn, err := net.Listen("tcp", opts.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen http %q: %w", opts.ListenAddr, err)
	}

	dstPort := 0
	if tcpAddr, ok := rawLn.Addr().(*net.TCPAddr); ok {
		dstPort = tcpAddr.Port
	}

	ln := net.Listener(newLimitListener(rawLn, opts.MaxConns))
	if opts.RealIPMode == "proxy" {
		ln = &proxyproto.Listener{Listener: ln}
	}

	protocol := "http"
	var tlsCfg *tls.Config

	switch opts.TLSMode {
	case "self", "":
		cert, err := generateSelfSignedCert()
		if err != nil {
			_ = rawLn.Close()
			return nil, fmt.Errorf("generate self-signed tls cert: %w", err)
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
		protocol = "https"
	case "cert":
		cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
		if err != nil {
			_ = rawLn.Close()
			return nil, fmt.Errorf("load tls cert/key: %w", err)
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
		protocol = "https"
	case "none":
		protocol = "http"
	case "acme":
		cacheDir := opts.ACMECacheDir
		if cacheDir == "" {
			cacheDir = "./acme-cache"
		}
		mgr := &autocert.Manager{
			Prompt: autocert.AcceptTOS,
			Cache:  autocert.DirCache(cacheDir),
		}
		tlsCfg = mgr.TLSConfig()
		tlsCfg.MinVersion = tls.VersionTLS12
		protocol = "https"
	default:
		_ = rawLn.Close()
		return nil, fmt.Errorf("unsupported tls mode %q", opts.TLSMode)
	}

	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}

	var proxyHandler http.Handler
	if opts.Upstream != "" {
		rp, err := NewReverseProxy(opts.Upstream, opts.UpstreamInsecure)
		if err != nil {
			_ = rawLn.Close()
			return nil, err
		}
		proxyHandler = rp
	}

	handler := NewHandler(HandlerOptions{
		Protocol:     protocol,
		DstPort:      dstPort,
		RealIPMode:   opts.RealIPMode,
		DecoyProfile: opts.DecoyProfile,
		MaxBodyBytes: opts.MaxBodyBytes,
		WAF:          opts.WAF,
		Sigma:        opts.Sigma,
		Proxy:        proxyHandler,
		Emit:         opts.Emit,
	})

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	return &Server{
		opts:     opts,
		ln:       ln,
		httpSrv:  httpSrv,
		protocol: protocol,
		dstPort:  dstPort,
	}, nil
}

// Addr returns the bound listener address.
func (s *Server) Addr() net.Addr {
	return s.ln.Addr()
}

// Run serves HTTP/HTTPS requests until ctx is canceled.
func (s *Server) Run(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		err := s.httpSrv.Serve(s.ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.httpSrv.Shutdown(shutdownCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}, nil
}

// limitListener bounds concurrent accepted connections using a semaphore.
type limitListener struct {
	net.Listener
	sem chan struct{}
}

func newLimitListener(ln net.Listener, max int) *limitListener {
	return &limitListener{
		Listener: ln,
		sem:      make(chan struct{}, max),
	}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

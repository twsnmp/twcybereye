package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/twsnmp/twcybereye/internal/config"
	"github.com/twsnmp/twcybereye/internal/enrich"
	"github.com/twsnmp/twcybereye/internal/event"
	"github.com/twsnmp/twcybereye/internal/ratelimit"
	"github.com/twsnmp/twcybereye/internal/reporter"
	"github.com/twsnmp/twcybereye/internal/sensor"
	httpsensor "github.com/twsnmp/twcybereye/internal/sensor/http"
	rdpsensor "github.com/twsnmp/twcybereye/internal/sensor/rdp"
	sshsensor "github.com/twsnmp/twcybereye/internal/sensor/ssh"
	tcpsensor "github.com/twsnmp/twcybereye/internal/sensor/tcp"
	telnetsensor "github.com/twsnmp/twcybereye/internal/sensor/telnet"
	"github.com/twsnmp/twcybereye/internal/sigma"
	"github.com/twsnmp/twcybereye/internal/tui"
	"github.com/twsnmp/twcybereye/internal/waf"
)

var (
	version = "v0.1.0"
	commit  = "none"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "twcybereye: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := config.Load(args)
	if err != nil {
		return err
	}
	if cfg.ShowVersion {
		fmt.Printf("twCyberEye %s (commit %s)\n", version, commit)
		return nil
	}

	sigmaEng, err := sigma.NewEngine(cfg.SigmaDir)
	if err != nil {
		return fmt.Errorf("init sigma engine: %w", err)
	}
	if !cfg.TUI {
		for _, w := range sigmaEng.Warnings() {
			fmt.Fprintf(os.Stderr, "twcybereye: sigma warning: %s\n", w)
		}
	}

	var (
		sinks       []reporter.Sink
		tuiApp      *tui.App
		activePorts []string
	)

	if cfg.TUI {
		tuiApp = tui.NewApp(tui.Options{
			Version: version,
			Ports:   collectConfiguredPorts(cfg),
		})
		sinks = append(sinks, tuiApp.Sink())
	} else {
		sinks = append(sinks, reporter.NewStdoutSink(os.Stdout, cfg.Format))
	}

	if cfg.Syslog != "" {
		syslogSink, err := reporter.NewSyslogSink(cfg.Syslog, cfg.Format)
		if err != nil {
			return err
		}
		sinks = append(sinks, syslogSink)
	}
	if cfg.MQTT != "" {
		mqttSink, err := reporter.NewMQTTSink(cfg.MQTT, cfg.MQTTTopic)
		if err != nil {
			return err
		}
		sinks = append(sinks, mqttSink)
	}

	rep := reporter.NewMultiReporter(reporter.DefaultQueueSize, sinks...)
	defer rep.Close()

	enricher, err := enrich.New(enrich.Options{
		EnablePTR:    cfg.EnrichPTR,
		GeoIPCity:    cfg.GeoIPCity,
		GeoIPASN:     cfg.GeoIPASN,
		EnableRDAP:   cfg.EnrichRDAP,
		AbuseIPDBKey: cfg.AbuseIPDBKey,
		Next:         rep.Emit,
	})
	if err != nil {
		return fmt.Errorf("init enricher: %w", err)
	}
	defer enricher.Close()

	limiter := ratelimit.New(cfg.RateWindow, ratelimit.DefaultMaxEntries)

	// Unified event pipeline: Sigma (for non-HTTP) -> RateLimiter -> Async Enricher -> Reporter.
	emitEvent := func(ev event.Event) {
		if !strings.HasPrefix(ev.Protocol, "http") && sigmaEng != nil {
			fields := map[string]any{
				"protocol": ev.Protocol,
				"c-ip":     ev.SrcIP,
				"dst_port": ev.DstPort,
			}
			for k, v := range ev.Detail {
				fields[k] = v
			}
			if matches := sigmaEng.Evaluate(fields); len(matches) > 0 {
				if ev.Engine == "" {
					ev.Engine = "sigma"
				} else if !strings.Contains(ev.Engine, "sigma") {
					ev.Engine += "+sigma"
				}
				ev.RuleID = matches[0].RuleID
				ev.RuleTitle = matches[0].Title
				for _, m := range matches {
					ev.Tags = append(ev.Tags, m.Tags...)
					ev.Severity = pickHigherSeverity(ev.Severity, m.Level)
				}
			}
		}

		allowed, suppressed := limiter.Allow(ev)
		if !allowed {
			return
		}
		ev.Suppressed = suppressed
		enricher.Enqueue(ev)
	}

	mgr := sensor.NewManager()

	if cfg.HTTPListen != "" {
		wafEng, err := waf.New(waf.Options{
			Mode:            cfg.WAFMode,
			ParanoiaLevel:   cfg.WAFParanoia,
			MaxBodyBytes:    cfg.MaxBody,
			CustomRulesPath: cfg.WAFCustomRules,
		})
		if err != nil {
			return err
		}
		httpSrv, err := httpsensor.NewServer(httpsensor.ServerOptions{
			ListenAddr:       cfg.HTTPListen,
			TLSMode:          cfg.HTTPTLS,
			CertFile:         cfg.HTTPCert,
			KeyFile:          cfg.HTTPKey,
			RealIPMode:       cfg.RealIP,
			DecoyProfile:     cfg.HTTPDecoy,
			Upstream:         cfg.Upstream,
			UpstreamInsecure: cfg.UpstreamInsecure,
			MaxBodyBytes:     cfg.MaxBody,
			MaxConns:         cfg.MaxConns,
			WAF:              wafEng,
			Sigma:            sigmaEng,
			Emit:             emitEvent,
		})
		if err != nil {
			return err
		}
		mgr.Add("http", httpSrv)
		activePorts = append(activePorts, extractPort(httpSrv.Addr().String()))
	}

	if cfg.SSHListen != "" {
		sshSrv, err := sshsensor.NewServer(sshsensor.ServerOptions{
			ListenAddr:  cfg.SSHListen,
			Banner:      cfg.SSHBanner,
			HostKeyPath: cfg.SSHHostKey,
			Mode:        cfg.SSHMode,
			MaxConns:    cfg.MaxConns,
			Emit:        emitEvent,
		})
		if err != nil {
			return err
		}
		mgr.Add("ssh", sshSrv)
		activePorts = append(activePorts, extractPort(sshSrv.Addr().String()))
	}

	if cfg.RDPListen != "" {
		rdpSrv, err := rdpsensor.NewServer(rdpsensor.ServerOptions{
			ListenAddr: cfg.RDPListen,
			MaxConns:   cfg.MaxConns,
			Emit:       emitEvent,
		})
		if err != nil {
			return err
		}
		mgr.Add("rdp", rdpSrv)
		activePorts = append(activePorts, extractPort(rdpSrv.Addr().String()))
	}

	if cfg.TelnetListen != "" {
		telnetSrv, err := telnetsensor.NewServer(telnetsensor.ServerOptions{
			ListenAddr: cfg.TelnetListen,
			MaxConns:   cfg.MaxConns,
			Emit:       emitEvent,
		})
		if err != nil {
			return err
		}
		mgr.Add("telnet", telnetSrv)
		activePorts = append(activePorts, extractPort(telnetSrv.Addr().String()))
	}

	if cfg.TCPDecoys != "" {
		specs, err := tcpsensor.ParseDecoySpecs(cfg.TCPDecoys)
		if err != nil {
			return err
		}
		for i, spec := range specs {
			tcpSrv, err := tcpsensor.NewServer(tcpsensor.ServerOptions{
				Spec:     spec,
				MaxConns: cfg.MaxConns,
				Emit:     emitEvent,
			})
			if err != nil {
				return err
			}
			mgr.Add(fmt.Sprintf("tcp-%d-%s", i, spec.Service), tcpSrv)
			activePorts = append(activePorts, extractPort(tcpSrv.Addr().String()))
		}
	}
	_ = activePorts

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Zero-downtime Sigma rule hot-reload on SIGHUP.
	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)
	defer signal.Stop(sighupCh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighupCh:
				if err := sigmaEng.Reload(); err != nil && !cfg.TUI {
					fmt.Fprintf(os.Stderr, "twcybereye: sigma reload error: %v\n", err)
				}
			}
		}
	}()

	if tuiApp != nil {
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		mgrErrCh := make(chan error, 1)
		go func() {
			mgrErrCh <- mgr.Run(runCtx)
		}()

		tuiErr := tuiApp.Run(runCtx)
		cancel()
		mgrErr := <-mgrErrCh
		if tuiErr != nil {
			return tuiErr
		}
		return mgrErr
	}

	return mgr.Run(ctx)
}

func collectConfiguredPorts(cfg config.Config) []string {
	var ports []string
	add := func(addr string) {
		if addr == "" {
			return
		}
		ports = append(ports, extractPort(addr))
	}
	add(cfg.HTTPListen)
	add(cfg.SSHListen)
	add(cfg.RDPListen)
	add(cfg.TelnetListen)
	if cfg.TCPDecoys != "" {
		if specs, err := tcpsensor.ParseDecoySpecs(cfg.TCPDecoys); err == nil {
			for _, s := range specs {
				add(s.ListenAddr)
			}
		}
	}
	return ports
}

func extractPort(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err == nil && port != "" {
		return port
	}
	return strings.TrimPrefix(addr, ":")
}

func pickHigherSeverity(a, b string) string {
	na := event.NormalizeSeverity(a)
	nb := event.NormalizeSeverity(b)
	if sevRank(nb) < sevRank(na) {
		return nb
	}
	return na
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 1
	case "high":
		return 2
	case "medium":
		return 3
	case "low":
		return 4
	default:
		return 5
	}
}

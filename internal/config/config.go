package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds all runtime settings for twCyberEye.
type Config struct {
	ConfigPath       string        `yaml:"-"`
	TUI              bool          `yaml:"tui"`
	HTTPListen       string        `yaml:"http_listen"`
	HTTPTLS          string        `yaml:"http_tls"`
	HTTPCert         string        `yaml:"http_cert"`
	HTTPKey          string        `yaml:"http_key"`
	HTTPDecoy        string        `yaml:"http_decoy"`
	MaxBody          int64         `yaml:"max_body"`
	Upstream         string        `yaml:"upstream"`
	UpstreamInsecure bool          `yaml:"upstream_insecure"`
	RealIP           string        `yaml:"real_ip"`
	WAFMode          string        `yaml:"waf_mode"`
	WAFParanoia      int           `yaml:"waf_paranoia"`
	WAFCustomRules   string        `yaml:"waf_custom_rules"`
	SSHListen        string        `yaml:"ssh_listen"`
	SSHBanner        string        `yaml:"ssh_banner"`
	SSHHostKey       string        `yaml:"ssh_host_key"`
	SSHMode          string        `yaml:"ssh_mode"`
	RDPListen        string        `yaml:"rdp_listen"`
	TelnetListen     string        `yaml:"telnet_listen"`
	TCPDecoys        string        `yaml:"tcp_decoys"`
	SigmaDir         string        `yaml:"sigma_dir"`
	EnrichPTR        bool          `yaml:"enrich_ptr"`
	GeoIPCity        string        `yaml:"geoip_city"`
	GeoIPASN         string        `yaml:"geoip_asn"`
	EnrichRDAP       bool          `yaml:"enrich_rdap"`
	AbuseIPDBKey     string        `yaml:"abuseipdb_key"`
	RateWindow       time.Duration `yaml:"rate_window"`
	Syslog           string        `yaml:"syslog"`
	MQTT             string        `yaml:"mqtt"`
	MQTTTopic        string        `yaml:"mqtt_topic"`
	Format           string        `yaml:"format"`
	MaxConns         int           `yaml:"max_conns"`
	ShowVersion      bool          `yaml:"-"`
}

// DefaultConfig returns a Config populated with SPEC.md defaults.
func DefaultConfig() Config {
	return Config{
		TUI:         false,
		HTTPListen:  ":443",
		HTTPTLS:     "self",
		HTTPDecoy:   "404",
		MaxBody:     64 * 1024,
		RealIP:      "remote",
		WAFMode:     "detect",
		WAFParanoia: 1,
		SSHBanner:   "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8",
		SSHMode:     "auth-only",
		EnrichPTR:   true,
		EnrichRDAP:  false,
		RateWindow:  10 * time.Second,
		MQTTTopic:   "twcybereye/alerts",
		Format:      "json",
		MaxConns:    256,
	}
}

// Load parses configuration with priority: CLI flags > Env (TWCYBEREYE_*) > YAML > Defaults.
func Load(args []string) (Config, error) {
	return loadWithEnv(args, os.LookupEnv)
}

func loadWithEnv(args []string, lookupEnv func(string) (string, bool)) (Config, error) {
	cfg := DefaultConfig()

	// Parse CLI flags into a temporary struct to discover -config and explicitly set flags.
	var cli Config
	fs := flag.NewFlagSet("twcybereye", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	fs.StringVar(&cli.ConfigPath, "config", "", "YAML config file path")
	fs.BoolVar(&cli.TUI, "tui", cfg.TUI, "Enable TUI dashboard mode")
	fs.StringVar(&cli.HTTPListen, "http-listen", cfg.HTTPListen, "HTTP/HTTPS listen address")
	fs.StringVar(&cli.HTTPTLS, "http-tls", cfg.HTTPTLS, "TLS mode (self|cert|acme|none)")
	fs.StringVar(&cli.HTTPCert, "http-cert", cfg.HTTPCert, "TLS certificate file path")
	fs.StringVar(&cli.HTTPKey, "http-key", cfg.HTTPKey, "TLS private key file path")
	fs.StringVar(&cli.HTTPDecoy, "http-decoy", cfg.HTTPDecoy, "HTTP decoy profile (404|vuln-wp|vuln-router|vuln-iis)")
	fs.Int64Var(&cli.MaxBody, "max-body", cfg.MaxBody, "Maximum HTTP request body bytes to inspect")
	fs.StringVar(&cli.Upstream, "upstream", cfg.Upstream, "Reverse proxy upstream URL")
	fs.BoolVar(&cli.UpstreamInsecure, "upstream-insecure", cfg.UpstreamInsecure, "Skip TLS verification for upstream")
	fs.StringVar(&cli.RealIP, "real-ip", cfg.RealIP, "Client real IP source (remote|cf|xff|proxy)")
	fs.StringVar(&cli.WAFMode, "waf-mode", cfg.WAFMode, "Coraza WAF mode (detect|block)")
	fs.IntVar(&cli.WAFParanoia, "waf-paranoia", cfg.WAFParanoia, "OWASP CRS Paranoia Level (1-4)")
	fs.StringVar(&cli.WAFCustomRules, "waf-custom-rules", cfg.WAFCustomRules, "External custom WAF rules file (.conf)")
	fs.StringVar(&cli.SSHListen, "ssh-listen", cfg.SSHListen, "SSH listen address")
	fs.StringVar(&cli.SSHBanner, "ssh-banner", cfg.SSHBanner, "SSH decoy server banner")
	fs.StringVar(&cli.SSHHostKey, "ssh-host-key", cfg.SSHHostKey, "SSH host private key file path")
	fs.StringVar(&cli.SSHMode, "ssh-mode", cfg.SSHMode, "SSH honeypot mode (auth-only|fake-shell)")
	fs.StringVar(&cli.RDPListen, "rdp-listen", cfg.RDPListen, "RDP listen address")
	fs.StringVar(&cli.TelnetListen, "telnet-listen", cfg.TelnetListen, "Telnet listen address")
	fs.StringVar(&cli.TCPDecoys, "tcp-decoys", cfg.TCPDecoys, "Generic TCP decoys (e.g. 2121=ftp,3306=mysql)")
	fs.StringVar(&cli.SigmaDir, "sigma-dir", cfg.SigmaDir, "External Sigma rules directory")
	fs.BoolVar(&cli.EnrichPTR, "enrich-ptr", cfg.EnrichPTR, "Enable reverse DNS lookup for attacker IP")
	fs.StringVar(&cli.GeoIPCity, "geoip-city", cfg.GeoIPCity, "GeoIP City MMDB path")
	fs.StringVar(&cli.GeoIPASN, "geoip-asn", cfg.GeoIPASN, "GeoIP ASN MMDB path")
	fs.BoolVar(&cli.EnrichRDAP, "enrich-rdap", cfg.EnrichRDAP, "Enable RDAP lookup")
	fs.StringVar(&cli.AbuseIPDBKey, "abuseipdb-key", cfg.AbuseIPDBKey, "AbuseIPDB API key")
	fs.DurationVar(&cli.RateWindow, "rate-window", cfg.RateWindow, "Rate limit deduplication window")
	fs.StringVar(&cli.Syslog, "syslog", cfg.Syslog, "Syslog destination (udp://host:514 or tcp://host:514)")
	fs.StringVar(&cli.MQTT, "mqtt", cfg.MQTT, "MQTT broker URL")
	fs.StringVar(&cli.MQTTTopic, "mqtt-topic", cfg.MQTTTopic, "MQTT topic")
	fs.StringVar(&cli.Format, "format", cfg.Format, "Output format (json|kv)")
	fs.IntVar(&cli.MaxConns, "max-conns", cfg.MaxConns, "Max concurrent connections per protocol")
	fs.BoolVar(&cli.ShowVersion, "version", false, "Show version and exit")

	if err := fs.Parse(args); err != nil {
		return Config{}, fmt.Errorf("parse flags: %w", err)
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	// Determine config file path (CLI > Env).
	configPath := ""
	if v, ok := lookupEnv("TWCYBEREYE_CONFIG"); ok && v != "" {
		configPath = v
	}
	if setFlags["config"] {
		configPath = cli.ConfigPath
	}

	// 1. Apply YAML config if specified.
	if configPath != "" {
		data, err := os.ReadFile(configPath)
		if err != nil {
			return Config{}, fmt.Errorf("read config file %q: %w", configPath, err)
		}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse yaml config %q: %w", configPath, err)
		}
		cfg.ConfigPath = configPath
	}

	// 2. Apply environment variables (TWCYBEREYE_*).
	if err := applyEnv(&cfg, lookupEnv); err != nil {
		return Config{}, err
	}

	// 3. Apply explicitly set CLI flags.
	applyCLIFlags(&cfg, &cli, setFlags)

	if cfg.ShowVersion {
		return cfg, nil
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config, lookupEnv func(string) (string, bool)) error {
	setStr := func(key string, dst *string) {
		if v, ok := lookupEnv(key); ok {
			*dst = v
		}
	}
	setBool := func(key string, dst *bool) error {
		if v, ok := lookupEnv(key); ok && v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("invalid boolean env %s=%q: %w", key, v, err)
			}
			*dst = b
		}
		return nil
	}
	setInt := func(key string, dst *int) error {
		if v, ok := lookupEnv(key); ok && v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("invalid integer env %s=%q: %w", key, v, err)
			}
			*dst = n
		}
		return nil
	}
	setInt64 := func(key string, dst *int64) error {
		if v, ok := lookupEnv(key); ok && v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return fmt.Errorf("invalid int64 env %s=%q: %w", key, v, err)
			}
			*dst = n
		}
		return nil
	}

	setStr("TWCYBEREYE_HTTP_LISTEN", &cfg.HTTPListen)
	setStr("TWCYBEREYE_HTTP_TLS", &cfg.HTTPTLS)
	setStr("TWCYBEREYE_HTTP_CERT", &cfg.HTTPCert)
	setStr("TWCYBEREYE_HTTP_KEY", &cfg.HTTPKey)
	setStr("TWCYBEREYE_HTTP_DECOY", &cfg.HTTPDecoy)
	setStr("TWCYBEREYE_UPSTREAM", &cfg.Upstream)
	setStr("TWCYBEREYE_REAL_IP", &cfg.RealIP)
	setStr("TWCYBEREYE_WAF_MODE", &cfg.WAFMode)
	setStr("TWCYBEREYE_WAF_CUSTOM_RULES", &cfg.WAFCustomRules)
	setStr("TWCYBEREYE_SSH_LISTEN", &cfg.SSHListen)
	setStr("TWCYBEREYE_SSH_BANNER", &cfg.SSHBanner)
	setStr("TWCYBEREYE_SSH_HOST_KEY", &cfg.SSHHostKey)
	setStr("TWCYBEREYE_SSH_MODE", &cfg.SSHMode)
	setStr("TWCYBEREYE_RDP_LISTEN", &cfg.RDPListen)
	setStr("TWCYBEREYE_TELNET_LISTEN", &cfg.TelnetListen)
	setStr("TWCYBEREYE_TCP_DECOYS", &cfg.TCPDecoys)
	setStr("TWCYBEREYE_SIGMA_DIR", &cfg.SigmaDir)
	setStr("TWCYBEREYE_GEOIP_CITY", &cfg.GeoIPCity)
	setStr("TWCYBEREYE_GEOIP_ASN", &cfg.GeoIPASN)
	setStr("TWCYBEREYE_ABUSEIPDB_KEY", &cfg.AbuseIPDBKey)
	setStr("TWCYBEREYE_SYSLOG", &cfg.Syslog)
	setStr("TWCYBEREYE_MQTT", &cfg.MQTT)
	setStr("TWCYBEREYE_MQTT_TOPIC", &cfg.MQTTTopic)
	setStr("TWCYBEREYE_FORMAT", &cfg.Format)

	if err := setBool("TWCYBEREYE_TUI", &cfg.TUI); err != nil {
		return err
	}
	if err := setBool("TWCYBEREYE_UPSTREAM_INSECURE", &cfg.UpstreamInsecure); err != nil {
		return err
	}
	if err := setBool("TWCYBEREYE_ENRICH_PTR", &cfg.EnrichPTR); err != nil {
		return err
	}
	if err := setBool("TWCYBEREYE_ENRICH_RDAP", &cfg.EnrichRDAP); err != nil {
		return err
	}
	if err := setInt("TWCYBEREYE_WAF_PARANOIA", &cfg.WAFParanoia); err != nil {
		return err
	}
	if err := setInt("TWCYBEREYE_MAX_CONNS", &cfg.MaxConns); err != nil {
		return err
	}
	if err := setInt64("TWCYBEREYE_MAX_BODY", &cfg.MaxBody); err != nil {
		return err
	}
	if v, ok := lookupEnv("TWCYBEREYE_RATE_WINDOW"); ok && v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid duration env TWCYBEREYE_RATE_WINDOW=%q: %w", v, err)
		}
		cfg.RateWindow = d
	}
	return nil
}

func applyCLIFlags(cfg, cli *Config, set map[string]bool) {
	if set["tui"] {
		cfg.TUI = cli.TUI
	}
	if set["http-listen"] {
		cfg.HTTPListen = cli.HTTPListen
	}
	if set["http-tls"] {
		cfg.HTTPTLS = cli.HTTPTLS
	}
	if set["http-cert"] {
		cfg.HTTPCert = cli.HTTPCert
	}
	if set["http-key"] {
		cfg.HTTPKey = cli.HTTPKey
	}
	if set["http-decoy"] {
		cfg.HTTPDecoy = cli.HTTPDecoy
	}
	if set["max-body"] {
		cfg.MaxBody = cli.MaxBody
	}
	if set["upstream"] {
		cfg.Upstream = cli.Upstream
	}
	if set["upstream-insecure"] {
		cfg.UpstreamInsecure = cli.UpstreamInsecure
	}
	if set["real-ip"] {
		cfg.RealIP = cli.RealIP
	}
	if set["waf-mode"] {
		cfg.WAFMode = cli.WAFMode
	}
	if set["waf-paranoia"] {
		cfg.WAFParanoia = cli.WAFParanoia
	}
	if set["waf-custom-rules"] {
		cfg.WAFCustomRules = cli.WAFCustomRules
	}
	if set["ssh-listen"] {
		cfg.SSHListen = cli.SSHListen
	}
	if set["ssh-banner"] {
		cfg.SSHBanner = cli.SSHBanner
	}
	if set["ssh-host-key"] {
		cfg.SSHHostKey = cli.SSHHostKey
	}
	if set["ssh-mode"] {
		cfg.SSHMode = cli.SSHMode
	}
	if set["rdp-listen"] {
		cfg.RDPListen = cli.RDPListen
	}
	if set["telnet-listen"] {
		cfg.TelnetListen = cli.TelnetListen
	}
	if set["tcp-decoys"] {
		cfg.TCPDecoys = cli.TCPDecoys
	}
	if set["sigma-dir"] {
		cfg.SigmaDir = cli.SigmaDir
	}
	if set["enrich-ptr"] {
		cfg.EnrichPTR = cli.EnrichPTR
	}
	if set["geoip-city"] {
		cfg.GeoIPCity = cli.GeoIPCity
	}
	if set["geoip-asn"] {
		cfg.GeoIPASN = cli.GeoIPASN
	}
	if set["enrich-rdap"] {
		cfg.EnrichRDAP = cli.EnrichRDAP
	}
	if set["abuseipdb-key"] {
		cfg.AbuseIPDBKey = cli.AbuseIPDBKey
	}
	if set["rate-window"] {
		cfg.RateWindow = cli.RateWindow
	}
	if set["syslog"] {
		cfg.Syslog = cli.Syslog
	}
	if set["mqtt"] {
		cfg.MQTT = cli.MQTT
	}
	if set["mqtt-topic"] {
		cfg.MQTTTopic = cli.MQTTTopic
	}
	if set["format"] {
		cfg.Format = cli.Format
	}
	if set["max-conns"] {
		cfg.MaxConns = cli.MaxConns
	}
	if set["version"] {
		cfg.ShowVersion = cli.ShowVersion
	}
}

// Validate checks that configuration values are consistent and valid.
func (c Config) Validate() error {
	switch c.HTTPTLS {
	case "self", "cert", "acme", "none":
	default:
		return fmt.Errorf("invalid -http-tls %q: must be self, cert, acme, or none", c.HTTPTLS)
	}
	if c.HTTPListen != "" && c.HTTPTLS == "cert" && (c.HTTPCert == "" || c.HTTPKey == "") {
		return errors.New("-http-tls=cert requires both -http-cert and -http-key")
	}

	switch c.HTTPDecoy {
	case "404", "vuln-wp", "vuln-router", "vuln-iis":
	default:
		return fmt.Errorf("invalid -http-decoy %q: must be 404, vuln-wp, vuln-router, or vuln-iis", c.HTTPDecoy)
	}

	switch c.RealIP {
	case "remote", "cf", "xff", "proxy":
	default:
		return fmt.Errorf("invalid -real-ip %q: must be remote, cf, xff, or proxy", c.RealIP)
	}

	switch c.WAFMode {
	case "detect", "block":
	default:
		return fmt.Errorf("invalid -waf-mode %q: must be detect or block", c.WAFMode)
	}

	if c.WAFParanoia < 1 || c.WAFParanoia > 4 {
		return fmt.Errorf("invalid -waf-paranoia %d: must be between 1 and 4", c.WAFParanoia)
	}

	switch c.SSHMode {
	case "auth-only", "fake-shell":
	default:
		return fmt.Errorf("invalid -ssh-mode %q: must be auth-only or fake-shell", c.SSHMode)
	}

	if c.SSHListen != "" && !strings.HasPrefix(c.SSHBanner, "SSH-2.0-") {
		return fmt.Errorf("invalid -ssh-banner %q: must start with SSH-2.0-", c.SSHBanner)
	}

	switch c.Format {
	case "json", "kv":
	default:
		return fmt.Errorf("invalid -format %q: must be json or kv", c.Format)
	}

	if c.MaxBody <= 0 {
		return fmt.Errorf("invalid -max-body %d: must be positive", c.MaxBody)
	}
	if c.MaxConns <= 0 {
		return fmt.Errorf("invalid -max-conns %d: must be positive", c.MaxConns)
	}
	if c.RateWindow < 0 {
		return fmt.Errorf("invalid -rate-window %s: must be non-negative", c.RateWindow)
	}

	if c.Syslog != "" && !strings.HasPrefix(c.Syslog, "udp://") && !strings.HasPrefix(c.Syslog, "tcp://") {
		return fmt.Errorf("invalid -syslog %q: must start with udp:// or tcp://", c.Syslog)
	}

	if c.HTTPListen == "" && c.SSHListen == "" && c.RDPListen == "" && c.TelnetListen == "" && c.TCPDecoys == "" {
		return errors.New("at least one sensor listener must be enabled")
	}

	return nil
}

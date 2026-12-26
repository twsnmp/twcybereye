package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadPriority(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yamlContent := `
http_listen: ":8443"
http_decoy: "vuln-wp"
waf_mode: "block"
waf_paranoia: 2
ssh_listen: ":2222"
rate_window: 30s
format: "kv"
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	env := map[string]string{
		"TWCYBEREYE_CONFIG":       yamlPath,
		"TWCYBEREYE_HTTP_DECOY":   "vuln-router",
		"TWCYBEREYE_WAF_PARANOIA": "3",
		"TWCYBEREYE_FORMAT":       "json",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	args := []string{
		"-waf-paranoia", "4",
		"-ssh-listen", ":2200",
	}

	cfg, err := loadWithEnv(args, lookup)
	if err != nil {
		t.Fatalf("loadWithEnv failed: %v", err)
	}

	// From YAML
	if cfg.HTTPListen != ":8443" {
		t.Errorf("HTTPListen = %q, want :8443", cfg.HTTPListen)
	}
	if cfg.WAFMode != "block" {
		t.Errorf("WAFMode = %q, want block", cfg.WAFMode)
	}
	if cfg.RateWindow != 30*time.Second {
		t.Errorf("RateWindow = %v, want 30s", cfg.RateWindow)
	}

	// Overridden by Env
	if cfg.HTTPDecoy != "vuln-router" {
		t.Errorf("HTTPDecoy = %q, want vuln-router", cfg.HTTPDecoy)
	}
	if cfg.Format != "json" {
		t.Errorf("Format = %q, want json", cfg.Format)
	}

	// Overridden by CLI
	if cfg.WAFParanoia != 4 {
		t.Errorf("WAFParanoia = %d, want 4", cfg.WAFParanoia)
	}
	if cfg.SSHListen != ":2200" {
		t.Errorf("SSHListen = %q, want :2200", cfg.SSHListen)
	}
}

func TestValidateErrors(t *testing.T) {
	tests := []struct {
		name string
		mod  func(*Config)
	}{
		{name: "bad tls", mod: func(c *Config) { c.HTTPTLS = "invalid" }},
		{name: "cert without key", mod: func(c *Config) { c.HTTPTLS = "cert"; c.HTTPCert = "a.crt" }},
		{name: "bad decoy", mod: func(c *Config) { c.HTTPDecoy = "unknown" }},
		{name: "bad real-ip", mod: func(c *Config) { c.RealIP = "bad" }},
		{name: "bad waf-mode", mod: func(c *Config) { c.WAFMode = "drop" }},
		{name: "bad paranoia", mod: func(c *Config) { c.WAFParanoia = 5 }},
		{name: "bad ssh-mode", mod: func(c *Config) { c.SSHMode = "real-shell" }},
		{name: "bad ssh-banner", mod: func(c *Config) { c.SSHListen = ":2222"; c.SSHBanner = "OpenSSH" }},
		{name: "bad format", mod: func(c *Config) { c.Format = "xml" }},
		{name: "bad syslog scheme", mod: func(c *Config) { c.Syslog = "http://127.0.0.1:514" }},
		{name: "no listeners", mod: func(c *Config) { c.HTTPListen = "" }},
		{name: "negative max-body", mod: func(c *Config) { c.MaxBody = 0 }},
		{name: "negative max-conns", mod: func(c *Config) { c.MaxConns = 0 }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.mod(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Errorf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestVersionFlagBypassesValidation(t *testing.T) {
	cfg, err := loadWithEnv([]string{"-version", "-http-listen", ""}, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("expected no error with -version, got %v", err)
	}
	if !cfg.ShowVersion {
		t.Fatal("expected ShowVersion to be true")
	}
}

# twCyberEye

**twCyberEye** is a lightweight, single-binary, multi-protocol cyberattack sensor (honeypot IDS & reverse proxy WAF) designed for the **TWSNMP** ecosystem (TWSNMP FC / FK / NEO).

Built in Pure Go (`CGO_ENABLED=0`), it embeds OWASP Coraza WAF (CRS) and a Sigma rule engine to detect attacks across HTTP/HTTPS, SSH, RDP, Telnet, and custom TCP ports—while optionally enriching attacker information (PTR, GeoIP/ASN, RDAP) and displaying live telemetry in a `twlogeye`-style TUI.

## Key Features

* **Multi-Protocol Honeypot & Decoy**:
  * **HTTP / HTTPS**: Powered by [OWASP Coraza WAF](https://github.com/corazawaf/coraza) with embedded OWASP CRS and vulnerable software decoy profiles (WordPress, Router, IIS, minimal 404).
  * **Reverse Proxy WAF Mode**: Place in front of an existing web server (`-upstream`) for detection-only or blocking (`403`) WAF + Sigma inspection.
  * **SSH / RDP / Telnet / Generic TCP**: Emulates vulnerable banners (`OpenSSH 7.2p2`, Windows Server RDP, embedded Telnet, FTP/MySQL/SMTP) to capture credentials, `mstshash`, HASSH, and attacker commands safely without executing any OS commands.
* **Embedded Pure Go Sigma Engine**: Evaluates cross-protocol attack events against built-in and external YAML Sigma rules with zero-downtime `SIGHUP` reloading.
* **Attacker Enrichment**: Asynchronous, cached lookup of reverse DNS (PTR), local GeoIP/ASN (`.mmdb`), and optional RDAP.
* **TWSNMP Integration**: Sends normalized JSON or Key-Value events asynchronously via Syslog (UDP/TCP) or MQTT with built-in rate limiting (`suppressed` count).
* **Server Mode & TUI Mode**: Runs headless as a daemon/container by default, or launches an interactive real-time terminal dashboard with `-tui`.
* **Secure & Portable**: Single static binary (`CGO_ENABLED=0`) and non-root Distroless container image.

## Quick Start

### Build from Source

Build and task automation is managed with [`mise`](https://mise.jdx.dev/) (`mise.toml`):

```bash
mise run build
```

For quick local test launches (auto-builds debug binary on non-root ports):

```bash
# Multi-protocol sensor (HTTPS :8443, SSH :2222 fake-shell, RDP :3389, Telnet :2323, FTP :2121, MySQL :3306)
mise run dev

# Same multi-protocol sensor with interactive TUI dashboard
mise run dev-tui

# Plain HTTP (:8080) WAF + Sigma test mode
mise run dev-http
```

Or build directly with the Go toolchain:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/twcybereye ./cmd/twcybereye
```

### Run as a Sensor (Server Mode)

```bash
# Listen on HTTPS (:8443) and SSH (:2222), sending detections to TWSNMP via Syslog
./bin/twcybereye \
  -http-listen :8443 \
  -http-decoy vuln-wp \
  -ssh-listen :2222 \
  -syslog udp://192.168.1.10:514
```

### Run with Interactive TUI Dashboard

```bash
./bin/twcybereye \
  -tui \
  -http-listen :8443 \
  -ssh-listen :2222 \
  -rdp-listen :3389
```

### Run as a Reverse Proxy WAF in Front of an Existing Web Server

```bash
./bin/twcybereye \
  -http-listen :443 \
  -http-tls acme \
  -upstream http://127.0.0.1:8080 \
  -waf-mode detect \
  -syslog udp://192.168.1.10:514
```

## Documentation

* See [`SPEC.md`](SPEC.md) for the full architecture, CLI flags, event schema, and roadmap.
* See [`AGENTS.md`](AGENTS.md) for development guidelines and build constraints.

## Security Notice

This tool is intended to be exposed to untrusted networks as a sensor/honeypot. Always deploy it in an isolated network segment (DMZ, VLAN, or cloud VM) and restrict outbound traffic to your TWSNMP server's Syslog/MQTT port only.

## License

Apache License 2.0 (see [LICENSE](LICENSE)).

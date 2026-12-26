# AGENTS.md

This file provides instructions and constraints for AI coding agents working on `twCyberEye`.
Always read `SPEC.md` first before making architectural decisions or implementing features.

## 1. Project Overview
* **Name**: `twCyberEye` (`github.com/twsnmp/twcybereye`)
* **Purpose**: Multi-protocol cyberattack sensor (honeypot IDS & reverse proxy WAF) powered by OWASP Coraza, Pure Go Sigma rules, attacker enrichment, and a `twlogeye`-style TUI for TWSNMP (FC / FK / NEO).
* **Reference**: Follow `SPEC.md` strictly for directory structure, CLI flags, event schema, and implementation phases.

## 2. Hard Constraints (MUST FOLLOW)
1. **Pure Go Only (`CGO_ENABLED=0`)**:
   * Never introduce CGO dependencies or C libraries.
   * All binaries must compile cleanly with `CGO_ENABLED=0 go build`.
2. **Single Self-Contained Binary**:
   * Embed OWASP CRS (`coraza-coreruleset.FS`), default Sigma rules (`//go:embed`), and decoy templates (`//go:embed`) directly into the binary. The binary must run with zero external files.
3. **Zero OS Command Execution**:
   * Never use `os/exec` or invoke external shells/commands anywhere in the sensor or fake-shell code.
   * All honeypot interactions (SSH fake-shell, Telnet, RDP, HTTP decoys) must be pure in-memory simulations.
4. **DoS & Memory Safety**:
   * Always enforce connection limits (semaphore), explicit network timeouts, and `io.LimitReader` on untrusted input.
   * Never allow unbounded map/slice growth (use bounded caches with TTL/GC and ring buffers for TUI).
   * In reverse proxy mode (`-upstream`), restore `r.Body` using `io.MultiReader` so bodies larger than `-max-body` are forwarded intact.
5. **TUI Output Isolation**:
   * When `-tui` mode is active, never write logs directly to `os.Stdout` or `os.Stderr` after TUI initialization; route all events and internal notices through the TUI event channel/ring buffer.

## 3. Build, Test, and Verification Commands
Build and task automation is managed with `mise` (`mise.toml`, modeled after `../twsnmpneo/mise.toml`). Run these commands before considering any task or phase complete:

```bash
# Via mise (preferred once mise.toml is present)
mise run check
mise run test
mise run build

# Or directly via Go toolchain
gofmt -s -w .
go vet ./...
go test -race -v ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/twcybereye ./cmd/twcybereye
```

## 4. Coding Conventions
* **Go Version**: Target Go 1.25+. Prefer standard library packages over third-party dependencies.
* **Concurrency & Shutdown**:
  * Propagate `context.Context` to all listeners, workers, and outbound network calls.
  * Ensure graceful shutdown on `SIGINT` / `SIGTERM` (close listeners, flush reporter queue, restore terminal state in TUI mode).
  * Use `atomic.Pointer` for lock-free Sigma rule hot-reloading on `SIGHUP`.
* **Error Handling**:
  * Wrap errors with `%w` (`fmt.Errorf("...: %w", err)`).
  * Never leak internal stack traces or backend error details in HTTP/TCP responses sent to attackers.
* **Testing**:
  * Every new package in `internal/` must include unit tests covering both normal and malicious/malformed inputs.
  * Use mock UDP Syslog servers and mock HTTP upstreams (`httptest.NewServer`) for integration tests without requiring external internet access.

## 5. Development Workflow
Implement features strictly in the phases defined in `SPEC.md`:
1. **Phase 1**: Core config, unified event schema, HTTP/HTTPS (Coraza + self-signed TLS + decoys), SSH (`auth-only`), Syslog/Stdout reporter, and unit/integration tests.
2. **Phase 2**: Pure Go Sigma engine (`SIGHUP` reload), RDP/Telnet/TCP decoys, SSH `fake-shell`, rate limiter, and async attacker enrichment (PTR / GeoIP MMDB / RDAP).
3. **Phase 3**: TUI dashboard (`-tui`, using `bubbletea`/`bubbles`/`lipgloss`/`ntcharts`), HTTP reverse proxy mode (`-upstream`), ACME TLS, MQTT reporter, `Dockerfile` (Distroless), and `mise.toml` release/cross-compile/docker tasks.

Do not skip tests or move to the next phase until the current phase builds cleanly with `CGO_ENABLED=0` and passes `go test -race ./...`.

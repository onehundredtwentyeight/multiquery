# Contributing to `multiquery`

This document describes the architecture, engineering conventions, testing expectations, and PR workflow for both human contributors and AI coding agents working on **`multiquery`**.

---

## Architecture & Core Invariants

`multiquery` is intentionally split into **two strictly decoupled layers**. Preserve this boundary in all changes:

1. **Layer 1 — Pure Measurement / Data Collection**
   - `internal/target`: Parses domain / `host/path` / full URL into `model.Target` (IDNA/Punycode aware).
   - `internal/discovery`: Cross-platform OS discovery for system DNS, DHCP DNS, and system proxy using Go build tags (`os_darwin.go`, `os_linux.go`, `os_windows.go`). Parsing functions live in `discovery.go` so they can be unit-tested on every OS.
   - `internal/dnsclient`: Executes Plain (UDP with TCP fallback), DoT (TCP+TLS 853), and DoH (RFC 8484) queries using bootstrap IPs so encrypted DNS does not depend on system DNS. Produces raw `model.DNSQueryResult` and deduplicated `model.IPPoolEntry`.
   - `internal/probe`: Executes staged `TCP -> TLS (manual x509 verify to preserve cert details) -> HTTP` probes directly per IP and via HTTP/HTTPS/SOCKS5 proxy, plus optional control-SNI handshakes.
   - **Rule**: Layer 1 packages MUST NOT make high-level censorship verdicts or print to stdout.

2. **Layer 2 — Pure Analysis & Verdict Engine**
   - `internal/analyzer`: Pure, deterministic functions operating strictly on `*model.Report` and `[]config.CanaryDomain`.
   - **Rule**: `internal/analyzer` MUST NOT perform any network I/O, filesystem I/O, or OS commands. All logic must be deterministic and testable via table-driven unit tests.
   - **Critical domain rule**: Different IP addresses returned by different resolvers are **NOT** evidence of DNS spoofing by themselves (anycast/CDN domains like `google.com` legitimately return distinct IP pools per resolver). Spoofing must be inferred from structural signals (bogon/sinkhole IPs, NXDOMAIN discrepancy against healthy resolvers) or functional signals (one resolver's IP passes TLS+HTTP while another's fails TLS cert validation, returns a blockpage, or is unreachable).

3. **Presentation & Orchestration**
   - `internal/output`: Renders `model.Report` into `table`, `compact`, `json`, and `yaml`.
   - `internal/cli`: Parses flags, loads config, orchestrates Layer 1 → Layer 2 → Output, and maps `Verdict.ExitCode` to process exit status.

---

## Project Layout

```text
cmd/multiquery/         # Main entrypoint
internal/
  analyzer/             # Layer 2: canary evaluation, spoof detection, DPI classification, verdict
  cli/                  # Cobra CLI commands & pipeline orchestration
  config/               # Embedded default.yaml, user config loading/merging
  discovery/            # OS-specific System DNS, DHCP DNS, System Proxy discovery
  dnsclient/            # Plain, DoT, DoH (RFC 8484) DNS client + bootstrap dialer
  model/                # Shared JSON/YAML data structures & enums
  netutil/              # Bogon IP detection, error classification, proxy HTTP transport
  output/               # Table, compact, JSON, YAML renderers
  probe/                # Staged TCP/TLS/HTTP direct & proxy prober
  target/               # Target domain / URL parser
  version/              # Build-time version ldflags
.github/workflows/      # CI (Linux/macOS/Windows tests) and Release (6-target binaries)
```

---

## Guidelines for AI Agents & Automated Contributors

When making changes with an AI agent:
1. **Read before editing**: Inspect `internal/model/types.go` and the target package's tests before modifying interfaces.
2. **Keep CGO disabled**: The binary MUST cross-compile cleanly with `CGO_ENABLED=0` for `linux`, `darwin`, and `windows` (`amd64` and `arm64`). Never introduce CGO dependencies.
3. **Platform-specific code**: Always isolate OS-specific `exec.Command` or syscalls behind `//go:build darwin`, `//go:build linux`, or `//go:build windows` files, and place pure text-parsing logic in OS-agnostic files with unit tests.
4. **Adding a DNS provider**: Update `internal/config/default.yaml` with `plain`, `dot`, `doh`, and `bootstrap_ips`. Run `go test ./internal/config/...` to validate schema and expansion.
5. **Adding a DPI heuristic or verdict**:
   - Add raw telemetry fields to `internal/model/types.go` and populate them in `internal/probe/` (Layer 1).
   - Add classification logic in `internal/analyzer/` (Layer 2) with table-driven unit tests covering both positive detection and false-positive prevention (e.g., CDN multi-IP pools).
   - Update README exit codes / verdict table if introducing a new `VerdictCode`.
6. **Never depend on external `curl` or live internet in unit tests**: All tests in `go test ./...` must pass completely offline using local mock listeners (`httptest`, `miekg/dns` on `127.0.0.1:0`, raw `net.Listen`).
7. **Always run the full verification suite** before finishing a task or opening a PR:
   ```bash
   go vet ./...
   go test -race ./...
   make build-all
   ```

---

## Pull Request Checklist

- [ ] Code follows standard Go formatting (`gofmt -s -w .`) and passes `go vet ./...`.
- [ ] All unit tests pass with the race detector (`go test -race ./...`) and require no external network access.
- [ ] Cross-compilation succeeds for Linux, macOS, and Windows (`make build-all`).
- [ ] New CLI flags, config fields, or verdict codes are documented in `README.md`.
- [ ] Commit messages are concise and descriptive (e.g., `feat(probe): detect HTTP 451 block responses`, `fix(discovery): ignore 0.0.0.0 in macOS DHCP DNS`).

---

## Cutting a Release

GitHub Actions (`.github/workflows/release.yml`) builds and publishes release archives for Linux, macOS, and Windows (`amd64` + `arm64`) with SHA-256 `checksums.txt` automatically whenever a semantic version tag is pushed:

```bash
git tag v0.1.0
git push origin v0.1.0
```

# Changelog

All notable changes to the Anti-DDoS System are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This project began as a **reverse-engineered Windows executable** (`Anti-DDoS.exe`,
v1.2) and was rebuilt from the ground up into the current source-based v2.0
codebase. The v1.2 entry below records the original baseline and the
vulnerabilities that motivated the rewrite.

---

## [2.0.0] - 2026-08-06

Full rewrite of the original v1.2 executable into a maintainable, secure,
tested source codebase. The single monolithic script was extracted into a
modular architecture: a GUI-free detection engine, pluggable detection rules,
persistent storage, external configuration, and dedicated visualization /
whitelist / reporting modules.

### Security

- **Removed command injection risk** — all Windows Firewall calls migrated from
  `os.system()` with interpolated strings to `subprocess.run([...])` argument
  lists (no `shell=True`).
- **IP validation before every blocking operation** — IPs are checked against a
  strict IPv4 regex plus the `ipaddress` module before any `netsh` call,
  rejecting shell metacharacters and malformed input.
- **Thread safety across all shared state** — `attackers`, `blocked_ips`,
  `ignored_ips`, and rate-limit counters are protected by a reentrant lock
  (`threading.RLock`); all getters return copies, never internal references.
- **No injection in storage** — all SQLite queries in the attack history store
  are parameterized (IP strings are attacker-controlled input).
- **Admin privilege detection** at startup with a clear warning and a disabled
  block button when running without Administrator rights.

### Added

- **Stop Detection button** — sniffing can now be halted cleanly via a stop
  event; previously there was no mechanism to stop the sniffing thread.
- **Rate limiting per IP** — at most one log event per IP per interval window,
  preventing GUI flooding during real attacks; window is configurable
  (`RATE_LIMIT_INTERVAL`) and includes a new configurable **burst allowance**
  (`RATE_LIMIT_BURST`, default 1 = one event per window).
- **Threshold-based auto-blocking** — an IP crossing `AUTO_BLOCK_THRESHOLD`
  packets triggers an auto-block callback (firewall blocking executed in the
  GUI layer), with `AUTO_BLOCK_ENABLED` toggle.
- **File logging with rotation** — rotating `RotatingFileHandler` logs
  (`LOG_FILE`, `LOG_MAX_SIZE`, `LOG_BACKUP_COUNT`) with timestamps.
- **DetectionEngine module** (`detection_engine.py`) — GUI-free, independently
  testable engine encapsulating detection, rate limiting, auto-block, GeoIP,
  IP validation, and callback-based event notification.
- **Plugin-based detection rules** (`detection_rules.py`) — a `DetectionRule`
  interface with SYN, UDP, ICMP, **HTTP Flood** (TCP 80/443), and
  **DNS Amplification** (UDP 53) rules; rules can be added/removed at runtime
  without touching engine internals.
- **SQLite persistent attack history** (`storage.py`) — every detected attack
  is recorded to `attacks.db` with thread-safe writes; data survives restarts
  and powers trend/forensic queries (top attackers, country/port/type
  breakdowns, timeline).
- **External configuration loader** (`config_loader.py`) — configurable values
  can be set via `config.yaml` (when PyYAML is installed) or `config.json`
  (stdlib) with per-key validation and graceful fallback; invalid values warn
  and use defaults instead of crashing.
- **Real-time visualization** (`Anti_DDoS_visualization.py`) — matplotlib
  charts for top attacking IPs, country distribution, port analysis, and
  attack timeline.
- **Whitelist management UI** (`Anti_DDoS_whitelist.py`) — add/remove/import
  excluded IPs and CIDR ranges without editing `excluded_ips.txt` by hand.
- **PDF report export** (`Anti_DDoS_report.py`) — summary statistics, top
  attackers, charts, and a **Historical Attack Data** section sourced from the
  persistent store.
- **Unit test suite** — 160 tests across the detection engine (incl. rules and
  burst), storage layer, and config loader; run with pytest.
- **CI/CD pipeline** — GitHub Actions workflow (Python 3.10/3.11/3.12 matrix)
  running flake8, mypy, and pytest with coverage.

### Changed

- **Thread-safe GUI updates** — background sniffing thread never touches
  tkinter widgets directly; updates are posted to a queue and applied on the
  main thread via `root.after()`, eliminating tkinter threading crashes.
- **Architecture** — monolithic script split into engine, rules, storage,
  config, and optional UI modules; the main application now orchestrates via
  callbacks and thread-safe getters.
- **Rate-limiting semantics** — `RATE_LIMIT_BURST` is now a real, validated
  config value (was dead config removed during cleanup); the previously
  tracked-but-unused `_rate_limit_count` state is now load-bearing.
- **Documentation** — full README with feature tables, configuration guide,
  architecture diagram, and file structure; project rules (`AGENTS.md`) and a
  domain glossary (`CONTEXT.md`) for contributors; example config file
  (`config.example.json`).

### Fixed

- **Memory leak** — rate-limit/traffic dicts are now cleaned up on a TTL
  schedule (`cleanup_old_entries()`, default 60s loop), where v1.2 grew
  unbounded.
- **Dead code** — unused config (`RATE_LIMIT_BURST` as dead key, `traffic_data`)
  and imports removed.
- **Type correctness** — mypy-clean on core modules; type hints across the
  engine, rules, and storage layers.

---

## [1.2.0] - 2025

The **original reverse-engineered baseline**, reconstructed from
`Anti-DDoS.exe` — a PyInstaller bundle (Python 3.12) built from a single
tkinter + ttkbootstrap script using Scapy for packet analysis and the MaxMind
GeoIP2 database for geolocation. Reconstructed bytecode-faithfully in
`Anti-DDoS_reconstructed.py` for reference and comparison (do not modify).

### Capabilities (as shipped in the binary)

- Real-time sniffing with Scapy; SYN Flood, UDP Flood, and ICMP Flood detection.
- GeoIP country lookup via `GeoLite2-Country.mmdb`.
- IP blocking via Windows Firewall (`netsh`), single IP plus /24 subnet.
- tkinter GUI with attack table, search, copy, and exclude actions.
- Exclusion list persisted in `excluded_ips.txt`, blocked list in
  `blocked_ips.txt`.

### Known Issues (motivated the v2.0 rewrite)

- **Command injection risk** — firewall blocking used `os.system()` with
  interpolated IP strings; a malicious/unvalidated IP could inject shell
  commands.
- **Race conditions** — global mutable state (`attackers`, `blocked_ips`,
  `ignored_ips`, `traffic_data`) read/written from the sniffing thread without
  synchronization.
- **Thread-unsafe GUI updates** — tkinter widgets updated directly from the
  sniffing thread, causing crashes under load.
- **No IP validation** before firewall operations.
- **No rate limiting** — every packet of an attack could trigger GUI updates,
  flooding the interface during real DDoS events.
- **No way to stop sniffing** from the UI.
- **Memory growth** — per-port/per-IP counters accumulated without cleanup.
- **Hardcoded thresholds** — detection parameters were not configurable.

---

## [Unreleased]

No unreleased changes yet.

---

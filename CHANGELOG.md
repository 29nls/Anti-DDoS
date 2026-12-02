# Changelog

All notable changes to the Anti-DDoS System are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This project began as a **reverse-engineered Windows executable** (`Anti-DDoS.exe`,
v1.2) and was rebuilt from the ground up into the current source-based v2.0
codebase. The v1.2 entry below records the original baseline and the
vulnerabilities that motivated the rewrite.

---

## [2.1.1] - 2026-08-06

Coherence-sweep patch: fixed the last mypy errors in the settings dialog and
aligned version strings and the README file structure with the current v2.1 codebase.

### Changed

- **Version strings** — README (hero alt, architecture title, file structure,
  badges), `assets/readme/hero-banner.svg`, and the `requirements.txt` header
  comment updated from the stale 2.0 to 2.1.0 / 2.1.
- **README File Structure** — expanded with `test_report.py`, `AGENTS.md`,
  `CONTEXT.md`, `.gitignore`, `plans/`, and a dedicated reverse-engineering
  artifacts group (`Anti-DDoS.exe`, `Anti-DDoS.exe_extracted/`,
  `Anti-DDoS_reconstructed.py`, comparison/audit docs).

### Fixed

- **Settings dialog type errors** (`Anti_DDoS_settings.py`) — mypy-clean:
  `_default_value()` guards `None` on the `LOG_MAX_SIZE` path before `int()`,
  and the `parent` parameter is retyped to `tk.Tk` (matching every call site),
  resolving the `transient()` overload error.

---



## [2.1.0] - 2026-08-06

Extended the v2.0 platform: two more detection rules, runtime rule
management, per-environment config profiles, a live reload, a settings
dialog, and a per-rule breakdown in the PDF report.

### Security

- **Profile-name validation** — `--profile` / `CONFIG_PROFILE` names are
  checked against `^[A-Za-z0-9_-]+$` *before* touching the filesystem, so a
  hostile `--profile ../../evil` can never escape the config directory
  (blocks `/`, `\`, `:` and `..`).
- **Rule-name validation** — `RULES` entries are checked against the rule
  registry; unknown names are skipped with a warning, never executed.

### Added

- **Slowloris detection rule** (`SlowlorisRule`) — partial, low-payload TCP
  handshakes to ports 80/443; registered ahead of HTTP Flood in the priority
  chain.
- **NTP Amplification detection rule** (`NtpAmplificationRule`) — UDP to port
  123 with a per-instance configurable amplifier port list; registered between
  DNS and generic UDP.
- **Rule management panel** in the GUI — one round-toggle per rule, a Reset
  button, and a live `N/7 rules active` counter; toggles add/remove rules on
  the running engine (under the engine lock) and persist to the new
  `CONFIG['RULES']` key, always re-canonicalized to priority order.
- **Per-environment profiles** — `--profile <name>` CLI flag (or the
  `CONFIG_PROFILE` key) loads `config.<name>.json` / `.yaml` on top of the
  base config; ships `config.home/server/forensic.example.json` and
  `config.home/server/forensic.example.yaml`.
- **Live Reload Config** button — re-reads and re-validates the config files
  and applies rate limits, thresholds, the rule set, and file logging to the
  running engine without a restart, via `resolve_config()` shared with
  startup.
- **Settings dialog** (`Anti_DDoS_settings.py`) — GUI form that writes a
  validated `config.json` (thresholds, intervals, log paths, DB path) so
  non-technical users never edit files by hand; Save & Apply applies live.
- **Per-rule breakdown in PDF reports** — new engine rule counters
  (`get_rule_counts()`) drive a **Detection Rule Activity** section showing
  events fired per rule, including rate-limited events.
- **Documented example configs** — `config.example.yaml` (every option
  explained inline) and `config.example.json` (comment-free, zero-warning
  copy), plus a README **Tuning** section with three ready-to-paste presets
  (home/office permissive, server aggressive, forensic max-logging).

### Changed

- **Detection priority** — the extended rule set is now
  SYN > Slowloris > HTTP > DNS > NTP > UDP > ICMP (7 rules, first match
  wins).
- **Config schema** — two new validated keys: `RULES` (list of rule names;
  empty list disables all detection) and `CONFIG_PROFILE` (empty = no
  profile).
- **Config loader** — `resolve_config()` is the single canonical
  defaults + base + profile merge used by both startup and live reload;
  `parse_and_validate()` / `update_config_file()` (atomic tmp + rename)
  power the settings dialog.
- **Test suite** — 237 tests passing (5 skipped) across the engine, rules,
  storage, config, and report modules.

### Fixed

- **Settings dialog stacking** — rapid double-clicks on ⚙ Settings previously
  stacked modal windows (and could raise a `TclError` from a second
  `grab_set`); the dialog handle is now reused and lifted instead.
- **Orphaned temp files** — `update_config_file()` cleans up its `.tmp` file
  in a `finally` block if the atomic rename fails (locked file, permissions).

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

### Reverse-Engineering Analysis

The reconstruction was verified against the extracted `.pyc` bytecode
metadata (`co_names`, `co_varnames`, `co_consts`, `co_code_length`, ...)
of every function, documented in
[ANALISIS_PERBANDINGAN.md](ANALISIS_PERBANDINGAN.md). Key findings:

- **~99% reconstruction accuracy** — all 14 functions present in both
  versions with identical names; all 47+ local variables, every import
  (tkinter/ttkbootstrap, scapy, geoip2, collections, threading, datetime,
  ipaddress, os, pyperclip), and all string constants except one map
  exactly.
- **Detection logic confirmed** — SYN Flood is detected as TCP with
  `flags & 0x02` set and `flags & 0x10` clear (SYN=1, ACK=0); UDP and
  ICMP floods confirmed. GeoIP lookup and /24 subnet blocking
  (`'.'.join(ip.split('.')[:3]) + '.0/24'`) verified.
- **Two minor API differences** (no functional impact): `status_label`
  updates use `foreground='red'` in the original (bytecode
  `('text', 'foreground')`) vs `bootstyle='red'` in the reconstruction;
  and a lone `'y'` constant is likely a compiler artifact.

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

### Fixed

- **Self-blocking captures** (`antiddos_cli.py`) — live capture now uses an
  inbound-only BPF filter (`dst host <local addresses>` plus scapy's
  `not ether src/dst <mac>` on Ethernet NICs). The engine treats every sniffed
  packet as a potential attack and the CLI auto-blocks per source IP, so on a
  forwarding host outbound traffic leaving with a local non-MAC source address
  was recorded as an attack by the host against itself — with `--block-cmd`
  this blacklisted the host's own address. Also: a packet that raises in the
  callback is now logged once per error type instead of per packet (the engine
  logs every rule error, which churned the rotating log on busy captures).
- **SQL limit binding** — `AttackStore._time_range_clause()` returns `[]`, and
  `get_top_attackers()` bound `str(limit)` as the only parameter, so `LIMIT ?`
  was a **bound** parameter (affinity applied) rather than interpolated text.
  The comment claimed otherwise and a float/string `limit` raised
  `sqlite3.ProgrammingError: datatype mismatch`. Comment corrected to describe
  the real behaviour; tests now pin int, float and numeric-string limits.

### Added

- **Headless CLI mode** (`antiddos_cli.py`) — runs the GUI-free detection core
  (DetectionEngine + extended rules + AttackStore + config_loader) from a
  terminal, so the system works on Linux servers where tkinter is unavailable.
  Flags: `--iface`, `--bpf`, `--duration`, `--replay <pcap>`, `--check`,
  `--stats`, `--block-cmd`, `--profile`, `--quiet`. Auto-blocks persist to the
  database and `blocked_ips.txt`; the host firewall is touched only through
  `--block-cmd` (e.g. `ufw insert 1 deny from {ip}`).

### Changed

- **Version pins swept to v2.1** — 14 stale v2.0-as-current references updated
  to v2.1 across 8 files: the main application (module docstring, window title,
  credit/version labels, startup/shutdown log lines), PDF report (subtitle +
  generated-by footer), `config.example.yaml` header, module docstrings in
  `config_loader.py`, `detection_engine.py`, `detection_rules.py`, `storage.py`,
  and the `plans/README.md` title.
- **README badges & AGENTS.md release pin** — the Version and Changelog badges
  now read 2.1.1 (were 2.1.0 after the patch release was cut), and AGENTS.md’s
  Changelog Maintenance “Current release” pin follows; the hero asset keeps the
  v2.1 platform version by convention.

### Added

- **`LICENSE` file** — a standard MIT license now ships in the repo root,
  matching the README’s MIT badge and License section (the section previously
  linked a nonexistent file).

- **CI changelog compliance check** — new `changelog` job in
  `.github/workflows/ci.yml` runs `ci/check_changelog.py` (stdlib-only):
  fails if CHANGELOG version headers are out of newest-first order or the
  `[Unreleased]` section is missing; when a base SHA is available (PR
  base, or the previous push commit), also fails if any user-visible file
  changed without a matching `[Unreleased]` entry — “no work ships
  unlogged”. `ci/` and `.github/` changes are exempt (infra).
- **Automated version-badge sync** — new `version-sync` CI job runs
  `ci/sync_version.py` (stdlib-only): on every push it reads the top
  `## [x.y.z]` release from CHANGELOG.md and rewrites the README
  `Version-x.y.z` / `Changelog-vx.y.z` shields.io badge URLs to match,
  committing the fix back as `github-actions[bot]` with `[skip ci]`
  (idempotent — no-op when already in sync); on PRs it runs
  `--check` and fails the build if the badges drifted from the
  changelog. CRLF-preserving; the hero asset keeps the v2.1 platform
  version by convention. The manual step 4 of AGENTS.md’s version-cut
  workflow is now automated.
- **Coverage badge in README** — added a shields.io Codecov coverage
  badge next to the Changelog badge, wired to the CI workflow’s
  coverage artifact (`codecov/codecov-action@v3` uploads
  `coverage.xml`; badge reads `codecov/c/github/29nls/Anti-DDoS`).
  Local run of the CI-equivalent command reports 80% coverage on
  `detection_engine.py` (124 tests).
- **Dated release headers enforced in CI** — `ci/check_changelog.py`
  now also validates that every `## [x.y.z]` release header carries a
  date suffix (`- YYYY` or `- YYYY-MM-DD`); undated or malformed
  headers (e.g. month 13) fail the build, while `[Unreleased]` stays
  exempt and the year-only v1.2 baseline remains valid. Runs in the
  existing `changelog` job on every push (incl. merges to main) and
  every PR, alongside the newest-first order check.
- **One-click tuning presets in the Settings dialog** — a **Load
  preset** dropdown in `Anti_DDoS_settings.py` fills the form fields
  with the three documented profiles (Home / Office permissive,
  Server aggressive, Forensic max logging) as partial overrides —
  keys not in the preset keep their current value — then saves via the
  usual Save / Save & Apply buttons. Values mirror the README Tuning
  section exactly.
- **Tuning profiles shipped as example files** — the three documented
  presets (Home / Office permissive, Server aggressive, Forensic max
  logging) now ship as ready-to-copy profiles in both formats:
  `config.home/server/forensic.example.{json,yaml}` (6 files). Rename
  one to `config.<name>.json` / `.yaml` and launch with
  `--profile home|server|forensic` (or set `CONFIG_PROFILE`) to apply it
  over the base config. Values match the README Tuning section and the
  Settings dialog presets exactly, now including `LOG_BACKUP_COUNT`
  (the previous `config.aggressive/conservative.example.json` pair was
  removed — it contradicted the presets: conservative used
  `RATE_LIMIT_BURST: 1` while Home documents 2). The README Tuning
  table, Per-Environment Profiles section, and File Structure now
  cross-link every preset to its profile files.
- **README Tuning quick-reference table** — a compact side-by-side
  comparison of all three presets (interval, burst, threshold,
  auto-block, log size, backup count) added at the top of the Tuning
  section, so the profile differences are visible at a glance without
  reading the three JSON snippets.
- **Rule-counter reset button** — `DetectionEngine.reset_rule_counts()`
  (thread-safe, clears the per-rule counters under `_lock`) plus a
  **Reset Counters** button in the GUI Detection Rules panel, so the
  PDF **Detection Rule Activity** section can reflect a clean
  observation window (e.g. after a config reload). Status bar confirms
  the reset.
- **Rule activity chart in the live visualization** — a new
  full-width **Detection Rule Activity** bar chart in
  `Anti_DDoS_visualization.py` showing `get_rule_counts()` (matches per
  rule, most-active first), refreshed on the same 2 s interval as the
  existing charts. The data contract is backward compatible: the engine
  now passes rule counts as an optional 4th tuple element, so the
  standalone test harness still works.
- **Rate-limited vs logged rule split** — the engine now tracks two
  counters per rule: **matched** (every rule match, incl. rate-limited
  packets) and **logged** (events that passed rate limiting and were
  actually emitted). New `DetectionEngine.get_rule_stats()` returns
  `{attack_type: {matched, logged}}`; `reset_rule_counts()` clears both.
  The PDF **Detection Rule Activity** section now shows
  **Rule | Matched | Logged | Suppressed** columns (suppressed =
  matched − logged), so operators see how much of each rule’s traffic
  rate limiting held back. The legacy flat `rule_counts` argument is
  still accepted (treated as matched-only, no suppression data).
- **Whitelist manager no longer stacks on double-click** —
  `open_whitelist_manager()` created a fresh `WhitelistManager` instance
  on every call, so the class’s own lift guard could never fire and a
  rapid double-click opened two stacked modal windows. The opener now
  reuses a module-level `_whitelist_manager` handle — same pattern as
  the settings dialog — lifting the open window instead of stacking, and
  creating a fresh instance only after the previous one is closed. The
  manager’s X-button close now routes through `_on_close`
  (`WM_DELETE_WINDOW`), so the grab is released and the app-level handle
  never holds a dead widget reference.
- **Settings dialog: Reset to Defaults + live field validation** —
  a **↺ Reset to Defaults** button restores every form field to the
  pristine built-in configuration (the app passes its pre-file
  `_CONFIG_DEFAULTS` snapshot; standalone callers fall back to the
  effective config). Each field also gains a live ✓/✗ indicator that
  re-validates on every keystroke via the exact same
  `parse_and_validate` schema path a save uses, so the indicator can
- **Settings dialog: Rules & Profile tab** — the dialog is now a
  two-tab notebook. The new second tab reuses the main panel’s rule
  registry as checkboxes (canonical priority order, a live
  `N/7 rules active` counter with Select all) plus a
  **CONFIG_PROFILE** combobox with live ✓/✗ validation, so every
  configurable value is now editable from the GUI. Saving writes
  `RULES` and `CONFIG_PROFILE` to config.json (both are now
  form-coercible via `config_loader._FORM_TYPES`), and a restart
  picks both up — verified end-to-end by launching the real app
  module with a dialog-written config, confirming the engine rule
  set and the profile file’s overrides are applied.
  `config_loader.discover_profiles()` lists the `config.<name>.*`
  files present (excluding the shipped `example` templates) to
  populate the dropdown.


  never disagree with what Save would accept.





### Changed

- **`.gitignore` expanded** — now actually ignores what the README documented
  (logs, caches, db files, local config overrides): `__pycache__/`, `*.py[cod]`,
  `.pytest_cache/`, `.mypy_cache/`, `antiddos.log`, `custom_settings.log`,
  `attacks.db`, `config.json` / `config.yaml` / `config.yml`. Tracked example
  profiles and whitelist files are deliberately NOT masked.
- **README File Structure** — added the missing `custom_settings.log` and
  `LICENSE` entries; the tree now matches the actual files on disk.

### Fixed

- **Concurrent counter test race** (`test_detection_engine.py`) —
  `test_concurrent_analyze_no_counter_corruption` opened its scapy-layer patch
  contexts *inside* each worker thread; when the first thread exited, the
  module-global patch was restored (e.g. `HAS_SCAPY=False` without scapy
  installed) while sibling threads were still analyzing, silently dropping
  packets (intermittent `171 != 200`). Patches now wrap the whole test once;
  8/8 isolated runs pass.

### Planned — candidate next work (draft-first)

Move items below into the matching `### Added` / `### Changed` / `### Fixed`
subsections when work lands — do not let finished work ship unlogged.

- **New detection rule candidates** — e.g. Memcached amplification (UDP 11211),
  SSDP reflection (UDP 1900), or a TCP RST flood rule. Each lands as a
  `DetectionRule` subclass in `detection_rules.py` with tests, following the
  existing SYN/Slowloris/HTTP/DNS/NTP/UDP/ICMP pattern.
- **Web dashboard** — a read-only trend/forensics dashboard over `attacks.db`
  (top attackers, country/type breakdown, timeline) using the existing
  `storage.py` queries, GUI-free so it stays independently testable.
- **`NTP_PORTS` config key** — make the NTP amplifier port list
  configurable: wire a validated `NTP_PORTS` key (default `(123,)`, list
  of ints) through `config_loader.SCHEMA` into
  `NtpAmplificationRule(ports=...)` at startup and live reload, so
  operators can cover SSDP (1900) / memcached (11211) without editing
  code. Requires a config-loader test plus a rule-construction test.


---

# AGENTS.md — Anti-DDoS System v2.0

Project-wide rules for AI agents and contributors. Read this before starting any task.

## Project Overview

A **Windows-based DDoS detection and mitigation system** in Python. Sniffs live traffic with Scapy, detects SYN/UDP/ICMP floods, identifies attacker geolocation via MaxMind GeoIP, and blocks offenders through Windows Firewall (`netsh advfirewall`). Originally reverse-engineered from a PyInstaller binary (`Anti-DDoS.exe`, v1.2), then enhanced into the current v2.0 architecture.

Target runtime: **Windows 10/11, Python 3.8+** (developed and tested on Python 3.14).

## Tech Stack

| Layer | Technology |
|---|---|
| GUI | tkinter + ttkbootstrap (theme: `superhero`) |
| Packet analysis | Scapy (`scapy.all`) |
| GeoIP | geoip2 + MaxMind GeoLite2-Country.mmdb |
| Optional: charts | matplotlib (`Anti_DDoS_visualization.py`) |
| Optional: whitelist UI | tkinter Toplevel (`Anti_DDoS_whitelist.py`) |
| Optional: PDF reports | reportlab (`Anti_DDoS_report.py`) |
| Tests | pytest |
| Lint / types | flake8, mypy |

## Module Map

| File | Role | GUI deps? |
|---|---|---|
| `detection_engine.py` | **Core engine** — DetectionEngine class, DetectionConfig, AttackEvent. All rate limiting, auto-block, GeoIP, validation, rule dispatch. | **NO — GUI-free, independently testable** |
| `detection_rules.py` | **Detection rule plugins** — `DetectionRule` ABC + rules (SynFlood, UdpFlood, IcmpFlood, HttpFlood, DnsAmplification) + `default_rules()` (original 3, unchanged) + `extended_rules()` (all 5, used by the main app). Add new attack types here without touching the engine. | **NO — GUI-free** |
| `config_loader.py` | **External config loader** — loads `config.yaml` (if PyYAML installed) or `config.json` (stdlib), validates against `SCHEMA`, fails gracefully (warnings, never raises). `load_config(defaults, search_dir) -> (overrides, warnings)`. Covers RATE_LIMIT_INTERVAL/BURST, AUTO_BLOCK_*, LOG_*, DB_PATH. | **NO — GUI-free** |
| `Anti-DDoS_enhanced.py` | **Main application** — tkinter GUI, sniffing thread control, firewall blocking, GUI queue. Orchestrates the engine via callbacks. | Yes |
| `Anti_DDoS_visualization.py` | Real-time matplotlib charts (Top IPs, Country, Port, Timeline). `VisualizationWindow` class. | Yes |
| `Anti_DDoS_whitelist.py` | Whitelist management Toplevel window. `WhitelistManager` class. | Yes |
| `Anti_DDoS_report.py` | PDF report generation. `generate_attack_report()` function. | No (pure generation) |
| `test_detection_engine.py` | 93 pytest tests for DetectionEngine (incl. rule interface + burst). | No |
| `test_config.py` | pytest tests for config_loader (defaults, overrides, validation, yaml/json). | No |
| `Anti-DDoS_reconstructed.py` | **DO NOT MODIFY** — bytecode-faithful reconstruction of original v1.2, kept for reference/comparison. | — |

## Commands

```bash
# Run the app (Administrator for blocking)
python Anti-DDoS_enhanced.py

# Run tests
python -m pytest test_detection_engine.py test_storage.py test_config.py -v

# Syntax check any file
python -m py_compile <file.py>

# Lint (critical errors only — matches CI gate)
flake8 detection_engine.py --select=E9,F63,F7,F82 --show-source --statistics

# Type check
mypy detection_engine.py --ignore-missing-imports

# CI equivalent: install dev deps then run all of the above
pip install -r requirements-dev.txt
```

## Code Conventions

### Architecture invariants (do not break)

1. **`detection_engine.py` must stay GUI-free.** No `import tkinter`, no widget access, no `root.` references. The engine communicates outward exclusively through callbacks (`engine.on_attack`, `engine.on_auto_block`, `engine.on_rate_limited`) and thread-safe getters (`get_attackers()`, `get_blocked_ips()`, `get_ignored_ips()`, `get_statistics()`).
2. **The engine owns all shared state** (`_attackers`, `_blocked_ips`, `_ignored_ips`, rate-limit dicts) behind `self._lock` (a `threading.RLock`). Do not reach into `engine._xxx` private attributes from the GUI layer — use the getters.
3. **GUI updates only on the main thread.** Background threads never touch tkinter widgets directly. They post to `_gui_queue` via `_queue_gui_update()`, and `_process_gui_queue()` (scheduled with `root.after(100, ...)`) applies them.
4. **Never use `os.system()` with interpolated strings.** Firewall commands must use `subprocess.run([...])` with an argument list (no `shell=True`), and IPs must pass `validate_ip()` / `engine.validate_ip()` first.

### Style

- Type hints on all function signatures: `def validate_ip(ip_str: str) -> bool:`
- `from typing import Dict, Set, List, Optional, Tuple, Any` for annotations
- Dataclasses for config and events (`DetectionConfig`, `AttackEvent`)
- Docstrings on every public function and class
- Logging via the module logger (`logger = logging.getLogger('AntiDDoS')` in main file, `self._logger` in engine)
- Keep functions small; the engine's public API is the test surface

### Testing

- New engine behavior **requires** a matching test in `test_detection_engine.py`
- Tests use the `engine` and `engine_no_autoblock` fixtures
- Rate-limiting tests must account for the fixture config (`rate_limit_interval=0.1`): either `time.sleep(0.15)` between calls or manipulate `_last_log_time` directly
- Auto-block threshold semantics: `_total_packet_count` starts at 0 on first packet, so reaching `auto_block_threshold=5` takes 6 `_is_rate_limited()` calls
- Do not rely on scapy being installed in tests — mock packets (`MockPacket`) or call engine internals directly

## Boundaries

- **Never modify `Anti-DDoS_reconstructed.py`** — it is the reference reconstruction of the original binary.
- **Never modify `Anti-DDoS.exe_extracted/`** — extracted PyInstaller artifacts, read-only reference.
- **Do not commit** `antiddos.log`, `.pytest_cache/`, `__pycache__/`, or the SQLite/db files under `.freebuff/`.
- **GeoLite2-Country.mmdb** is a large binary; it stays in the repo root and is referenced by path, never embedded.
- Windows Firewall changes (`netsh advfirewall`) are destructive and irreversible — validate IPs before any blocking call, and confirm with the user before running blocking logic outside the app.
- Do not run the GUI app from an automated agent without display access; prefer `py_compile` + pytest for verification.
- `plans/` contains self-contained improvement plans (001–005). Read `plans/README.md` before proposing work that overlaps an existing plan; keep numbering monotonic when adding new plans.

## Gotchas

- **File names contain hyphens** (`Anti-DDoS_enhanced.py`) — not importable as modules. The importable modules use underscores (`Anti_DDoS_visualization.py`, `Anti_DDoS_whitelist.py`, `Anti_DDoS_report.py`). To import the main file, use `importlib` or exec; do not `import Anti-DDoS_enhanced`.
- **Optional dependencies degrade gracefully** — visualization/whitelist/PDF imports are wrapped in try/except with `HAS_*` flags and a `messagebox` warning. Missing deps must not crash startup.
- **Scapy `stop_filter`** checks `_stop_event.is_set()` per packet; sniffing only stops when the next packet arrives, so "Stop" may lag on quiet networks. This is known behavior, not a bug.
- **Auto-block only notifies via callback** — the actual firewall blocking happens in the GUI layer's `_gui_auto_block()`. The engine itself never executes firewall commands.
- **Admin privileges required** for blocking; app shows a warning and disables the block button when not admin.

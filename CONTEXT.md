# CONTEXT.md — Shared Domain Vocabulary

This file records the project's domain terms and the precise meaning each one has in this codebase. Use these terms consistently in code, comments, plans, and architecture reviews.

## Core Concepts

| Term | Meaning in this codebase |
|---|---|
| **Attack** | A detected malicious packet event (SYN Flood, UDP Flood, or ICMP Flood). Recorded per source IP. |
| **Attacker** | A source IP that has generated at least one detected attack. Stored in `engine._attackers`. |
| **Attack record** | The per-IP data dict: `{timestamp, attack_type, country, port, count, packet_summary}`. |
| **Rate limiting** | Per-IP throttle that limits how often an attack is *logged/emitted* to at most one per `rate_limit_interval`. Packet counting continues regardless. |
| **Auto-block** | Threshold-triggered notification: when an IP's `_total_packet_count` reaches `auto_block_threshold`, the engine fires `on_auto_block`. The engine notifies; the GUI layer performs the firewall block. |
| **Ignored IP / whitelist** | An IP or CIDR range that is excluded from detection (`_ignored_ips`, persisted in `excluded_ips.txt`). |
| **Blocked IP / blocklist** | An IP that has been blocked (`_blocked_ips`, persisted in `blocked_ips.txt`). Blocked IPs are skipped during packet analysis. |
| **GeoIP lookup** | Country resolution for an IP via the MaxMind GeoLite2 database. Returns `'Unknown'` on failure or missing DB. |
| **Sniffing** | The live packet capture process running in a daemon thread via `scapy.sniff(...)`. |
| **GUI queue** | The thread-safe list (`_gui_queue`) carrying actions from background threads to `_process_gui_queue()` on the main thread. |
| **Callback** | The engine's outward notification mechanism: `on_attack`, `on_auto_block`, `on_rate_limited`. |

## Detection Types

| Term | Detection rule |
|---|---|
| **SYN Flood** | TCP packet with SYN flag (0x02) set and ACK flag (0x10) NOT set. |
| **UDP Flood** | Any UDP packet (no protocol-level discriminator). |
| **ICMP Flood** | Any ICMP packet. |

## Architecture Terms

| Term | Meaning |
|---|---|
| **DetectionEngine** | The GUI-free core class in `detection_engine.py`. Owns all shared state behind `_lock`. |
| **DetectionConfig** | Dataclass of engine tuning: `rate_limit_interval`, `auto_block_threshold`, `auto_block_enabled`, `cleanup_interval`, `max_entry_age`. |
| **AttackEvent** | Dataclass emitted to `on_attack`: `{ip, attack_type, port, country, count, timestamp, summary}`. |
| **Main application** | `Anti-DDoS_enhanced.py` — the tkinter layer that wires the engine to widgets via callbacks + GUI queue. |
| **Cleanup** | `engine.cleanup_old_entries()` — removes stale rate-limit entries after `max_entry_age` to bound memory. |

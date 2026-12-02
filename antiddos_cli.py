#!/usr/bin/env python3
"""Anti-DDoS v2.1 headless CLI - no tkinter, no ttkbootstrap.

A terminal front-end for the GUI-free core (detection_engine, detection_rules,
storage, config_loader), for Linux hosts and servers where the tkinter app
cannot run.

Usage:
    python antiddos_cli.py                          live capture, default iface
    python antiddos_cli.py --iface eth0 --bpf "tcp or udp or icmp"
    python antiddos_cli.py --duration 300           stop after 300 s
    python antiddos_cli.py --replay capture.pcap    offline analysis of a capture
    python antiddos_cli.py --check                  validate config, then exit
    python antiddos_cli.py --stats                  summarize attacks.db, then exit
    python antiddos_cli.py --block-cmd "ufw deny from {ip}"

Auto-blocks are always written to the DB and to blocked_ips.txt. The host
firewall is only touched when --block-cmd is given: the GUI's netsh rules are
Windows-only, so the command is what makes this file portable restraint.

    python antiddos_cli.py --block-cmd \
        "netsh advfirewall firewall add rule name=Auto-Blocked-IP-{ip} dir=in \
         action=block remoteip={ip}"
    sudo python antiddos_cli.py --block-cmd "ufw insert 1 deny from {ip}"
"""
from __future__ import annotations

import argparse
import logging
import logging.handlers
import os
import shlex
import signal
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional, Set

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

DEFAULTS: Dict[str, Any] = {
    "RATE_LIMIT_INTERVAL": 1.0,
    "RATE_LIMIT_BURST": 1,
    "AUTO_BLOCK_THRESHOLD": 100,
    "AUTO_BLOCK_ENABLED": True,
    "LOG_FILE": "antiddos.log",
    "LOG_MAX_SIZE": 5 * 1024 * 1024,
    "LOG_BACKUP_COUNT": 3,
    "DB_PATH": "attacks.db",
    "CONFIG_PROFILE": "",
    "RULES": [],
}

EXCLUDED_PATH = "excluded_ips.txt"
BLOCKED_PATH = "blocked_ips.txt"
GEOIP_PATH = "GeoLite2-Country.mmdb"
ARPHRD_ETHER = "1"  # /sys/class/net type value for Ethernet NICs

log = logging.getLogger("antiddos.cli")


def _load_excluded(path: str) -> Set[str]:
    """Read one IP/CIDR per line, '#' comments. Missing file is fine."""
    try:
        with open(path, encoding="utf-8") as fh:
            return {ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")}
    except OSError:
        return set()


def _is_ether(iface: str) -> bool:
    """True when iface is an Ethernet NIC (only those take an "ether" clause)."""
    if not iface:
        return False
    try:
        with open(os.path.join("/sys/class/net", iface, "type"), encoding="ascii") as fh:
            return fh.read().strip() == ARPHRD_ETHER
    except OSError:
        return False


def _local_ipv4() -> str:
    """All local IPv4 addresses as one BPF expression; '' when unknown."""
    local = set()
    ip = None
    try:
        with open("/proc/net/fib_trie", encoding="ascii") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 2 and parts[0] in ("|--", "+--"):
                    ip = parts[1]                          # "|-- 192.168.1.5"
                elif len(parts) == 3 and parts[0] == "/32":
                    if parts[1] == "host" and ip and ip != "0.0.0.0":
                        local.add(ip)                      # "/32 host LOCAL"
    except OSError:
        return ""
    return " or ".join(f"dst host {addr}" for addr in sorted(local))


def _capture_filter(iface: str, user_bpf: str) -> str:
    """Live-capture filter: user filter, inbound only, minus our own frames.

    Inbound-only matters because the engine counts every sniffed packet and
    the CLI auto-blocks per source IP. On a forwarding host (ip_forward=1)
    outbound traffic toward NAT can leave with a local source address that is
    not the NIC MAC, so without the dst clause the host records attacks "from
    itself" and blacklists its own address.
    """
    expr = user_bpf or "ip"
    local = _local_ipv4()
    if local:
        expr = f"({expr}) and ({local})"
    if not _is_ether(iface):
        return expr
    try:
        with open(os.path.join("/sys/class/net", iface, "address"), encoding="ascii") as fh:
            mac = fh.read().strip()
    except OSError:
        return expr
    return f"{expr} and not (ether src {mac} or ether dst {mac})" if mac else expr


def setup_logging(cfg: Dict[str, Any]) -> None:
    """Rotating file at DEBUG plus stderr at INFO, GUI-compatible format."""
    fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    for h in list(root.handlers):
        root.removeHandler(h)
    fh = logging.handlers.RotatingFileHandler(
        os.path.join(SCRIPT_DIR, str(cfg["LOG_FILE"])),
        maxBytes=int(cfg["LOG_MAX_SIZE"]),
        backupCount=int(cfg["LOG_BACKUP_COUNT"]),
        encoding="utf-8",
    )
    fh.setLevel(logging.DEBUG)
    ch = logging.StreamHandler()
    ch.setLevel(logging.INFO)
    for h in (fh, ch):
        h.setFormatter(fmt)
        root.addHandler(h)


def _append_once(path: str, ip: str) -> None:
    """Append ip to path unless already present (blocked_ips.txt is append-only)."""
    existing = _load_excluded(path)
    if ip in existing:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(ip + "\n")
    except OSError as exc:
        log.error("cannot write %s: %s", path, exc)


def _noise_guarded(analyze: Any) -> Any:
    """Wrap the packet callback so a bad packet is reported once, not per packet.

    The engine logs every rule error, so one undecodable packet inside a busy
    capture floods the rotating log and evicts the real history.
    """
    seen = set()

    def guard(packet: Any) -> None:
        try:
            analyze(packet)
        except Exception as exc:  # noqa: BLE001 - logged once per error type
            key = type(exc).__name__
            if key not in seen:
                seen.add(key)
                log.debug("packet analysis error (%s): %s", key, exc)

    return guard


def _stats(db_path: str) -> int:
    from storage import AttackStore
    with AttackStore(db_path) as store:
        log.info("total attacks    : %d", store.total_attacks())
        log.info("unique attackers : %d", store.unique_ips())
        log.info("by type          : %s", store.attack_type_breakdown())
        log.info("by country       : %s", store.attacks_by_country())
        log.info("by port          : %s", store.attacks_by_port())
        log.info("top attackers    : %s", store.get_top_attackers(limit=10))
    return 0


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Anti-DDoS headless monitor")
    p.add_argument("--iface", help="interface to sniff (scapy default otherwise)")
    p.add_argument("--bpf", default="", help="BPF filter, e.g. 'tcp or udp or icmp'")
    p.add_argument("--replay", metavar="PCAP", help="analyze a pcap file instead of live traffic")
    p.add_argument("--duration", type=float, default=0.0,
                   help="stop after N seconds (0 = run until Ctrl-C)")
    p.add_argument("--profile", help="config profile name")
    p.add_argument("--check", action="store_true", help="validate config and exit")
    p.add_argument("--stats", action="store_true", help="print DB statistics and exit")
    p.add_argument("--block-cmd", metavar="CMD",
                   help="command run on auto-block; '{ip}' is substituted")
    p.add_argument("--quiet", action="store_true", help="only log auto-blocks")
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    from detection_engine import DetectionConfig, DetectionEngine
    from detection_rules import extended_rules
    from config_loader import resolve_config
    from storage import AttackStore
    from scapy.all import sniff
    from scapy.utils import PcapReader

    args = parse_args(argv)
    cfg: Dict[str, Any] = dict(DEFAULTS)
    cfg["RULES"] = [r.attack_type for r in extended_rules()]
    if args.profile:
        cfg["CONFIG_PROFILE"] = args.profile
    cfg, warnings = resolve_config(cfg, SCRIPT_DIR, profile=args.profile)
    setup_logging(cfg)
    for w in warnings:
        log.warning("Config: %s", w)

    log.info("profile: %s | iface: %s | bpf: %r | duration: %s s",
             cfg.get("CONFIG_PROFILE") or "default",
             args.iface or "auto", args.bpf, args.duration or "unlimited")

    if args.check:
        for k in sorted(k for k in cfg if k.isupper()):
            log.info("  %-22s = %r", k, cfg[k])
        return 0

    db_path = os.path.join(SCRIPT_DIR, str(cfg["DB_PATH"]))
    if args.stats:
        return _stats(db_path)

    blocked: Set[str] = _load_excluded(os.path.join(SCRIPT_DIR, BLOCKED_PATH))
    geo_path = os.path.join(SCRIPT_DIR, GEOIP_PATH)
    if not os.path.exists(geo_path):
        geo_path = ""
    store = AttackStore(db_path)
    stop = threading.Event()

    def on_attack(event: Any) -> None:
        if not args.quiet:
            try:
                summary = event.summary[:80].replace(chr(10), " ")
                log.info("ATTACK %s | %s | port %s | n=%d | %s",
                         event.ip, event.attack_type, event.port,
                         event.count, summary)
            except Exception:
                log.info("ATTACK %s | n=%s", event.ip, event.count)

    def on_auto_block(ip: str) -> None:
        if ip in blocked:
            return
        log.warning("AUTO-BLOCK %s", ip)
        _append_once(os.path.join(SCRIPT_DIR, BLOCKED_PATH), ip)
        blocked.add(ip)
        if args.block_cmd:
            cmd = [tok.replace("{ip}", ip) for tok in shlex.split(args.block_cmd)]
            try:
                subprocess.run(cmd, check=True, capture_output=True, timeout=10)
            except (subprocess.SubprocessError, OSError) as exc:
                log.error("block command failed for %s: %s", ip, exc)

    def on_rate_limited(ip: str, count: int) -> None:
        log.debug("rate-limited %s (#%d)", ip, count)

    def _on_signal(signum: int, _frame: Any) -> None:
        log.info("signal %d - stopping", signum)
        stop.set()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    engine = DetectionEngine(
        config=DetectionConfig(
            rate_limit_interval=float(cfg["RATE_LIMIT_INTERVAL"]),
            rate_limit_burst=int(cfg["RATE_LIMIT_BURST"]),
            auto_block_threshold=int(cfg["AUTO_BLOCK_THRESHOLD"]),
            auto_block_enabled=bool(cfg["AUTO_BLOCK_ENABLED"]),
        ),
        geoip_db_path=geo_path or None,
        ignored_ips=_load_excluded(os.path.join(SCRIPT_DIR, EXCLUDED_PATH)),
        blocked_ips=set(blocked),
        store=store,
        rules=extended_rules(),
    )
    engine.on_attack = on_attack
    engine.on_auto_block = on_auto_block
    engine.on_rate_limited = on_rate_limited

    try:
        if args.replay:
            with PcapReader(args.replay) as reader:
                for packet in reader:
                    if stop.is_set():
                        break
                    engine.analyze_packet(packet)
            log.info("replay finished: %d attack events recorded", store.total_attacks())
            return 0

        opts: Dict[str, Any] = {"prn": _noise_guarded(engine.analyze_packet),
                                "store": False,
                                "stop_filter": lambda _p: bool(stop.is_set())}
        if args.iface:
            opts["iface"] = args.iface
        opts["filter"] = _capture_filter(args.iface or "", args.bpf)
        log.info("capture filter: %s", opts["filter"])
        if args.duration > 0:
            opts["timeout"] = args.duration

        log.info("capturing")
        sniff(**opts)
        # sniff() returns here; say so before shutdown so a stalled exit is
        # visible in the log instead of looking like a live capture.
        log.info("capture stopped")
        return 0
    except PermissionError:
        log.error("permission denied - run as root / Administrator or grant CAP_NET_RAW"
                  )
        return 1
    finally:
        store.close()


if __name__ == "__main__":
    sys.exit(main())

# -*- coding: utf-8 -*-
"""
Live end-to-end smoke test for the Anti-DDoS System.

Feeds mixed traffic through the REAL DetectionEngine (extended rules),
persists every attack to a TEMPORARY attacks.db, generates a PDF with
rule_counts + store, then decompresses the PDF streams and verifies the
Detection Rule Activity and Historical Attack Data sections contain the
exact expected numbers.

Expected traffic (rate limiting disabled via interval=0.0 so every packet
is recorded deterministically; auto-block off so no callback interference):
  SYN  10.1.1.1  x40  (TCP SYN, port 80)        -> SYN Flood
  SLOW 10.1.1.2  x12  (TCP PSH small, port 80)  -> Slowloris
  HTTP 10.1.1.3  x25  (TCP ACK, port 443)       -> HTTP Flood
  DNS  10.1.1.4  x30  (UDP 53)                  -> DNS Amplification
  NTP  10.1.1.5  x18  (UDP 123)                 -> NTP Amplification
  UDP  10.1.1.6  x15  (UDP 9999)                -> UDP Flood
  ICMP 10.1.1.7  x10  (ICMP)                    -> ICMP Flood
  total = 150 packets
Plus 2 filtered packets (1 whitelisted, 1 blocked) and 1 IP-less packet
that must be skipped entirely.
"""
import io
import os
import re
import sys
import zlib
import tempfile
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detection_engine import DetectionEngine, DetectionConfig   # noqa: E402
from detection_rules import extended_rules                      # noqa: E402
from detection_rules import IP as RULE_IP, TCP as RULE_TCP, UDP as RULE_UDP, ICMP as RULE_ICMP  # noqa: E402
import detection_engine as _de_module                           # noqa: E402
from storage import AttackStore                                 # noqa: E402
from Anti_DDoS_report import generate_attack_report             # noqa: E402

# Reuse the test-suite mock packet helpers (same duck-typed shape the engine consumes).
from test_detection_engine import (                              # noqa: E402
    make_tcp_syn_packet, make_tcp_ack_packet, make_tcp_data_packet,
    make_udp_packet, make_icmp_packet,
)


def pdf_text(path):
    """Extract readable text from a reportlab PDF.

    reportlab 5.x encodes page content as /ASCII85Decode + /FlateDecode.
    Older versions may emit plain FlateDecode or uncompressed streams, so
    try ASCII85->zlib, plain zlib, then raw.
    """
    import base64
    raw = open(path, 'rb').read()
    chunks = []
    start = 0
    while True:
        i = raw.find(b'stream', start)
        if i < 0:
            break
        j = raw.find(b'\n', i)
        if j < 0:
            break
        k = raw.find(b'endstream', j)
        if k < 0:
            break
        data = raw[j + 1:k].strip()
        start = k + 9
        if not data:
            continue
        if data.endswith(b'~>'):
            data = data[:-2]
        # ASCII85 decode then inflate
        try:
            b85 = base64.a85decode(data.replace(b'\n', b'').replace(b'\r', b''))
            chunks.append(zlib.decompress(b85))
            continue
        except Exception:
            pass
        # plain FlateDecode
        try:
            chunks.append(zlib.decompress(data))
        except Exception:
            chunks.append(data)
    return b'\n'.join(chunks)


def main():
    ok = True

    def check(label, cond, detail=''):
        nonlocal ok
        status = 'PASS' if cond else 'FAIL'
        if not cond:
            ok = False
        print(f'[{status}] {label} {detail}')

    tmpdir = tempfile.mkdtemp(prefix='antiddos_smoke_')
    db_path = os.path.join(tmpdir, 'smoke_attacks.db')
    pdf_path = os.path.join(tmpdir, 'smoke_report.pdf')

    store = AttackStore(db_path=db_path)

    # Rate limiting disabled (interval 0.0 => every packet passes the window check),
    # auto-block off => deterministic expected numbers.
    config = DetectionConfig(
        rate_limit_interval=0.0,
        rate_limit_burst=1,
        auto_block_threshold=1000,
        auto_block_enabled=False,
    )
    engine = DetectionEngine(config=config, store=store, rules=extended_rules())

    # --- Feed mixed traffic through the real analyze_packet path ---
    # Patch ONLY the scapy layer classes + HAS_SCAPY (scapy not installed here);
    # everything else (engine, rules, storage, callbacks) is the real code.
    with patch.object(_de_module, 'HAS_SCAPY', True, create=True), \
         patch.object(_de_module, 'IP', RULE_IP, create=True), \
         patch.object(_de_module, 'TCP', RULE_TCP, create=True), \
         patch.object(_de_module, 'UDP', RULE_UDP, create=True), \
         patch.object(_de_module, 'ICMP', RULE_ICMP, create=True):
        for _ in range(40):
            engine.analyze_packet(make_tcp_syn_packet('10.1.1.1', 80))
        for _ in range(12):
            engine.analyze_packet(make_tcp_data_packet('10.1.1.2', 80, payload=b'X-a: b\r\n'))
        for _ in range(25):
            engine.analyze_packet(make_tcp_ack_packet('10.1.1.3', 443))
        for _ in range(30):
            engine.analyze_packet(make_udp_packet('10.1.1.4', 53))
        for _ in range(18):
            engine.analyze_packet(make_udp_packet('10.1.1.5', 123))
        for _ in range(15):
            engine.analyze_packet(make_udp_packet('10.1.1.6', 9999))
        for _ in range(10):
            engine.analyze_packet(make_icmp_packet('10.1.1.7'))

        # Filtered / skipped packets must NOT count
        engine.add_ignored_ip('10.9.9.0/24')
        engine.add_blocked_ip('10.8.8.8')
        engine.analyze_packet(make_udp_packet('10.9.9.1', 53))    # whitelisted -> skip
        engine.analyze_packet(make_udp_packet('10.8.8.8', 53))    # blocked      -> skip
        engine.analyze_packet(_NoIpPacket())                      # no IP layer -> skip

    # --- Verify engine-level state ---
    counts = engine.get_rule_counts()
    expected_counts = {
        'SYN Flood': 40, 'Slowloris': 12, 'HTTP Flood': 25,
        'DNS Amplification': 30, 'NTP Amplification': 18,
        'UDP Flood': 15, 'ICMP Flood': 10,
    }
    check('rule_counts exact', counts == expected_counts, f'got {counts}')
    check('rule_counts total = 150', sum(counts.values()) == 150, f'sum={sum(counts.values())}')
    stats = engine.get_statistics()
    check('attackers unique ips = 7', stats['unique_ips'] == 7, f'got {stats["unique_ips"]}')
    check('attackers total = 150', stats['total_attacks'] == 150, f'got {stats["total_attacks"]}')
    check('filtered packets skipped', stats['unique_ips'] == 7)

    # --- Verify persistence in the store ---
    check('store total_attacks = 150', store.total_attacks() == 150, f'got {store.total_attacks()}')
    check('store unique_ips = 7', store.unique_ips() == 7, f'got {store.unique_ips()}')
    top = store.get_top_attackers(limit=7)
    top_map = {e['ip']: e['count'] for e in top}
    check('top attacker 10.1.1.1 = 40', top_map.get('10.1.1.1') == 40, f'got {top_map.get("10.1.1.1")}')
    check('top attacker 10.1.1.4 = 30', top_map.get('10.1.1.4') == 30, f'got {top_map.get("10.1.1.4")}')
    check('7 attackers in top list', len(top) == 7, f'got {len(top)}')
    bd = store.attack_type_breakdown()
    bd_map = {e['attack_type']: e['count'] for e in bd}
    check('store DNS breakdown = 30', bd_map.get('DNS Amplification') == 30, f'got {bd_map.get("DNS Amplification")}')
    check('store SYN breakdown = 40', bd_map.get('SYN Flood') == 40, f'got {bd_map.get("SYN Flood")}')

    # --- Generate the PDF with real engine state ---
    result = generate_attack_report(
        attackers=engine.get_attackers(),
        blocked_ips=engine.get_blocked_ips(),
        ignored_ips=engine.get_ignored_ips(),
        filepath=pdf_path,
        store=store,
        rule_counts=counts,
    )
    check('pdf generated', os.path.exists(result) and os.path.getsize(result) > 1000,
          f'size={os.path.getsize(result)}')
    text = pdf_text(pdf_path)

    # --- Verify Detection Rule Activity section ---
    check('pdf: section header', b'Detection Rule Activity' in text)
    check('pdf: Events Fired column', b'Events Fired' in text)
    for name, count, pct in [
        ('DNS Amplification', 30, 20.0),   # 30/150
        ('SYN Flood', 40, 26.7),           # 40/150
        ('HTTP Flood', 25, 16.7),          # 25/150
        ('NTP Amplification', 18, 12.0),
        ('UDP Flood', 15, 10.0),
        ('Slowloris', 12, 8.0),
        ('ICMP Flood', 10, 6.7),
    ]:
        check(f'pdf: rule row {name}', name.encode() in text)
        check(f'pdf: rule count {name}={count}', str(count).encode() in text,
              f'({name})')

    # --- Verify Historical Attack Data section ---
    check('pdf: historical header', b'Historical Attack Data' in text)
    check('pdf: top historical attackers', b'Top Historical Attackers' in text)
    check('pdf: historical attacker ip', b'10.1.1.1' in text)
    check('pdf: historical type breakdown', b'Historical Attack Type Breakdown' in text)
    check('pdf: historical timeline', b'Attack Timeline' in text)

    # --- Cleanup ---
    engine.close()
    store.close()
    import shutil
    shutil.rmtree(tmpdir, ignore_errors=True)

    print()
    print('SMOKE_RESULT:', 'ALL PASS' if ok else 'FAILURES DETECTED')
    return 0 if ok else 1


class _NoIpPacket:
    """Packet without an IP layer — analyze_packet must skip it."""
    def haslayer(self, layer):
        return False
    def summary(self):
        return 'NoIpPacket()'


if __name__ == '__main__':
    sys.exit(main())

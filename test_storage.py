#!/usr/bin/env python3
"""
Pytest test suite for AttackStore (storage.py).

Covers:
1. Recording attacks (single, multiple, defaults)
2. Query methods: get_top_attackers, attacks_by_country, attacks_by_port,
   attack_type_breakdown, timeline
3. Time range filtering (days parameter)
4. Summary methods: total_attacks, unique_ips, recent_attacks
5. Persistence across store re-open (the core value: history survives restart)
6. Thread safety (concurrent writes)
7. Cleanup and lifecycle
"""

import os
import time
import threading
import sqlite3

import pytest
from datetime import datetime, timedelta, timezone

from storage import AttackStore, AttackRecord


# =============================================================================
# Fixtures
# =============================================================================

@pytest.fixture
def store(tmp_path):
    """In-memory store for fast tests."""
    s = AttackStore(':memory:')
    yield s
    s.close()


@pytest.fixture
def file_store(tmp_path):
    """File-backed store in a temp path (for persistence tests)."""
    db_path = str(tmp_path / 'test_attacks.db')
    s = AttackStore(db_path)
    yield s, db_path
    s.close()


def _seed(store, ip='192.168.1.100', attack_type='SYN Flood', port=80,
          country='China', count=3, start='2026-08-01 10:00:00'):
    """Insert `count` attacks with incrementing timestamps."""
    base = datetime.strptime(start, '%Y-%m-%d %H:%M:%S')
    for i in range(count):
        ts = (base + timedelta(minutes=i)).strftime('%Y-%m-%d %H:%M:%S')
        store.record_attack(ip, attack_type, port, country, ts)


def _seed_mixed(store):
    """Seed a realistic mix of attacks across IPs/types/countries."""
    _seed(store, ip='192.168.1.100', attack_type='SYN Flood', port=80,
          country='China', count=5)
    _seed(store, ip='10.0.0.50', attack_type='UDP Flood', port=53,
          country='Russia', count=3)
    _seed(store, ip='172.16.0.25', attack_type='ICMP Flood', port='N/A',
          country='USA', count=2)
    _seed(store, ip='192.168.1.100', attack_type='SYN Flood', port=443,
          country='China', count=1)


# =============================================================================
# 1. Recording Attacks
# =============================================================================

class TestRecording:
    def test_record_single_attack(self, store):
        row_id = store.record_attack('192.168.1.1', 'SYN Flood', 80, 'China')
        assert row_id == 1
        assert store.total_attacks() == 1

    def test_record_returns_incrementing_ids(self, store):
        first = store.record_attack('1.1.1.1', 'SYN Flood', 80)
        second = store.record_attack('2.2.2.2', 'UDP Flood', 53)
        assert first == 1
        assert second == 2

    def test_record_uses_defaults(self, store):
        store.record_attack('1.1.1.1', 'SYN Flood')
        rows = store.recent_attacks(1)
        assert rows[0].port == 'N/A'
        assert rows[0].country == 'Unknown'
        assert rows[0].timestamp  # Auto-generated timestamp

    def test_record_int_port_stored_as_text(self, store):
        store.record_attack('1.1.1.1', 'SYN Flood', 8080)
        rows = store.recent_attacks(1)
        assert rows[0].port == '8080'

    def test_record_explicit_timestamp(self, store):
        store.record_attack('1.1.1.1', 'SYN Flood', 80, 'China',
                            timestamp='2026-08-01 09:00:00')
        rows = store.recent_attacks(1)
        assert rows[0].timestamp == '2026-08-01 09:00:00'

    def test_record_empty_ip(self, store):
        store.record_attack('', 'SYN Flood')
        assert store.total_attacks() == 1


# =============================================================================
# 2. Query Methods
# =============================================================================

class TestQueries:
    def test_get_top_attackers_ordering(self, store):
        _seed_mixed(store)
        top = store.get_top_attackers()
        assert top[0]['ip'] == '192.168.1.100'
        assert top[0]['count'] == 6
        assert top[1]['ip'] == '10.0.0.50'
        assert top[1]['count'] == 3
        assert top[2]['ip'] == '172.16.0.25'
        assert top[2]['count'] == 2

    def test_get_top_attackers_limit(self, store):
        _seed_mixed(store)
        top = store.get_top_attackers(limit=2)
        assert len(top) == 2
        assert top[0]['ip'] == '192.168.1.100'

    def test_get_top_attackers_limit_accepts_float(self, store):
        """A float limit must not raise sqlite3 datatype mismatch."""
        _seed_mixed(store)
        top = store.get_top_attackers(limit=2.0)  # type: ignore[arg-type]
        assert len(top) == 2
        assert top[0]['ip'] == '192.168.1.100'

    def test_get_top_attackers_limit_accepts_numeric_string(self, store):
        """A config file may deliver limit as a string."""
        _seed_mixed(store)
        top = store.get_top_attackers(limit='1')  # type: ignore[arg-type]
        assert len(top) == 1

    def test_get_top_attackers_includes_detail(self, store):
        _seed(store, ip='192.168.1.100', attack_type='SYN Flood',
              country='China', count=2)
        top = store.get_top_attackers(limit=1)
        assert top[0]['attack_type'] == 'SYN Flood'
        assert top[0]['country'] == 'China'
        assert top[0]['last_seen']

    def test_attacks_by_country(self, store):
        _seed_mixed(store)
        by_country = {r['country']: r['count'] for r in store.attacks_by_country()}
        assert by_country['China'] == 6
        assert by_country['Russia'] == 3
        assert by_country['USA'] == 2

    def test_attacks_by_port(self, store):
        _seed_mixed(store)
        by_port = {r['port']: r['count'] for r in store.attacks_by_port()}
        assert by_port['80'] == 5
        assert by_port['53'] == 3
        assert by_port['443'] == 1

    def test_attack_type_breakdown(self, store):
        _seed_mixed(store)
        types = {r['attack_type']: r['count'] for r in store.attack_type_breakdown()}
        assert types['SYN Flood'] == 6
        assert types['UDP Flood'] == 3
        assert types['ICMP Flood'] == 2

    def test_timeline_by_day(self, store):
        _seed(store, count=2, start='2026-08-01 10:00:00')
        _seed(store, count=1, start='2026-08-02 10:00:00')
        timeline = store.timeline()
        buckets = {r['bucket']: r['count'] for r in timeline}
        assert buckets['2026-08-01'] == 2
        assert buckets['2026-08-02'] == 1

    def test_timeline_by_hour(self, store):
        _seed(store, count=2, start='2026-08-01 10:00:00')
        _seed(store, count=1, start='2026-08-01 11:00:00')
        timeline = store.timeline(granularity='hour')
        buckets = {r['bucket']: r['count'] for r in timeline}
        assert buckets['2026-08-01 10:00'] == 2
        assert buckets['2026-08-01 11:00'] == 1


# =============================================================================
# 3. Summary Methods
# =============================================================================

class TestSummary:
    def test_total_attacks(self, store):
        _seed_mixed(store)
        assert store.total_attacks() == 11

    def test_total_attacks_empty(self, store):
        assert store.total_attacks() == 0

    def test_unique_ips(self, store):
        _seed_mixed(store)
        assert store.unique_ips() == 3

    def test_recent_attacks_returns_dataclasses(self, store):
        _seed(store, count=3)
        recent = store.recent_attacks(limit=2)
        assert len(recent) == 2
        assert all(isinstance(r, AttackRecord) for r in recent)
        # Newest first
        assert recent[0].timestamp > recent[1].timestamp

    def test_recent_attacks_fields(self, store):
        store.record_attack('1.1.1.1', 'SYN Flood', 80, 'China',
                            timestamp='2026-08-01 09:00:00')
        row = store.recent_attacks(1)[0]
        assert row.ip == '1.1.1.1'
        assert row.attack_type == 'SYN Flood'
        assert row.port == '80'
        assert row.country == 'China'
        assert row.timestamp == '2026-08-01 09:00:00'
        assert row.id == 1


# =============================================================================
# 4. Time Range Filtering
# =============================================================================

class TestTimeRange:
    def test_days_filter_excludes_old(self, store):
        # Insert an old attack (timestamp fixed in past)
        old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).strftime('%Y-%m-%d %H:%M:%S')
        store.record_attack('old.ip', 'SYN Flood', 80, 'China', old_ts)

        # Insert a recent attack
        new_ts = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        store.record_attack('new.ip', 'UDP Flood', 53, 'Russia', new_ts)

        all_count = store.total_attacks()
        recent_count = store.total_attacks(days=7)

        assert all_count == 2
        assert recent_count == 1

    def test_days_none_means_all(self, store):
        _seed(store, count=3)
        assert store.total_attacks() == 3  # No days param = all history

    def test_days_filter_applies_to_top_attackers(self, store):
        old_ts = (datetime.now(timezone.utc) - timedelta(days=30)).strftime('%Y-%m-%d %H:%M:%S')
        store.record_attack('old.ip', 'SYN Flood', 80, 'China', old_ts)
        new_ts = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        store.record_attack('new.ip', 'UDP Flood', 53, 'Russia', new_ts)

        top_all = store.get_top_attackers()
        top_recent = store.get_top_attackers(days=7)

        assert len(top_all) == 2
        assert len(top_recent) == 1
        assert top_recent[0]['ip'] == 'new.ip'


# =============================================================================
# 5. Persistence (the core value: history survives restart)
# =============================================================================

class TestPersistence:
    def test_data_survives_close_and_reopen(self, file_store):
        store, db_path = file_store
        store.record_attack('192.168.1.100', 'SYN Flood', 80, 'China',
                            timestamp='2026-08-01 10:00:00')
        store.record_attack('10.0.0.50', 'UDP Flood', 53, 'Russia',
                            timestamp='2026-08-02 10:00:00')
        store.close()

        # Re-open the same file — data must still be there
        store2 = AttackStore(db_path)
        try:
            assert store2.total_attacks() == 2
            assert store2.unique_ips() == 2
            top = store2.get_top_attackers()
            assert len(top) == 2
        finally:
            store2.close()

    def test_database_file_created(self, tmp_path):
        db_path = str(tmp_path / 'attacks.db')
        store = AttackStore(db_path)
        store.close()
        assert os.path.exists(db_path)

    def test_multiple_store_instances_same_file(self, file_store):
        store, db_path = file_store
        store.record_attack('1.1.1.1', 'SYN Flood', 80, 'China',
                            timestamp='2026-08-01 10:00:00')
        store.close()

        # Second connection appends, doesn't clobber
        store2 = AttackStore(db_path)
        try:
            store2.record_attack('2.2.2.2', 'UDP Flood', 53, 'Russia',
                                 timestamp='2026-08-02 10:00:00')
            assert store2.total_attacks() == 2
        finally:
            store2.close()


# =============================================================================
# 6. Thread Safety
# =============================================================================

class TestThreadSafety:
    def test_concurrent_writes(self, store):
        errors = []

        def write(ip):
            try:
                for i in range(20):
                    store.record_attack(ip, 'SYN Flood', 80, 'China')
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=write, args=(f'10.0.0.{i}',)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(errors) == 0
        assert store.total_attacks() == 100
        assert store.unique_ips() == 5

    def test_concurrent_read_write(self, store):
        _seed(store, count=5)
        errors = []

        def writer():
            for _ in range(20):
                try:
                    store.record_attack('10.0.0.9', 'UDP Flood', 53, 'Russia')
                except Exception as e:
                    errors.append(e)

        def reader():
            for _ in range(20):
                try:
                    store.get_top_attackers()
                    store.attacks_by_country()
                    store.total_attacks()
                    store.timeline()
                except Exception as e:
                    errors.append(e)

        threads = [
            threading.Thread(target=writer),
            threading.Thread(target=reader),
            threading.Thread(target=reader),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(errors) == 0

    def test_schema_created_once(self, store):
        """Recreating tables on an existing DB must not raise."""
        store._create_tables()  # idempotent
        store.record_attack('1.1.1.1', 'SYN Flood', 80)
        assert store.total_attacks() == 1


# =============================================================================
# 7. Edge Cases & Cleanup
# =============================================================================

class TestEdgeCases:
    def test_empty_store_queries(self, store):
        assert store.get_top_attackers() == []
        assert store.attacks_by_country() == []
        assert store.attacks_by_port() == []
        assert store.attack_type_breakdown() == []
        assert store.timeline() == []
        assert store.recent_attacks() == []
        assert store.total_attacks() == 0
        assert store.unique_ips() == 0

    def test_context_manager(self, tmp_path):
        db_path = str(tmp_path / 'ctx.db')
        with AttackStore(db_path) as s:
            s.record_attack('1.1.1.1', 'SYN Flood', 80)
        # Connection closed after context exit; file still has data
        s2 = AttackStore(db_path)
        try:
            assert s2.total_attacks() == 1
        finally:
            s2.close()

    def test_close_then_reopen_in_memory_clears(self):
        """In-memory DB is lost on close — expected for ':memory:'."""
        s = AttackStore(':memory:')
        s.record_attack('1.1.1.1', 'SYN Flood', 80)
        s.close()

        s2 = AttackStore(':memory:')
        try:
            assert s2.total_attacks() == 0
        finally:
            s2.close()

    def test_unknown_country_default(self, store):
        store.record_attack('1.1.1.1', 'SYN Flood', 80)
        assert store.attacks_by_country()[0]['country'] == 'Unknown'


# =============================================================================
# Run
# =============================================================================

if __name__ == '__main__':
    pytest.main([__file__, '-v', '--tb=short'])

#!/usr/bin/env python3
"""
Attack Storage Module for Anti-DDoS System v2.1

Persistent SQLite storage for attack history. GUI-free and independently
testable, consistent with detection_engine.py design.

Features:
- Records each attack event (ip, attack_type, port, country, timestamp)
- Thread-safe writes via RLock
- Historical queries: top attackers, country/port breakdown, type breakdown, timeline
- Data survives application restarts (forensic analysis, trend detection)

Note on counts:
The DetectionEngine only records an attack event when it is NOT rate-limited
(at most ~1 event per IP per rate_limit_interval). Stored rows therefore
represent attack EVENTS, not raw packet counts — the in-memory attacker
'count' can be far larger than the number of DB rows for the same IP.

Usage:
    from storage import AttackStore

    store = AttackStore('attacks.db')
    store.record_attack(ip='192.168.1.100', attack_type='SYN Flood',
                        port=80, country='China', timestamp='2026-08-06 19:30:00')

    top = store.get_top_attackers(days=7, limit=20)
    by_country = store.attacks_by_country(days=7)
    timeline = store.timeline(days=7)
    store.close()
"""

import os
import sqlite3
import threading
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Any

# SQLite connection needs check_same_thread=False because we use a lock
# to serialize access from multiple threads.
DEFAULT_DB_PATH = 'attacks.db'


@dataclass
class AttackRecord:
    """A single stored attack event."""
    id: int
    ip: str
    attack_type: str
    port: str
    country: str
    timestamp: str


class AttackStore:
    """
    Thread-safe SQLite storage for attack history.

    Uses an RLock to serialize all database access, so it can be used
    from the sniffing thread and GUI thread simultaneously.
    """

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        """
        Initialize the attack store.

        Args:
            db_path: Path to the SQLite database file.
                     Use ':memory:' for an in-memory database (tests).
        """
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._create_tables()
        self._logger_name = 'AttackStore'

    def _create_tables(self) -> None:
        """Create the attacks table and indexes if they don't exist."""
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS attacks (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip          TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    port        TEXT NOT NULL DEFAULT 'N/A',
                    country     TEXT NOT NULL DEFAULT 'Unknown',
                    timestamp   TEXT NOT NULL
                )
                """
            )
            # Indexes for fast historical queries
            self._conn.execute(
                'CREATE INDEX IF NOT EXISTS idx_attacks_ip ON attacks(ip)'
            )
            self._conn.execute(
                'CREATE INDEX IF NOT EXISTS idx_attacks_type ON attacks(attack_type)'
            )
            self._conn.execute(
                'CREATE INDEX IF NOT EXISTS idx_attacks_ts ON attacks(timestamp)'
            )
            self._conn.commit()

    # =========================================================================
    # Writes
    # =========================================================================

    def record_attack(
        self,
        ip: str,
        attack_type: str,
        port: Any = 'N/A',
        country: str = 'Unknown',
        timestamp: Optional[str] = None,
    ) -> int:
        """
        Record an attack event.

        Args:
            ip: Source IP address of the attacker.
            attack_type: Detected attack type (e.g. 'SYN Flood').
            port: Target port (int or str, stored as text).
            country: Attacker country (from GeoIP lookup).
            timestamp: Event timestamp. Defaults to now (UTC).

        Returns:
            The new row id.
        """
        if timestamp is None:
            from datetime import datetime, timezone
            timestamp = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')

        with self._lock:
            cursor = self._conn.execute(
                """
                INSERT INTO attacks (ip, attack_type, port, country, timestamp)
                VALUES (?, ?, ?, ?, ?)
                """,
                (ip, attack_type, str(port), country, timestamp),
            )
            self._conn.commit()
            return int(cursor.lastrowid or 0)

    # =========================================================================
    # Query helpers
    # =========================================================================

    def _time_range_clause(self, days: Optional[int]) -> Tuple[str, List[str]]:
        """
        Build the WHERE clause (and params) for a time range filter.

        Timestamps are stored in 'YYYY-MM-DD HH:MM:SS' format which sorts
        lexicographically, so a simple string comparison works.

        Args:
            days: Number of days of history to include, or None for all.

        Returns:
            (where_clause, params) — empty clause means no filtering.
        """
        if days is None:
            return '', []
        from datetime import datetime, timedelta, timezone
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime('%Y-%m-%d %H:%M:%S')
        return 'WHERE timestamp >= ?', [cutoff]

    def _rows(self, query: str, params: Optional[List[str]] = None) -> List[sqlite3.Row]:
        """Execute a SELECT and return all rows."""
        with self._lock:
            cursor = self._conn.execute(query, params or [])
            return list(cursor.fetchall())

    # =========================================================================
    # Queries
    # =========================================================================

    def get_top_attackers(self, days: Optional[int] = None, limit: int = 20) -> List[Dict[str, Any]]:
        """
        Get the top attacking IPs by event count.

        Args:
            days: Restrict to the last N days (None = all history).
            limit: Maximum number of IPs to return.

        Returns:
            List of dicts: {ip, attack_type, country, count, last_seen}.
        """
        where, params = self._time_range_clause(days)
        query = f"""
            SELECT ip, COUNT(*) AS count, MAX(timestamp) AS last_seen
            FROM attacks {where}
            GROUP BY ip
            ORDER BY count DESC
            LIMIT ?
        """
        # LIMIT is bound as text because sqlite3 rejects float parameters
        # (e.g. limit=2.0) with "datatype mismatch". Bound parameters get
        # affinity applied, so an int limit binds as INTEGER and still works.
        rows = self._rows(query, params + [str(limit)])
        result = []
        for row in rows:
            # Augment with the most recent attack type / country for display
            detail = self._latest_detail(row['ip'])
            result.append({
                'ip': row['ip'],
                'count': row['count'],
                'last_seen': row['last_seen'],
                'attack_type': detail.get('attack_type', 'Unknown'),
                'country': detail.get('country', 'Unknown'),
            })
        return result

    def _latest_detail(self, ip: str) -> Dict[str, str]:
        """Get the most recent attack_type and country for an IP."""
        rows = self._rows(
            """
            SELECT attack_type, country FROM attacks
            WHERE ip = ?
            ORDER BY id DESC LIMIT 1
            """,
            [ip],
        )
        if rows:
            return {'attack_type': rows[0]['attack_type'], 'country': rows[0]['country']}
        return {}

    def attacks_by_country(self, days: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Get attack counts grouped by country.

        Returns:
            List of dicts: {country, count}, sorted descending.
        """
        where, params = self._time_range_clause(days)
        query = f"""
            SELECT country, COUNT(*) AS count
            FROM attacks {where}
            GROUP BY country
            ORDER BY count DESC
        """
        return [{'country': r['country'], 'count': r['count']} for r in self._rows(query, params)]

    def attacks_by_port(self, days: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Get attack counts grouped by target port.

        Returns:
            List of dicts: {port, count}, sorted descending.
        """
        where, params = self._time_range_clause(days)
        query = f"""
            SELECT port, COUNT(*) AS count
            FROM attacks {where}
            GROUP BY port
            ORDER BY count DESC
        """
        return [{'port': r['port'], 'count': r['count']} for r in self._rows(query, params)]

    def attack_type_breakdown(self, days: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Get attack counts grouped by attack type.

        Returns:
            List of dicts: {attack_type, count}, sorted descending.
        """
        where, params = self._time_range_clause(days)
        query = f"""
            SELECT attack_type, COUNT(*) AS count
            FROM attacks {where}
            GROUP BY attack_type
            ORDER BY count DESC
        """
        return [{'attack_type': r['attack_type'], 'count': r['count']} for r in self._rows(query, params)]

    def timeline(
        self,
        days: Optional[int] = None,
        granularity: str = 'day',
    ) -> List[Dict[str, Any]]:
        """
        Get attack counts bucketed over time for trend analysis.

        Args:
            days: Restrict to the last N days (None = all history).
            granularity: 'day' or 'hour'.

        Returns:
            List of dicts: {bucket, count}, sorted chronologically.
        """
        where, params = self._time_range_clause(days)
        if granularity == 'hour':
            bucket = "substr(timestamp, 1, 13) || ':00'"
        else:
            bucket = 'substr(timestamp, 1, 10)'
        query = f"""
            SELECT {bucket} AS bucket, COUNT(*) AS count
            FROM attacks {where}
            GROUP BY bucket
            ORDER BY bucket ASC
        """
        return [{'bucket': r['bucket'], 'count': r['count']} for r in self._rows(query, params)]

    def total_attacks(self, days: Optional[int] = None) -> int:
        """Get total number of recorded attacks."""
        where, params = self._time_range_clause(days)
        query = f'SELECT COUNT(*) AS count FROM attacks {where}'
        rows = self._rows(query, params)
        return rows[0]['count'] if rows else 0

    def unique_ips(self, days: Optional[int] = None) -> int:
        """Get number of unique attacking IPs."""
        where, params = self._time_range_clause(days)
        query = f'SELECT COUNT(DISTINCT ip) AS count FROM attacks {where}'
        rows = self._rows(query, params)
        return rows[0]['count'] if rows else 0

    def recent_attacks(self, limit: int = 50) -> List[AttackRecord]:
        """
        Get the most recent attack events.

        Args:
            limit: Maximum number of events to return.

        Returns:
            List of AttackRecord dataclasses, newest first.
        """
        rows = self._rows(
            """
            SELECT id, ip, attack_type, port, country, timestamp
            FROM attacks
            ORDER BY id DESC
            LIMIT ?
            """,
            [str(limit)],
        )
        return [
            AttackRecord(
                id=r['id'],
                ip=r['ip'],
                attack_type=r['attack_type'],
                port=r['port'],
                country=r['country'],
                timestamp=r['timestamp'],
            )
            for r in rows
        ]

    # =========================================================================
    # Lifecycle
    # =========================================================================

    def close(self) -> None:
        """Close the database connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> 'AttackStore':
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


# =============================================================================
# Standalone Test
# =============================================================================
if __name__ == '__main__':
    print('Testing AttackStore...')

    store = AttackStore(':memory:')
    store.record_attack('192.168.1.100', 'SYN Flood', 80, 'China', '2026-08-01 10:00:00')
    store.record_attack('192.168.1.100', 'SYN Flood', 80, 'China', '2026-08-02 10:00:00')
    store.record_attack('10.0.0.50', 'UDP Flood', 53, 'Russia', '2026-08-02 11:00:00')

    assert store.total_attacks() == 3, 'total_attacks failed'
    assert store.unique_ips() == 2, 'unique_ips failed'

    top = store.get_top_attackers()
    assert top[0]['ip'] == '192.168.1.100', f'top attacker wrong: {top}'
    assert top[0]['count'] == 2, f'top attacker count wrong: {top}'

    by_country = {r['country']: r['count'] for r in store.attacks_by_country()}
    assert by_country.get('China') == 2, f'country breakdown wrong: {by_country}'

    types = {r['attack_type']: r['count'] for r in store.attack_type_breakdown()}
    assert types.get('SYN Flood') == 2, f'type breakdown wrong: {types}'

    timeline = store.timeline()
    assert len(timeline) == 2, f'timeline wrong: {timeline}'

    store.close()
    print('All storage tests passed!')

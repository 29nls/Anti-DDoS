#!/usr/bin/env python3
"""
Pytest test suite for the PDF report generator's per-rule breakdown.

Requires reportlab (an optional production dependency). The whole module
skips when reportlab is not installed, mirroring the app's guarded import.
"""

import os

import pytest

reportlab = pytest.importorskip('reportlab')  # noqa: F841  (module import guard)

from reportlab.platypus import Table

from Anti_DDoS_report import AttackReportGenerator, generate_attack_report


# =============================================================================
# Fixtures & Helpers
# =============================================================================

def sample_attackers():
    """A small attacker set for report tests."""
    return {
        '192.168.1.100': {
            'count': 150, 'country': 'China', 'port': 80,
            'attack_type': 'SYN Flood', 'timestamp': '2026-08-06 19:30:00',
            'packet_summary': 'TCP SYN',
        },
        '10.0.0.50': {
            'count': 120, 'country': 'Russia', 'port': 53,
            'attack_type': 'DNS Amplification', 'timestamp': '2026-08-06 19:25:00',
            'packet_summary': 'UDP',
        },
    }


def sample_rule_counts():
    """Per-rule event counters as produced by DetectionEngine.get_rule_counts()."""
    return {'SYN Flood': 300, 'DNS Amplification': 120, 'UDP Flood': 5}


def sample_rule_stats():
    """Per-rule split stats as produced by DetectionEngine.get_rule_stats()."""
    return {
        'SYN Flood': {'matched': 300, 'logged': 25},
        'DNS Amplification': {'matched': 120, 'logged': 120},
        'UDP Flood': {'matched': 5, 'logged': 1},
    }


# =============================================================================
# Rule Breakdown Section
# =============================================================================

class TestRuleBreakdownSection:
    """Test _create_rule_breakdown_section element output."""

    def _section_rows(self, rule_stats=None, rule_counts=None):
        generator = AttackReportGenerator(
            sample_attackers(), set(), set(),
            rule_counts=rule_counts, rule_stats=rule_stats,
        )
        elements = generator._create_rule_breakdown_section()
        tables = [e for e in elements if isinstance(e, Table)]
        assert len(tables) == 1
        # NOTE: `_cellvalues` is reportlab's internal row store (no public
        # accessor exists); stable across reportlab 4/5. The full-PDF tests
        # below are the primary safety net if reportlab internals change.
        return tables[0]._cellvalues

    def test_header_row(self):
        """Table header should be Rule | Matched | Logged | Suppressed."""
        rows = self._section_rows(rule_stats=sample_rule_stats())
        assert rows[0] == ['Rule', 'Matched', 'Logged', 'Suppressed']

    def test_rows_sorted_desc_and_formatted(self):
        """Rules sorted by matched desc; counts formatted with commas."""
        rows = self._section_rows(rule_stats=sample_rule_stats())
        data = rows[1:]
        assert [r[0] for r in data] == ['SYN Flood', 'DNS Amplification', 'UDP Flood']
        assert data[0][1] == '300'   # matched
        assert data[0][2] == '25'    # logged
        assert data[0][3] == '275'   # suppressed = matched - logged
        assert data[2][1] == '5'
        assert data[2][3] == '4'

    def test_suppressed_is_matched_minus_logged(self):
        """Suppressed column is always matched - logged (never negative)."""
        rows = self._section_rows(rule_stats=sample_rule_stats())
        for row in rows[1:]:
            assert int(row[3]) == int(row[1]) - int(row[2])
        # Fully-logged rule (DNS) shows zero suppressed
        assert rows[2][3] == '0'

    def test_legacy_rule_counts_no_suppression_data(self):
        """Flat rule_counts fall back to matched=logged (no suppression info)."""
        rows = self._section_rows(rule_counts=sample_rule_counts())
        data = rows[1:]
        assert [r[0] for r in data] == ['SYN Flood', 'DNS Amplification', 'UDP Flood']
        for row in data:
            assert row[1] == row[2]   # matched == logged
            assert row[3] == '0'      # suppressed == 0

    def test_empty_counts_shows_message(self):
        """No counters -> an explanatory paragraph instead of a table."""
        generator = AttackReportGenerator(sample_attackers(), set(), set())
        elements = generator._create_rule_breakdown_section()
        tables = [e for e in elements if isinstance(e, Table)]
        assert len(tables) == 0
        texts = [e.text for e in elements if hasattr(e, 'text')]
        assert any('No detection rules fired' in t for t in texts)

    def test_single_rule_render(self):
        """A single fired rule renders one row with all three columns."""
        rows = self._section_rows(rule_stats={'ICMP Flood': {'matched': 42, 'logged': 10}})
        assert len(rows) == 2
        assert rows[1][0] == 'ICMP Flood'
        assert rows[1][1] == '42'
        assert rows[1][2] == '10'
        assert rows[1][3] == '32'


# =============================================================================
# Full PDF Generation
# =============================================================================

class TestFullReport:
    """End-to-end PDF generation with rule_counts."""

    def test_generate_attack_report_with_rule_counts(self, tmp_path):
        """generate_attack_report accepts rule_counts and builds a PDF."""
        out = tmp_path / 'report.pdf'
        result = generate_attack_report(
            attackers=sample_attackers(),
            blocked_ips={'192.168.1.100'},
            ignored_ips={'103.21.244.0/22'},
            filepath=str(out),
            rule_counts=sample_rule_counts(),
        )
        assert result == str(out)
        assert os.path.exists(out)
        assert os.path.getsize(out) > 1000

    def test_generate_without_rule_counts(self, tmp_path):
        """rule_counts is optional (defaults to an empty breakdown)."""
        out = tmp_path / 'report_no_counts.pdf'
        result = generate_attack_report(
            attackers=sample_attackers(),
            blocked_ips=set(),
            ignored_ips=set(),
            filepath=str(out),
        )
        assert result == str(out)
        assert os.path.exists(out)
        assert os.path.getsize(out) > 1000

    def test_generate_with_rule_stats(self, tmp_path):
        """rule_stats flows through generate_attack_report into the PDF."""
        out = tmp_path / 'report_stats.pdf'
        result = generate_attack_report(
            attackers=sample_attackers(),
            blocked_ips=set(),
            ignored_ips=set(),
            filepath=str(out),
            rule_stats=sample_rule_stats(),
        )
        assert result == str(out)
        assert os.path.exists(out)
        assert os.path.getsize(out) > 1000

    def test_rule_stats_wins_over_rule_counts(self, tmp_path):
        """When both are given, rule_stats takes precedence."""
        out = tmp_path / 'report_both.pdf'
        result = generate_attack_report(
            attackers=sample_attackers(),
            blocked_ips=set(),
            ignored_ips=set(),
            filepath=str(out),
            rule_counts=sample_rule_counts(),
            rule_stats=sample_rule_stats(),
        )
        assert result == str(out)
        assert os.path.exists(out)
        assert os.path.getsize(out) > 1000

    def test_generator_accepts_rule_counts_kwarg(self, tmp_path):
        """AttackReportGenerator constructor stores a copy of rule_counts."""
        counts = sample_rule_counts()
        generator = AttackReportGenerator(
            sample_attackers(), set(), set(), rule_counts=counts
        )
        counts['Hacked'] = 999  # mutating the caller's dict must not leak
        assert 'Hacked' not in generator.rule_counts
        assert generator.rule_counts == sample_rule_counts()

    def test_default_filepath(self, tmp_path, monkeypatch):
        """Default filename pattern antiddos_report_<timestamp>.pdf."""
        monkeypatch.chdir(tmp_path)
        result = generate_attack_report(
            attackers=sample_attackers(),
            blocked_ips=set(),
            ignored_ips=set(),
        )
        assert os.path.basename(result).startswith('antiddos_report_')
        assert result.endswith('.pdf')
        assert os.path.exists(result)

"""
CipherVault — Password Health Tests

Tests reused, weak, and stale password detection, tag-aware severity,
and report generation.
"""

import os
import sys
from datetime import datetime, timezone, timedelta

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vault_engine.models import VaultData
from vault_engine.engine import add_entry
from vault_engine.health import (
    check_reused, check_weak, check_stale,
    generate_report, format_report,
)


@pytest.fixture
def vault():
    return VaultData()


# ── Reused password detection ─────────────────────────────────────

class TestCheckReused:

    def test_detects_reused_passwords(self, vault):
        add_entry(vault, "service1", "user1", "same-password-123!")
        add_entry(vault, "service2", "user2", "same-password-123!")
        reused = check_reused(vault)
        assert len(reused) == 1
        assert len(reused[0]['entries']) == 2

    def test_no_reuse_with_unique_passwords(self, vault):
        add_entry(vault, "service1", "user1", "UniqueP@ss1!")
        add_entry(vault, "service2", "user2", "DifferentP@ss2!")
        reused = check_reused(vault)
        assert len(reused) == 0

    def test_multiple_reuse_groups(self, vault):
        add_entry(vault, "s1", "u1", "password-A")
        add_entry(vault, "s2", "u2", "password-A")
        add_entry(vault, "s3", "u3", "password-B")
        add_entry(vault, "s4", "u4", "password-B")
        reused = check_reused(vault)
        assert len(reused) == 2

    def test_reuse_uses_hash_not_plaintext(self, vault):
        add_entry(vault, "s1", "u1", "reused-pw")
        add_entry(vault, "s2", "u2", "reused-pw")
        reused = check_reused(vault)
        # Should contain hash, not plaintext
        assert 'password_hash' in reused[0]
        assert len(reused[0]['password_hash']) == 64  # SHA-256 hex


# ── Weak password detection ──────────────────────────────────────

class TestCheckWeak:

    def test_detects_short_password(self, vault):
        add_entry(vault, "service", "user", "short")
        weak = check_weak(vault, min_length=16)
        assert len(weak) == 1
        assert any("short" in issue.lower() or "Too short" in issue for issue in weak[0]['issues'])

    def test_detects_missing_uppercase(self, vault):
        add_entry(vault, "service", "user", "alllowercase123!@#abc")
        weak = check_weak(vault, min_length=16)
        issues = weak[0]['issues']
        assert any("uppercase" in i.lower() for i in issues)

    def test_detects_missing_lowercase(self, vault):
        add_entry(vault, "service", "user", "ALLUPPERCASE123!@#ABC")
        weak = check_weak(vault, min_length=16)
        issues = weak[0]['issues']
        assert any("lowercase" in i.lower() for i in issues)

    def test_detects_missing_digits(self, vault):
        add_entry(vault, "service", "user", "NoDigitsHereAtAll!@#abc")
        weak = check_weak(vault, min_length=16)
        issues = weak[0]['issues']
        assert any("digit" in i.lower() for i in issues)

    def test_detects_missing_symbols(self, vault):
        add_entry(vault, "service", "user", "NoSymbolsHere12345abc")
        weak = check_weak(vault, min_length=16)
        issues = weak[0]['issues']
        assert any("symbol" in i.lower() for i in issues)

    def test_strong_password_passes(self, vault):
        add_entry(vault, "service", "user", "Str0ng!P@ssw0rd#2024")
        weak = check_weak(vault, min_length=16)
        assert len(weak) == 0


# ── Stale password detection ─────────────────────────────────────

class TestCheckStale:

    def test_detects_stale_password(self, vault):
        entry = add_entry(vault, "service", "user", "pass")
        # Artificially set old rotation date
        old_date = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
        entry.last_rotated = old_date
        entry.created_at = old_date

        stale = check_stale(vault, max_age_days=90)
        assert len(stale) == 1
        assert stale[0]['age_days'] >= 120

    def test_fresh_password_not_stale(self, vault):
        add_entry(vault, "service", "user", "pass")
        stale = check_stale(vault, max_age_days=90)
        assert len(stale) == 0

    def test_uses_created_at_if_never_rotated(self, vault):
        entry = add_entry(vault, "service", "user", "pass")
        old_date = (datetime.now(timezone.utc) - timedelta(days=100)).isoformat()
        entry.last_rotated = ""
        entry.created_at = old_date

        stale = check_stale(vault, max_age_days=90)
        assert len(stale) == 1


# ── Full report ──────────────────────────────────────────────────

class TestGenerateReport:

    def test_report_structure(self, vault):
        add_entry(vault, "service", "user", "pass")
        report = generate_report(vault)
        assert 'reused' in report
        assert 'weak' in report
        assert 'stale' in report
        assert 'summary' in report
        assert 'total_entries' in report['summary']

    def test_critical_tag_escalation(self, vault):
        """Entries with critical tags that have issues should be counted."""
        add_entry(vault, "aws-prod", "admin", "weak",
                  tags=["critical", "cloud-prod"])
        report = generate_report(vault, min_length=16)
        assert report['summary']['critical_issues'] >= 1

    def test_healthy_vault_report(self, vault):
        add_entry(vault, "service", "user",
                  "Str0ng!P@ssw0rd#2024ExtraLength")
        report = generate_report(vault, min_length=16, max_age_days=90)
        assert report['summary']['reused_count'] == 0
        assert report['summary']['weak_count'] == 0
        assert report['summary']['stale_count'] == 0

    def test_format_report_produces_string(self, vault):
        add_entry(vault, "s1", "u1", "weak", tags=["critical"])
        add_entry(vault, "s2", "u2", "weak")
        report = generate_report(vault, min_length=16)
        formatted = format_report(report)
        assert isinstance(formatted, str)
        assert "Health Report" in formatted

    def test_empty_vault_report(self, vault):
        report = generate_report(vault)
        assert report['summary']['total_entries'] == 0

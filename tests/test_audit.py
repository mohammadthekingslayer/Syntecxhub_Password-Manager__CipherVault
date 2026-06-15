"""
CipherVault — Audit Log Tests

Tests event creation, filtering, and formatting.
"""

import os
import sys
from datetime import datetime, timezone, timedelta

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vault_engine.models import VaultData
from vault_engine.audit import log_event, get_events, format_event


@pytest.fixture
def vault():
    return VaultData()


# ── Event creation ────────────────────────────────────────────────

class TestLogEvent:

    def test_log_event_appends_to_audit_log(self, vault):
        event = log_event(vault, "VAULT_INIT", details="Test init")
        assert len(vault.audit_log) == 1
        assert vault.audit_log[0] is event

    def test_log_event_sets_timestamp(self, vault):
        event = log_event(vault, "ADD_ENTRY", entry_key="gmail.com@alice")
        assert event.timestamp != ""
        # Should be parseable as ISO-8601
        datetime.fromisoformat(event.timestamp)

    def test_log_event_captures_hostname(self, vault):
        event = log_event(vault, "UNLOCK_SUCCESS")
        assert event.client_host != ""

    def test_log_event_captures_username(self, vault):
        event = log_event(vault, "UNLOCK_SUCCESS")
        assert event.client_user != ""

    def test_log_event_stores_entry_key(self, vault):
        event = log_event(vault, "GET_ENTRY", entry_key="aws@admin")
        assert event.entry_key == "aws@admin"

    def test_log_event_stores_details(self, vault):
        event = log_event(vault, "DELETE_ENTRY",
                          entry_key="gmail@user",
                          details="User requested deletion")
        assert event.details == "User requested deletion"

    def test_multiple_events_ordered(self, vault):
        log_event(vault, "VAULT_INIT")
        log_event(vault, "ADD_ENTRY", entry_key="s1@u1")
        log_event(vault, "ADD_ENTRY", entry_key="s2@u2")
        assert len(vault.audit_log) == 3
        assert vault.audit_log[0].event_type == "VAULT_INIT"
        assert vault.audit_log[2].event_type == "ADD_ENTRY"


# ── Event filtering ──────────────────────────────────────────────

class TestGetEvents:

    def _populate_events(self, vault):
        """Add a variety of events for filter testing."""
        log_event(vault, "VAULT_INIT")
        log_event(vault, "UNLOCK_SUCCESS")
        log_event(vault, "ADD_ENTRY", entry_key="gmail@alice")
        log_event(vault, "ADD_ENTRY", entry_key="aws@admin")
        log_event(vault, "GET_ENTRY", entry_key="gmail@alice")
        log_event(vault, "DELETE_ENTRY", entry_key="old@entry")
        log_event(vault, "HEALTH_REPORT_RUN")

    def test_get_all_events(self, vault):
        self._populate_events(vault)
        events = get_events(vault, limit=100)
        assert len(events) == 7

    def test_get_events_most_recent_first(self, vault):
        self._populate_events(vault)
        events = get_events(vault, limit=100)
        # Events should be sorted newest first
        for i in range(len(events) - 1):
            assert events[i].timestamp >= events[i + 1].timestamp

    def test_filter_by_event_type(self, vault):
        self._populate_events(vault)
        events = get_events(vault, event_type="ADD_ENTRY")
        assert len(events) == 2
        assert all(e.event_type == "ADD_ENTRY" for e in events)

    def test_filter_no_matching_type(self, vault):
        self._populate_events(vault)
        events = get_events(vault, event_type="UNLOCK_FAILURE")
        assert len(events) == 0

    def test_limit_events(self, vault):
        self._populate_events(vault)
        events = get_events(vault, limit=3)
        assert len(events) == 3

    def test_empty_vault_no_events(self, vault):
        events = get_events(vault)
        assert len(events) == 0


# ── Event formatting ─────────────────────────────────────────────

class TestFormatEvent:

    def test_format_contains_timestamp(self, vault):
        event = log_event(vault, "VAULT_INIT", details="Test")
        formatted = format_event(event)
        assert event.timestamp in formatted

    def test_format_contains_event_type(self, vault):
        event = log_event(vault, "ADD_ENTRY", entry_key="test@user")
        formatted = format_event(event)
        assert "ADD_ENTRY" in formatted

    def test_format_contains_entry_key(self, vault):
        event = log_event(vault, "GET_ENTRY", entry_key="gmail@alice")
        formatted = format_event(event)
        assert "gmail@alice" in formatted

    def test_format_contains_details(self, vault):
        event = log_event(vault, "DELETE_ENTRY", details="Cleanup old entries")
        formatted = format_event(event)
        assert "Cleanup old entries" in formatted


# ── Serialization round trip ─────────────────────────────────────

class TestAuditSerialization:

    def test_events_survive_serialization(self, vault):
        """Audit events should persist through VaultData serialization."""
        log_event(vault, "VAULT_INIT", details="Created")
        log_event(vault, "ADD_ENTRY", entry_key="s1@u1")

        # Serialize and deserialize
        d = vault.to_dict()
        restored = VaultData.from_dict(d)

        assert len(restored.audit_log) == 2
        assert restored.audit_log[0].event_type == "VAULT_INIT"
        assert restored.audit_log[1].entry_key == "s1@u1"

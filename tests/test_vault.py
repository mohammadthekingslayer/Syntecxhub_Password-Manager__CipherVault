"""
CipherVault — Vault Engine Tests

Tests CRUD operations, search, and exception handling.
"""

import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vault_engine.models import VaultData, VaultEntry
from vault_engine.engine import (
    add_entry, get_entry, update_entry, delete_entry,
    search_entries, list_entries,
    DuplicateEntryError, EntryNotFoundError,
)


@pytest.fixture
def vault():
    """Fresh empty vault for each test."""
    return VaultData()


# ── Add Entry ──────────────────────────────────────────────────────

class TestAddEntry:

    def test_add_entry_basic(self, vault):
        entry = add_entry(vault, "gmail.com", "alice", "S3cretP@ss!")
        assert entry.service == "gmail.com"
        assert entry.username == "alice"
        assert entry.password == "S3cretP@ss!"
        assert entry.id  # UUID should be set
        assert entry.created_at  # Timestamp should be set

    def test_add_entry_with_tags(self, vault):
        entry = add_entry(vault, "aws", "admin", "pass123",
                          tags=["critical", "cloud-prod"])
        assert "critical" in entry.tags
        assert "cloud-prod" in entry.tags

    def test_add_entry_with_optional_fields(self, vault):
        entry = add_entry(vault, "github.com", "dev",
                          "MyP@ss123!", url="https://github.com",
                          notes="Work account")
        assert entry.url == "https://github.com"
        assert entry.notes == "Work account"

    def test_add_entry_creates_key_in_vault(self, vault):
        add_entry(vault, "gmail.com", "alice", "password")
        assert "gmail.com@alice" in vault.entries

    def test_add_entry_duplicate_raises_error(self, vault):
        add_entry(vault, "gmail.com", "alice", "pass1")
        with pytest.raises(DuplicateEntryError):
            add_entry(vault, "gmail.com", "alice", "pass2")

    def test_add_entry_key_is_case_insensitive(self, vault):
        add_entry(vault, "Gmail.com", "Alice", "pass1")
        with pytest.raises(DuplicateEntryError):
            add_entry(vault, "gmail.com", "alice", "pass2")

    def test_add_entry_last_rotated_set(self, vault):
        entry = add_entry(vault, "service", "user", "pass")
        assert entry.last_rotated != ""


# ── Get Entry ──────────────────────────────────────────────────────

class TestGetEntry:

    def test_get_by_exact_key(self, vault):
        add_entry(vault, "gmail.com", "alice", "pass123")
        entry = get_entry(vault, "gmail.com@alice")
        assert entry is not None
        assert entry.service == "gmail.com"

    def test_get_by_service_name(self, vault):
        add_entry(vault, "gmail.com", "alice", "pass123")
        entry = get_entry(vault, "gmail.com")
        assert entry is not None

    def test_get_case_insensitive(self, vault):
        add_entry(vault, "Gmail.com", "Alice", "pass123")
        entry = get_entry(vault, "GMAIL.COM@ALICE")
        assert entry is not None

    def test_get_nonexistent_returns_none(self, vault):
        assert get_entry(vault, "nonexistent") is None


# ── Update Entry ───────────────────────────────────────────────────

class TestUpdateEntry:

    def test_update_password_sets_last_rotated(self, vault):
        entry = add_entry(vault, "service", "user", "old-pass")
        original_rotated = entry.last_rotated

        # Small delay to ensure different timestamp
        time.sleep(0.01)
        updated = update_entry(vault, "service@user", password="new-pass")
        assert updated.password == "new-pass"
        assert updated.last_rotated >= original_rotated

    def test_update_notes(self, vault):
        add_entry(vault, "service", "user", "pass")
        updated = update_entry(vault, "service@user", notes="Updated notes")
        assert updated.notes == "Updated notes"

    def test_update_tags(self, vault):
        add_entry(vault, "service", "user", "pass")
        updated = update_entry(vault, "service@user",
                               tags=["critical", "financial"])
        assert "critical" in updated.tags

    def test_update_refreshes_updated_at(self, vault):
        entry = add_entry(vault, "service", "user", "pass")
        original_updated = entry.updated_at
        time.sleep(0.01)
        updated = update_entry(vault, "service@user", notes="new")
        assert updated.updated_at >= original_updated

    def test_update_nonexistent_raises_error(self, vault):
        with pytest.raises(EntryNotFoundError):
            update_entry(vault, "nonexistent", password="new")


# ── Delete Entry ───────────────────────────────────────────────────

class TestDeleteEntry:

    def test_delete_returns_entry(self, vault):
        add_entry(vault, "service", "user", "pass")
        deleted = delete_entry(vault, "service@user")
        assert deleted.service == "service"

    def test_delete_removes_from_vault(self, vault):
        add_entry(vault, "service", "user", "pass")
        delete_entry(vault, "service@user")
        assert get_entry(vault, "service@user") is None

    def test_delete_nonexistent_raises_error(self, vault):
        with pytest.raises(EntryNotFoundError):
            delete_entry(vault, "nonexistent")


# ── Search ─────────────────────────────────────────────────────────

class TestSearchEntries:

    def test_search_by_service(self, vault):
        add_entry(vault, "gmail.com", "alice", "pass1")
        add_entry(vault, "outlook.com", "bob", "pass2")
        results = search_entries(vault, "gmail")
        assert len(results) == 1
        assert results[0].service == "gmail.com"

    def test_search_by_username(self, vault):
        add_entry(vault, "service1", "alice", "pass1")
        add_entry(vault, "service2", "bob", "pass2")
        results = search_entries(vault, "alice")
        assert len(results) == 1

    def test_search_by_tag(self, vault):
        add_entry(vault, "aws", "admin", "pass", tags=["cloud-prod"])
        add_entry(vault, "gmail", "user", "pass2", tags=["personal"])
        results = search_entries(vault, "cloud-prod")
        assert len(results) == 1
        assert results[0].service == "aws"

    def test_search_case_insensitive(self, vault):
        add_entry(vault, "GitHub.com", "Dev", "pass")
        results = search_entries(vault, "github")
        assert len(results) == 1

    def test_search_no_results(self, vault):
        add_entry(vault, "service", "user", "pass")
        results = search_entries(vault, "nonexistent")
        assert len(results) == 0

    def test_search_empty_query(self, vault):
        add_entry(vault, "service", "user", "pass")
        results = search_entries(vault, "")
        assert len(results) == 0


# ── List ───────────────────────────────────────────────────────────

class TestListEntries:

    def test_list_empty_vault(self, vault):
        assert list_entries(vault) == []

    def test_list_multiple_entries(self, vault):
        add_entry(vault, "service1", "user1", "pass1")
        add_entry(vault, "service2", "user2", "pass2")
        entries = list_entries(vault)
        assert len(entries) == 2


# ── Serialization round trip ───────────────────────────────────────

class TestSerialization:

    def test_vault_entry_round_trip(self):
        entry = VaultEntry(
            id="test-uuid",
            service="gmail.com",
            username="alice",
            password="secret",
            url="https://gmail.com",
            notes="Test note",
            tags=["critical"],
        )
        d = entry.to_dict()
        restored = VaultEntry.from_dict(d)
        assert restored.service == entry.service
        assert restored.password == entry.password
        assert restored.tags == entry.tags

    def test_vault_data_round_trip(self, vault):
        add_entry(vault, "service", "user", "pass", tags=["test"])
        d = vault.to_dict()
        restored = VaultData.from_dict(d)
        assert len(restored.entries) == 1
        key = list(restored.entries.keys())[0]
        assert restored.entries[key].service == "service"

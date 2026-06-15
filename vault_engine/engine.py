"""CipherVault CRUD and search engine.

Provides the core operations for managing vault entries:
add, get, update, delete, search, and list.

All mutations are performed **in memory** on a ``VaultData`` instance.
The persistence / encryption layer is responsible for flushing changes
to disk.

Security notes:
    • Passwords are never logged or included in exception messages.
    • ``DuplicateEntryError`` and ``EntryNotFoundError`` carry only the
      entry *key*, never the credential itself.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from .models import VaultData, VaultEntry


# ──────────────────────────────────────────────────────────────────────
# Exceptions
# ──────────────────────────────────────────────────────────────────────

class VaultEngineError(Exception):
    """Base exception for all vault-engine errors."""


class DuplicateEntryError(VaultEngineError):
    """Raised when an entry with the same key already exists."""

    def __init__(self, key: str) -> None:
        self.key = key
        super().__init__(f"Entry already exists: {key!r}")


class EntryNotFoundError(VaultEngineError):
    """Raised when the requested entry cannot be found."""

    def __init__(self, key_or_service: str) -> None:
        self.key_or_service = key_or_service
        super().__init__(f"Entry not found: {key_or_service!r}")


# ──────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────

def _now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def _make_key(service: str, username: str) -> str:
    """Derive a deterministic vault key from service and username.

    The key is lowercased to avoid case-sensitive duplicates.

    >>> _make_key('Gmail.com', 'Alice')
    'gmail.com@alice'
    """
    return f"{service.strip().lower()}@{username.strip().lower()}"


def _resolve_entry(vault: VaultData, key_or_service: str) -> tuple[str, VaultEntry] | None:
    """Look up an entry by exact key first, then by service name.

    Returns ``(key, entry)`` or ``None``.
    """
    # 1. Exact key match
    if key_or_service in vault.entries:
        return key_or_service, vault.entries[key_or_service]

    # 2. Case-insensitive exact key match
    needle = key_or_service.strip().lower()
    for k, entry in vault.entries.items():
        if k.lower() == needle:
            return k, entry

    # 3. Match by service name (return first match)
    for k, entry in vault.entries.items():
        if entry.service.lower() == needle:
            return k, entry

    return None


# ──────────────────────────────────────────────────────────────────────
# CRUD Operations
# ──────────────────────────────────────────────────────────────────────

def add_entry(
    vault: VaultData,
    service: str,
    username: str,
    password: str,
    *,
    url: str = "",
    notes: str = "",
    tags: list[str] | None = None,
) -> VaultEntry:
    """Create a new credential entry in the vault.

    Args:
        vault:    The in-memory vault to mutate.
        service:  Service name or domain (e.g. ``'gmail.com'``).
        username: Login username or email.
        password: Plaintext password (kept only in memory).
        url:      Optional URL for the service.
        notes:    Optional free-text notes (**no secrets**).
        tags:     Optional classification tags.

    Returns:
        The newly created ``VaultEntry``.

    Raises:
        DuplicateEntryError: If a key for ``service@username`` already
            exists in the vault.
    """
    key = _make_key(service, username)

    if key in vault.entries:
        raise DuplicateEntryError(key)

    now = _now_iso()
    entry = VaultEntry(
        id=str(uuid.uuid4()),
        service=service.strip(),
        username=username.strip(),
        password=password,
        url=url.strip(),
        notes=notes,
        tags=list(tags) if tags else [],
        created_at=now,
        updated_at=now,
        last_rotated=now,
    )

    vault.entries[key] = entry
    return entry


def get_entry(vault: VaultData, key_or_service: str) -> VaultEntry | None:
    """Retrieve a single entry by key or service name.

    Args:
        vault:          The in-memory vault.
        key_or_service: Exact key (``service@username``) **or** a bare
                        service name.  Look-up is case-insensitive.

    Returns:
        The matching ``VaultEntry``, or ``None`` if nothing matches.
    """
    result = _resolve_entry(vault, key_or_service)
    return result[1] if result else None


def update_entry(
    vault: VaultData,
    key_or_service: str,
    **updates: Any,
) -> VaultEntry:
    """Update one or more fields on an existing entry.

    If ``password`` is among the updates, ``last_rotated`` is
    automatically set to the current timestamp.  ``updated_at`` is
    always refreshed.

    Args:
        vault:          The in-memory vault.
        key_or_service: Key or service name of the entry to update.
        **updates:      Field names and their new values.

    Returns:
        The updated ``VaultEntry``.

    Raises:
        EntryNotFoundError: If no matching entry exists.
    """
    result = _resolve_entry(vault, key_or_service)
    if result is None:
        raise EntryNotFoundError(key_or_service)

    key, entry = result
    now = _now_iso()

    # Whitelist of mutable fields (never allow overwriting 'id')
    _UPDATABLE = {"service", "username", "password", "url", "notes", "tags"}

    for field_name, value in updates.items():
        if field_name not in _UPDATABLE:
            continue
        setattr(entry, field_name, value)

    if "password" in updates:
        entry.last_rotated = now

    entry.updated_at = now

    # If service or username changed, re-key the entry
    new_key = _make_key(entry.service, entry.username)
    if new_key != key:
        if new_key in vault.entries:
            raise DuplicateEntryError(new_key)
        del vault.entries[key]
        vault.entries[new_key] = entry

    return entry


def delete_entry(vault: VaultData, key_or_service: str) -> VaultEntry:
    """Remove an entry from the vault and return it.

    Args:
        vault:          The in-memory vault.
        key_or_service: Key or service name of the entry to delete.

    Returns:
        The removed ``VaultEntry``.

    Raises:
        EntryNotFoundError: If no matching entry exists.
    """
    result = _resolve_entry(vault, key_or_service)
    if result is None:
        raise EntryNotFoundError(key_or_service)

    key, entry = result
    del vault.entries[key]
    return entry


# ──────────────────────────────────────────────────────────────────────
# Search & List
# ──────────────────────────────────────────────────────────────────────

def search_entries(vault: VaultData, query: str) -> list[VaultEntry]:
    """Case-insensitive search across multiple entry fields.

    Searches ``service``, ``username``, ``tags``, ``notes``, and ``url``.
    Passwords are **never** searched.

    Args:
        vault: The in-memory vault.
        query: Substring to search for.

    Returns:
        A list of matching ``VaultEntry`` objects (may be empty).
    """
    if not query:
        return []

    needle = query.strip().lower()
    matches: list[VaultEntry] = []

    for entry in vault.entries.values():
        searchable = " ".join([
            entry.service,
            entry.username,
            entry.url,
            entry.notes,
            " ".join(entry.tags),
        ]).lower()

        if needle in searchable:
            matches.append(entry)

    return matches


def list_entries(vault: VaultData) -> list[VaultEntry]:
    """Return every entry in the vault.

    Returns:
        A list of all ``VaultEntry`` objects, ordered by insertion.
    """
    return list(vault.entries.values())

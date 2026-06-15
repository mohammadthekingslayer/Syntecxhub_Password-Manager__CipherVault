"""CipherVault data models.

Defines the core domain objects used throughout the vault engine.
All models are immutable-friendly dataclasses with dict serialisation
round-tripping via ``to_dict`` / ``from_dict``.

Security invariant:
    ``VaultEntry.password`` holds plaintext **only** while the vault is
    unlocked in memory.  It must never be written to logs, repr output,
    or error messages.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, ClassVar, FrozenSet


def _now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


# ──────────────────────────────────────────────────────────────────────
# VaultEntry
# ──────────────────────────────────────────────────────────────────────

@dataclass
class VaultEntry:
    """A single credential stored in the vault.

    Attributes:
        id:            Unique UUID4 identifier.
        service:       Service or domain the credential belongs to.
        username:      Login username / email.
        password:      Plaintext password — lives only in memory.
        url:           Optional service URL.
        notes:         Free-text notes (never store secrets here).
        tags:          Classification tags for health-report filtering.
        created_at:    ISO-8601 creation timestamp (auto-set).
        updated_at:    ISO-8601 last-update timestamp (auto-set).
        last_rotated:  ISO-8601 timestamp of last password rotation.
    """

    id: str
    service: str
    username: str
    password: str
    url: str = ""
    notes: str = ""
    tags: list[str] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""
    last_rotated: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = str(uuid.uuid4())
        now = _now_iso()
        if not self.created_at:
            self.created_at = now
        if not self.updated_at:
            self.updated_at = now

    # Prevent password leaking through repr / str
    def __repr__(self) -> str:
        return (
            f"VaultEntry(id={self.id!r}, service={self.service!r}, "
            f"username={self.username!r}, password='***', "
            f"url={self.url!r}, tags={self.tags!r}, "
            f"created_at={self.created_at!r}, "
            f"updated_at={self.updated_at!r}, "
            f"last_rotated={self.last_rotated!r})"
        )

    # ── Serialisation ────────────────────────────────────────────────

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a plain dict suitable for JSON encoding."""
        return {
            "id": self.id,
            "service": self.service,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "notes": self.notes,
            "tags": list(self.tags),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "last_rotated": self.last_rotated,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VaultEntry:
        """Deserialise from a plain dict.

        Unknown keys are silently ignored to support forward-compat.
        """
        return cls(
            id=data.get("id", ""),
            service=data.get("service", ""),
            username=data.get("username", ""),
            password=data.get("password", ""),
            url=data.get("url", ""),
            notes=data.get("notes", ""),
            tags=list(data.get("tags", [])),
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
            last_rotated=data.get("last_rotated", ""),
        )


# ──────────────────────────────────────────────────────────────────────
# AuditEvent
# ──────────────────────────────────────────────────────────────────────

@dataclass
class AuditEvent:
    """Immutable record of a security-relevant action inside the vault.

    Attributes:
        timestamp:   ISO-8601 UTC timestamp.
        event_type:  Canonical event name (see ``VALID_EVENT_TYPES``).
        entry_key:   The vault key that was touched, if applicable.
        client_host: Hostname of the machine that triggered the event.
        client_user: OS-level username that triggered the event.
        details:     Human-readable context — **must never contain secrets**.
    """

    VALID_EVENT_TYPES: ClassVar[FrozenSet[str]] = frozenset({
        "UNLOCK_SUCCESS",
        "UNLOCK_FAILURE",
        "ADD_ENTRY",
        "GET_ENTRY",
        "UPDATE_ENTRY",
        "DELETE_ENTRY",
        "HEALTH_REPORT_RUN",
        "VAULT_INIT",
        "SEARCH_ENTRIES",
    })

    timestamp: str
    event_type: str
    entry_key: str = ""
    client_host: str = ""
    client_user: str = ""
    details: str = ""

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = _now_iso()

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a plain dict suitable for JSON encoding."""
        return {
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "entry_key": self.entry_key,
            "client_host": self.client_host,
            "client_user": self.client_user,
            "details": self.details,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuditEvent:
        """Deserialise from a plain dict."""
        return cls(
            timestamp=data.get("timestamp", ""),
            event_type=data.get("event_type", ""),
            entry_key=data.get("entry_key", ""),
            client_host=data.get("client_host", ""),
            client_user=data.get("client_user", ""),
            details=data.get("details", ""),
        )


# ──────────────────────────────────────────────────────────────────────
# VaultData  (top-level container)
# ──────────────────────────────────────────────────────────────────────

@dataclass
class VaultData:
    """Root container holding all entries, audit logs, and metadata.

    This is the single object that the crypto layer serialises to /
    deserialises from the encrypted vault file.
    """

    entries: dict[str, VaultEntry] = field(default_factory=dict)
    audit_log: list[AuditEvent] = field(default_factory=list)
    metadata: dict[str, Any] = field(
        default_factory=lambda: {"created_at": "", "save_counter": 0},
    )

    def __post_init__(self) -> None:
        if not self.metadata.get("created_at"):
            self.metadata["created_at"] = _now_iso()

    def to_dict(self) -> dict[str, Any]:
        """Serialise the entire vault to a plain dict."""
        return {
            "entries": {k: v.to_dict() for k, v in self.entries.items()},
            "audit_log": [e.to_dict() for e in self.audit_log],
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VaultData:
        """Reconstruct a ``VaultData`` from a plain dict."""
        entries = {
            k: VaultEntry.from_dict(v)
            for k, v in data.get("entries", {}).items()
        }
        audit_log = [
            AuditEvent.from_dict(e) for e in data.get("audit_log", [])
        ]
        metadata = data.get("metadata", {"created_at": "", "save_counter": 0})
        return cls(entries=entries, audit_log=audit_log, metadata=metadata)

"""CipherVault audit-log management.

Provides append-only audit logging for every security-relevant vault
operation.  Events capture *who* did *what* and *when*, but **never**
capture passwords or other secret material.

Typical usage::

    from vault_engine.audit import log_event, get_events

    evt = log_event(vault, "ADD_ENTRY", entry_key="gmail.com@alice")
    recent = get_events(vault, event_type="ADD_ENTRY", limit=10)
"""

from __future__ import annotations

import getpass
import socket
from datetime import datetime, timezone
from typing import Sequence

from .models import AuditEvent, VaultData


# ──────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────

def _now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def _safe_hostname() -> str:
    """Return the local hostname, or ``'unknown'`` on failure."""
    try:
        return socket.gethostname()
    except OSError:
        return "unknown"


def _safe_username() -> str:
    """Return the OS-level username, or ``'unknown'`` on failure."""
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 — getpass can raise on some platforms
        return "unknown"


# ──────────────────────────────────────────────────────────────────────
# Core API
# ──────────────────────────────────────────────────────────────────────

def log_event(
    vault: VaultData,
    event_type: str,
    *,
    entry_key: str = "",
    details: str = "",
) -> AuditEvent:
    """Record a security-relevant event in the vault's audit log.

    Args:
        vault:      The in-memory vault whose audit log is appended to.
        event_type: One of ``AuditEvent.VALID_EVENT_TYPES``
                    (e.g. ``'ADD_ENTRY'``).
        entry_key:  The vault key that was acted upon, if applicable.
        details:    Human-readable context — **must never contain
                    passwords or secrets**.

    Returns:
        The newly created ``AuditEvent``.
    """
    event = AuditEvent(
        timestamp=_now_iso(),
        event_type=event_type,
        entry_key=entry_key,
        client_host=_safe_hostname(),
        client_user=_safe_username(),
        details=details,
    )
    vault.audit_log.append(event)
    return event


def get_events(
    vault: VaultData,
    *,
    event_type: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    limit: int = 50,
) -> list[AuditEvent]:
    """Retrieve filtered audit events, most-recent first.

    All filter parameters are optional and combinable.

    Args:
        vault:      The in-memory vault.
        event_type: If given, only events of this type are returned.
        start_date: ISO-8601 lower bound (inclusive).
        end_date:   ISO-8601 upper bound (inclusive).
        limit:      Maximum number of events to return (default 50).

    Returns:
        A list of matching ``AuditEvent`` objects sorted newest-first.
    """
    events: Sequence[AuditEvent] = vault.audit_log

    if event_type is not None:
        events = [e for e in events if e.event_type == event_type]

    if start_date is not None:
        try:
            start_dt = datetime.fromisoformat(start_date)
        except ValueError:
            start_dt = None
        if start_dt is not None:
            events = [
                e for e in events
                if _parse_ts(e.timestamp) is not None
                and _parse_ts(e.timestamp) >= start_dt  # type: ignore[operator]
            ]

    if end_date is not None:
        try:
            end_dt = datetime.fromisoformat(end_date)
        except ValueError:
            end_dt = None
        if end_dt is not None:
            events = [
                e for e in events
                if _parse_ts(e.timestamp) is not None
                and _parse_ts(e.timestamp) <= end_dt  # type: ignore[operator]
            ]

    # Most recent first
    events = sorted(
        events,
        key=lambda e: e.timestamp,
        reverse=True,
    )

    return list(events[:limit])


# ──────────────────────────────────────────────────────────────────────
# Formatting
# ──────────────────────────────────────────────────────────────────────

def format_event(event: AuditEvent) -> str:
    """Format a single audit event as a human-readable terminal line.

    Example output::

        [2026-06-15T19:00:00+00:00]  ADD_ENTRY  gmail.com@alice  (host=macbook, user=wasim)  Created new entry

    Args:
        event: The audit event to format.

    Returns:
        A single-line string (no trailing newline).
    """
    parts = [
        f"[{event.timestamp}]",
        f"  {event.event_type:<20s}",
    ]
    if event.entry_key:
        parts.append(f"  {event.entry_key}")
    parts.append(f"  (host={event.client_host}, user={event.client_user})")
    if event.details:
        parts.append(f"  {event.details}")
    return "".join(parts)


# ──────────────────────────────────────────────────────────────────────
# Internal helpers
# ──────────────────────────────────────────────────────────────────────

def _parse_ts(ts: str) -> datetime | None:
    """Parse an ISO-8601 timestamp string, returning ``None`` on failure."""
    try:
        return datetime.fromisoformat(ts)
    except (ValueError, TypeError):
        return None

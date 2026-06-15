"""CipherVault — Vault Engine.

A self-contained module for managing encrypted credential entries
with CRUD operations, audit logging, and password-health analysis.

Quick start::

    from vault_engine import (
        VaultData, VaultEntry, AuditEvent,
        add_entry, get_entry, update_entry, delete_entry,
        search_entries, list_entries,
        log_event, get_events,
        generate_report, format_report,
    )

    vault = VaultData()
    entry = add_entry(vault, "gmail.com", "alice", "S3cret!Pass#2026")
    log_event(vault, "ADD_ENTRY", entry_key="gmail.com@alice")
    report = generate_report(vault)
    print(format_report(report))
"""

from .models import AuditEvent, VaultData, VaultEntry
from .engine import (
    DuplicateEntryError,
    EntryNotFoundError,
    VaultEngineError,
    add_entry,
    delete_entry,
    get_entry,
    list_entries,
    search_entries,
    update_entry,
)
from .audit import format_event, get_events, log_event
from .health import (
    check_reused,
    check_stale,
    check_weak,
    format_report,
    generate_report,
)

__all__ = [
    # Models
    "AuditEvent",
    "VaultData",
    "VaultEntry",
    # Engine — CRUD & search
    "DuplicateEntryError",
    "EntryNotFoundError",
    "VaultEngineError",
    "add_entry",
    "delete_entry",
    "get_entry",
    "list_entries",
    "search_entries",
    "update_entry",
    # Audit
    "format_event",
    "get_events",
    "log_event",
    # Health
    "check_reused",
    "check_stale",
    "check_weak",
    "format_report",
    "generate_report",
]

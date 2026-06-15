"""CipherVault password-health analysis.

Analyses vault entries for reused, weak, and stale passwords and
produces a consolidated report with ANSI-coloured terminal output.

Security notes:
    • Passwords are **never** stored in reports or log output.
    • Reuse detection uses SHA-256 digests — the plaintext is not
      retained in the result data structure.
"""

from __future__ import annotations

import hashlib
import re
import string
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from .models import VaultData, VaultEntry


# ──────────────────────────────────────────────────────────────────────
# ANSI colour helpers
# ──────────────────────────────────────────────────────────────────────

_RED = "\033[91m"
_YELLOW = "\033[93m"
_GREEN = "\033[92m"
_BOLD = "\033[1m"
_RESET = "\033[0m"

# Tags that flag an entry as business-critical
_CRITICAL_TAGS: frozenset[str] = frozenset({"critical", "financial", "cloud-prod"})


# ──────────────────────────────────────────────────────────────────────
# Reuse check
# ──────────────────────────────────────────────────────────────────────

def check_reused(vault: VaultData) -> list[dict[str, Any]]:
    """Identify groups of entries that share the same password.

    Comparison is performed via SHA-256 digests so the plaintext is
    never stored in the returned data.

    Returns:
        A list of dicts, each with keys ``password_hash`` (hex digest)
        and ``entries`` (list of ``VaultEntry`` sharing that hash).
        Only groups with **two or more** entries are included.
    """
    buckets: dict[str, list[VaultEntry]] = defaultdict(list)

    for entry in vault.entries.values():
        digest = hashlib.sha256(entry.password.encode("utf-8")).hexdigest()
        buckets[digest].append(entry)

    return [
        {"password_hash": h, "entries": entries}
        for h, entries in buckets.items()
        if len(entries) >= 2
    ]


# ──────────────────────────────────────────────────────────────────────
# Weakness check
# ──────────────────────────────────────────────────────────────────────

def check_weak(
    vault: VaultData,
    min_length: int = 16,
) -> list[dict[str, Any]]:
    """Check each entry's password against common weakness criteria.

    Criteria evaluated:
        * Length shorter than *min_length*.
        * Missing uppercase letter.
        * Missing lowercase letter.
        * Missing digit.
        * Missing symbol (punctuation / special character).

    Returns:
        A list of dicts with ``entry`` (``VaultEntry``) and ``issues``
        (list of human-readable issue strings).  Entries with zero
        issues are omitted.
    """
    results: list[dict[str, Any]] = []

    for entry in vault.entries.values():
        issues: list[str] = []
        pw = entry.password

        if len(pw) < min_length:
            issues.append(f"Too short ({len(pw)} chars, minimum {min_length})")
        if not re.search(r"[A-Z]", pw):
            issues.append("Missing uppercase letter")
        if not re.search(r"[a-z]", pw):
            issues.append("Missing lowercase letter")
        if not re.search(r"\d", pw):
            issues.append("Missing digit")
        if not re.search(rf"[{re.escape(string.punctuation)}]", pw):
            issues.append("Missing symbol")

        if issues:
            results.append({"entry": entry, "issues": issues})

    return results


# ──────────────────────────────────────────────────────────────────────
# Staleness check
# ──────────────────────────────────────────────────────────────────────

def check_stale(
    vault: VaultData,
    max_age_days: int = 90,
) -> list[dict[str, Any]]:
    """Find entries whose passwords have not been rotated recently.

    The effective rotation date is ``last_rotated`` if set, otherwise
    ``created_at``.

    Returns:
        A list of dicts with ``entry`` (``VaultEntry``) and
        ``age_days`` (int).  Only entries older than *max_age_days*
        are included.
    """
    now = datetime.now(timezone.utc)
    results: list[dict[str, Any]] = []

    for entry in vault.entries.values():
        ref_ts = entry.last_rotated or entry.created_at
        if not ref_ts:
            # No timestamp at all — treat as infinitely stale.
            results.append({"entry": entry, "age_days": -1})
            continue

        try:
            ref_dt = datetime.fromisoformat(ref_ts)
        except (ValueError, TypeError):
            results.append({"entry": entry, "age_days": -1})
            continue

        # Ensure both datetimes are tz-aware for safe subtraction
        if ref_dt.tzinfo is None:
            ref_dt = ref_dt.replace(tzinfo=timezone.utc)

        age_days = (now - ref_dt).days
        if age_days > max_age_days:
            results.append({"entry": entry, "age_days": age_days})

    return results


# ──────────────────────────────────────────────────────────────────────
# Consolidated report
# ──────────────────────────────────────────────────────────────────────

def generate_report(
    vault: VaultData,
    *,
    min_length: int = 16,
    max_age_days: int = 90,
) -> dict[str, Any]:
    """Run all health checks and return a consolidated report dict.

    The ``summary.critical_issues`` count reflects entries tagged with
    any of ``{'critical', 'financial', 'cloud-prod'}`` that appear in
    **any** failing check.

    Returns:
        A dict with keys ``reused``, ``weak``, ``stale``, and
        ``summary``.
    """
    reused = check_reused(vault)
    weak = check_weak(vault, min_length=min_length)
    stale = check_stale(vault, max_age_days=max_age_days)

    # Collect IDs of all entries with at least one issue
    flagged_ids: set[str] = set()

    for group in reused:
        for entry in group["entries"]:
            flagged_ids.add(entry.id)
    for item in weak:
        flagged_ids.add(item["entry"].id)
    for item in stale:
        flagged_ids.add(item["entry"].id)

    # Count entries that are both flagged AND carry a critical tag
    critical_count = 0
    for entry in vault.entries.values():
        if entry.id in flagged_ids:
            if _CRITICAL_TAGS & set(entry.tags):
                critical_count += 1

    # Reused count = total entries involved in reuse, not group count
    reused_entry_count = sum(len(g["entries"]) for g in reused)

    summary = {
        "total_entries": len(vault.entries),
        "reused_count": reused_entry_count,
        "weak_count": len(weak),
        "stale_count": len(stale),
        "critical_issues": critical_count,
    }

    return {
        "reused": reused,
        "weak": weak,
        "stale": stale,
        "summary": summary,
    }


# ──────────────────────────────────────────────────────────────────────
# Terminal formatter
# ──────────────────────────────────────────────────────────────────────

def format_report(report: dict[str, Any]) -> str:
    """Render a health report as an ANSI-coloured terminal string.

    Sections:
        • **Reused passwords** — red severity.
        • **Weak passwords** — yellow severity.
        • **Stale passwords** — yellow severity.
        • **Summary** — green if healthy, red if critical issues exist.

    Args:
        report: The dict returned by ``generate_report``.

    Returns:
        A multi-line formatted string ready for terminal display.
    """
    lines: list[str] = []
    summary = report.get("summary", {})

    lines.append(f"\n{_BOLD}{'═' * 60}{_RESET}")
    lines.append(f"{_BOLD}  CipherVault — Password Health Report{_RESET}")
    lines.append(f"{_BOLD}{'═' * 60}{_RESET}\n")

    # ── Reused passwords ─────────────────────────────────────────
    reused = report.get("reused", [])
    if reused:
        lines.append(f"{_RED}{_BOLD}▸ REUSED PASSWORDS{_RESET}")
        for group in reused:
            digest_short = group["password_hash"][:12] + "…"
            entries = group["entries"]
            names = ", ".join(
                f"{e.service}@{e.username}" for e in entries
            )
            lines.append(
                f"  {_RED}[hash:{digest_short}]{_RESET}  "
                f"shared by {len(entries)} entries: {names}"
            )
        lines.append("")
    else:
        lines.append(f"{_GREEN}▸ No reused passwords detected.{_RESET}\n")

    # ── Weak passwords ───────────────────────────────────────────
    weak = report.get("weak", [])
    if weak:
        lines.append(f"{_YELLOW}{_BOLD}▸ WEAK PASSWORDS{_RESET}")
        for item in weak:
            entry: VaultEntry = item["entry"]
            issues = ", ".join(item["issues"])
            lines.append(
                f"  {_YELLOW}•{_RESET} {entry.service}@{entry.username}: "
                f"{issues}"
            )
        lines.append("")
    else:
        lines.append(f"{_GREEN}▸ No weak passwords detected.{_RESET}\n")

    # ── Stale passwords ──────────────────────────────────────────
    stale = report.get("stale", [])
    if stale:
        lines.append(f"{_YELLOW}{_BOLD}▸ STALE PASSWORDS{_RESET}")
        for item in stale:
            entry = item["entry"]
            age = item["age_days"]
            age_str = f"{age} days" if age >= 0 else "unknown age"
            lines.append(
                f"  {_YELLOW}•{_RESET} {entry.service}@{entry.username}: "
                f"{age_str} since last rotation"
            )
        lines.append("")
    else:
        lines.append(f"{_GREEN}▸ No stale passwords detected.{_RESET}\n")

    # ── Summary ──────────────────────────────────────────────────
    lines.append(f"{_BOLD}{'─' * 60}{_RESET}")
    total = summary.get("total_entries", 0)
    crit = summary.get("critical_issues", 0)

    colour = _GREEN if crit == 0 else _RED
    lines.append(f"  Total entries  : {total}")
    lines.append(f"  Reused         : {summary.get('reused_count', 0)}")
    lines.append(f"  Weak           : {summary.get('weak_count', 0)}")
    lines.append(f"  Stale          : {summary.get('stale_count', 0)}")
    lines.append(
        f"  {colour}{_BOLD}Critical issues : {crit}{_RESET}"
    )
    lines.append(f"{_BOLD}{'═' * 60}{_RESET}\n")

    return "\n".join(lines)

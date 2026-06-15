"""CipherVault — Encrypted JSON vault file operations.

Provides atomic read/write of an AES-256-GCM–encrypted vault file with
SHA-256 integrity verification and save-counter rollback detection.

Security invariants
───────────────────
• Plaintext vault data never touches disk — only ciphertext is persisted.
• Atomic writes (temp-file + rename) prevent partial/corrupt saves.
• A per-save SHA-256 hash detects post-decryption data corruption.
• A monotonic save counter detects file-level rollback attacks.
• Secrets (key material, plaintext) are never logged or printed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from typing import Any

# ---------------------------------------------------------------------------
# Sibling-package imports — the project root sits one level above this file.
# ---------------------------------------------------------------------------
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.kdf import derive_key, generate_salt  # noqa: E402
from crypto.aes_gcm import encrypt, decrypt, TamperDetectedError  # noqa: E402
from vault_engine.models import VaultData  # noqa: E402


# ── Custom exceptions ─────────────────────────────────────────────────────

class IntegrityError(Exception):
    """Vault hash mismatch after successful decryption.

    Indicates the decrypted plaintext does not match the SHA-256 hash
    that was recorded at save time.  This may signal silent data
    corruption or an advanced tampering attempt that preserved the
    GCM authentication tag but altered the stored hash.
    """


class RollbackDetectedError(Exception):
    """Save counter inside the vault exceeds the outer-wrapper counter.

    Raised when an attacker (or accidental restore) replaces the
    current vault file with an older copy.  The inner counter
    recorded *inside* the encrypted blob will be higher than the
    outer counter written alongside it, exposing the rollback.
    """


class VaultFileNotFoundError(Exception):
    """The requested vault file does not exist on disk."""


# ── Internal helpers ──────────────────────────────────────────────────────

def _canonical_json(data: dict[str, Any]) -> bytes:
    """Produce a deterministic, compact JSON byte-string.

    Sorted keys + minimal separators guarantee that identical logical
    content always yields the identical byte sequence — a prerequisite
    for reproducible SHA-256 hashes.
    """
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of *data*."""
    return hashlib.sha256(data).hexdigest()


# ── Public API ────────────────────────────────────────────────────────────

def save_vault(
    file_path: str,
    vault_data: VaultData,
    key: bytes,
    kdf_params: dict[str, Any],
) -> None:
    """Encrypt and atomically persist *vault_data* to *file_path*.

    Steps
    -----
    1. Serialize ``vault_data.to_dict()`` to canonical JSON bytes.
    2. Compute SHA-256 of the plaintext JSON.
    3. Encrypt with AES-256-GCM.
    4. Build the outer wrapper (version, KDF metadata, ciphertext
       envelope, integrity block).
    5. Write to a temporary file in the same directory, then atomically
       rename over *file_path*.
    6. Increment ``vault_data.metadata['save_counter']`` on success.

    Args:
        file_path:  Destination path for the encrypted vault file.
        vault_data: The in-memory vault object (must expose ``.to_dict()``
                    and ``.metadata``).
        key:        256-bit derived encryption key.
        kdf_params: Dict with ``function``, ``iterations``, and ``salt``
                    (raw bytes) used to re-derive *key* on load.

    Raises:
        OSError: If the atomic write/rename fails.
    """
    # 1. Canonical JSON serialisation
    plaintext_bytes: bytes = _canonical_json(vault_data.to_dict())

    # 2. Integrity hash of the plaintext
    vault_hash: str = _sha256_hex(plaintext_bytes)

    # 3. AES-256-GCM encryption
    nonce: bytes
    ciphertext: bytes
    tag: bytes
    nonce, ciphertext, tag = encrypt(key, plaintext_bytes)

    # 4. Outer wrapper
    wrapper: dict[str, Any] = {
        "version": 1,
        "kdf": {
            "function": kdf_params.get("function", "pbkdf2-hmac-sha256"),
            "iterations": kdf_params["iterations"],
            "salt": base64.b64encode(kdf_params["salt"]).decode(),
        },
        "vault": {
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "tag": base64.b64encode(tag).decode(),
        },
        "integrity": {
            "vault_hash": vault_hash,
            "last_saved_at": datetime.now(timezone.utc).isoformat(),
            "save_counter": vault_data.metadata.get("save_counter", 0),
        },
    }

    # 5. Atomic write: temp file → rename
    target_dir: str = os.path.dirname(os.path.abspath(file_path))
    os.makedirs(target_dir, exist_ok=True)

    fd: int
    tmp_path: str
    fd, tmp_path = tempfile.mkstemp(dir=target_dir, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_fh:
            json.dump(wrapper, tmp_fh, indent=2)
        os.replace(tmp_path, file_path)
    except BaseException:
        # Best-effort cleanup if the rename failed.
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

    # 6. Bump save counter *after* the write has landed on disk.
    vault_data.metadata["save_counter"] = (
        vault_data.metadata.get("save_counter", 0) + 1
    )


def load_vault(
    file_path: str,
    master_password: str,
) -> tuple[VaultData, bytes, dict[str, Any]]:
    """Load, decrypt, and verify an encrypted vault file.

    Args:
        file_path:       Path to the encrypted ``.enc`` vault file.
        master_password: The user's master password (never stored).

    Returns:
        A 3-tuple of ``(vault_data, derived_key, kdf_params)``.

    Raises:
        VaultFileNotFoundError:  *file_path* does not exist.
        TamperDetectedError:     GCM authentication failed (wrong
                                 password **or** tampered ciphertext).
        IntegrityError:          Post-decryption SHA-256 mismatch.
        RollbackDetectedError:   Inner save counter > outer counter.
    """
    # ── 1. Read outer JSON ────────────────────────────────────────────
    if not os.path.isfile(file_path):
        raise VaultFileNotFoundError(
            f"Vault file not found: {file_path}"
        )

    with open(file_path, "r", encoding="utf-8") as fh:
        wrapper: dict[str, Any] = json.load(fh)

    # ── 2. Extract KDF parameters ────────────────────────────────────
    kdf_section: dict[str, Any] = wrapper["kdf"]
    kdf_params: dict[str, Any] = {
        "function": kdf_section["function"],
        "iterations": kdf_section["iterations"],
        "salt": base64.b64decode(kdf_section["salt"]),
    }

    # ── 3. Derive key ────────────────────────────────────────────────
    derived_key: bytes = derive_key(
        master_password,
        kdf_params["salt"],
        kdf_params["iterations"],
    )

    # ── 4. Decode ciphertext envelope ────────────────────────────────
    vault_section: dict[str, Any] = wrapper["vault"]
    nonce: bytes = base64.b64decode(vault_section["nonce"])
    ciphertext: bytes = base64.b64decode(vault_section["ciphertext"])
    tag: bytes = base64.b64decode(vault_section["tag"])

    # ── 5. Decrypt ───────────────────────────────────────────────────
    try:
        plaintext_bytes: bytes = decrypt(derived_key, nonce, ciphertext, tag)
    except TamperDetectedError:
        raise TamperDetectedError(
            "Vault file has been tampered with or master password is incorrect"
        )

    # ── 6. Parse decrypted JSON ──────────────────────────────────────
    vault_dict: dict[str, Any] = json.loads(plaintext_bytes)

    # ── 7. Recompute integrity hash ──────────────────────────────────
    computed_hash: str = _sha256_hex(plaintext_bytes)

    # ── 8. Compare hashes ────────────────────────────────────────────
    stored_hash: str = wrapper["integrity"]["vault_hash"]
    if computed_hash != stored_hash:
        raise IntegrityError(
            "Vault integrity check failed: SHA-256 hash mismatch after "
            "decryption.  The vault file may be corrupt."
        )

    # ── 9. Rollback detection ────────────────────────────────────────
    inner_counter: int = vault_dict.get("metadata", {}).get("save_counter", 0)
    outer_counter: int = wrapper["integrity"].get("save_counter", 0)
    if inner_counter > outer_counter:
        raise RollbackDetectedError(
            f"Possible rollback attack detected: inner save_counter "
            f"({inner_counter}) > outer save_counter ({outer_counter})."
        )

    # ── 10. Reconstruct VaultData ────────────────────────────────────
    vault_data: VaultData = VaultData.from_dict(vault_dict)

    # ── 11. Return ───────────────────────────────────────────────────
    return vault_data, derived_key, kdf_params


def create_new_vault(
    file_path: str,
    master_password: str,
    kdf_params: dict[str, Any] | None = None,
) -> tuple[VaultData, bytes, dict[str, Any]]:
    """Bootstrap a brand-new, empty, encrypted vault on disk.

    Args:
        file_path:       Where to write the new vault file.
        master_password: The user's chosen master password.
        kdf_params:      Optional KDF overrides.  Defaults to
                         PBKDF2-HMAC-SHA256 with 600 000 iterations
                         and a fresh random salt.

    Returns:
        A 3-tuple of ``(vault_data, derived_key, kdf_params)``.
    """
    # 1. Defaults
    if kdf_params is None:
        kdf_params = {
            "function": "pbkdf2-hmac-sha256",
            "iterations": 600_000,
            "salt": generate_salt(),
        }

    # 2. Derive encryption key
    derived_key: bytes = derive_key(
        master_password,
        kdf_params["salt"],
        kdf_params["iterations"],
    )

    # 3. Empty vault with initial metadata
    vault_data: VaultData = VaultData(
        entries={},
        metadata={
            "created_at": datetime.now(timezone.utc).isoformat(),
            "save_counter": 0,
        },
    )

    # 4. Persist to disk
    save_vault(file_path, vault_data, derived_key, kdf_params)

    # 5. Return the in-memory objects for immediate use
    return vault_data, derived_key, kdf_params

"""
CipherVault — AES-256-GCM Authenticated Encryption Module
==========================================================

Provides authenticated encryption and decryption using AES-256 in GCM mode.

Security notes
--------------
* A fresh 96-bit (12-byte) random nonce is generated for **every** encryption
  call.  Nonce reuse under the same key is catastrophic — never supply your
  own nonce.
* GCM produces a 128-bit (16-byte) authentication tag that is verified on
  decryption.  If verification fails a :class:`TamperDetectedError` is raised.
* Plaintext and keys are NEVER logged or printed.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_NONCE_LENGTH_BYTES: int = 12   # 96-bit nonce (GCM recommended)
_TAG_LENGTH_BYTES: int = 16     # 128-bit authentication tag
_KEY_LENGTH_BYTES: int = 32     # 256-bit key for AES-256


# ---------------------------------------------------------------------------
# Custom exception
# ---------------------------------------------------------------------------


class TamperDetectedError(Exception):
    """Raised when GCM authentication fails, indicating ciphertext or tag
    has been modified or the wrong key/nonce was used."""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    """Encrypt *plaintext* with AES-256-GCM under *key*.

    A fresh random 96-bit nonce is generated automatically.

    Parameters
    ----------
    key:
        A 32-byte (256-bit) encryption key.
    plaintext:
        Arbitrary bytes to encrypt.

    Returns
    -------
    tuple[bytes, bytes, bytes]
        ``(nonce, ciphertext, tag)`` where *nonce* is 12 bytes, *tag* is
        16 bytes, and *ciphertext* has the same length as *plaintext*.

    Raises
    ------
    ValueError
        If *key* is not exactly 32 bytes or *plaintext* is not bytes.
    """
    _validate_key(key)
    if not isinstance(plaintext, bytes):
        raise ValueError("plaintext must be bytes")

    nonce = os.urandom(_NONCE_LENGTH_BYTES)

    aesgcm = AESGCM(key)
    # AESGCM.encrypt() returns ciphertext || tag (tag is last 16 bytes)
    combined = aesgcm.encrypt(nonce, plaintext, associated_data=None)

    ciphertext = combined[:-_TAG_LENGTH_BYTES]
    tag = combined[-_TAG_LENGTH_BYTES:]

    return nonce, ciphertext, tag


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """Decrypt *ciphertext* with AES-256-GCM and verify *tag*.

    Parameters
    ----------
    key:
        The 32-byte encryption key used during encryption.
    nonce:
        The 12-byte nonce produced by :func:`encrypt`.
    ciphertext:
        The ciphertext produced by :func:`encrypt`.
    tag:
        The 16-byte authentication tag produced by :func:`encrypt`.

    Returns
    -------
    bytes
        The original plaintext.

    Raises
    ------
    TamperDetectedError
        If authentication fails (wrong key, corrupted ciphertext, or
        tampered tag).
    ValueError
        If any argument has an incorrect type or length.
    """
    _validate_key(key)
    if not isinstance(nonce, bytes) or len(nonce) != _NONCE_LENGTH_BYTES:
        raise ValueError(f"nonce must be exactly {_NONCE_LENGTH_BYTES} bytes")
    if not isinstance(ciphertext, bytes):
        raise ValueError("ciphertext must be bytes")
    if not isinstance(tag, bytes) or len(tag) != _TAG_LENGTH_BYTES:
        raise ValueError(f"tag must be exactly {_TAG_LENGTH_BYTES} bytes")

    # AESGCM.decrypt() expects ciphertext || tag concatenated
    combined = ciphertext + tag

    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, combined, associated_data=None)
    except InvalidTag as exc:
        raise TamperDetectedError(
            "Authentication failed: ciphertext or tag has been tampered with, "
            "or the wrong key/nonce was supplied."
        ) from exc

    return plaintext


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _validate_key(key: bytes) -> None:
    """Raise ``ValueError`` if *key* is not a 32-byte ``bytes`` object."""
    if not isinstance(key, bytes):
        raise ValueError("key must be bytes")
    if len(key) != _KEY_LENGTH_BYTES:
        raise ValueError(
            f"key must be exactly {_KEY_LENGTH_BYTES} bytes (256 bits); "
            f"got {len(key)} bytes"
        )

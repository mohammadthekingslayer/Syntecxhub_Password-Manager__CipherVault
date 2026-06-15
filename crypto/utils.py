"""
CipherVault — Cryptographic Utilities
======================================

Helpers for secure random generation, strong password creation, and
constant-time comparison.

Security notes
--------------
* :func:`generate_password` uses :func:`secrets.choice` (CSPRNG-backed) and
  guarantees at least one character from every enabled category.
* :func:`constant_time_compare` wraps :func:`hmac.compare_digest` to prevent
  timing side-channels.
* Secrets are NEVER logged or printed.
"""

from __future__ import annotations

import hmac
import os
import secrets
import string


# ---------------------------------------------------------------------------
# Character sets for password generation
# ---------------------------------------------------------------------------

_UPPERCASE: str = string.ascii_uppercase
_LOWERCASE: str = string.ascii_lowercase
_DIGITS: str = string.digits
_SYMBOLS: str = "!@#$%^&*()-_=+[]{}|;:,.<>?"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def secure_random_bytes(n: int) -> bytes:
    """Return *n* cryptographically secure random bytes.

    Parameters
    ----------
    n:
        Number of bytes to generate.  Must be a positive integer.

    Returns
    -------
    bytes

    Raises
    ------
    ValueError
        If *n* is not a positive integer.
    """
    if not isinstance(n, int) or n <= 0:
        raise ValueError(f"n must be a positive integer; got {n!r}")
    return os.urandom(n)


def generate_password(
    length: int = 20,
    uppercase: bool = True,
    lowercase: bool = True,
    digits: bool = True,
    symbols: bool = True,
) -> str:
    """Generate a cryptographically strong random password.

    At least one character from every *enabled* category is guaranteed to
    appear in the result (provided ``length`` ≥ number of enabled categories).

    Parameters
    ----------
    length:
        Total password length.  Must be >= the number of enabled categories
        so that every requirement can be satisfied.
    uppercase:
        Include uppercase ASCII letters (A-Z).
    lowercase:
        Include lowercase ASCII letters (a-z).
    digits:
        Include decimal digits (0-9).
    symbols:
        Include special symbols.

    Returns
    -------
    str
        A randomly generated password.

    Raises
    ------
    ValueError
        If no categories are enabled, or *length* is too short to satisfy
        the mandatory-inclusion constraints.
    """
    # Build the required-category list and the full alphabet.
    required_chars: list[str] = []
    alphabet: str = ""

    if uppercase:
        alphabet += _UPPERCASE
        required_chars.append(secrets.choice(_UPPERCASE))
    if lowercase:
        alphabet += _LOWERCASE
        required_chars.append(secrets.choice(_LOWERCASE))
    if digits:
        alphabet += _DIGITS
        required_chars.append(secrets.choice(_DIGITS))
    if symbols:
        alphabet += _SYMBOLS
        required_chars.append(secrets.choice(_SYMBOLS))

    if not alphabet:
        raise ValueError("At least one character category must be enabled")
    if length < len(required_chars):
        raise ValueError(
            f"Password length ({length}) is too short to include at least one "
            f"character from each of the {len(required_chars)} enabled categories"
        )

    # Fill the remaining positions with random picks from the full alphabet.
    remaining = length - len(required_chars)
    password_chars: list[str] = required_chars + [
        secrets.choice(alphabet) for _ in range(remaining)
    ]

    # Shuffle to avoid the guaranteed characters always appearing first.
    # Fisher–Yates shuffle with CSPRNG swap indices.
    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

    return "".join(password_chars)


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """Compare two byte strings in constant time to resist timing attacks.

    Parameters
    ----------
    a, b:
        The byte strings to compare.

    Returns
    -------
    bool
        ``True`` if *a* and *b* are identical, ``False`` otherwise.

    Raises
    ------
    TypeError
        If either argument is not ``bytes``.
    """
    if not isinstance(a, bytes) or not isinstance(b, bytes):
        raise TypeError("Both arguments must be bytes")
    return hmac.compare_digest(a, b)

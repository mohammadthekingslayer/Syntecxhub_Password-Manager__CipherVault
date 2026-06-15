"""
CipherVault — Key Derivation Module
====================================

Derives 256-bit encryption keys from a master password using PBKDF2-HMAC-SHA256.

Security notes
--------------
* Default iteration count (600 000) follows OWASP 2024 guidance for PBKDF2-SHA256.
* Salt MUST be unique per vault; generate it once and store alongside the
  encrypted data — it is NOT a secret.
* Derived keys are NEVER logged or printed.
"""

from __future__ import annotations

import os
import time
from typing import Dict, List

from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_KEY_LENGTH_BYTES: int = 32          # 256 bits — required for AES-256
_DEFAULT_SALT_LENGTH: int = 32       # 256-bit salt
_DEFAULT_ITERATIONS: int = 600_000   # OWASP-recommended minimum for PBKDF2-SHA256


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def generate_salt(length: int = _DEFAULT_SALT_LENGTH) -> bytes:
    """Return *length* cryptographically-secure random bytes for use as a KDF salt.

    Parameters
    ----------
    length:
        Number of random bytes.  Must be at least 16 (128 bits).

    Returns
    -------
    bytes
        A freshly generated salt.

    Raises
    ------
    ValueError
        If *length* is below the security floor.
    """
    if length < 16:
        raise ValueError(
            f"Salt length must be >= 16 bytes (128 bits) for adequate security; got {length}"
        )
    return os.urandom(length)


def derive_key(
    master_password: str,
    salt: bytes,
    iterations: int = _DEFAULT_ITERATIONS,
) -> bytes:
    """Derive a 256-bit key from *master_password* using PBKDF2-HMAC-SHA256.

    Parameters
    ----------
    master_password:
        The user's master password.  Encoded to UTF-8 internally.
    salt:
        A unique, random salt (see :func:`generate_salt`).
    iterations:
        PBKDF2 iteration count.  Higher is slower but more resistant to
        brute-force attacks.

    Returns
    -------
    bytes
        A 32-byte (256-bit) derived key suitable for AES-256.

    Raises
    ------
    ValueError
        If inputs are invalid (empty password, wrong salt type, low iterations).
    """
    if not master_password:
        raise ValueError("Master password must not be empty")
    if not isinstance(salt, bytes) or len(salt) < 16:
        raise ValueError("Salt must be >= 16 bytes of type `bytes`")
    if iterations < 100_000:
        raise ValueError(
            f"Iteration count must be >= 100 000 for adequate security; got {iterations}"
        )

    kdf = PBKDF2HMAC(
        algorithm=SHA256(),
        length=_KEY_LENGTH_BYTES,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(master_password.encode("utf-8"))


def benchmark_kdf(iterations_list: List[int]) -> Dict[int, float]:
    """Time key derivation at each iteration count in *iterations_list*.

    Useful for choosing an iteration count that balances security with UX
    latency.  A throwaway password and salt are used; derived keys are
    discarded immediately.

    Parameters
    ----------
    iterations_list:
        Iteration counts to benchmark (each must be >= 100 000).

    Returns
    -------
    dict[int, float]
        Mapping of iteration count → elapsed wall-clock seconds.
    """
    if not iterations_list:
        raise ValueError("iterations_list must not be empty")

    # Use throwaway credentials — never benchmark with real secrets.
    _bench_password = "benchmark-only"
    _bench_salt = os.urandom(_DEFAULT_SALT_LENGTH)

    results: Dict[int, float] = {}
    for count in iterations_list:
        start = time.perf_counter()
        derive_key(_bench_password, _bench_salt, iterations=count)
        elapsed = time.perf_counter() - start
        results[count] = round(elapsed, 4)

    return results

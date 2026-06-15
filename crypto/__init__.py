"""
CipherVault — Crypto Package
=============================

Re-exports the public API of the three sub-modules so callers can do::

    from crypto import derive_key, encrypt, decrypt, generate_password
"""

from crypto.aes_gcm import TamperDetectedError, decrypt, encrypt
from crypto.kdf import benchmark_kdf, derive_key, generate_salt
from crypto.utils import constant_time_compare, generate_password, secure_random_bytes

__all__ = [
    # kdf
    "derive_key",
    "generate_salt",
    "benchmark_kdf",
    # aes_gcm
    "encrypt",
    "decrypt",
    "TamperDetectedError",
    # utils
    "secure_random_bytes",
    "generate_password",
    "constant_time_compare",
]

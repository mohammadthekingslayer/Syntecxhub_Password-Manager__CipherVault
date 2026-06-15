"""CipherVault · storage — Encrypted vault persistence layer.

Re-exports the public API from :pymod:`storage.encrypted_store` so that
callers can write::

    from storage import save_vault, load_vault, create_new_vault

Custom exceptions are also surfaced at package level for convenient
``except`` clauses.
"""

from storage.encrypted_store import (
    create_new_vault,
    load_vault,
    save_vault,
    IntegrityError,
    RollbackDetectedError,
    VaultFileNotFoundError,
)

__all__: list[str] = [
    # Core operations
    "save_vault",
    "load_vault",
    "create_new_vault",
    # Exceptions
    "IntegrityError",
    "RollbackDetectedError",
    "VaultFileNotFoundError",
]

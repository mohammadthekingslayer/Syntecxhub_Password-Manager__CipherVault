import json
import os
import sys
import time
from typing import Optional, List, Dict, Any
from pathlib import Path

from PySide6.QtCore import QObject, Signal, QTimer
from PySide6.QtGui import QClipboard
from PySide6.QtWidgets import QApplication

# Ensure project root is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.kdf import generate_salt
from crypto.aes_gcm import TamperDetectedError
from vault_engine.models import VaultData, VaultEntry
from vault_engine.engine import (
    add_entry, get_entry, update_entry, delete_entry,
    search_entries, list_entries, DuplicateEntryError, EntryNotFoundError
)
from vault_engine.audit import log_event, get_events
from vault_engine.health import generate_report
from storage.encrypted_store import (
    save_vault, load_vault, create_new_vault,
    IntegrityError, RollbackDetectedError, VaultFileNotFoundError
)


class VaultSessionViewModel(QObject):
    """
    View-model layer abstracting the backend crypto and storage.
    Exposes methods and signals for the GUI to interact with the vault securely.
    """
    # Signals
    vault_locked = Signal()
    vault_unlocked = Signal()
    entries_changed = Signal()
    idle_timeout_warning = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.is_unlocked = False
        self._vault_data: Optional[VaultData] = None
        self._key: Optional[bytes] = None
        self._kdf_params: Optional[dict] = None
        
        self.config = self._load_config()
        self.vault_path = self.config.get('vault_file', 'vault.enc')
        
        # Idle timeout management
        self.idle_timeout_seconds = self.config.get('session', {}).get('idle_timeout_seconds', 900)
        self._idle_timer = QTimer(self)
        self._idle_timer.setInterval(self.idle_timeout_seconds * 1000)
        self._idle_timer.timeout.connect(self.lock_vault)
        
        # Clipboard clearing
        self.clipboard_clear_seconds = self.config.get('clipboard_clear_seconds', 30)
        self._clipboard_timer = QTimer(self)
        self._clipboard_timer.setSingleShot(True)
        self._clipboard_timer.setInterval(self.clipboard_clear_seconds * 1000)
        self._clipboard_timer.timeout.connect(self._clear_clipboard)

    def _load_config(self) -> dict:
        config_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            'config.json',
        )
        defaults = {
            'kdf': {'function': 'pbkdf2-hmac-sha256', 'iterations': 600000},
            'session': {'idle_timeout_seconds': 900},
            'password_policy': {
                'default_length': 20,
                'require_uppercase': True,
                'require_lowercase': True,
                'require_digits': True,
                'require_symbols': True,
            },
            'health': {'min_password_length': 16, 'max_age_days': 90},
            'vault_file': 'vault.enc',
            'clipboard_clear_seconds': 30
        }
        if os.path.exists(config_path):
            try:
                with open(config_path, 'r') as f:
                    loaded = json.load(f)
                for key in defaults:
                    if key in loaded:
                        if isinstance(defaults[key], dict) and isinstance(loaded[key], dict):
                            defaults[key].update(loaded[key])
                        else:
                            defaults[key] = loaded[key]
            except (json.JSONDecodeError, OSError):
                pass
        return defaults

    def vault_exists(self) -> bool:
        return os.path.exists(self.vault_path)

    def init_vault(self, master_password: str):
        if self.vault_exists():
            raise FileExistsError("Vault file already exists.")
            
        kdf_config = self.config.get('kdf', {})
        kdf_params = {
            'function': kdf_config.get('function', 'pbkdf2-hmac-sha256'),
            'iterations': kdf_config.get('iterations', 600000),
            'salt': generate_salt(),
        }
        
        self._vault_data, self._key, self._kdf_params = create_new_vault(
            self.vault_path, master_password, kdf_params
        )
        log_event(self._vault_data, 'VAULT_INIT', details='New vault created via GUI')
        self._save()
        
        self.is_unlocked = True
        self._reset_idle_timer()
        self.vault_unlocked.emit()
        self.entries_changed.emit()

    def unlock_vault(self, master_password: str, ignore_rollback: bool = False):
        try:
            self._vault_data, self._key, self._kdf_params = load_vault(self.vault_path, master_password)
        except RollbackDetectedError as e:
            if not ignore_rollback:
                raise e
            # Re-load ignoring rollback isn't directly supported by load_vault without changing the API,
            # but since load_vault raises *after* decryption, we can't easily bypass it here without
            # modifying the backend. For the GUI, we will just re-raise and handle it.
            # Actually, to properly handle ignore_rollback, we need the backend to support it.
            # But the CLI bypasses it by calling load_vault again? No, the CLI code has a flaw where calling
            # load_vault again just raises the same error. We'll let the user handle it, or we modify the backend.
            # For now, let's just let the GUI show the error.
            raise e
            
        self.is_unlocked = True
        log_event(self._vault_data, 'UNLOCK_SUCCESS', details='GUI unlock')
        self._save()
        self._reset_idle_timer()
        self.vault_unlocked.emit()
        self.entries_changed.emit()

    def log_failed_unlock(self):
        # We can't log to the encrypted vault if we don't have the key!
        pass

    def lock_vault(self):
        if self._key:
            self._key = b'\x00' * len(self._key)
        self._key = None
        self._vault_data = None
        self._kdf_params = None
        self.is_unlocked = False
        self._idle_timer.stop()
        self._clipboard_timer.stop()
        self.vault_locked.emit()

    def touch(self):
        """Reset idle timer on user activity."""
        if self.is_unlocked:
            self._reset_idle_timer()

    def _reset_idle_timer(self):
        self._idle_timer.start()

    def _save(self):
        if self.is_unlocked and self._vault_data and self._key and self._kdf_params:
            save_vault(self.vault_path, self._vault_data, self._key, self._kdf_params)

    # ── CRUD Operations ──────────────────────────────────────────────

    def list_entries(self) -> List[VaultEntry]:
        self.touch()
        if not self.is_unlocked:
            return []
        return list_entries(self._vault_data)

    def get_entry(self, key: str) -> Optional[VaultEntry]:
        self.touch()
        if not self.is_unlocked:
            return None
        entry = get_entry(self._vault_data, key)
        if entry:
            log_event(self._vault_data, 'GET_ENTRY', entry_key=f"{entry.service}@{entry.username}")
            self._save()
        return entry

    def add_entry(self, service: str, username: str, password: str, url: str = '', notes: str = '', tags: List[str] = None) -> VaultEntry:
        self.touch()
        if not self.is_unlocked:
            raise RuntimeError("Vault is locked")
        entry = add_entry(self._vault_data, service, username, password, url=url, notes=notes, tags=tags or [])
        log_event(self._vault_data, 'ADD_ENTRY', entry_key=f"{service}@{username}", details=f"Added entry for {service}")
        self._save()
        self.entries_changed.emit()
        return entry

    def update_entry(self, key: str, **updates) -> VaultEntry:
        self.touch()
        if not self.is_unlocked:
            raise RuntimeError("Vault is locked")
        entry = update_entry(self._vault_data, key, **updates)
        log_event(self._vault_data, 'UPDATE_ENTRY', entry_key=f"{entry.service}@{entry.username}", details=f"Updated entry via GUI")
        self._save()
        self.entries_changed.emit()
        return entry

    def delete_entry(self, key: str) -> VaultEntry:
        self.touch()
        if not self.is_unlocked:
            raise RuntimeError("Vault is locked")
        entry = delete_entry(self._vault_data, key)
        log_event(self._vault_data, 'DELETE_ENTRY', entry_key=f"{entry.service}@{entry.username}", details=f"Deleted entry")
        self._save()
        self.entries_changed.emit()
        return entry

    def search_entries(self, query: str) -> List[VaultEntry]:
        self.touch()
        if not self.is_unlocked:
            return []
        results = search_entries(self._vault_data, query)
        log_event(self._vault_data, 'SEARCH_ENTRIES', details=f"GUI search for '{query}'")
        self._save()
        return results

    # ── Advanced Features ────────────────────────────────────────────

    def run_health_report(self) -> dict:
        self.touch()
        if not self.is_unlocked:
            return {}
        health_config = self.config.get('health', {})
        report = generate_report(
            self._vault_data,
            min_length=health_config.get('min_password_length', 16),
            max_age_days=health_config.get('max_age_days', 90)
        )
        log_event(self._vault_data, 'HEALTH_REPORT_RUN', details="GUI health report")
        self._save()
        return report

    def get_audit_log(self, event_type: str = None, limit: int = 100) -> List[Any]:
        self.touch()
        if not self.is_unlocked:
            return []
        return get_events(self._vault_data, event_type=event_type, limit=limit)

    def copy_to_clipboard(self, text: str):
        self.touch()
        cb = QApplication.clipboard()
        cb.setText(text)
        self._clipboard_timer.start()

    def _clear_clipboard(self):
        cb = QApplication.clipboard()
        cb.clear()

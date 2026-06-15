import os
import sys
import pytest
from PySide6.QtWidgets import QApplication

# Ensure project root is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gui.view_models import VaultSessionViewModel
from storage.encrypted_store import TamperDetectedError

# We need a QApplication instance to test QObject/QTimer/QClipboard
@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if not app:
        app = QApplication(sys.argv)
    yield app


@pytest.fixture
def view_model(tmp_path, qapp):
    vm = VaultSessionViewModel()
    # Override vault path for testing so we don't hit the real one
    vm.vault_path = str(tmp_path / "test_gui_vault.enc")
    return vm

class TestVaultSessionViewModel:
    def test_init_and_unlock(self, view_model):
        assert not view_model.vault_exists()
        
        # Init
        view_model.init_vault("test-master")
        assert view_model.vault_exists()
        assert view_model.is_unlocked
        
        # Lock
        view_model.lock_vault()
        assert not view_model.is_unlocked
        assert view_model._key is None
        
        # Unlock
        view_model.unlock_vault("test-master")
        assert view_model.is_unlocked
        assert view_model._key is not None

    def test_unlock_wrong_password(self, view_model):
        view_model.init_vault("correct-password")
        view_model.lock_vault()
        
        with pytest.raises(TamperDetectedError):
            view_model.unlock_vault("wrong-password")
        assert not view_model.is_unlocked

    def test_crud_operations(self, view_model):
        view_model.init_vault("test-master")
        
        # Add
        entry = view_model.add_entry("test-service", "user", "pass123")
        assert entry.service == "test-service"
        assert len(view_model.list_entries()) == 1
        
        # Get
        key = f"test-service@user"
        fetched = view_model.get_entry(key)
        assert fetched.password == "pass123"
        
        # Update
        view_model.update_entry(key, notes="updated note")
        fetched = view_model.get_entry(key)
        assert fetched.notes == "updated note"
        
        # Search
        results = view_model.search_entries("test-service")
        assert len(results) == 1
        
        # Delete
        view_model.delete_entry(key)
        assert len(view_model.list_entries()) == 0

    def test_health_and_audit(self, view_model):
        view_model.init_vault("test-master")
        view_model.add_entry("service", "user", "weak")
        
        report = view_model.run_health_report()
        assert report['summary']['total_entries'] == 1
        assert report['summary']['weak_count'] == 1
        
        logs = view_model.get_audit_log()
        # VAULT_INIT, ADD_ENTRY, HEALTH_REPORT_RUN
        assert len(logs) >= 3
        types = [l.event_type for l in logs]
        assert 'HEALTH_REPORT_RUN' in types

    def test_clipboard_copy(self, view_model):
        view_model.init_vault("test-master")
        view_model.copy_to_clipboard("secret_string")
        cb = QApplication.clipboard()
        assert cb.text() == "secret_string"
        # We won't test the timer fully here since it's async, but we can call _clear_clipboard
        view_model._clear_clipboard()
        assert cb.text() == ""

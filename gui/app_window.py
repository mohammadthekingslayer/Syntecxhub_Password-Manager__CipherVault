import os
import sys

from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QSplitter,
    QListView, QLabel, QLineEdit, QPushButton, QToolBar,
    QMessageBox, QFormLayout, QGroupBox, QApplication, QDialog
)
from PySide6.QtCore import Qt, QAbstractListModel, QModelIndex, QTimer
from PySide6.QtGui import QAction

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from gui.view_models import VaultSessionViewModel
from gui.dialogs import MasterPasswordDialog, AddOrEditEntryDialog, HealthReportDialog, AuditLogDialog

class EntriesListModel(QAbstractListModel):
    def __init__(self, entries=None):
        super().__init__()
        self._entries = entries or []

    def data(self, index, role):
        if role == Qt.DisplayRole:
            e = self._entries[index.row()]
            # Show "Service @ Username"
            tags = f" [{', '.join(e.tags)}]" if e.tags else ""
            return f"{e.service} \n{e.username}{tags}"
        elif role == Qt.UserRole:
            return self._entries[index.row()]
        return None

    def rowCount(self, index=QModelIndex()):
        return len(self._entries)

    def update_entries(self, entries):
        self.beginResetModel()
        self._entries = entries
        self.endResetModel()

class MainWindow(QMainWindow):
    def __init__(self, view_model: VaultSessionViewModel):
        super().__init__()
        self.view_model = view_model
        self.setWindowTitle("CipherVault - Local SOC Vault")
        self.resize(900, 600)

        # Wire up VM signals
        self.view_model.vault_locked.connect(self.on_vault_locked)
        self.view_model.vault_unlocked.connect(self.on_vault_unlocked)
        self.view_model.entries_changed.connect(self.refresh_list)

        self.setup_ui()
        
        # Mask timer
        self._mask_timer = QTimer(self)
        self._mask_timer.setSingleShot(True)
        self._mask_timer.setInterval(10000) # 10 seconds
        self._mask_timer.timeout.connect(self._hide_password)
        
        self.current_entry_key = None

    def setup_ui(self):
        # Toolbar
        toolbar = QToolBar("Main Toolbar")
        self.addToolBar(toolbar)
        
        self.act_add = QAction("Add Entry", self)
        self.act_add.triggered.connect(self.on_add_entry)
        toolbar.addAction(self.act_add)

        self.act_health = QAction("Health Report", self)
        self.act_health.triggered.connect(self.on_health_report)
        toolbar.addAction(self.act_health)

        self.act_audit = QAction("Audit Log", self)
        self.act_audit.triggered.connect(self.on_audit_log)
        toolbar.addAction(self.act_audit)

        toolbar.addSeparator()

        self.act_lock = QAction("Lock Vault", self)
        self.act_lock.triggered.connect(self.view_model.lock_vault)
        toolbar.addAction(self.act_lock)

        # Central Widget
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)

        # Search Bar
        search_layout = QHBoxLayout()
        search_layout.addWidget(QLabel("Search:"))
        self.search_input = QLineEdit()
        self.search_input.textChanged.connect(self.on_search)
        search_layout.addWidget(self.search_input)
        main_layout.addLayout(search_layout)

        # Splitter for list and details
        splitter = QSplitter(Qt.Horizontal)
        main_layout.addWidget(splitter)

        # Left: List
        self.entry_list = QListView()
        self.list_model = EntriesListModel()
        self.entry_list.setModel(self.list_model)
        self.entry_list.setSelectionMode(QListView.SingleSelection)
        self.entry_list.clicked.connect(self.on_entry_selected)
        splitter.addWidget(self.entry_list)

        # Right: Details
        details_widget = QWidget()
        details_layout = QVBoxLayout(details_widget)
        
        self.details_group = QGroupBox("Entry Details")
        form = QFormLayout()
        
        self.lbl_service = QLabel()
        self.lbl_username = QLabel()
        
        pw_layout = QHBoxLayout()
        self.lbl_password = QLineEdit()
        self.lbl_password.setReadOnly(True)
        self.lbl_password.setEchoMode(QLineEdit.Password)
        self.btn_show_pw = QPushButton("Show")
        self.btn_copy_pw = QPushButton("Copy Pw")
        self.btn_copy_pw.clicked.connect(self.on_copy_password)
        self.btn_show_pw.clicked.connect(self.on_show_password)
        pw_layout.addWidget(self.lbl_password)
        pw_layout.addWidget(self.btn_show_pw)
        pw_layout.addWidget(self.btn_copy_pw)
        
        self.btn_copy_user = QPushButton("Copy User")
        self.btn_copy_user.clicked.connect(self.on_copy_username)
        user_layout = QHBoxLayout()
        user_layout.addWidget(self.lbl_username)
        user_layout.addWidget(self.btn_copy_user)
        
        self.lbl_url = QLabel()
        self.lbl_url.setOpenExternalLinks(True)
        self.lbl_tags = QLabel()
        self.lbl_notes = QLabel()
        self.lbl_meta = QLabel()
        self.lbl_meta.setStyleSheet("color: gray;")

        form.addRow("Service:", self.lbl_service)
        form.addRow("Username:", user_layout)
        form.addRow("Password:", pw_layout)
        form.addRow("URL:", self.lbl_url)
        form.addRow("Notes:", self.lbl_notes)
        form.addRow("Tags:", self.lbl_tags)
        form.addRow("Meta:", self.lbl_meta)
        
        self.details_group.setLayout(form)
        details_layout.addWidget(self.details_group)
        
        # Action buttons
        btn_layout = QHBoxLayout()
        self.btn_edit = QPushButton("Edit Entry")
        self.btn_delete = QPushButton("Delete Entry")
        self.btn_edit.clicked.connect(self.on_edit_entry)
        self.btn_delete.clicked.connect(self.on_delete_entry)
        btn_layout.addWidget(self.btn_edit)
        btn_layout.addWidget(self.btn_delete)
        details_layout.addLayout(btn_layout)
        details_layout.addStretch()

        splitter.addWidget(details_widget)
        splitter.setSizes([300, 600])

        self.statusBar().showMessage("Vault Locked")
        self.set_ui_enabled(False)

    def set_ui_enabled(self, enabled: bool):
        self.search_input.setEnabled(enabled)
        self.entry_list.setEnabled(enabled)
        self.details_group.setEnabled(enabled)
        self.btn_edit.setEnabled(enabled)
        self.btn_delete.setEnabled(enabled)
        self.act_add.setEnabled(enabled)
        self.act_health.setEnabled(enabled)
        self.act_audit.setEnabled(enabled)
        self.act_lock.setEnabled(enabled)
        
        if not enabled:
            self.list_model.update_entries([])
            self.clear_details()

    def clear_details(self):
        self.current_entry_key = None
        self.lbl_service.setText("")
        self.lbl_username.setText("")
        self.lbl_password.setText("")
        self.lbl_url.setText("")
        self.lbl_notes.setText("")
        self.lbl_tags.setText("")
        self.lbl_meta.setText("")
        self._hide_password()

    def on_vault_locked(self):
        self.set_ui_enabled(False)
        self.statusBar().showMessage("Vault Locked")
        QMessageBox.information(self, "Locked", "The vault has been locked.")
        self.prompt_unlock()

    def on_vault_unlocked(self):
        self.set_ui_enabled(True)
        self.statusBar().showMessage(f"Vault Unlocked - {self.view_model.vault_path}")

    def prompt_unlock(self):
        self.view_model.touch()
        dialog = MasterPasswordDialog(self, is_init=not self.view_model.vault_exists())
        if dialog.exec() == QDialog.Accepted:
            pw = dialog.password
            try:
                if dialog.is_init:
                    self.view_model.init_vault(pw)
                else:
                    self.view_model.unlock_vault(pw)
            except Exception as e:
                QMessageBox.critical(self, "Unlock Failed", f"Tamper detected or wrong password!\n\nDetails: {str(e)}")
                self.prompt_unlock() # Loop back
        else:
            if not self.view_model.is_unlocked:
                QApplication.quit()

    def refresh_list(self):
        query = self.search_input.text()
        if query:
            entries = self.view_model.search_entries(query)
        else:
            entries = self.view_model.list_entries()
        self.list_model.update_entries(entries)
        
        # Reselect if possible
        if self.current_entry_key:
            self.show_details(self.current_entry_key)

    def on_search(self, text):
        self.refresh_list()

    def on_entry_selected(self, index):
        entry = self.list_model.data(index, Qt.UserRole)
        if entry:
            key = f"{entry.service}@{entry.username}"
            self.show_details(key)

    def show_details(self, key):
        self.view_model.touch()
        entry = self.view_model.get_entry(key)
        if not entry:
            self.clear_details()
            return

        self.current_entry_key = key
        self.lbl_service.setText(entry.service)
        self.lbl_username.setText(entry.username)
        self.lbl_password.setText(entry.password)
        self._hide_password()
        
        if entry.url:
            self.lbl_url.setText(f'<a href="{entry.url}">{entry.url}</a>')
        else:
            self.lbl_url.setText("—")
            
        self.lbl_notes.setText(entry.notes or "—")
        self.lbl_tags.setText(", ".join(entry.tags) if entry.tags else "—")
        
        meta = f"Created: {entry.created_at[:10]} | Updated: {entry.updated_at[:10]} | Rotated: {entry.last_rotated[:10]}"
        self.lbl_meta.setText(meta)

    def on_show_password(self):
        self.view_model.touch()
        self.lbl_password.setEchoMode(QLineEdit.Normal)
        self._mask_timer.start()

    def _hide_password(self):
        self.lbl_password.setEchoMode(QLineEdit.Password)

    def on_copy_password(self):
        if self.current_entry_key:
            entry = self.view_model.get_entry(self.current_entry_key)
            if entry:
                self.view_model.copy_to_clipboard(entry.password)
                self.statusBar().showMessage("Password copied to clipboard (clears in 30s)", 3000)

    def on_copy_username(self):
        if self.current_entry_key:
            entry = self.view_model.get_entry(self.current_entry_key)
            if entry:
                self.view_model.copy_to_clipboard(entry.username)
                self.statusBar().showMessage("Username copied to clipboard", 3000)

    def on_add_entry(self):
        self.view_model.touch()
        dialog = AddOrEditEntryDialog(self)
        if dialog.exec() == QDialog.Accepted:
            data = dialog.result_data
            try:
                self.view_model.add_entry(**data)
            except Exception as e:
                QMessageBox.warning(self, "Error", str(e))

    def on_edit_entry(self):
        self.view_model.touch()
        if not self.current_entry_key:
            return
            
        entry = self.view_model.get_entry(self.current_entry_key)
        dialog = AddOrEditEntryDialog(self, entry=entry)
        if dialog.exec() == QDialog.Accepted:
            data = dialog.result_data
            try:
                self.view_model.update_entry(self.current_entry_key, **data)
            except Exception as e:
                QMessageBox.warning(self, "Error", str(e))

    def on_delete_entry(self):
        self.view_model.touch()
        if not self.current_entry_key:
            return
            
        reply = QMessageBox.question(self, "Confirm Delete", 
                                     f"Are you sure you want to delete {self.current_entry_key}?",
                                     QMessageBox.Yes | QMessageBox.No)
        if reply == QMessageBox.Yes:
            try:
                self.view_model.delete_entry(self.current_entry_key)
                self.clear_details()
            except Exception as e:
                QMessageBox.warning(self, "Error", str(e))

    def on_health_report(self):
        self.view_model.touch()
        dialog = HealthReportDialog(self, self.view_model)
        dialog.exec()

    def on_audit_log(self):
        self.view_model.touch()
        dialog = AuditLogDialog(self, self.view_model)
        dialog.exec()

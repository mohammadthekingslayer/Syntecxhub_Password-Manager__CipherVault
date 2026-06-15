from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, 
    QPushButton, QMessageBox, QFormLayout, QCheckBox,
    QTableView, QHeaderView, QAbstractItemView
)
from PySide6.QtCore import Qt, QAbstractTableModel
from PySide6.QtGui import QIcon

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from crypto.utils import generate_password

class MasterPasswordDialog(QDialog):
    def __init__(self, parent=None, is_init=False):
        super().__init__(parent)
        self.is_init = is_init
        self.password = ""
        self.setWindowTitle("Create Vault" if is_init else "Unlock Vault")
        self.setModal(True)
        self.setFixedSize(350, 200 if is_init else 150)
        self.setup_ui()

    def setup_ui(self):
        layout = QVBoxLayout(self)
        
        title = QLabel("Create a new master password" if self.is_init else "Enter master password to unlock")
        title.setAlignment(Qt.AlignCenter)
        layout.addWidget(title)

        form = QFormLayout()
        self.pw_input = QLineEdit()
        self.pw_input.setEchoMode(QLineEdit.Password)
        form.addRow("Password:", self.pw_input)

        if self.is_init:
            self.confirm_input = QLineEdit()
            self.confirm_input.setEchoMode(QLineEdit.Password)
            form.addRow("Confirm:", self.confirm_input)

        layout.addLayout(form)

        btn_layout = QHBoxLayout()
        self.btn_ok = QPushButton("Initialize" if self.is_init else "Unlock")
        self.btn_cancel = QPushButton("Cancel")
        btn_layout.addStretch()
        btn_layout.addWidget(self.btn_cancel)
        btn_layout.addWidget(self.btn_ok)
        layout.addLayout(btn_layout)

        self.btn_ok.clicked.connect(self.on_ok)
        self.btn_cancel.clicked.connect(self.reject)

    def on_ok(self):
        pw = self.pw_input.text()
        if not pw:
            QMessageBox.warning(self, "Error", "Password cannot be empty.")
            return

        if self.is_init:
            if pw != self.confirm_input.text():
                QMessageBox.warning(self, "Error", "Passwords do not match.")
                return
            if len(pw) < 8:
                QMessageBox.warning(self, "Error", "Master password must be at least 8 characters.")
                return

        self.password = pw
        self.accept()


class AddOrEditEntryDialog(QDialog):
    def __init__(self, parent=None, entry=None):
        super().__init__(parent)
        self.entry = entry
        self.setWindowTitle("Edit Entry" if entry else "Add Entry")
        self.setModal(True)
        self.setFixedSize(450, 350)
        
        self.result_data = {}
        self.setup_ui()
        if entry:
            self.populate()

    def setup_ui(self):
        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.service_input = QLineEdit()
        self.username_input = QLineEdit()
        
        pw_layout = QHBoxLayout()
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.btn_gen = QPushButton("Generate")
        self.btn_gen.clicked.connect(self.generate_pw)
        pw_layout.addWidget(self.password_input)
        pw_layout.addWidget(self.btn_gen)

        self.url_input = QLineEdit()
        self.notes_input = QLineEdit()
        self.tags_input = QLineEdit()
        self.tags_input.setPlaceholderText("comma-separated")
        
        self.critical_check = QCheckBox("Mark as critical")

        form.addRow("Service *:", self.service_input)
        form.addRow("Username *:", self.username_input)
        form.addRow("Password *:", pw_layout)
        form.addRow("URL:", self.url_input)
        form.addRow("Notes:", self.notes_input)
        form.addRow("Tags:", self.tags_input)
        form.addRow("", self.critical_check)

        layout.addLayout(form)

        btn_layout = QHBoxLayout()
        self.btn_save = QPushButton("Save")
        self.btn_cancel = QPushButton("Cancel")
        btn_layout.addStretch()
        btn_layout.addWidget(self.btn_cancel)
        btn_layout.addWidget(self.btn_save)
        layout.addLayout(btn_layout)

        self.btn_save.clicked.connect(self.on_save)
        self.btn_cancel.clicked.connect(self.reject)

    def populate(self):
        self.service_input.setText(self.entry.service)
        self.username_input.setText(self.entry.username)
        self.password_input.setText(self.entry.password)
        self.url_input.setText(self.entry.url)
        self.notes_input.setText(self.entry.notes)
        self.tags_input.setText(", ".join(self.entry.tags))
        if "critical" in self.entry.tags:
            self.critical_check.setChecked(True)

    def generate_pw(self):
        # We can just use the backend util to generate a standard 20 char pw
        pw = generate_password()
        self.password_input.setText(pw)
        self.password_input.setEchoMode(QLineEdit.Normal)

    def on_save(self):
        service = self.service_input.text().strip()
        username = self.username_input.text().strip()
        pw = self.password_input.text()

        if not service or not username or not pw:
            QMessageBox.warning(self, "Error", "Service, Username, and Password are required.")
            return

        tags = [t.strip().lower() for t in self.tags_input.text().split(",") if t.strip()]
        if self.critical_check.isChecked() and "critical" not in tags:
            tags.append("critical")
        elif not self.critical_check.isChecked() and "critical" in tags:
            tags.remove("critical")

        self.result_data = {
            "service": service,
            "username": username,
            "password": pw,
            "url": self.url_input.text().strip(),
            "notes": self.notes_input.text().strip(),
            "tags": tags
        }
        self.accept()


# Models for Tables
class AuditTableModel(QAbstractTableModel):
    def __init__(self, data=None):
        super().__init__()
        self._data = data or []
        self._headers = ["Timestamp", "Type", "Entry", "Host", "User", "Details"]

    def data(self, index, role):
        if role == Qt.DisplayRole:
            event = self._data[index.row()]
            col = index.column()
            if col == 0: return event.timestamp
            elif col == 1: return event.event_type
            elif col == 2: return event.entry_key
            elif col == 3: return event.client_host
            elif col == 4: return event.client_user
            elif col == 5: return event.details
        return None

    def rowCount(self, index):
        return len(self._data)

    def columnCount(self, index):
        return len(self._headers)

    def headerData(self, section, orientation, role):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return self._headers[section]
        return None

class AuditLogDialog(QDialog):
    def __init__(self, parent=None, view_model=None):
        super().__init__(parent)
        self.view_model = view_model
        self.setWindowTitle("Audit Log")
        self.resize(800, 400)
        self.setup_ui()

    def setup_ui(self):
        layout = QVBoxLayout(self)
        
        # Filtering
        top_layout = QHBoxLayout()
        top_layout.addWidget(QLabel("Filter Type:"))
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("e.g. UNLOCK_SUCCESS")
        top_layout.addWidget(self.filter_input)
        self.btn_refresh = QPushButton("Refresh")
        top_layout.addWidget(self.btn_refresh)
        layout.addLayout(top_layout)

        self.table = QTableView()
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.table)

        self.btn_refresh.clicked.connect(self.load_data)
        self.filter_input.returnPressed.connect(self.load_data)

        self.load_data()

    def load_data(self):
        f_type = self.filter_input.text().strip().upper()
        if not f_type:
            f_type = None
        events = self.view_model.get_audit_log(event_type=f_type, limit=200)
        self.model = AuditTableModel(events)
        self.table.setModel(self.model)
        self.table.resizeColumnsToContents()


class HealthTableModel(QAbstractTableModel):
    def __init__(self, data=None):
        super().__init__()
        # Data is list of tuples: (Service, Username, Tags, Issue Type, Detail)
        self._data = data or []
        self._headers = ["Service", "Username", "Tags", "Issue Type", "Detail"]

    def data(self, index, role):
        if role == Qt.DisplayRole:
            return self._data[index.row()][index.column()]
        return None

    def rowCount(self, index):
        return len(self._data)

    def columnCount(self, index):
        return len(self._headers)

    def headerData(self, section, orientation, role):
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return self._headers[section]
        return None

class HealthReportDialog(QDialog):
    def __init__(self, parent=None, view_model=None):
        super().__init__(parent)
        self.view_model = view_model
        self.setWindowTitle("Password Health Report")
        self.resize(700, 500)
        self.setup_ui()

    def setup_ui(self):
        layout = QVBoxLayout(self)

        self.summary_label = QLabel()
        self.summary_label.setStyleSheet("font-weight: bold; font-size: 14px;")
        layout.addWidget(self.summary_label)

        self.table = QTableView()
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.table)

        btn_close = QPushButton("Close")
        btn_close.clicked.connect(self.accept)
        layout.addWidget(btn_close, alignment=Qt.AlignRight)

        self.load_data()

    def load_data(self):
        report = self.view_model.run_health_report()
        s = report['summary']
        summary_text = (f"Total: {s['total_entries']} | Reused: {s['reused_count']} | "
                        f"Weak: {s['weak_count']} | Stale: {s['stale_count']} | "
                        f"Critical Issues: {s['critical_issues']}")
        self.summary_label.setText(summary_text)

        rows = []
        for group in report['reused']:
            for entry in group['entries']:
                rows.append((entry.service, entry.username, ", ".join(entry.tags), "Reused", "Shares password with others"))
        
        for item in report['weak']:
            entry = item['entry']
            issues = "; ".join(item['issues'])
            rows.append((entry.service, entry.username, ", ".join(entry.tags), "Weak", issues))

        for item in report['stale']:
            entry = item['entry']
            rows.append((entry.service, entry.username, ", ".join(entry.tags), "Stale", f"{item['age_days']} days old"))

        self.model = HealthTableModel(rows)
        self.table.setModel(self.model)
        self.table.resizeColumnsToContents()

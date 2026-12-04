"""Dialogs for vault-level actions: change password."""

from __future__ import annotations

from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
)

from ..errors import VaultAuthError, VaultError
from ..vault import password_problem
from . import message_box
from .entry_dialogs import show_vault_error
from .start_window import _Busy


class ChangePasswordDialog(QDialog):
    """Asks for the current and a new password. All fields cleared on close."""

    def __init__(self, vault, parent=None) -> None:
        super().__init__(parent)
        self._vault = vault
        self.setWindowTitle("Change password")
        self.setMinimumWidth(420)

        self._current = QLineEdit()
        self._new = QLineEdit()
        self._confirm = QLineEdit()
        self._current.setPlaceholderText("Current password")
        self._new.setPlaceholderText("New password")
        self._confirm.setPlaceholderText("Confirm new password")
        for f in self._fields():
            f.setEchoMode(QLineEdit.EchoMode.Password)
            f.textChanged.connect(self._clear_message)
        self._show = QCheckBox("Show")
        self._show.toggled.connect(self._toggle_show)

        self._message = QLabel("")
        self._message.setObjectName("problem")
        self._message.setWordWrap(True)

        self._ok = QPushButton("OK")
        self._ok.setDefault(True)
        self._ok.clicked.connect(self._on_ok)
        cancel = QPushButton("Cancel")
        cancel.setAutoDefault(False)
        cancel.clicked.connect(self.reject)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(cancel)
        buttons.addWidget(self._ok)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Current password"))
        layout.addWidget(self._current)
        layout.addWidget(QLabel("New password"))
        layout.addWidget(self._new)
        layout.addWidget(QLabel("Confirm new password"))
        layout.addWidget(self._confirm)
        layout.addWidget(self._show)
        layout.addWidget(self._message)
        layout.addLayout(buttons)

    def _fields(self):
        return (self._current, self._new, self._confirm)

    def _toggle_show(self, on: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password
        for f in self._fields():
            f.setEchoMode(mode)

    def _clear_message(self) -> None:
        self._message.setText("")

    def _on_ok(self) -> None:
        if not self._ok.isEnabled():
            return
        current, new, confirm = self._current.text(), self._new.text(), self._confirm.text()
        if new != confirm:
            self._message.setText("Passwords do not match.")
            return
        problem = password_problem(new)
        if problem:
            self._message.setText(problem)
            return
        self._ok.setEnabled(False)
        failure = None
        try:
            with _Busy():
                try:
                    self._vault.change_password(current, new)
                except (VaultError, OSError) as exc:
                    failure = exc
        finally:
            current = new = confirm = ""
            self._ok.setEnabled(True)
        if isinstance(failure, VaultAuthError):
            self._message.setText("Current password is incorrect.")
            return
        if failure is not None:
            show_vault_error(self, failure, self._vault)
            return
        message_box.info(self, "LakayShelter", "Password changed.")
        self.accept()

    def done(self, result: int) -> None:
        for f in self._fields():
            f.clear()
        super().done(result)

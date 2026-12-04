"""Dialogs for vault entries: add, view, rename, delete."""

from __future__ import annotations

from datetime import datetime

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFontDatabase
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from ..errors import VaultError
from ..messages import friendly_error
from ..session import prepare_entry
from ..validation import detect
from .start_window import _Busy


def format_local(iso: str) -> str:
    """ISO timestamp (UTC) -> 'YYYY-MM-DD HH:MM' in local time."""
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return iso


def show_vault_error(parent, exc: BaseException, vault) -> None:
    """Show friendly_error text only (never exception text, never secrets)."""
    QMessageBox.warning(parent, "LakayShelter", friendly_error(exc, vault.path))


class AddDialog(QDialog):
    """Add one entry. The secret field is cleared whenever the dialog closes."""

    def __init__(self, vault, parent=None) -> None:
        super().__init__(parent)
        self._vault = vault
        self.setWindowTitle("Add entry")
        self.setMinimumWidth(520)

        self._label = QLineEdit()
        self._label.setPlaceholderText("Label (optional)")
        self._secret = QPlainTextEdit()
        self._secret.setPlaceholderText("Seed phrase or private key")
        self._secret.setUndoRedoEnabled(False)
        self._secret.setMinimumHeight(120)
        self._secret.textChanged.connect(self._on_text_changed)

        self._status = QLabel("")
        self._status.setWordWrap(True)
        self._anyway = QCheckBox("Save anyway (unrecognized format)")
        self._anyway.setVisible(False)
        self._message = QLabel("")
        self._message.setObjectName("problem")
        self._message.setWordWrap(True)

        self._save = QPushButton("Save")
        self._save.setDefault(True)
        self._save.clicked.connect(self._on_save)
        cancel = QPushButton("Cancel")
        cancel.setAutoDefault(False)
        cancel.clicked.connect(self.reject)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(cancel)
        buttons.addWidget(self._save)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Label (optional)"))
        layout.addWidget(self._label)
        layout.addWidget(QLabel("Secret"))
        layout.addWidget(self._secret)
        layout.addWidget(self._status)
        layout.addWidget(self._anyway)
        layout.addWidget(self._message)
        layout.addLayout(buttons)

    def _on_text_changed(self) -> None:
        text = self._secret.toPlainText()
        self._message.setText("")
        if not text.strip():
            self._status.setText("")
            self._anyway.setChecked(False)
            self._anyway.setVisible(False)
            return
        d = detect(text)
        self._status.setText(d.message)
        if d.kind is not None:
            self._anyway.setChecked(False)
            self._anyway.setVisible(False)
        else:
            self._anyway.setVisible(True)

    def _on_save(self) -> None:
        if not self._save.isEnabled():
            return
        prepared = prepare_entry(
            self._label.text(), self._secret.toPlainText(), self._anyway.isChecked()
        )
        if isinstance(prepared, str):
            self._message.setText(prepared)
            return
        normalized, kind = prepared
        self._save.setEnabled(False)
        failure = None
        try:
            with _Busy():
                try:
                    self._vault.add(self._label.text().strip(), normalized, kind)
                except (VaultError, OSError) as exc:
                    failure = exc
        finally:
            normalized = ""
            self._save.setEnabled(True)
        if failure is not None:
            show_vault_error(self, failure, self._vault)
            return
        self.accept()

    def done(self, result: int) -> None:
        self._secret.clear()
        self._label.clear()
        super().done(result)


class ViewDialog(QDialog):
    """Read-only display of entries, one section each. Cleared on close."""

    def __init__(self, entries, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("View entries")
        self.setMinimumSize(560, 360)
        sections = []
        for e in entries:
            title = e.label or "(no label)"
            sections.append(f"{title} ({e.kind}, {format_local(e.created)})\n{e.secret}")
        self._text = QPlainTextEdit()
        self._text.setReadOnly(True)
        self._text.setUndoRedoEnabled(False)
        # No selection, Ctrl+C or right-click Copy: secrets must not reach the clipboard.
        self._text.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
        self._text.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
        self._text.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self._text.setPlainText("\n\n".join(sections))
        sections = []

        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(close)
        layout = QVBoxLayout(self)
        layout.addWidget(self._text)
        layout.addLayout(row)

    def done(self, result: int) -> None:
        self._text.clear()
        super().done(result)


class RenameDialog(QDialog):
    def __init__(self, current: str, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Edit label")
        self.setMinimumWidth(380)
        self._label = QLineEdit(current)
        ok = QPushButton("Save")
        ok.setDefault(True)
        ok.clicked.connect(self.accept)
        cancel = QPushButton("Cancel")
        cancel.setAutoDefault(False)
        cancel.clicked.connect(self.reject)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(cancel)
        row.addWidget(ok)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Label"))
        layout.addWidget(self._label)
        layout.addLayout(row)

    def label(self) -> str:
        return self._label.text().strip()


def confirm_delete(parent, label: str) -> bool:
    """Ask for confirmation. Shows the label only, never the secret."""
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Warning)
    box.setWindowTitle("Delete entry")
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(f'Delete "{label or "(no label)"}"? This cannot be undone.')
    delete = box.addButton("Delete", QMessageBox.ButtonRole.DestructiveRole)
    cancel = box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(cancel)
    box.exec()
    return box.clickedButton() is delete

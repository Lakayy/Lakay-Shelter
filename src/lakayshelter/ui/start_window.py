"""Start window: open an existing vault or create a new one."""

from __future__ import annotations

import math
from pathlib import Path

from PyQt6.QtCore import QTimer, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ..errors import VaultAuthError
from ..messages import friendly_error
from ..session import UnlockThrottle
from ..settings import load_last_vault, save_last_vault
from ..vault import Vault, password_problem
from .style import banner_label

VAULT_FILTER = "LakayShelter vault (*.vault *.bak);;All files (*)"
VAULT_FILENAME = "shelter.vault"
WARNING_TEXT = "If you forget this password, your seeds are lost forever. Nobody can recover it."


class _Busy:
    """Wait cursor while a slow operation runs; always restored."""

    def __enter__(self):
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        QApplication.processEvents()

    def __exit__(self, *exc):
        QApplication.restoreOverrideCursor()
        return False


class CreateVaultDialog(QDialog):
    """Asks for a folder and a new password. OK only when valid and matching."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Create new vault")
        self.setMinimumWidth(480)

        self._folder = QLineEdit()
        self._folder.setPlaceholderText("Folder for shelter.vault")
        browse = QPushButton("Browse…")
        browse.setAutoDefault(False)
        browse.clicked.connect(self._browse)
        folder_row = QHBoxLayout()
        folder_row.addWidget(self._folder, 1)
        folder_row.addWidget(browse)

        self._pw1 = QLineEdit()
        self._pw2 = QLineEdit()
        self._pw1.setPlaceholderText("Password")
        self._pw2.setPlaceholderText("Repeat password")
        for f in (self._pw1, self._pw2):
            f.setEchoMode(QLineEdit.EchoMode.Password)
            f.textChanged.connect(self._refresh)
        self._folder.textChanged.connect(self._refresh)
        self._show = QCheckBox("Show")
        self._show.toggled.connect(self._toggle_show)

        warning = QLabel(WARNING_TEXT)
        warning.setObjectName("warning")
        warning.setWordWrap(True)
        self._problem = QLabel("")
        self._problem.setObjectName("problem")
        self._problem.setWordWrap(True)

        self._ok = QPushButton("Create")
        self._ok.setDefault(True)
        self._ok.clicked.connect(self.accept)
        cancel = QPushButton("Cancel")
        cancel.setAutoDefault(False)
        cancel.clicked.connect(self.reject)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(cancel)
        buttons.addWidget(self._ok)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Folder"))
        layout.addLayout(folder_row)
        layout.addWidget(QLabel("Password"))
        layout.addWidget(self._pw1)
        layout.addWidget(self._pw2)
        layout.addWidget(self._show)
        layout.addWidget(self._problem)
        layout.addWidget(warning)
        layout.addLayout(buttons)
        self._refresh()

    def _browse(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder for the vault")
        if folder:
            self._folder.setText(folder)

    def _toggle_show(self, on: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password
        self._pw1.setEchoMode(mode)
        self._pw2.setEchoMode(mode)

    def _refresh(self) -> None:
        pw1, pw2 = self._pw1.text(), self._pw2.text()
        problem = password_problem(pw1) if pw1 else None
        if problem is None and pw2 and pw1 != pw2:
            problem = "Passwords do not match."
        self._problem.setText(problem or "")
        ok = (
            bool(self._folder.text().strip())
            and bool(pw1)
            and pw1 == pw2
            and password_problem(pw1) is None
        )
        self._ok.setEnabled(ok)

    def vault_path(self) -> Path:
        return Path(self._folder.text().strip()) / VAULT_FILENAME

    def password(self) -> str:
        return self._pw1.text()

    def clear(self) -> None:
        self._pw1.clear()
        self._pw2.clear()


class StartWindow(QWidget):
    """Emits `vault_opened(Vault)` after a successful unlock or creation."""

    vault_opened = pyqtSignal(object)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("LakayShelter")
        self._throttle = UnlockThrottle()
        self._busy = False

        self._path = QLineEdit()
        self._path.setPlaceholderText("Path to your vault file")
        last = load_last_vault()
        if last is not None:
            self._path.setText(str(last))
        self._browse = QPushButton("Browse…")
        self._browse.clicked.connect(self._on_browse)

        self._password = QLineEdit()
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._password.setPlaceholderText("Password")
        self._password.returnPressed.connect(self._on_unlock)
        self._show = QCheckBox("Show")
        self._show.toggled.connect(self._toggle_show)

        self._unlock = QPushButton("Unlock")
        self._unlock.clicked.connect(self._on_unlock)
        self._create = QPushButton("Create new vault…")
        self._create.clicked.connect(self._on_create)

        self._status = QLabel("")
        self._status.setObjectName("countdown")
        self._status.setWordWrap(True)
        self._status.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._tick)

        path_row = QHBoxLayout()
        path_row.addWidget(self._path, 1)
        path_row.addWidget(self._browse)
        pw_row = QHBoxLayout()
        pw_row.addWidget(self._password, 1)
        pw_row.addWidget(self._show)
        button_row = QHBoxLayout()
        button_row.addWidget(self._unlock)
        button_row.addWidget(self._create)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(10)
        layout.addWidget(banner_label(self))
        layout.addLayout(path_row)
        layout.addLayout(pw_row)
        layout.addLayout(button_row)
        layout.addWidget(self._status)

    # -- helpers -----------------------------------------------------------

    def _toggle_show(self, on: bool) -> None:
        self._password.setEchoMode(
            QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password
        )

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self._browse.setEnabled(not busy)
        self._create.setEnabled(not busy)
        self._update_unlock_enabled()

    def _update_unlock_enabled(self) -> None:
        throttled = self._throttle.seconds_remaining() > 0
        self._unlock.setEnabled(not self._busy and not throttled)

    def _tick(self) -> None:
        remaining = self._throttle.seconds_remaining()
        if remaining > 0:
            self._status.setText(f"Try again in {math.ceil(remaining)} s")
        else:
            self._timer.stop()
            self._status.setText("")
        self._update_unlock_enabled()

    def _show_error(self, message: str) -> None:
        QMessageBox.warning(self, "LakayShelter", message)

    def reset(self, path: Path | None = None) -> None:
        """Back to the unlock screen: password emptied, path pre-filled."""
        self._password.clear()
        self._show.setChecked(False)
        if path is not None:
            self._path.setText(str(path))
        self._set_busy(False)

    def _finish(self, vault: Vault) -> None:
        save_last_vault(vault.path)
        self._password.clear()
        self.vault_opened.emit(vault)

    # -- actions -----------------------------------------------------------

    def _on_browse(self) -> None:
        start = self._path.text().strip()
        name, _ = QFileDialog.getOpenFileName(
            self, "Open vault", start, VAULT_FILTER
        )
        if name:
            self._path.setText(name)

    def _on_unlock(self) -> None:
        if self._busy or self._throttle.seconds_remaining() > 0:
            return
        text = self._path.text().strip()
        if not text:
            self._show_error("Choose a vault file first.")
            return
        path = Path(text)
        password = self._password.text()
        if not password:
            self._show_error("Enter your password.")
            return
        self._set_busy(True)
        try:
            with _Busy():
                try:
                    vault = Vault.open(path, password)
                except Exception as exc:  # shown through friendly_error only
                    error = exc
                    vault = None
        finally:
            self._set_busy(False)
        if vault is None:
            if isinstance(error, VaultAuthError):
                self._throttle.record_failure()
                self._tick()
                self._timer.start()
            self._password.clear()
            self._show_error(friendly_error(error, path))
            return
        self._throttle.record_success()
        self._finish(vault)

    def _on_create(self) -> None:
        if self._busy:
            return
        dialog = CreateVaultDialog(self)
        try:
            accepted = dialog.exec() == QDialog.DialogCode.Accepted
            if not accepted:
                return
            path = dialog.vault_path()
            password = dialog.password()
        finally:
            dialog.clear()
        self._set_busy(True)
        try:
            with _Busy():
                try:
                    vault = Vault.create(path, password)
                except Exception as exc:
                    error = exc
                    vault = None
        finally:
            password = ""
            self._set_busy(False)
        if vault is None:
            self._show_error(friendly_error(error, path))
            return
        self._path.setText(str(vault.path))
        self._finish(vault)

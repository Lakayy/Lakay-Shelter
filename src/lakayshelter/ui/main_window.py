"""Main window: entry table and actions."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from PyQt6.QtCore import QEvent, QObject, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QMainWindow,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..errors import VaultError
from .entry_dialogs import (
    AddDialog,
    RenameDialog,
    ViewDialog,
    confirm_delete,
    format_local,
    show_vault_error,
)
from ..session import IdleTimer
from . import message_box
from .start_window import _Busy
from .style import banner_label
from .vault_dialogs import ChangePasswordDialog

COLUMNS = ("Label", "Type", "Added")
IDLE_CHECK_MS = 5000
_ACTIVITY_EVENTS = (
    QEvent.Type.KeyPress,
    QEvent.Type.MouseButtonPress,
    QEvent.Type.MouseMove,
    QEvent.Type.Wheel,
)


class _ActivityFilter(QObject):
    """Application-wide event filter: any keyboard/mouse activity resets the idle timer."""

    def __init__(self, idle: IdleTimer, parent=None) -> None:
        super().__init__(parent)
        self._idle = idle

    def eventFilter(self, obj, event) -> bool:
        if event.type() in _ACTIVITY_EVENTS:
            self._idle.touch()
        return False


class MainWindow(QMainWindow):
    """Lists entries (never secrets). Emits `locked` when the vault is locked."""

    locked = pyqtSignal()

    def __init__(self, vault, idle_timeout_s: float = 300) -> None:
        super().__init__()
        self._vault = vault
        self._locked = False
        self._idle = IdleTimer(timeout_s=idle_timeout_s)
        self._filter = _ActivityFilter(self._idle, self)
        self._idle_timer = QTimer(self)
        self._idle_timer.setInterval(IDLE_CHECK_MS)
        self._idle_timer.timeout.connect(self._check_idle)
        self._entry_ids: list[str] = []
        self.setWindowTitle("LakayShelter")
        self.resize(760, 520)

        self._table = QTableWidget(0, len(COLUMNS))
        self._table.setHorizontalHeaderLabels(COLUMNS)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._table.verticalHeader().setVisible(False)
        self._table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self._table.itemSelectionChanged.connect(self._update_buttons)

        self._add = QPushButton("Add")
        self._view = QPushButton("View")
        self._rename = QPushButton("Edit label")
        self._delete = QPushButton("Delete")
        self._backup = QPushButton("Backup")
        self._change_pw = QPushButton("Change password")
        self._lock = QPushButton("Lock")
        self._add.clicked.connect(self._on_add)
        self._view.clicked.connect(self._on_view)
        self._rename.clicked.connect(self._on_rename)
        self._delete.clicked.connect(self._on_delete)
        self._lock.clicked.connect(self.lock_now)
        self._backup.clicked.connect(self._on_backup)
        self._change_pw.clicked.connect(self._on_change_password)

        buttons = QHBoxLayout()
        for b in (self._add, self._view, self._rename, self._delete):
            buttons.addWidget(b)
        buttons.addStretch(1)
        for b in (self._backup, self._change_pw, self._lock):
            buttons.addWidget(b)

        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)
        layout.addWidget(banner_label(central))
        layout.addWidget(self._table, 1)
        layout.addLayout(buttons)
        self.setCentralWidget(central)

        self._refresh()
        QApplication.instance().installEventFilter(self._filter)
        self._idle_timer.start()

    # -- helpers -----------------------------------------------------------

    def _fail(self, exc: BaseException) -> None:
        if self._locked:
            return  # locked meanwhile: no message boxes on a retired window
        show_vault_error(self, exc, self._vault)

    def _refresh(self) -> None:
        if self._locked:
            return
        try:
            entries = self._vault.entries
        except (VaultError, OSError) as exc:
            self._fail(exc)
            entries = []
        self._entry_ids = [e.id for e in entries]
        self._table.setRowCount(len(entries))
        for row, e in enumerate(entries):
            for col, text in enumerate((e.label, e.kind, format_local(e.created))):
                self._table.setItem(row, col, QTableWidgetItem(text))
        self._update_buttons()

    def _selected_rows(self) -> list[int]:
        return sorted({i.row() for i in self._table.selectedIndexes()})

    def _single_selected(self) -> int | None:
        rows = self._selected_rows()
        return rows[0] if len(rows) == 1 else None

    def _update_buttons(self) -> None:
        single = self._single_selected() is not None
        self._rename.setEnabled(single)
        self._delete.setEnabled(single)
        self._view.setEnabled(self._table.rowCount() > 0)

    def _entry_at(self, row: int):
        entry_id = self._entry_ids[row]
        for e in self._vault.entries:
            if e.id == entry_id:
                return e
        return None

    # -- actions -----------------------------------------------------------

    def _on_add(self) -> None:
        dialog = AddDialog(self._vault, self)
        dialog.exec()
        if self._locked:
            return
        self._refresh()

    def _on_view(self) -> None:
        """Shows the selected entries, or all entries when none is selected."""
        try:
            entries = self._vault.entries
        except (VaultError, OSError) as exc:
            self._fail(exc)
            return
        rows = self._selected_rows()
        if rows:
            chosen = {self._entry_ids[r] for r in rows}
            entries = [e for e in entries if e.id in chosen]
        dialog = ViewDialog(entries, self)
        entries = []
        dialog.exec()

    def _on_rename(self) -> None:
        row = self._single_selected()
        if row is None:
            return
        try:
            entry = self._entry_at(row)
        except (VaultError, OSError) as exc:
            self._fail(exc)
            return
        if entry is None:
            self._refresh()
            return
        entry_id = entry.id
        dialog = RenameDialog(entry.label, self)
        entry = None
        if not dialog.exec() or self._locked:
            return
        new_label = dialog.label()
        try:
            with _Busy():
                self._vault.rename(entry_id, new_label)
        except (VaultError, OSError, KeyError) as exc:
            self._fail(exc)
            return
        if self._locked:
            return
        self._refresh()

    def _on_delete(self) -> None:
        row = self._single_selected()
        if row is None:
            return
        entry_id = self._entry_ids[row]
        label = self._table.item(row, 0).text()
        if not confirm_delete(self, label) or self._locked:
            return
        try:
            with _Busy():
                self._vault.delete(entry_id)
        except (VaultError, OSError, KeyError) as exc:
            self._fail(exc)
            return
        if self._locked:
            return
        self._refresh()

    def _on_backup(self) -> None:
        folder = self._vault.path.parent
        suggested = folder / f"shelter-backup-{date.today().isoformat()}.vault"
        name, _ = QFileDialog.getSaveFileName(
            self, "Backup vault", str(suggested), "LakayShelter vault (*.vault);;All files (*)"
        )
        if not name or self._locked:
            return
        try:
            with _Busy():
                dest = self._vault.backup_to(Path(name))
        except (VaultError, OSError) as exc:
            self._fail(exc)
            return
        if self._locked:
            return
        message_box.info(self, "LakayShelter", f"Backup verified: {dest}")

    def _on_change_password(self) -> None:
        ChangePasswordDialog(self._vault, self).exec()

    # -- locking -----------------------------------------------------------

    def _check_idle(self) -> None:
        if self._idle.expired():
            self.lock_now()

    def _stop_idle_watch(self) -> None:
        self._idle_timer.stop()
        app = QApplication.instance()
        if app is not None:
            app.removeEventFilter(self._filter)

    def lock_now(self) -> None:
        """Close every dialog, lock the vault, return to the start screen. Idempotent."""
        if self._locked:
            return
        self._locked = True
        self._stop_idle_watch()
        # No labels may stay in widget memory after locking.
        self._table.setRowCount(0)
        self._entry_ids = []
        # message_box dialogs are QDialogs, so they are closed here as well.
        for widget in QApplication.topLevelWidgets():
            if isinstance(widget, QDialog) and widget.isVisible():
                try:
                    widget.reject()
                except Exception:
                    pass  # one stuck dialog must not prevent locking
        try:
            self._vault.lock()
        except Exception:
            pass  # the UI must return to the start screen whatever happens
        try:
            self.locked.emit()
        except Exception:
            pass
        finally:
            self.hide()  # never leave the main window showing

    def closeEvent(self, event) -> None:
        self.lock_now()
        event.accept()

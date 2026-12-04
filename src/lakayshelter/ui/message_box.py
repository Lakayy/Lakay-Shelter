"""Message boxes built on QDialog (Qt's stock boxes trigger Windows system sounds)."""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QDialog, QHBoxLayout, QLabel, QPushButton, QVBoxLayout

from .. import sounds


def _run(parent, title: str, text: str, buttons: list[str], default: int) -> int:
    """Show a modal dialog; return the index of the clicked button (-1 if closed)."""
    dialog = QDialog(parent)
    dialog.setWindowTitle(title)
    dialog.setModal(True)
    dialog.setMinimumWidth(360)
    dialog.setMaximumWidth(560)
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    row = QHBoxLayout()
    row.addStretch(1)
    result = {"index": -1}
    for index, caption in enumerate(buttons):
        button = QPushButton(caption)

        def clicked(_checked=False, i=index) -> None:
            result["index"] = i
            dialog.accept()

        button.clicked.connect(clicked)
        row.addWidget(button)
        if index == default:
            button.setDefault(True)
            button.setAutoDefault(True)
            button.setFocus()
    layout = QVBoxLayout(dialog)
    layout.addWidget(label)
    layout.addLayout(row)
    dialog.exec()
    return result["index"]


def info(parent, title: str, text: str) -> None:
    sounds.play("success")
    _run(parent, title, text, ["OK"], 0)


def error(parent, title: str, text: str) -> None:
    sounds.play("error")
    _run(parent, title, text, ["OK"], 0)


def confirm(parent, title: str, text: str) -> bool:
    """Yes/No question, No is the default. Closing the box counts as No."""
    return _run(parent, title, text, ["Yes", "No"], 1) == 0

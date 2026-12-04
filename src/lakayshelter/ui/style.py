"""v1.3 look: colors, stylesheet and banner."""

from __future__ import annotations

from importlib.resources import files

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QPixmap
from PyQt6.QtWidgets import QLabel

BG = "#202020"
PANEL = "#242D3C"
BUTTON = "#91E6F3"
TEXT = "#F2EBD4"
ACCENT = "#F9A9F9"
BORDER = "#635D9C"

STYLESHEET = f"""
QWidget {{ background-color: {BG}; color: {TEXT}; font-size: 10pt; }}
QDialog {{ background-color: {BG}; }}
QLineEdit, QTextEdit, QPlainTextEdit, QListWidget, QTableWidget {{
    background-color: {PANEL}; color: {TEXT};
    border: 1px solid {BORDER}; border-radius: 4px; padding: 4px;
}}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus {{ border: 1px solid {ACCENT}; }}
QPushButton {{
    background-color: {BUTTON}; color: {PANEL};
    border: 1px solid {BORDER}; border-radius: 4px; padding: 6px 14px; font-weight: bold;
}}
QPushButton:hover {{ border: 1px solid {ACCENT}; }}
QPushButton:disabled {{ background-color: {PANEL}; color: {BORDER}; }}
QHeaderView::section {{
    background-color: {PANEL}; color: {TEXT}; border: 1px solid {BORDER};
    padding: 4px; font-weight: bold;
}}
QTableCornerButton::section {{ background-color: {PANEL}; }}
QTableWidget {{ selection-background-color: {BORDER}; selection-color: {TEXT}; }}
QCheckBox {{ background: transparent; }}
QLabel {{ background: transparent; }}
QLabel#warning {{ color: {ACCENT}; }}
QLabel#problem {{ color: {ACCENT}; font-weight: bold; }}
QLabel#countdown {{ color: {ACCENT}; }}
"""


def banner_label(parent=None) -> QLabel:
    """Banner image scaled to 600 px wide. Loaded via importlib.resources."""
    label = QLabel(parent)
    data = (files("lakayshelter") / "assets" / "banner.png").read_bytes()
    pixmap = QPixmap()
    if pixmap.loadFromData(data):
        label.setPixmap(
            pixmap.scaledToWidth(600, Qt.TransformationMode.SmoothTransformation)
        )
    label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    return label

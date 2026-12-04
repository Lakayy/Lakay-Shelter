"""Entry point: python -m lakayshelter."""

from __future__ import annotations

import sys
from importlib.resources import files


def main() -> int:
    from PyQt6.QtGui import QIcon, QPixmap
    from PyQt6.QtWidgets import QApplication, QMessageBox

    from .ui.start_window import StartWindow
    from .ui.style import STYLESHEET

    app = QApplication(sys.argv)
    app.setStyleSheet(STYLESHEET)

    icon_resource = files("lakayshelter") / "assets" / "shelter.ico"
    if icon_resource.is_file():
        pixmap = QPixmap()
        if pixmap.loadFromData(icon_resource.read_bytes()):
            app.setWindowIcon(QIcon(pixmap))

    window = StartWindow()
    state: dict = {}

    def on_vault_opened(vault) -> None:
        # Placeholder until the main window exists (Task 3).
        state["vault"] = vault
        QMessageBox.information(window, "LakayShelter", "Vault unlocked.")

    window.vault_opened.connect(on_vault_opened)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

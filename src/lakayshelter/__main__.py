"""Entry point: python -m lakayshelter."""

from __future__ import annotations

import os
import sys
from importlib.resources import files


def main() -> int:
    from PyQt6.QtGui import QIcon, QPixmap
    from PyQt6.QtWidgets import QApplication

    from .session import idle_timeout_from_env
    from .ui.main_window import MainWindow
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
        main = MainWindow(vault, idle_timeout_from_env(os.environ))
        state["main"] = main
        path = vault.path

        def on_locked() -> None:
            if state.get("main") is not main:
                return  # already handled (Lock button, then close)
            state["main"] = None
            window.reset(path)
            window.show()
            main.hide()
            main.deleteLater()

        main.locked.connect(on_locked)
        window.hide()
        main.show()

    window.vault_opened.connect(on_vault_opened)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

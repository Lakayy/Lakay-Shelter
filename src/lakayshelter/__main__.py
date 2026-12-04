"""Entry point: python -m lakayshelter."""

from __future__ import annotations

import os
import sys
from importlib.resources import files


def main() -> int:
    from PyQt6.QtGui import QIcon, QPixmap
    from PyQt6.QtWidgets import QApplication

    from .messages import _UNEXPECTED
    from .session import idle_timeout_from_env
    from .ui import message_box
    from .ui.main_window import MainWindow
    from .ui.start_window import StartWindow
    from .ui.style import STYLESHEET

    if sys.platform == "win32":
        # Own AppUserModelID so the taskbar shows this app's icon, not python's.
        try:
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                "Lakayy.LakayShelter.2"
            )
        except Exception:
            pass

    app = QApplication(sys.argv)
    app.setStyleSheet(STYLESHEET)

    for icon_name in ("shelter-256.png", "shelter.ico"):
        icon_resource = files("lakayshelter") / "assets" / icon_name
        if icon_resource.is_file():
            pixmap = QPixmap()
            if pixmap.loadFromData(icon_resource.read_bytes()):
                app.setWindowIcon(QIcon(pixmap))
                break

    window = StartWindow()
    state: dict = {}
    # Locked windows are kept (hidden, empty) instead of deleteLater(): a nested
    # dialog loop (e.g. the Backup file chooser) may still be running on them.
    retired: list = []

    def excepthook(exc_type, exc, tb) -> None:
        # Never show exception text (it could contain secrets); lock and warn.
        try:
            main_win = state.get("main")
            if main_win is not None:
                main_win.lock_now()
            message_box.error(None, "LakayShelter", _UNEXPECTED)
        except Exception:
            pass

    sys.excepthook = excepthook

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
            retired.append(main)

        main.locked.connect(on_locked)
        window.hide()
        main.show()

    window.vault_opened.connect(on_vault_opened)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

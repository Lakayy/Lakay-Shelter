"""Static checks on the UI package (PyQt6 is not needed to run them)."""

import ast
import struct
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "lakayshelter"
UI = SRC / "ui"
NETWORK_MODULES = ("socket", "ssl", "urllib", "http", "PyQt6.QtNetwork")
FORBIDDEN_MODULES = ("lakayshelter.crypto", "lakayshelter.storage", "logging") + NETWORK_MODULES


def _ui_files():
    files = sorted(UI.glob("*.py"))
    assert files, "no UI files found"
    return files


def _forbidden_import(node, pkg_parts):
    names = []
    if isinstance(node, ast.Import):
        names = [a.name for a in node.names]
    elif isinstance(node, ast.ImportFrom):
        base = node.module or ""
        if node.level:
            # ui/x.py: level 1 = lakayshelter.ui, level 2 = lakayshelter
            anchor = pkg_parts[: len(pkg_parts) - (node.level - 1)]
            base = ".".join(anchor + ([base] if base else []))
        names = [base] + [f"{base}.{a.name}" for a in node.names]
    for n in names:
        for bad in FORBIDDEN_MODULES:
            if n == bad or n.startswith(bad + "."):
                return n
    return None


def test_ui_files_obey_rules():
    for path in _ui_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            bad = _forbidden_import(node, ["lakayshelter", "ui"])
            assert bad is None, f"{path.name}: forbidden import {bad}"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id != "open", f"{path.name}: call to open()"
            if isinstance(node, ast.Name):
                assert node.id != "QClipboard", f"{path.name}: QClipboard"
            if isinstance(node, ast.Attribute):
                assert node.attr != "QClipboard", f"{path.name}: QClipboard"
            if isinstance(node, ast.alias):
                assert node.name.split(".")[-1] != "QClipboard", f"{path.name}: QClipboard"


def test_expected_ui_modules_exist():
    for name in ("__init__.py", "style.py", "start_window.py", "main_window.py", "entry_dialogs.py", "vault_dialogs.py", "message_box.py"):
        assert (UI / name).is_file(), name
    assert (SRC / "__main__.py").is_file()


def test_banner_is_png_1431x144():
    data = (SRC / "assets" / "banner.png").read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert data[12:16] == b"IHDR"
    assert struct.unpack(">II", data[16:24]) == (1431, 144)


def test_set_plain_text_only_in_view_dialog():
    path = UI / "entry_dialogs.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    allowed = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "ViewDialog":
            allowed = {id(n) for n in ast.walk(node)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "setPlainText":
            assert id(node) in allowed, "setPlainText used outside ViewDialog"


def test_non_ui_gui_files_import_no_network_module():
    for name in ("__main__.py", "session.py", "settings.py", "messages.py"):
        path = SRC / name
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and not node.level:
                names = [node.module or ""]
            for n in names:
                for bad in NETWORK_MODULES:
                    assert not (n == bad or n.startswith(bad + ".")), f"{name}: imports {n}"


def test_view_dialog_blocks_copy():
    src = (UI / "entry_dialogs.py").read_text(encoding="utf-8")
    assert "NoTextInteraction" in src and "NoContextMenu" in src


def test_no_qmessagebox_anywhere():
    files = list(UI.glob("*.py")) + [SRC / "__main__.py"]
    for path in files:
        assert "QMessageBox" not in path.read_text(encoding="utf-8"), f"{path.name}: QMessageBox"

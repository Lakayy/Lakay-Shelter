import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import inspect_exe  # noqa: E402

MAGIC = b"MEI\014\013\012\013\016"


def build_carchive(names: list[str]) -> bytes:
    """Minimal synthetic CArchive: data blob, TOC, cookie."""
    data = b"x" * 10
    toc = b""
    for name in names:
        raw = name.encode() + b"\0"
        entry_len = struct.calcsize("!IIIIBc") + len(raw)
        entry_len += (-entry_len) % 16  # pad like PyInstaller
        raw = raw + b"\0" * (entry_len - struct.calcsize("!IIIIBc") - len(raw))
        toc += struct.pack("!IIIIBc", entry_len, 0, 5, 5, 0, b"b") + raw
    toc_offset = len(data)
    pkg_len = len(data) + len(toc) + 88
    cookie = MAGIC + struct.pack("!IIIi", pkg_len, toc_offset, len(toc), 314)
    cookie += b"python314.dll".ljust(64, b"\0")
    return b"MZ-prefix" + data + toc + cookie


def test_list_names_reads_synthetic_archive(tmp_path):
    names = ["lakayshelter/wordlists/english.txt", "lakayshelter/assets/banner.png", "lakayshelter/assets/shelter-256.png", "a.pyc"]
    exe = tmp_path / "fake.exe"
    exe.write_bytes(build_carchive(names))
    assert inspect_exe.list_names(exe) == names


def test_list_names_rejects_non_pyinstaller(tmp_path):
    f = tmp_path / "x.exe"
    f.write_bytes(b"nothing here")
    try:
        inspect_exe.list_names(f)
    except ValueError:
        return
    raise AssertionError("expected ValueError")


CLEAN = [
    "lakayshelter/wordlists/english.txt",
    "lakayshelter/assets/banner.png",
    "lakayshelter/assets/shelter-256.png",
    "lakayshelter/assets/sounds/retro-success.wav",
    "lakayshelter/assets/sounds/retro-error.wav",
    "PyQt6/Qt6/bin/Qt6Core.dll",
]


def test_check_names_clean():
    assert inspect_exe.check_names(CLEAN) == []


def test_check_names_flags_forbidden():
    problems = inspect_exe.check_names(CLEAN + ["Qt6Network.dll", "opengl32sw.dll"])
    assert len(problems) == 2
    assert any("Qt6Network.dll" in p for p in problems)
    assert any("opengl32sw.dll" in p for p in problems)


def test_check_names_flags_missing_wordlist():
    problems = inspect_exe.check_names(["lakayshelter/assets/banner.png"])
    assert any("english.txt" in p for p in problems)


def test_check_names_flags_missing_sounds():
    problems = inspect_exe.check_names(["english.txt", "banner.png", "shelter-256.png", "retro-success.wav"])
    assert problems == ["missing required file: retro-error.wav"]


def test_main_exit_codes(tmp_path, capsys):
    good = tmp_path / "good.exe"
    good.write_bytes(build_carchive(CLEAN))
    assert inspect_exe.main([str(good)]) == 0
    assert "OK" in capsys.readouterr().out
    bad = tmp_path / "bad.exe"
    bad.write_bytes(build_carchive(CLEAN + ["Qt6Pdf.dll"]))
    assert inspect_exe.main([str(bad)]) == 1
    assert inspect_exe.main([]) == 2


def test_check_names_flags_pyd_network_and_pdf():
    problems = inspect_exe.check_names(CLEAN + ["PyQt6/QtNetwork.pyd", "PyQt6/QtPdf.pyd"])
    assert len(problems) == 2


def test_warn_names_lists_socket_and_ssl():
    warns = inspect_exe.warn_names(CLEAN + ["_socket.pyd", "_ssl.pyd", "libssl-3-x64.dll"])
    assert len(warns) == 3
    assert inspect_exe.warn_names(CLEAN) == []


def test_main_warns_but_passes(tmp_path, capsys):
    exe = tmp_path / "w.exe"
    exe.write_bytes(build_carchive(CLEAN + ["_socket.pyd"]))
    assert inspect_exe.main([str(exe)]) == 0
    assert "WARN" in capsys.readouterr().out

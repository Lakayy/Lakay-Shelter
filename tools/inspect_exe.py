"""List the contents of a PyInstaller onefile .exe and check it.

Usage: python tools\\inspect_exe.py dist\\LakayShelter.exe
Exit code 0 = OK, 1 = problem found, 2 = bad usage or unreadable file.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

MAGIC = b"MEI\014\013\012\013\016"
COOKIE_SIZE = len(MAGIC) + struct.calcsize("!IIIi") + 64
ENTRY_HEAD = struct.calcsize("!IIIIBc")
REQUIRED_SUFFIXES = ("english.txt", "banner.png", "shelter-256.png", "retro-success.wav", "retro-error.wav")
FORBIDDEN = ("qt6network", "qt6pdf", "qtnetwork", "qtpdf", "opengl32sw")
WARN_ON = ("_socket", "_ssl", "libssl")


def list_names(path) -> list[str]:
    data = Path(path).read_bytes()
    pos = data.rfind(MAGIC)
    if pos < 0:
        raise ValueError("not a PyInstaller archive (cookie not found)")
    pkg_len, toc_offset, toc_len, _pyver = struct.unpack(
        "!IIIi", data[pos + len(MAGIC) : pos + len(MAGIC) + 16]
    )
    # The archive starts where pkg_len bytes end at the end of the cookie.
    start = pos + COOKIE_SIZE - pkg_len
    if start < 0:
        start = 0
    toc = data[start + toc_offset : start + toc_offset + toc_len]
    names: list[str] = []
    i = 0
    while i + ENTRY_HEAD <= len(toc):
        (entry_len, *_rest) = struct.unpack("!IIIIBc", toc[i : i + ENTRY_HEAD])
        if entry_len < ENTRY_HEAD:
            raise ValueError("corrupt table of contents")
        raw = toc[i + ENTRY_HEAD : i + entry_len]
        names.append(raw.split(b"\0", 1)[0].decode("utf-8", "replace"))
        i += entry_len
    return names


def check_names(names: list[str]) -> list[str]:
    problems: list[str] = []
    for suffix in REQUIRED_SUFFIXES:
        if not any(n.endswith(suffix) for n in names):
            problems.append(f"missing required file: {suffix}")
    for n in names:
        low = n.lower()
        for bad in FORBIDDEN:
            if bad in low:
                problems.append(f"forbidden file present: {n}")
                break
    return problems


def warn_names(names: list[str]) -> list[str]:
    """Entries that are not forbidden but worth seeing (stdlib socket/TLS pulled in)."""
    return [n for n in names if any(w in n.lower() for w in WARN_ON)]


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python tools\\inspect_exe.py <exe>")
        return 2
    path = Path(argv[0])
    try:
        names = list_names(path)
    except (OSError, ValueError, struct.error) as exc:
        print(f"Cannot read {path}: {exc}")
        return 2
    print(f"Size: {path.stat().st_size / (1024 * 1024):.1f} MB")
    print(f"{len(names)} entries")
    problems = check_names(names)
    for p in problems:
        print(f"PROBLEM: {p}")
    for w in warn_names(names):
        print(f"WARN: bundled (not used by LakayShelter's own code): {w}")
    if problems:
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

"""Crash-safe, verified file writes (temp file + fsync + verify + .bak + replace)."""

import os
import secrets
from collections.abc import Callable
from pathlib import Path

BAK_SUFFIX = ".bak"


def read_bytes(path: Path) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _temp_path(path: Path) -> Path:
    return path.with_name("." + path.name + ".tmp-" + secrets.token_hex(4))


def _write_file(path: Path, data: bytes) -> None:
    """Write data to path and force it to disk."""
    with open(path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _remove_quietly(path: Path | None) -> None:
    if path is None:
        return
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _fsync_dir(directory: Path) -> None:
    # Not supported on Windows; best effort elsewhere (the replace already happened).
    if os.name == "nt":
        return
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def replace_file(path: Path, data: bytes) -> None:
    """Replace `path` with `data` (temp file + fsync + os.replace), keeping no .bak."""
    path = Path(path)
    tmp: Path | None = None
    try:
        tmp = _temp_path(path)
        _write_file(tmp, data)
        os.replace(tmp, path)
        tmp = None
    except BaseException:
        _remove_quietly(tmp)
        raise
    _fsync_dir(path.parent)


def atomic_write(path: Path, data: bytes, verify: Callable[[bytes], None]) -> None:
    """Atomically replace `path` with `data`.

    Steps: temp file in the same directory, fsync, read back and `verify`,
    crash-safe copy of the existing file to `path + BAK_SUFFIX`, os.replace.
    On any exception the temp files are removed and the exception re-raised;
    the existing file is never touched before the new content is verified and
    a fresh .bak is in place.
    """
    path = Path(path)
    tmp: Path | None = None
    bak_tmp: Path | None = None
    try:
        tmp = _temp_path(path)
        _write_file(tmp, data)
        verify(read_bytes(tmp))
        if path.exists():
            bak = path.with_name(path.name + BAK_SUFFIX)
            bak_tmp = _temp_path(bak)
            _write_file(bak_tmp, read_bytes(path))
            os.replace(bak_tmp, bak)
            bak_tmp = None
        os.replace(tmp, path)
        tmp = None
    except BaseException:
        _remove_quietly(tmp)
        _remove_quietly(bak_tmp)
        raise
    _fsync_dir(path.parent)

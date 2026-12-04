import errno
import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from lakayshelter import storage
from lakayshelter.errors import (
    BackupError,
    VaultAuthError,
    VaultConflictError,
    VaultError,
    VaultExistsError,
    VaultFormatError,
)
from lakayshelter.storage import BAK_SUFFIX, atomic_write, read_bytes


def test_error_hierarchy():
    for cls in (VaultFormatError, VaultAuthError, VaultExistsError,
                VaultConflictError, BackupError):
        assert issubclass(cls, VaultError)
    assert issubclass(VaultError, Exception)


def test_writes_new_file(tmp_path):
    p = tmp_path / "shelter.vault"
    atomic_write(p, b"new", verify=lambda b: None)
    assert p.read_bytes() == b"new"
    assert read_bytes(p) == b"new"
    assert BAK_SUFFIX == ".bak"
    assert not (tmp_path / "shelter.vault.bak").exists()


def test_keeps_previous_as_bak(tmp_path):
    p = tmp_path / "shelter.vault"; p.write_bytes(b"old")
    atomic_write(p, b"new", verify=lambda b: None)
    assert p.read_bytes() == b"new"
    assert (tmp_path / "shelter.vault.bak").read_bytes() == b"old"
    assert sorted(f.name for f in tmp_path.iterdir()) == ["shelter.vault", "shelter.vault.bak"]


def test_verify_receives_written_bytes(tmp_path):
    seen = []
    atomic_write(tmp_path / "v", b"payload", verify=seen.append)
    assert seen == [b"payload"]


def test_verify_failure_leaves_original_and_no_temp(tmp_path):
    p = tmp_path / "shelter.vault"; p.write_bytes(b"old")
    def bad(_): raise ValueError("corrupt")
    with pytest.raises(ValueError):
        atomic_write(p, b"new", verify=bad)
    assert p.read_bytes() == b"old"
    assert sorted(f.name for f in tmp_path.iterdir()) == ["shelter.vault"]


@pytest.mark.parametrize("target", ["os.replace", "os.fsync"])
def test_crash_at_step_leaves_original_intact(tmp_path, monkeypatch, target):
    p = tmp_path / "shelter.vault"; p.write_bytes(b"old")
    monkeypatch.setattr(f"lakayshelter.storage.{target}", Mock(side_effect=OSError("crash")))
    with pytest.raises(OSError):
        atomic_write(p, b"new", verify=lambda b: None)
    assert p.read_bytes() == b"old"
    assert not any(".tmp-" in f.name for f in tmp_path.iterdir())


def test_disk_full_during_write_leaves_original(tmp_path, monkeypatch):
    p = tmp_path / "shelter.vault"; p.write_bytes(b"old")
    monkeypatch.setattr(
        "lakayshelter.storage._write_file",
        Mock(side_effect=OSError(errno.ENOSPC, "No space left on device")),
    )
    with pytest.raises(OSError) as exc:
        atomic_write(p, b"new", verify=lambda b: None)
    assert exc.value.errno == errno.ENOSPC
    assert p.read_bytes() == b"old"
    assert not any(".tmp-" in f.name for f in tmp_path.iterdir())


def test_disk_full_midway_through_temp_write(tmp_path, monkeypatch):
    # ENOSPC raised by the real file object's write, after the temp exists.
    p = tmp_path / "shelter.vault"; p.write_bytes(b"old")
    real_open = open

    class FullFile:
        def __init__(self, f): self._f = f
        def write(self, data): raise OSError(errno.ENOSPC, "No space left on device")
        def __getattr__(self, name): return getattr(self._f, name)
        def __enter__(self): self._f.__enter__(); return self
        def __exit__(self, *a): return self._f.__exit__(*a)

    monkeypatch.setattr(storage, "open", lambda *a, **k: FullFile(real_open(*a, **k)), raising=False)
    with pytest.raises(OSError):
        atomic_write(p, b"new", verify=lambda b: None)
    assert p.read_bytes() == b"old"
    assert not any(".tmp-" in f.name for f in tmp_path.iterdir())


def test_temp_file_is_in_same_directory(tmp_path, monkeypatch):
    p = tmp_path / "shelter.vault"; p.write_bytes(b"old")
    real_replace = os.replace
    calls = []
    def spy(src, dst):
        calls.append((Path(src), Path(dst)))
        return real_replace(src, dst)
    monkeypatch.setattr("lakayshelter.storage.os.replace", spy)
    atomic_write(p, b"new", verify=lambda b: None)
    assert len(calls) == 2  # .bak then vault
    for src, _ in calls:
        assert src.parent == p.parent
        assert ".tmp-" in src.name
    assert calls[0][1] == tmp_path / "shelter.vault.bak"
    assert calls[1][1] == p
    assert calls[1][0].name.startswith(".shelter.vault.tmp-")


def test_bak_write_failure_keeps_vault_and_aborts(tmp_path, monkeypatch):
    p = tmp_path / "shelter.vault"; p.write_bytes(b"old")
    bak = tmp_path / "shelter.vault.bak"; bak.write_bytes(b"older")
    real_replace = os.replace
    def failing(src, dst):
        if str(dst).endswith(".bak"):
            raise OSError("bak failed")
        return real_replace(src, dst)
    monkeypatch.setattr("lakayshelter.storage.os.replace", failing)
    with pytest.raises(OSError):
        atomic_write(p, b"new", verify=lambda b: None)
    assert p.read_bytes() == b"old"
    assert bak.read_bytes() == b"older"
    assert sorted(f.name for f in tmp_path.iterdir()) == ["shelter.vault", "shelter.vault.bak"]


def test_bak_is_replaced_not_appended(tmp_path):
    p = tmp_path / "shelter.vault"
    atomic_write(p, b"one", verify=lambda b: None)
    atomic_write(p, b"two", verify=lambda b: None)
    atomic_write(p, b"three", verify=lambda b: None)
    assert p.read_bytes() == b"three"
    assert (tmp_path / "shelter.vault.bak").read_bytes() == b"two"


def test_replace_file_overwrites_without_bak(tmp_path):
    p = tmp_path / "x.bak"
    p.write_bytes(b"old")
    storage.replace_file(p, b"new")
    assert p.read_bytes() == b"new"
    assert [f.name for f in tmp_path.iterdir()] == ["x.bak"]


def test_replace_file_cleans_temp_on_failure(tmp_path, monkeypatch):
    p = tmp_path / "x.bak"
    p.write_bytes(b"old")

    def boom(src, dst):
        raise OSError("no")

    monkeypatch.setattr(storage.os, "replace", boom)
    with pytest.raises(OSError):
        storage.replace_file(p, b"new")
    assert p.read_bytes() == b"old"
    assert [f.name for f in tmp_path.iterdir()] == ["x.bak"]

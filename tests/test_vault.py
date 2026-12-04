import base64
import json

import pytest

from lakayshelter import vault as vault_mod
from lakayshelter.errors import (
    BackupError,
    VaultAuthError,
    VaultConflictError,
    VaultError,
    VaultExistsError,
    VaultFormatError,
    VaultWriteError,
)
from lakayshelter.vault import Entry, Vault, password_problem

PW = "correct horse 42"
NEW_PW = "brand new password 7"
SEED12 = (
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon about"
)


def test_password_problem():
    assert password_problem("elevenchars") == "Password must be at least 12 characters."
    assert password_problem("twelve chars") is None


def test_create_open_roundtrip(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    e = v.add("Main", SEED12, "bip39-12")
    v2 = Vault.open(p, PW)
    assert v2.entries == [e]
    assert isinstance(e, Entry) and len(e.id) == 32
    assert v2.path == p and not v2.is_locked


def test_create_refuses_existing(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    p.write_bytes(b"precious")
    with pytest.raises(VaultExistsError):
        Vault.create(p, PW, kdf=fast_kdf)
    assert p.read_bytes() == b"precious"


def test_short_password_refused(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    with pytest.raises(ValueError, match="at least 12 characters"):
        Vault.create(p, "elevenchars", kdf=fast_kdf)
    assert list(tmp_path.iterdir()) == []


def test_wrong_password(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    Vault.create(p, PW, kdf=fast_kdf).add("A", SEED12, "bip39-12")
    before = p.read_bytes()
    with pytest.raises(VaultAuthError):
        Vault.open(p, "wrong password 123")
    assert p.read_bytes() == before


def _damage(p, damage):
    raw = p.read_bytes()
    if damage == "empty":
        p.write_bytes(b"")
    elif damage == "truncated":
        p.write_bytes(raw[: len(raw) // 2])
    elif damage == "not_json":
        p.write_bytes(b"this is not json at all")
    else:
        d = json.loads(raw)
        if damage == "flip_ciphertext_byte":
            ct = bytearray(base64.b64decode(d["ciphertext"]))
            ct[0] ^= 0x01
            d["ciphertext"] = base64.b64encode(bytes(ct)).decode()
        elif damage == "wrong_format":
            d["format"] = "something-else"
        elif damage == "edit_kdf":
            d["kdf"]["iterations"] += 1
        p.write_bytes(json.dumps(d).encode())


@pytest.mark.parametrize(
    "damage",
    ["empty", "truncated", "flip_ciphertext_byte", "not_json", "wrong_format", "edit_kdf"],
)
def test_damaged_vault_refuses_to_open(tmp_path, fast_kdf, damage):
    p = tmp_path / "shelter.vault"
    Vault.create(p, PW, kdf=fast_kdf).add("A", SEED12, "bip39-12")
    _damage(p, damage)
    before = p.read_bytes()
    if damage in ("empty", "not_json", "wrong_format", "truncated"):
        expected = VaultFormatError
    else:
        expected = (VaultFormatError, VaultAuthError)
    with pytest.raises(expected):
        Vault.open(p, PW)
    assert p.read_bytes() == before


def _rewrite(p, mutate):
    d = json.loads(p.read_bytes())
    mutate(d)
    p.write_bytes(json.dumps(d).encode())


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("nonce"),
        lambda d: d.pop("ciphertext"),
        lambda d: d.pop("kdf"),
        lambda d: d.pop("version"),
        lambda d: d.update(nonce=5),
        lambda d: d.update(ciphertext=None),
        lambda d: d.update(kdf="nope"),
        lambda d: d.update(version=2),
        lambda d: d.update(nonce="!!!not base64!!!"),
        lambda d: d.update(ciphertext="abc"),
    ],
)
def test_malformed_header_is_format_error(tmp_path, fast_kdf, mutate):
    p = tmp_path / "shelter.vault"
    Vault.create(p, PW, kdf=fast_kdf)
    _rewrite(p, mutate)
    with pytest.raises(VaultFormatError):
        Vault.open(p, PW)


def test_json_not_an_object_is_format_error(tmp_path):
    p = tmp_path / "shelter.vault"
    p.write_bytes(b"[1, 2, 3]")
    with pytest.raises(VaultFormatError):
        Vault.open(p, PW)


def test_missing_file_open_raises_vault_error(tmp_path):
    with pytest.raises(VaultError):
        Vault.open(tmp_path / "nope.vault", PW)


def test_bad_payload_shape_is_format_error(tmp_path, fast_kdf):
    # Validly encrypted, but the plaintext is not {"entries": [...]}.
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    for payload in (b"not json", b"[1]", b'{"entries": "x"}', b'{"entries": [{"id": 1}]}'):
        nonce, ct = vault_mod.encrypt(v._key, payload, v._aad())
        _rewrite(
            p,
            lambda d: d.update(
                nonce=base64.b64encode(nonce).decode(),
                ciphertext=base64.b64encode(ct).decode(),
            ),
        )
        with pytest.raises(VaultFormatError):
            Vault.open(p, PW)


def test_rename_and_delete_persist(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    a = v.add("A", SEED12, "bip39-12")
    b = v.add("B", SEED12, "bip39-12")
    v.rename(a.id, "A2")
    v.delete(b.id)
    got = Vault.open(p, PW).entries
    assert [e.label for e in got] == ["A2"]
    assert got[0].id == a.id and got[0].secret == SEED12 and got[0].created == a.created
    assert v.entries == got


def test_unknown_id_raises_keyerror(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")
    before = p.read_bytes()
    with pytest.raises(KeyError):
        v.rename("nope", "x")
    with pytest.raises(KeyError):
        v.delete("nope")
    assert p.read_bytes() == before


def test_entries_is_a_copy(tmp_path, fast_kdf):
    v = Vault.create(tmp_path / "s.vault", PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")
    v.entries.clear()
    assert len(v.entries) == 1


def test_change_password(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")
    salt_before = json.loads(p.read_bytes())["kdf"]["salt"]
    v.change_password(PW, NEW_PW)
    assert json.loads(p.read_bytes())["kdf"]["salt"] != salt_before
    with pytest.raises(VaultAuthError):
        Vault.open(p, PW)
    assert len(Vault.open(p, NEW_PW).entries) == 1
    v.add("B", SEED12, "bip39-12")  # same instance keeps working with new key
    assert len(Vault.open(p, NEW_PW).entries) == 2


def test_change_password_single_write(tmp_path, fast_kdf, monkeypatch):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    calls = []
    real = vault_mod.atomic_write
    monkeypatch.setattr(
        vault_mod, "atomic_write", lambda *a, **k: (calls.append(1), real(*a, **k))[1]
    )
    v.change_password(PW, NEW_PW)
    assert len(calls) == 1


def test_change_password_wrong_old(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    before = p.read_bytes()
    with pytest.raises(VaultAuthError):
        v.change_password("not the password!", NEW_PW)
    assert p.read_bytes() == before


def test_change_password_short_new(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    before = p.read_bytes()
    with pytest.raises(ValueError):
        v.change_password(PW, "short")
    assert p.read_bytes() == before
    Vault.open(p, PW)


def test_conflict_between_two_instances(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    a = Vault.create(p, PW, kdf=fast_kdf)
    b = Vault.open(p, PW)
    a.add("A", SEED12, "bip39-12")
    with pytest.raises(VaultConflictError):
        b.add("B", SEED12, "bip39-12")
    assert b.entries == []  # in-memory state untouched
    assert [e.label for e in Vault.open(p, PW).entries] == ["A"]


def test_conflict_when_file_deleted(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    p.unlink()
    with pytest.raises(VaultConflictError):
        v.add("A", SEED12, "bip39-12")
    assert not p.exists()


def test_failed_write_leaves_entries_unchanged(tmp_path, fast_kdf, monkeypatch):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    a = v.add("A", SEED12, "bip39-12")

    def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(vault_mod, "atomic_write", boom)
    with pytest.raises(VaultWriteError):
        v.add("B", SEED12, "bip39-12")
    with pytest.raises(VaultWriteError):
        v.rename(a.id, "Z")
    with pytest.raises(VaultWriteError):
        v.delete(a.id)
    assert v.entries == [a]


def test_backup_verified_and_openable(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")
    b = tmp_path / "b.vault"
    assert v.backup_to(b) == b
    assert Vault.open(b, PW).entries == v.entries
    assert b.read_bytes() == p.read_bytes()


def test_backup_refuses_same_path_or_existing(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")
    before = p.read_bytes()
    with pytest.raises(BackupError):
        v.backup_to(p)
    with pytest.raises(BackupError):
        v.backup_to(tmp_path / "." / "shelter.vault")
    other = tmp_path / "other.vault"
    other.write_bytes(b"keep me")
    with pytest.raises(BackupError):
        v.backup_to(other)
    assert other.read_bytes() == b"keep me"
    assert p.read_bytes() == before


def test_backup_refuses_after_external_change(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    a = Vault.create(p, PW, kdf=fast_kdf)
    b = Vault.open(p, PW)
    a.add("A", SEED12, "bip39-12")
    dest = tmp_path / "b.vault"
    with pytest.raises(VaultConflictError):
        b.backup_to(dest)
    assert not dest.exists()


def test_bak_file_is_openable(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")
    v.add("B", SEED12, "bip39-12")
    assert len(Vault.open(p.with_name(p.name + ".bak"), PW).entries) == 1


def test_lock_blocks_everything(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    e = v.add("A", SEED12, "bip39-12")
    v.lock()
    assert v.is_locked
    assert v._key is None and v._entries is None
    with pytest.raises(VaultError, match="Vault is locked"):
        v.entries
    with pytest.raises(VaultError, match="Vault is locked"):
        v.add("B", SEED12, "bip39-12")
    with pytest.raises(VaultError, match="Vault is locked"):
        v.rename(e.id, "x")
    with pytest.raises(VaultError, match="Vault is locked"):
        v.delete(e.id)
    with pytest.raises(VaultError, match="Vault is locked"):
        v.change_password(PW, NEW_PW)
    with pytest.raises(VaultError, match="Vault is locked"):
        v.backup_to(tmp_path / "b.vault")


def test_nothing_in_clear_on_disk(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("MyBinanceLabel", SEED12, "bip39-12")
    v.rename(v.entries[0].id, "OtherLabel")
    v.backup_to(tmp_path / "b.vault")
    files = list(tmp_path.iterdir())
    assert len(files) >= 3  # vault, .bak, backup
    for f in files:
        data = f.read_bytes()
        for needle in [SEED12, "MyBinanceLabel", "OtherLabel", PW, "abandon"]:
            assert needle.encode() not in data
            assert needle.encode("utf-16-le") not in data


def test_entry_repr_hides_secret(tmp_path, fast_kdf):
    v = Vault.create(tmp_path / "s.vault", PW, kdf=fast_kdf)
    e = v.add("Main", SEED12, "bip39-12")
    assert SEED12 not in repr(e)
    assert "abandon" not in repr(v.entries)


def test_backup_refuses_bak_path(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")
    v.add("B", SEED12, "bip39-12")
    bak = p.with_name(p.name + ".bak")
    bak_before = bak.read_bytes()
    with pytest.raises(BackupError):
        v.backup_to(bak)
    with pytest.raises(BackupError):
        v.backup_to(tmp_path / "." / "shelter.vault.bak")
    assert bak.read_bytes() == bak_before


def test_backup_refuses_bak_path_even_if_absent(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    with pytest.raises(BackupError):
        v.backup_to(p.with_name(p.name + ".bak"))
    assert not p.with_name(p.name + ".bak").exists()


def test_create_rechecks_existence_after_kdf(tmp_path, fast_kdf, monkeypatch):
    p = tmp_path / "shelter.vault"
    real = vault_mod.derive_key

    def racing(password, params):
        key = real(password, params)
        p.write_bytes(b"someone else's vault")
        return key

    monkeypatch.setattr(vault_mod, "derive_key", racing)
    with pytest.raises(VaultExistsError):
        Vault.create(p, PW, kdf=fast_kdf)
    assert p.read_bytes() == b"someone else's vault"


# -- final-review fixes ---------------------------------------------------


def test_create_refuses_stale_bak(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    bak = tmp_path / "shelter.vault.bak"
    bak.write_bytes(b"old seeds backup")
    with pytest.raises(VaultExistsError, match="backup"):
        Vault.create(p, PW, kdf=fast_kdf)
    assert bak.read_bytes() == b"old seeds backup"
    assert not p.exists()


def test_create_refuses_bak_appearing_during_key_derivation(
    tmp_path, fast_kdf, monkeypatch
):
    p = tmp_path / "shelter.vault"
    bak = tmp_path / "shelter.vault.bak"
    real = vault_mod.derive_key

    def slow(password, params):
        key = real(password, params)
        bak.write_bytes(b"appeared")
        return key

    monkeypatch.setattr(vault_mod, "derive_key", slow)
    with pytest.raises(VaultExistsError):
        Vault.create(p, PW, kdf=fast_kdf)
    assert bak.read_bytes() == b"appeared"
    assert not p.exists()


def test_password_length_counted_after_nfc():
    decomposed = "é" * 6  # 12 code points, 6 after NFC
    assert len(decomposed) == 12
    assert password_problem(decomposed) is not None
    eleven_composed = "é" * 11
    assert password_problem(eleven_composed) is not None
    # 12 code points decomposed but 11 composed
    mixed = "é" + "abcdefghi" + "j"
    assert len(mixed) == 12
    assert password_problem(mixed) is not None


def test_decomposed_password_refused_on_create(tmp_path, fast_kdf):
    with pytest.raises(ValueError, match="at least 12 characters"):
        Vault.create(tmp_path / "shelter.vault", "é" * 6, kdf=fast_kdf)


def test_lone_surrogate_password(tmp_path, fast_kdf):
    bad = "abcdefghijkl\ud800"
    assert password_problem(bad) is not None
    with pytest.raises(ValueError):
        Vault.create(tmp_path / "shelter.vault", bad, kdf=fast_kdf)
    assert list(tmp_path.iterdir()) == []


def test_lone_surrogate_open_and_change_password(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    before = p.read_bytes()
    for call in (
        lambda: Vault.open(p, "abcdefghijkl\ud800"),
        lambda: v.change_password(PW, "abcdefghijkl\ud800"),
        lambda: v.change_password("abcdefghijkl\ud800", NEW_PW),
    ):
        with pytest.raises(ValueError, match="invalid characters") as info:
            call()
        assert not isinstance(info.value, UnicodeEncodeError)
    assert p.read_bytes() == before
    assert Vault.open(p, PW).entries == []


def test_os_error_during_save_is_vault_write_error(tmp_path, fast_kdf, monkeypatch):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")
    before = p.read_bytes()
    boom = OSError("disk full")

    def failing(*a, **k):
        raise boom

    monkeypatch.setattr("lakayshelter.storage.os.replace", failing)
    with pytest.raises(VaultWriteError) as info:
        v.add("B", SEED12, "bip39-12")
    assert info.value.__cause__ is boom
    assert isinstance(info.value, VaultError)
    monkeypatch.undo()
    assert p.read_bytes() == before
    assert len(v.entries) == 1
    assert len(Vault.open(p, PW).entries) == 1


def test_os_error_during_create_is_vault_write_error(tmp_path, fast_kdf, monkeypatch):
    p = tmp_path / "shelter.vault"

    def failing(*a, **k):
        raise OSError("read-only")

    monkeypatch.setattr("lakayshelter.storage.os.replace", failing)
    with pytest.raises(VaultWriteError):
        Vault.create(p, PW, kdf=fast_kdf)
    assert not p.exists()


def test_verify_failure_during_save_is_not_auth_error(tmp_path, fast_kdf, monkeypatch):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")
    before = p.read_bytes()
    real = vault_mod._serialize

    def wrong_key(entries, key, kdf):
        return real(entries, b"\x01" * 32, kdf)  # verify will fail to decrypt

    monkeypatch.setattr(vault_mod, "_serialize", wrong_key)
    with pytest.raises(VaultWriteError) as info:
        v.add("B", SEED12, "bip39-12")
    assert not isinstance(info.value, VaultAuthError)
    assert isinstance(info.value.__cause__, VaultAuthError)
    monkeypatch.undo()
    assert p.read_bytes() == before
    assert len(Vault.open(p, PW).entries) == 1


def test_final_replace_failure_after_bak_refreshed_keeps_vault(
    tmp_path, fast_kdf, monkeypatch
):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")
    before = p.read_bytes()
    real_replace = vault_mod.atomic_write.__globals__["os"].replace
    calls = []

    def replace(src, dst):
        calls.append(str(dst))
        if str(dst) == str(p):
            raise OSError("final replace failed")
        return real_replace(src, dst)

    monkeypatch.setattr("lakayshelter.storage.os.replace", replace)
    with pytest.raises(VaultWriteError):
        v.add("B", SEED12, "bip39-12")
    monkeypatch.undo()
    assert calls[0].endswith(".bak")  # the .bak was refreshed first
    assert p.read_bytes() == before
    assert (tmp_path / "shelter.vault.bak").read_bytes() == before
    assert len(Vault.open(p, PW).entries) == 1
    assert [f.name for f in tmp_path.iterdir() if f.name.startswith(".")] == []


def test_change_password_rewrites_bak_with_new_password(tmp_path, fast_kdf):
    p = tmp_path / "shelter.vault"
    bak = tmp_path / "shelter.vault.bak"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")
    v.change_password(PW, NEW_PW)
    with pytest.raises(VaultAuthError):
        Vault.open(bak, PW)
    assert len(Vault.open(bak, NEW_PW).entries) == 1


def test_change_password_bak_write_failure_keeps_change(tmp_path, fast_kdf, monkeypatch):
    p = tmp_path / "shelter.vault"
    v = Vault.create(p, PW, kdf=fast_kdf)
    v.add("A", SEED12, "bip39-12")

    def boom(path, data):
        raise OSError("disk")

    monkeypatch.setattr(vault_mod, "replace_file", boom)
    v.change_password(PW, NEW_PW)  # must not raise
    assert len(Vault.open(p, NEW_PW).entries) == 1
    # an old-password .bak must not survive a failed rewrite
    assert not (tmp_path / "shelter.vault.bak").exists()

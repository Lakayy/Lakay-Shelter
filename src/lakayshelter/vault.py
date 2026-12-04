"""The encrypted single-file vault: Argon2id + AES-256-GCM, verified atomic saves."""

import base64
import binascii
import hashlib
import hmac
import json
import os
import unicodedata
import uuid
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import datetime, timezone
from pathlib import Path

from lakayshelter.crypto import (
    KdfParams,
    decrypt,
    derive_key,
    encrypt,
    new_kdf_params,
)
from lakayshelter.errors import (
    BackupError,
    VaultAuthError,
    VaultConflictError,
    VaultError,
    VaultExistsError,
    VaultFormatError,
    VaultWriteError,
)
from lakayshelter.storage import BAK_SUFFIX, atomic_write, read_bytes, replace_file

MIN_PASSWORD_LENGTH = 12
FORMAT = "lakayshelter-vault"
VERSION = 1


def password_problem(password: str) -> str | None:
    try:
        normalized = unicodedata.normalize("NFC", password)
        normalized.encode("utf-8")
    except UnicodeEncodeError:
        return "Password contains invalid characters."
    if len(normalized) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    return None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Entry:
    id: str
    label: str
    secret: str = field(repr=False)
    kind: str
    created: str
    modified: str


_ENTRY_FIELDS = tuple(f.name for f in fields(Entry))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _aad(kdf: KdfParams) -> bytes:
    return json.dumps(
        {"format": FORMAT, "version": VERSION, "kdf": kdf.to_dict()},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: object) -> bytes:
    if not isinstance(value, str):
        raise VaultFormatError("Not a valid vault file.")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VaultFormatError("Not a valid vault file.") from exc


def _parse_header(raw: bytes) -> tuple[KdfParams, bytes, bytes]:
    """Strictly parse vault file bytes into (kdf, nonce, ciphertext)."""
    try:
        d = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise VaultFormatError("Not a valid vault file.") from exc
    if not isinstance(d, dict):
        raise VaultFormatError("Not a valid vault file.")
    if d.get("format") != FORMAT:
        raise VaultFormatError("Not a LakayShelter vault file.")
    version = d.get("version")
    if type(version) is not int or version != VERSION:
        raise VaultFormatError("Unsupported vault version.")
    kdf_dict = d.get("kdf")
    if not isinstance(kdf_dict, dict):
        raise VaultFormatError("Invalid key derivation parameters.")
    kdf = KdfParams.from_dict(kdf_dict)
    if "nonce" not in d or "ciphertext" not in d:
        raise VaultFormatError("Not a valid vault file.")
    return kdf, _unb64(d["nonce"]), _unb64(d["ciphertext"])


def _decode_entries(plaintext: bytes) -> list[Entry]:
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise VaultFormatError("Vault content is not valid.") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
        raise VaultFormatError("Vault content is not valid.")
    entries = []
    for item in payload["entries"]:
        if (
            not isinstance(item, dict)
            or set(item) != set(_ENTRY_FIELDS)
            or not all(isinstance(item[k], str) for k in _ENTRY_FIELDS)
        ):
            raise VaultFormatError("Vault content is not valid.")
        entries.append(Entry(**item))
    return entries


def _open_bytes(raw: bytes, key: bytes) -> tuple[KdfParams, list[Entry]]:
    kdf, nonce, ciphertext = _parse_header(raw)
    return kdf, _decode_entries(decrypt(key, nonce, ciphertext, _aad(kdf)))


def _serialize(entries: list[Entry], key: bytes, kdf: KdfParams) -> bytes:
    plaintext = json.dumps(
        {"entries": [asdict(e) for e in entries]}, ensure_ascii=False
    ).encode("utf-8")
    nonce, ciphertext = encrypt(key, plaintext, _aad(kdf))
    header = {
        "format": FORMAT,
        "version": VERSION,
        "kdf": kdf.to_dict(),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    }
    return json.dumps(header, indent=2).encode("utf-8")


def _verifier(key: bytes, expected: list[Entry]):
    def verify(raw: bytes) -> None:
        _, got = _open_bytes(raw, key)
        if got != expected:
            raise VaultError("Verification failed: saved content does not match.")

    return verify


def _write_verified(path: Path, data: bytes, key: bytes, entries: list[Entry]) -> None:
    """atomic_write with the save-error contract: only VaultWriteError escapes.

    The on-disk vault is untouched on failure (atomic_write guarantees it).
    """
    try:
        atomic_write(path, data, _verifier(key, entries))
    except VaultError as exc:
        raise VaultWriteError(
            "Saved data failed verification. Nothing was changed."
        ) from exc
    except OSError as exc:
        raise VaultWriteError(
            "The vault could not be saved. Nothing was changed."
        ) from exc


def _read_vault_file(path: Path) -> bytes:
    try:
        return read_bytes(path)
    except OSError as exc:
        raise VaultError("Cannot read the vault file.") from exc


class Vault:
    def __init__(
        self,
        path: Path,
        key: bytes,
        kdf: KdfParams,
        entries: list[Entry],
        disk_hash: str,
    ) -> None:
        self._path = Path(path)
        self._key: bytes | None = key
        self._kdf = kdf
        self._entries: list[Entry] | None = entries
        self._disk_hash = disk_hash

    # -- construction -----------------------------------------------------

    @classmethod
    def create(
        cls, path: Path, password: str, kdf: KdfParams | None = None
    ) -> "Vault":
        path = Path(path)
        bak = path.with_name(path.name + BAK_SUFFIX)
        cls._refuse_existing(path, bak)
        problem = password_problem(password)
        if problem:
            raise ValueError(problem)
        kdf = kdf if kdf is not None else new_kdf_params()
        key = derive_key(password, kdf)
        cls._refuse_existing(path, bak)  # re-check: key derivation is slow
        data = _serialize([], key, kdf)
        _write_verified(path, data, key, [])
        return cls(path, key, kdf, [], _sha256(data))

    @staticmethod
    def _refuse_existing(path: Path, bak: Path) -> None:
        if path.exists():
            raise VaultExistsError("A vault already exists at this location.")
        if bak.exists():
            raise VaultExistsError(
                "A backup file (shelter.vault.bak) from a previous vault exists "
                "here. Open it, or move it away first."
            )

    @classmethod
    def open(cls, path: Path, password: str) -> "Vault":
        path = Path(path)
        raw = _read_vault_file(path)
        kdf, nonce, ciphertext = _parse_header(raw)
        key = derive_key(password, kdf)
        entries = _decode_entries(decrypt(key, nonce, ciphertext, _aad(kdf)))
        return cls(path, key, kdf, entries, _sha256(raw))

    # -- state ------------------------------------------------------------

    def _require_unlocked(self) -> None:
        if self._key is None or self._entries is None:
            raise VaultError("Vault is locked")

    @property
    def path(self) -> Path:
        return self._path

    @property
    def is_locked(self) -> bool:
        return self._key is None

    @property
    def entries(self) -> list[Entry]:
        self._require_unlocked()
        return list(self._entries)

    def lock(self) -> None:
        self._key = None
        self._entries = None

    def _aad(self) -> bytes:
        return _aad(self._kdf)

    # -- writing ----------------------------------------------------------

    def _read_checked(self) -> bytes:
        """Return the on-disk bytes, or raise VaultConflictError if they changed."""
        try:
            raw = read_bytes(self._path)
        except OSError as exc:
            raise VaultConflictError(
                "The vault file is missing or unreadable; it changed on disk."
            ) from exc
        if not hmac.compare_digest(_sha256(raw), self._disk_hash):
            raise VaultConflictError(
                "The vault changed on disk since it was loaded. Nothing was saved."
            )
        return raw

    def _save(self, entries: list[Entry], key: bytes, kdf: KdfParams) -> bytes:
        """Conflict check, then one verified atomic write. Updates the stored hash.

        Returns the bytes written."""
        self._read_checked()
        data = _serialize(entries, key, kdf)
        _write_verified(self._path, data, key, entries)
        self._disk_hash = _sha256(data)
        return data

    # -- mutations --------------------------------------------------------

    def add(self, label: str, secret: str, kind: str) -> Entry:
        self._require_unlocked()
        now = _now()
        entry = Entry(uuid.uuid4().hex, label, secret, kind, now, now)
        new_entries = [*self._entries, entry]
        self._save(new_entries, self._key, self._kdf)
        self._entries = new_entries
        return entry

    def _index(self, entry_id: str) -> int:
        for i, e in enumerate(self._entries):
            if e.id == entry_id:
                return i
        raise KeyError(entry_id)

    def rename(self, entry_id: str, new_label: str) -> None:
        self._require_unlocked()
        i = self._index(entry_id)
        new_entries = list(self._entries)
        new_entries[i] = replace(new_entries[i], label=new_label, modified=_now())
        self._save(new_entries, self._key, self._kdf)
        self._entries = new_entries

    def delete(self, entry_id: str) -> None:
        self._require_unlocked()
        i = self._index(entry_id)
        new_entries = list(self._entries)
        del new_entries[i]
        self._save(new_entries, self._key, self._kdf)
        self._entries = new_entries

    def change_password(self, old: str, new: str) -> None:
        self._require_unlocked()
        if not hmac.compare_digest(derive_key(old, self._kdf), self._key):
            raise VaultAuthError("Wrong password.")
        problem = password_problem(new)
        if problem:
            raise ValueError(problem)
        fresh = new_kdf_params()
        new_kdf = KdfParams(
            salt=fresh.salt,
            memory_kib=self._kdf.memory_kib,
            iterations=self._kdf.iterations,
            lanes=self._kdf.lanes,
        )
        new_key = derive_key(new, new_kdf)
        data = self._save(self._entries, new_key, new_kdf)
        self._key = new_key
        self._kdf = new_kdf
        # The .bak holds the previous file, encrypted with the OLD password.
        # Overwrite it with the new bytes; never fail the change at this point.
        bak = self._path.with_name(self._path.name + BAK_SUFFIX)
        try:
            replace_file(bak, data)
        except OSError:
            try:
                os.unlink(bak)
            except OSError:
                pass

    def backup_to(self, dest: Path) -> Path:
        self._require_unlocked()
        dest = Path(dest)
        if dest.resolve() == self._path.resolve():
            raise BackupError("The backup cannot be the vault file itself.")
        bak = self._path.with_name(self._path.name + BAK_SUFFIX)
        if dest.resolve() == bak.resolve():
            raise BackupError("The backup cannot be the vault's .bak file.")
        if dest.exists():
            raise BackupError("A file already exists at the backup location.")
        raw = self._read_checked()
        try:
            atomic_write(dest, raw, _verifier(self._key, self._entries))
        except VaultError:
            raise
        except OSError as exc:
            raise BackupError("The backup could not be written.") from exc
        return dest

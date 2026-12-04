"""User-facing error texts. Never includes exception text (it could hold secrets)."""

from __future__ import annotations

from pathlib import Path

from .errors import (
    BackupError,
    VaultAuthError,
    VaultConflictError,
    VaultExistsError,
    VaultFormatError,
    VaultWriteError,
)

_UNEXPECTED = "Unexpected error. Your vault on disk is unchanged."


def friendly_error(exc: BaseException, vault_path: Path | None = None) -> str:
    if isinstance(exc, VaultAuthError):
        where = f'"{vault_path.name + ".bak"}"' if vault_path is not None else "(.bak)"
        return (
            "Wrong password, or the vault file is damaged. If you are sure of the password, "
            f"try opening the backup file {where} in the same folder."
        )
    if isinstance(exc, VaultFormatError):
        return "This file is not a LakayShelter vault, or it is damaged."
    if isinstance(exc, VaultExistsError):
        return (
            "A vault (or its .bak backup) already exists at this location. "
            "Choose another folder or open the existing vault."
        )
    if isinstance(exc, VaultConflictError):
        return (
            "This vault was changed by another LakayShelter window. "
            "Close this window and open the vault again. Nothing was saved."
        )
    if isinstance(exc, VaultWriteError):
        return (
            "Could not save. Your vault on disk is unchanged. "
            "Check that the drive is connected and not full, then try again."
        )
    if isinstance(exc, BackupError):
        return str(exc)
    return _UNEXPECTED

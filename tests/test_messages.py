from pathlib import Path

import pytest

from lakayshelter.errors import (
    BackupError,
    VaultAuthError,
    VaultConflictError,
    VaultError,
    VaultExistsError,
    VaultFormatError,
    VaultWriteError,
)
from lakayshelter.messages import friendly_error


@pytest.mark.parametrize(
    "exc,expected_start",
    [
        (VaultAuthError("x"), "Wrong password"),
        (VaultFormatError("x"), "This file is not"),
        (VaultExistsError("x"), "A vault (or its .bak"),
        (VaultConflictError("x"), "This vault was changed"),
        (VaultWriteError("x"), "Could not save"),
        (BackupError("Custom msg"), "Custom msg"),
        (OSError("disk"), "Unexpected error"),
        (VaultError("x"), "Unexpected error"),
        (RuntimeError("x"), "Unexpected error"),
    ],
)
def test_friendly_error(exc, expected_start):
    assert friendly_error(exc, Path("shelter.vault")).startswith(expected_start)


def test_auth_message_names_bak():
    msg = friendly_error(VaultAuthError("x"), Path("C:/a/shelter.vault"))
    assert msg == (
        "Wrong password, or the vault file is damaged. If you are sure of the password, "
        'try opening the backup file "shelter.vault.bak" in the same folder.'
    )
    assert '"shelter.vault.bak"' in friendly_error(VaultAuthError("x"), Path("shelter.vault"))


def test_auth_message_without_path():
    assert friendly_error(VaultAuthError("x")).endswith(
        "try opening the backup file (.bak) in the same folder."
    )


def test_exact_texts():
    assert friendly_error(VaultFormatError("x")) == "This file is not a LakayShelter vault, or it is damaged."
    assert friendly_error(VaultExistsError("x")) == (
        "A vault (or its .bak backup) already exists at this location. "
        "Choose another folder or open the existing vault."
    )
    assert friendly_error(VaultConflictError("x")) == (
        "This vault was changed by another LakayShelter window. "
        "Close this window and open the vault again. Nothing was saved."
    )
    assert friendly_error(VaultWriteError("x")) == (
        "Could not save. Your vault on disk is unchanged. "
        "Check that the drive is connected and not full, then try again."
    )
    assert friendly_error(OSError("d")) == "Unexpected error. Your vault on disk is unchanged."


def test_friendly_error_never_leaks_exception_text():
    for exc in (OSError("SECRET-XYZ"), VaultAuthError("SECRET-XYZ"), VaultWriteError("SECRET-XYZ"),
                VaultError("SECRET-XYZ"), RuntimeError("SECRET-XYZ")):
        assert "SECRET-XYZ" not in friendly_error(exc, Path("v.vault"))

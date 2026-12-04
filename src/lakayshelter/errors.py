"""Exception types raised by the LakayShelter engine."""


class VaultError(Exception):
    """Base class for all vault errors."""


class VaultFormatError(VaultError):
    """Not a vault file, or its header is broken."""


class VaultAuthError(VaultError):
    """Wrong password, or the content is damaged."""


class VaultExistsError(VaultError):
    """A vault already exists where a new one would be created."""


class VaultConflictError(VaultError):
    """The vault changed on disk since it was loaded."""


class BackupError(VaultError):
    """The backup (.bak) could not be written or restored."""


class VaultWriteError(VaultError):
    """The vault could not be saved; the file on disk was left unchanged."""

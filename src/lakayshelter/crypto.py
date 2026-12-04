"""Argon2id key derivation and AES-256-GCM encryption for the vault."""

import base64
import binascii
import os
import unicodedata
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from lakayshelter.errors import VaultAuthError, VaultFormatError

SALT_LEN = 16
KEY_LEN = 32
NONCE_LEN = 12
MIN_MEMORY_KIB = 65536
MAX_MEMORY_KIB = 2097152  # 2 GiB
MAX_ITERATIONS = 64
MAX_LANES = 64


@dataclass(frozen=True)
class KdfParams:
    salt: bytes
    memory_kib: int = 524288
    iterations: int = 6
    lanes: int = 4

    def __post_init__(self) -> None:
        if not isinstance(self.salt, bytes) or len(self.salt) != SALT_LEN:
            raise ValueError(f"salt must be {SALT_LEN} bytes")
        if self.memory_kib < MIN_MEMORY_KIB:
            raise ValueError(f"memory_kib must be at least {MIN_MEMORY_KIB}")
        if self.memory_kib > MAX_MEMORY_KIB:
            raise ValueError(f"memory_kib must be at most {MAX_MEMORY_KIB}")
        if self.iterations < 1:
            raise ValueError("iterations must be at least 1")
        if self.iterations > MAX_ITERATIONS:
            raise ValueError(f"iterations must be at most {MAX_ITERATIONS}")
        if self.lanes < 1:
            raise ValueError("lanes must be at least 1")
        if self.lanes > MAX_LANES:
            raise ValueError(f"lanes must be at most {MAX_LANES}")

    def to_dict(self) -> dict:
        return {
            "salt": base64.b64encode(self.salt).decode("ascii"),
            "memory_kib": self.memory_kib,
            "iterations": self.iterations,
            "lanes": self.lanes,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "KdfParams":
        try:
            salt_b64 = d["salt"]
            memory_kib = d["memory_kib"]
            iterations = d["iterations"]
            lanes = d["lanes"]
            if not isinstance(salt_b64, str):
                raise TypeError("salt must be a string")
            for v in (memory_kib, iterations, lanes):
                if type(v) is not int:
                    raise TypeError("KDF numeric values must be integers")
            salt = base64.b64decode(salt_b64, validate=True)
            return cls(
                salt=salt, memory_kib=memory_kib, iterations=iterations, lanes=lanes
            )
        except (KeyError, TypeError, ValueError, binascii.Error) as exc:
            raise VaultFormatError("Invalid key derivation parameters.") from exc


def new_kdf_params() -> KdfParams:
    return KdfParams(salt=os.urandom(SALT_LEN))


def derive_key(password: str, params: KdfParams) -> bytes:
    try:
        pw = unicodedata.normalize("NFC", password).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Password contains invalid characters.") from exc
    kdf = Argon2id(
        salt=params.salt,
        length=KEY_LEN,
        iterations=params.iterations,
        lanes=params.lanes,
        memory_cost=params.memory_kib,
    )
    return kdf.derive(pw)


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(NONCE_LEN)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    if len(nonce) != NONCE_LEN:
        raise VaultAuthError("Wrong password, or the vault is damaged.")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise VaultAuthError("Wrong password, or the vault is damaged.") from exc

"""Recognize and verify seed phrase / private key formats (offline, no secrets logged)."""

from __future__ import annotations

import hashlib
import re
import string
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}
_XRP_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
_XRP_INDEX = {c: i for i, c in enumerate(_XRP_ALPHABET)}
_BIP39_COUNTS = (12, 15, 18, 21, 24)
_XPRV_VERSION = bytes.fromhex("0488ADE4")
# Longest legitimate single token is an xprv (111 chars); cap to bound decode cost.
_MAX_TOKEN_LEN = 128
_HEX_DIGITS = frozenset(string.hexdigits)
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


@dataclass(frozen=True)
class Detection:
    """Result of `detect`.

    `normalized` is the canonical form of the secret and is meant to be stored
    only when `kind` is not None. When `kind` is None it is the input exactly
    as given (not stripped, case and whitespace untouched), so a forced
    "other" save keeps a case- and whitespace-sensitive secret intact.
    It holds the secret, so it is hidden from repr.
    """

    kind: str | None
    normalized: str = field(repr=False)
    message: str


def base58_decode(s: str) -> bytes:
    n = 0
    for c in s:
        try:
            n = n * 58 + _B58_INDEX[c]
        except KeyError:
            raise ValueError("Invalid Base58 character.") from None
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def _xrp_base58check_decode(s: str) -> bytes:
    n = 0
    for c in s:
        try:
            n = n * 58 + _XRP_INDEX[c]
        except KeyError:
            raise ValueError("Invalid Base58 character.") from None
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(s) - len(s.lstrip(_XRP_ALPHABET[0]))) + body
    return _split_checksum(raw)


def base58check_decode(s: str) -> bytes:
    return _split_checksum(base58_decode(s))


def _split_checksum(raw: bytes) -> bytes:
    if len(raw) < 5:
        raise ValueError("Base58Check data too short.")
    payload, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        raise ValueError("Base58Check checksum mismatch.")
    return payload


@lru_cache(maxsize=1)
def _wordlist() -> tuple[tuple[str, ...], dict[str, int]]:
    text = (resources.files("lakayshelter") / "wordlists" / "english.txt").read_text(
        encoding="utf-8"
    )
    words = tuple(line.strip() for line in text.splitlines() if line.strip())
    if len(words) != 2048:
        raise RuntimeError("BIP39 word list is corrupt.")
    return words, {w: i for i, w in enumerate(words)}


def _valid_secp256k1_key(key: bytes) -> bool:
    return 0 < int.from_bytes(key, "big") < _SECP256K1_N


def _solana_keypair_ok(raw: bytes) -> bool:
    # Solana secret keys are seed(32) + Ed25519 public key(32): the halves must match.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    pub = Ed25519PrivateKey.from_private_bytes(raw[:32]).public_key().public_bytes_raw()
    return pub == raw[32:]


def _check_bip39(words: list[str], normalized: str) -> Detection:
    _, index = _wordlist()
    if len(words) not in _BIP39_COUNTS:
        return Detection(None, normalized, "Unrecognized format.")
    bits = 0
    for w in words:
        i = index.get(w)
        if i is None:
            return Detection(None, normalized, f"Word '{w}' is not in the BIP39 English list.")
        bits = (bits << 11) | i
    total = len(words) * 11
    cs_len = len(words) // 3
    ent_len = total - cs_len
    entropy = (bits >> cs_len).to_bytes(ent_len // 8, "big")
    expected = hashlib.sha256(entropy).digest()[0] >> (8 - cs_len)
    if (bits & ((1 << cs_len) - 1)) != expected:
        return Detection(None, normalized, "Checksum is invalid — check for a typo.")
    return Detection(
        f"bip39-{len(words)}", normalized, f"Valid BIP39 phrase ({len(words)} words)."
    )


def _check_token(token: str) -> Detection:
    unrecognized = Detection(None, token, "Unrecognized format.")
    if not token or len(token) > _MAX_TOKEN_LEN:
        return unrecognized

    if (
        len(token) == 66
        and token[:2] in ("0x", "0X")
        and all(c in _HEX_DIGITS for c in token[2:])
    ):
        low = token[2:].lower()
        if not _valid_secp256k1_key(bytes.fromhex(low)):
            return unrecognized
        return Detection(
            "evm", "0x" + low, "Valid EVM private key (Ethereum and compatible chains)."
        )

    if len(token) == 64 and all(c in _HEX_DIGITS for c in token):
        low = token.lower()
        if not _valid_secp256k1_key(bytes.fromhex(low)):
            return Detection(None, token, "Unrecognized format.")
        return Detection("hex-64", low, "Valid 64-character hex private key.")

    try:
        payload = base58check_decode(token)
    except ValueError:
        payload = None

    if payload is not None:
        if payload[:1] == b"\x80" and len(payload) == 33:
            if not _valid_secp256k1_key(payload[1:33]):
                return unrecognized
            return Detection("wif", token, "Valid WIF private key.")
        if payload[:1] == b"\x80" and len(payload) == 34 and payload[33] == 0x01:
            if not _valid_secp256k1_key(payload[1:33]):
                return unrecognized
            return Detection("wif-compressed", token, "Valid compressed WIF private key.")
        if len(payload) == 78 and payload[:4] == _XPRV_VERSION:
            # Key data (offset 45) is 0x00 + 32-byte private key.
            if payload[45] != 0 or not _valid_secp256k1_key(payload[46:]):
                return unrecognized
            return Detection("xprv", token, "Valid extended private key (xprv).")
        if len(payload) == 39 and payload[:2] in (b"\x01\x42", b"\x01\x43"):
            return Detection("bip38", token, "Valid BIP38 encrypted key.")
        return unrecognized

    if token[:1] == "s":
        try:
            xrp = _xrp_base58check_decode(token)
        except ValueError:
            xrp = None
        if xrp is not None and (
            (len(xrp) == 17 and xrp[0] == 0x21)
            or (len(xrp) == 19 and xrp[:3] == b"\x01\xe1\x4b")
        ):
            return Detection("xrp-seed", token, "Valid XRP family seed.")

    try:
        raw = base58_decode(token)
    except ValueError:
        return unrecognized
    if len(raw) == 64 and _solana_keypair_ok(raw):
        return Detection("solana", token, "Valid Solana private key (64 bytes).")
    return unrecognized


def detect(secret: str) -> Detection:
    """Identify the format of `secret`. Never raises on bad input."""
    stripped = secret.strip()
    if re.search(r"\s", stripped):
        normalized = " ".join(stripped.lower().split())
        result = _check_bip39(normalized.split(" "), normalized)
    else:
        result = _check_token(stripped)
    if result.kind is None:
        return Detection(None, secret, result.message)
    return result

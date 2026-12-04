import hashlib
import json
from importlib import resources
from pathlib import Path

import pytest

from lakayshelter.validation import (
    Detection,
    base58_decode,
    base58check_decode,
    detect,
)

# --- Independent helpers (deliberately not shared with the implementation) ---

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out


def b58check_encode(payload: bytes) -> str:
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return b58encode(payload + chk)


def mnemonic_from_entropy(entropy: bytes, words: list[str]) -> str:
    bits = "".join(f"{b:08b}" for b in entropy)
    cs = len(entropy) * 8 // 32
    digest = hashlib.sha256(entropy).digest()
    bits += "".join(f"{b:08b}" for b in digest)[:cs]
    return " ".join(words[int(bits[i : i + 11], 2)] for i in range(0, len(bits), 11))


# --- Vectors from official local copies ---

WORDLIST = (
    Path(__file__).resolve().parent.parent / "src" / "lakayshelter" / "wordlists" / "english.txt"
).read_text(encoding="utf-8").split("\n")[:2048]

_VECTORS_PATH = Path(__file__).parent / "data" / "bip39_vectors.json"

# BIP39 vectors (trezor/python-mnemonic vectors.json, "english" entries), inlined.
SEED12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
SEED12_B = "legal winner thank year wave sausage worth useful legal winner thank yellow"
SEED18 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent"
SEED24_ART = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
SEED24_B = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
# The trezor vectors file has no 15/21-word entries: these are built from entropy
# by the independent helper above (which is itself checked against the file).
SEED15 = mnemonic_from_entropy(bytes([0x7F] * 20), WORDLIST)
SEED21 = mnemonic_from_entropy(bytes([0x7F] * 28), WORDLIST)

# BIP32 test vector 1, chain m
XPRV_V1 = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
# BIP38 test 1, no compression, no EC multiply
BIP38_V1 = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg"

WIF_KEY = bytes.fromhex("0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d")
WIF_U = b58check_encode(b"\x80" + WIF_KEY)
WIF_C = b58check_encode(b"\x80" + WIF_KEY + b"\x01")
HEX64 = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d"


def test_wordlist_integrity():
    raw = (resources.files("lakayshelter") / "wordlists" / "english.txt").read_bytes()
    assert raw.count(b"\n") == 2048
    assert hashlib.sha256(raw).hexdigest() == (
        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
    )


def test_wif_example_matches_bitcoin_wiki():
    assert WIF_U == "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"


def test_helper_and_inlined_vectors_match_official_file():
    entries = json.loads(_VECTORS_PATH.read_text(encoding="utf-8"))["english"]
    mnemonics = {e[1] for e in entries}
    for phrase in (SEED12, SEED12_B, SEED18, SEED24_ART, SEED24_B):
        assert phrase in mnemonics
    for entropy_hex, mnemonic, _seed, _xprv in entries:
        assert mnemonic_from_entropy(bytes.fromhex(entropy_hex), WORDLIST) == mnemonic


@pytest.mark.parametrize(
    "phrase,kind",
    [
        (SEED12, "bip39-12"),
        (SEED12_B, "bip39-12"),
        (SEED15, "bip39-15"),
        (SEED18, "bip39-18"),
        (SEED21, "bip39-21"),
        (SEED24_ART, "bip39-24"),
        (SEED24_B, "bip39-24"),
    ],
)
def test_valid_bip39(phrase, kind):
    d = detect(phrase)
    assert d.kind == kind
    assert d.normalized == phrase
    assert d.message == f"Valid BIP39 phrase ({kind.split('-')[1]} words)."


def test_bip39_bad_checksum():
    d = detect("abandon " * 11 + "abandon")
    assert d.kind is None
    assert d.message == "Checksum is invalid — check for a typo."


def test_hello_x12_rejected():
    assert detect(" ".join(["hello"] * 12)).kind is None


def test_unknown_word_message():
    words = SEED12.split()
    d = detect("xyzzy " + " ".join(words[1:]))
    assert d.kind is None
    assert d.message == "Word 'xyzzy' is not in the BIP39 English list."


def test_wrong_word_count_rejected():
    assert detect(" ".join(SEED12.split()[:11])).kind is None
    assert detect(SEED12 + " abandon").kind is None


def test_messy_input_normalized():
    d = detect("  ABANDON abandon\nabandon  abandon abandon abandon abandon abandon abandon abandon abandon About \n")
    assert d.kind == "bip39-12" and d.normalized == SEED12


@pytest.mark.parametrize(
    "key,kind",
    [
        (WIF_U, "wif"),
        (WIF_C, "wif-compressed"),
        (XPRV_V1, "xprv"),
        (BIP38_V1, "bip38"),
        (HEX64, "hex-64"),
    ],
)
def test_valid_keys(key, kind):
    d = detect(key)
    assert d.kind == kind
    assert d.normalized == key
    assert d.message.startswith("Valid ")


def test_single_token_keeps_case_and_surrounding_whitespace_stripped():
    d = detect("  " + WIF_U + "\n")
    assert d.kind == "wif" and d.normalized == WIF_U


def test_hex_uppercase_normalized_to_lowercase():
    d = detect(HEX64.upper())
    assert d.kind == "hex-64" and d.normalized == HEX64


def test_wif_bad_checksum():
    last = WIF_U[-1]
    other = "2" if last != "2" else "3"
    d = detect(WIF_U[:-1] + other)
    assert d.kind is None


def test_wif_wrong_length_or_flag_rejected():
    assert detect(b58check_encode(b"\x80" + WIF_KEY + b"\x02")).kind is None
    assert detect(b58check_encode(b"\x80" + WIF_KEY[:-1])).kind is None
    assert detect(b58check_encode(b"\x81" + WIF_KEY)).kind is None


def test_xprv_wrong_version_rejected():
    payload = base58check_decode(XPRV_V1)
    assert detect(b58check_encode(bytes.fromhex("0488B21E") + payload[4:])).kind is None


def test_bip38_prefix_0143_accepted_and_other_rejected():
    payload = base58check_decode(BIP38_V1)
    assert len(payload) == 39 and payload[:2] == b"\x01\x42"
    assert detect(b58check_encode(b"\x01\x43" + payload[2:])).kind == "bip38"
    assert detect(b58check_encode(b"\x01\x44" + payload[2:])).kind is None


def test_hex_zero_rejected():
    assert detect("0" * 64).kind is None


def test_hex_wrong_length_rejected():
    assert detect(HEX64[:-1]).kind is None
    assert detect(HEX64 + "0").kind is None


def _solana_bytes(seed: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    return seed + pub


def test_solana_valid_keypair():
    key = _solana_bytes(bytes(range(32)))
    assert len(key) == 64
    d = detect(b58encode(key))
    assert d.kind == "solana" and d.normalized == b58encode(key)


def test_solana_typo_rejected():
    s = b58encode(_solana_bytes(bytes(range(32))))
    mid = len(s) // 2
    other = "2" if s[mid] != "2" else "3"
    assert detect(s[:mid] + other + s[mid + 1 :]).kind is None


def test_solana_wrong_length_and_mismatched_pubkey_rejected():
    key = _solana_bytes(bytes(range(32)))
    assert detect(b58encode(key[:63])).kind is None
    assert detect(b58encode(bytes(range(64)))).kind is None


SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


@pytest.mark.parametrize("value", [0, SECP_N, SECP_N + 1, 2**256 - 1])
def test_out_of_range_private_key_rejected(value):
    key = value.to_bytes(32, "big")
    assert detect(key.hex()).kind is None
    assert detect(b58check_encode(b"\x80" + key)).kind is None
    assert detect(b58check_encode(b"\x80" + key + b"\x01")).kind is None


def test_max_valid_private_key_accepted():
    key = (SECP_N - 1).to_bytes(32, "big")
    assert detect(key.hex()).kind == "hex-64"
    assert detect(b58check_encode(b"\x80" + key)).kind == "wif"


def test_xprv_key_data_must_start_with_zero_byte():
    payload = bytearray(base58check_decode(XPRV_V1))
    assert payload[45] == 0
    payload[45] = 0x02  # a public-key-style prefix
    assert detect(b58check_encode(bytes(payload))).kind is None


def test_wordlist_loader_handles_crlf(monkeypatch):
    from lakayshelter import validation

    raw = (resources.files("lakayshelter") / "wordlists" / "english.txt").read_text(encoding="utf-8")
    crlf = raw.replace("\n", "\r\n")

    class FakeFile:
        def read_text(self, encoding="utf-8"):
            return crlf

    class FakeRoot:
        def __truediv__(self, _):
            return self

        def __getattr__(self, name):
            return getattr(FakeFile(), name)

    monkeypatch.setattr(validation.resources, "files", lambda _pkg: FakeRoot())
    validation._wordlist.cache_clear()
    try:
        assert detect(SEED12).kind == "bip39-12"
    finally:
        monkeypatch.undo()
        validation._wordlist.cache_clear()


def test_garbage():
    assert detect("bonjour").kind is None
    assert detect("").kind is None
    assert detect("   \n ").kind is None
    assert detect("bonjour").message == "Unrecognized format."


def test_detection_is_frozen():
    d = detect("bonjour")
    assert isinstance(d, Detection)
    with pytest.raises(Exception):
        d.kind = "wif"  # type: ignore[misc]


def test_base58_roundtrip_and_leading_zeros():
    data = b"\x00\x00" + bytes(range(1, 40))
    assert base58_decode(b58encode(data)) == data
    assert base58_decode("") == b""


def test_base58_invalid_character():
    for bad in ("0abc", "Oabc", "Iabc", "labc", "ab c", "é"):
        with pytest.raises(ValueError):
            base58_decode(bad)


def test_base58check_decode_returns_payload_and_rejects_bad_checksum():
    assert base58check_decode(WIF_U) == b"\x80" + WIF_KEY
    with pytest.raises(ValueError):
        base58check_decode(WIF_U[:-1] + ("2" if WIF_U[-1] != "2" else "3"))
    with pytest.raises(ValueError):
        base58check_decode("1")  # too short for a checksum


def test_unrecognized_input_returned_unchanged():
    messy = "  My Pass   Phrase\tWith CASE \n"
    d = detect(messy)
    assert d.kind is None
    assert d.normalized == messy


def test_rejected_hex_returned_unchanged():
    for bad in ("0" * 64, "F" * 64 + " ", " " + "0" * 64 + "\n"):
        d = detect(bad)
        assert d.kind is None
        assert d.normalized == bad


def test_detection_repr_hides_seed():
    d = detect(SEED12)
    assert d.kind == "bip39-12"
    assert "abandon" not in repr(d)


# --- EVM private keys and XRP family seeds ---

HARDHAT0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
_XRP_B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"


def xrp_b58check_encode(payload: bytes) -> str:
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    data = payload + chk
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _XRP_B58[r] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return _XRP_B58[0] * pad + out


def test_evm_key_recognized_and_normalized():
    d = detect(HARDHAT0)
    assert d.kind == "evm"
    assert d.message == "Valid EVM private key (Ethereum and compatible chains)."
    assert d.normalized == HARDHAT0
    upper = detect("0X" + HARDHAT0[2:].upper())
    assert upper.kind == "evm"
    assert upper.normalized == HARDHAT0


def test_evm_key_rejects_out_of_range_and_wrong_length():
    assert detect("0x" + "0" * 64).kind is None
    assert detect(HARDHAT0[:-1]).kind is None
    assert detect("0x" + "f" * 64).kind is None


def test_plain_hex_64_still_hex_64():
    d = detect(HARDHAT0[2:])
    assert d.kind == "hex-64"
    assert d.normalized == HARDHAT0[2:]


def test_xrp_genesis_seed_recognized():
    d = detect("snoPBrXtMeMyMHUVTgbuqAfg1SUTb")
    assert d.kind == "xrp-seed"
    assert d.message == "Valid XRP family seed."
    assert d.normalized == "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"


def test_xrp_seed_with_typo_rejected():
    assert detect("snoPBrXtMeMyMHUVTgbuqAfg1SUTc").kind is None
    assert detect("snoPBrXtMeMyMHUVTgbuqAfg1SUTb"[:-1]).kind is None


def test_xrp_secp256k1_seed_built_independently():
    token = xrp_b58check_encode(b"\x21" + bytes(range(16)))
    assert token.startswith("s")
    assert detect(token).kind == "xrp-seed"


def test_xrp_ed25519_seed_recognized():
    token = xrp_b58check_encode(bytes([0x01, 0xE1, 0x4B]) + bytes(range(1, 17)))
    assert token.startswith("sEd")
    d = detect(token)
    assert d.kind == "xrp-seed"
    assert d.normalized == token


def test_xrp_seed_wrong_prefix_or_length_rejected():
    assert detect(xrp_b58check_encode(b"\x22" + bytes(16))).kind is None
    assert detect(xrp_b58check_encode(b"\x21" + bytes(15))).kind is None


def test_bitcoin_and_xrp_formats_not_confused():
    wif = b58check_encode(b"\x80" + bytes([1] * 32))
    assert detect(wif).kind == "wif"
    assert detect(xrp_b58check_encode(b"\x80" + bytes([1] * 32))).kind is None

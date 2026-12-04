import pytest

from lakayshelter.crypto import (
    KdfParams,
    decrypt,
    derive_key,
    encrypt,
    new_kdf_params,
)
from lakayshelter.errors import VaultAuthError, VaultFormatError


def test_roundtrip(fast_kdf):
    k = derive_key("correct horse battery", fast_kdf)
    n, c = encrypt(k, b"secret", b"hdr")
    assert decrypt(k, n, c, b"hdr") == b"secret"


def test_derived_key_is_32_bytes(fast_kdf):
    assert len(derive_key("correct horse battery", fast_kdf)) == 32


def test_wrong_key_raises_auth_error(fast_kdf):
    n, c = encrypt(derive_key("password-one-1", fast_kdf), b"s", b"h")
    with pytest.raises(VaultAuthError):
        decrypt(derive_key("password-two-2", fast_kdf), n, c, b"h")


def test_tampered_aad_raises(fast_kdf):
    k = derive_key("correct horse battery", fast_kdf)
    n, c = encrypt(k, b"secret", b"h")
    with pytest.raises(VaultAuthError):
        decrypt(k, n, c, b"h2")


def test_tampered_ciphertext_raises(fast_kdf):
    k = derive_key("correct horse battery", fast_kdf)
    n, c = encrypt(k, b"secret", b"h")
    bad = bytes([c[0] ^ 1]) + c[1:]
    with pytest.raises(VaultAuthError):
        decrypt(k, n, bad, b"h")


def test_bad_nonce_length_raises_auth_error(fast_kdf):
    k = derive_key("correct horse battery", fast_kdf)
    _, c = encrypt(k, b"secret", b"h")
    with pytest.raises(VaultAuthError):
        decrypt(k, b"short", c, b"h")


def test_nonce_is_fresh_each_time(fast_kdf):
    k = derive_key("correct horse battery", fast_kdf)
    n1, c1 = encrypt(k, b"secret", b"h")
    n2, c2 = encrypt(k, b"secret", b"h")
    assert len(n1) == 12 and len(n2) == 12
    assert n1 != n2
    assert c1 != c2


def test_password_unicode_normalized(fast_kdf):
    composed, decomposed = "Mot-de-passe-é", "Mot-de-passe-é"
    assert composed != decomposed
    assert derive_key(composed, fast_kdf) == derive_key(decomposed, fast_kdf)


def test_different_salt_gives_different_key(fast_kdf):
    other = KdfParams(salt=bytes(16), memory_kib=65536, iterations=1, lanes=1)
    assert derive_key("correct horse battery", fast_kdf) != derive_key(
        "correct horse battery", other
    )


def test_new_kdf_params_defaults_and_fresh_salt():
    a, b = new_kdf_params(), new_kdf_params()
    assert (a.memory_kib, a.iterations, a.lanes) == (524288, 6, 4)
    assert len(a.salt) == 16
    assert a.salt != b.salt


def test_kdf_params_reject_weak_memory():
    with pytest.raises(ValueError):
        KdfParams(salt=bytes(16), memory_kib=32768)


@pytest.mark.parametrize(
    "kwargs",
    [{"salt": bytes(15)}, {"salt": bytes(17)}, {"iterations": 0}, {"lanes": 0}],
)
def test_kdf_params_reject_invalid(kwargs):
    base = {"salt": bytes(16)}
    base.update(kwargs)
    with pytest.raises(ValueError):
        KdfParams(**base)


def test_kdf_params_dict_roundtrip(fast_kdf):
    assert KdfParams.from_dict(fast_kdf.to_dict()) == fast_kdf


def test_kdf_to_dict_salt_is_base64_str(fast_kdf):
    d = fast_kdf.to_dict()
    assert isinstance(d["salt"], str)
    assert set(d) == {"salt", "memory_kib", "iterations", "lanes"}


def test_kdf_from_dict_missing_key_is_format_error():
    with pytest.raises(VaultFormatError):
        KdfParams.from_dict({"salt": "AAAA"})


GOOD_SALT = "AAAAAAAAAAAAAAAAAAAAAA=="  # 16 zero bytes


def _d(**over):
    d = {"salt": GOOD_SALT, "memory_kib": 65536, "iterations": 1, "lanes": 1}
    d.update(over)
    return d


@pytest.mark.parametrize(
    "d",
    [
        _d(salt="!!!not base64!!!"),
        _d(salt=123),
        _d(salt="AAAA"),  # decodes to 3 bytes
        _d(memory_kib="65536"),
        _d(memory_kib=1.5),
        _d(memory_kib=True),
        _d(memory_kib=32768),
        _d(iterations=0),
        _d(lanes=None),
        "not a dict",
        None,
    ],
)
def test_kdf_from_dict_invalid_is_format_error(d):
    with pytest.raises(VaultFormatError):
        KdfParams.from_dict(d)


@pytest.mark.parametrize(
    "field,cap",
    [("memory_kib", 2097152), ("iterations", 64), ("lanes", 64)],
)
def test_kdf_upper_bounds(field, cap):
    # At the cap: accepted. Just above: ValueError directly, VaultFormatError via from_dict.
    KdfParams(salt=bytes(16), **{field: cap})
    with pytest.raises(ValueError):
        KdfParams(salt=bytes(16), **{field: cap + 1})
    with pytest.raises(VaultFormatError):
        KdfParams.from_dict(_d(**{field: cap + 1}))

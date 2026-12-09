import base64
import json
import os
import re
import shlex
import uuid

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from util.security.aes import AESCipher
from util.security.secret import convert_secret_key


@pytest.mark.parametrize(
    "config_secret_key, expected_secret_key",
    [
        pytest.param("somesecretkey", b"somesecretkeysomesecretkeysomese", id="Some string"),
        pytest.param(
            "255",
            b"\xff" * 32,
            id="Some int that can be represented as a byte",
        ),
        pytest.param(
            "256",
            b"25625625625625625625625625625625",
            id="Some int that can't be represented as a byte multiple (256 is 100 in hex -> 12 bits)",
        ),
        pytest.param(
            "123e4567-e89b-12d3-a456-426655440000",
            uuid.UUID("123e4567-e89b-12d3-a456-426655440000").bytes * 2,
            id="Some 16bit UUID",
        ),
    ],
)
def test_convert_secret_key(config_secret_key, expected_secret_key):
    converted_secret_key = convert_secret_key(config_secret_key)

    assert len(converted_secret_key) == 32
    assert isinstance(converted_secret_key, bytes)
    assert converted_secret_key == expected_secret_key


@pytest.mark.parametrize(
    "secret_key, encrypted_msg, expected_msg",
    [
        pytest.param(
            "60819670227914197377449333332023941570310823814007397361459893170384762698201",
            "cLJIuEm7radxwXwqoOG/9yXYxWW8JFCvgssBP3fHDatx/ckLrX9fZ4lZVj6WEv0D",
            json.dumps({"password": "password"}).encode("utf-8"),
            id="Test decrypt some existing msg",
        ),
    ],
)
def test_aes_decrypt(secret_key, encrypted_msg, expected_msg):
    converted_secret_key = convert_secret_key(secret_key)
    cipher = AESCipher(converted_secret_key)
    decrypted_msg = cipher.decrypt(encrypted_msg)

    assert decrypted_msg == expected_msg


@pytest.mark.parametrize(
    "secret_key, original_msg",
    [
        pytest.param("somesecretkey", b"some secret message", id="Some string"),
        pytest.param(
            "255",
            b"another secret message",
            id="Some int that can be represented as a byte",
        ),
        pytest.param(
            "256",
            b"yet another secret message",
            id="Some int that can't be represented as a byte multiple (256 is 100 in hex -> 12 bits)",
        ),
        pytest.param(
            "123e4567-e89b-12d3-a456-426655440000",
            b"yet again another secret message",
            id="Some 16bit UUID",
        ),
    ],
)
def test_aes_encrypt_decrypt(secret_key, original_msg):
    converted_secret_key = convert_secret_key(secret_key)
    cipher = AESCipher(converted_secret_key)
    encrypted_msg = cipher.encrypt(original_msg)

    assert cipher.decrypt(encrypted_msg) == original_msg


def _legacy_cbc_encrypt(key, raw):
    """
    Reproduces the AES-CBC format that AESCipher.encrypt wrote before versioned AEAD was added.
    """
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded_data = padder.update(raw) + padder.finalize()
    iv = os.urandom(algorithms.AES.block_size // 8)
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return base64.b64encode(iv + encryptor.update(padded_data) + encryptor.finalize())


def _cipher(config_secret_key="somesecretkey"):
    """
    Builds an AESCipher the way data.users does: the converted key for legacy CBC values and the
    full configured SECRET_KEY for the key derivation of new values.
    """
    return AESCipher(convert_secret_key(config_secret_key), config_secret_key)


def _split(encrypted):
    """
    Splits a new-format value into its (version, nonce, ciphertext+tag) parts.
    """
    version, payload = encrypted.decode("ascii").split(".", 1)
    decoded = base64.b64decode(payload, validate=True)
    return version.encode("ascii"), decoded[:12], decoded[12:]


def _hkdf(secret, info=b"quay-aes-cipher-aes-256-gcm-v1"):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(secret)


def test_aes_encrypt_writes_versioned_aead_format():
    encrypted = _cipher().encrypt(b"some secret message")

    assert isinstance(encrypted, bytes)
    assert encrypted.startswith(b"v1.")
    # "." is outside the standard and the URL-safe base64 alphabets, so a legacy AES-CBC value can
    # never be mistaken for a versioned one.
    assert re.fullmatch(rb"v1\.[A-Za-z0-9+/]+={0,2}", encrypted)


@pytest.mark.parametrize("message", [b"", b"x", b"some secret message", b"\xff" * 300])
def test_aes_encrypted_value_survives_shells_make_and_compose(message):
    # The value is the user-facing encrypted password that gets pasted, unquoted or quoted, into
    # `docker login`, CI variables, Makefiles and compose files.
    for _ in range(50):
        value = _cipher().encrypt(message).decode("ascii")

        for metacharacter in ("$", "`", "\\", '"', "'", " ", "\t", "\n", "!", "&", ";", "|", "#"):
            assert metacharacter not in value
        # shlex.quote returns its input untouched only when no shell quoting is needed at all.
        assert shlex.quote(value) == value


def test_aes_encrypt_uses_fresh_nonce():
    cipher = _cipher()

    assert cipher.encrypt(b"same message") != cipher.encrypt(b"same message")


def test_aes_new_format_key_is_derived_from_the_full_secret_key():
    config_secret_key = "a-configured-secret-key-that-is-longer-than-32-bytes"
    key = convert_secret_key(config_secret_key)
    version, nonce, ct = _split(_cipher(config_secret_key).encrypt(b"some secret message"))
    assert version == b"v1"

    # The ciphertext does not open under the converted key, nor under the raw SECRET_KEY bytes.
    for wrong_key in (key, config_secret_key.encode("utf-8")[:32]):
        with pytest.raises(InvalidTag):
            AESGCM(wrong_key).decrypt(nonce, ct, b"v1")

    # It does open under HKDF over the *full* configured SECRET_KEY (positive control: proves the
    # associated data above was right, so the failures are about the key), and not under HKDF over
    # the truncated and cycled converted key.
    derived = _hkdf(config_secret_key.encode("utf-8"))
    assert AESGCM(derived).decrypt(nonce, ct, b"v1") == b"some secret message"
    with pytest.raises(InvalidTag):
        AESGCM(_hkdf(key)).decrypt(nonce, ct, b"v1")


def test_aes_new_format_depends_on_the_whole_secret_key():
    # These two keys convert to the same 32 bytes (the converted key keeps only the first 32).
    first = "0123456789abcdef0123456789abcdef-first"
    second = "0123456789abcdef0123456789abcdef-second"
    assert convert_secret_key(first) == convert_secret_key(second)

    encrypted = _cipher(first).encrypt(b"some secret message")

    with pytest.raises(ValueError, match="authentication"):
        _cipher(second).decrypt(encrypted)


def test_aes_new_format_binds_the_version_as_associated_data():
    nonce = os.urandom(12)
    forged = base64.b64encode(
        nonce + AESGCM(_hkdf(b"somesecretkey")).encrypt(nonce, b"x", b"another version")
    ).decode("ascii")

    with pytest.raises(ValueError, match="authentication"):
        _cipher().decrypt("v1." + forged)


@pytest.mark.parametrize("as_str", [False, True])
def test_aes_new_format_decrypts_from_bytes_or_str(as_str):
    cipher = _cipher()
    encrypted = cipher.encrypt(b"some secret message")
    if as_str:
        encrypted = encrypted.decode("ascii")

    assert cipher.decrypt(encrypted) == b"some secret message"


def test_aes_without_separate_secret_derives_from_the_given_key():
    key = convert_secret_key("somesecretkey")
    version, nonce, ct = _split(AESCipher(key).encrypt(b"some secret message"))

    assert AESGCM(_hkdf(key)).decrypt(nonce, ct, b"v1") == b"some secret message"


@pytest.mark.parametrize(
    "secret_key", ["somesecretkey", "255", "123e4567-e89b-12d3-a456-426655440000"]
)
@pytest.mark.parametrize("message", [b"", b"x", b"a" * 15, b"b" * 16, b"c" * 17, b"d" * 1000])
def test_aes_decrypts_legacy_cbc_values(secret_key, message):
    key = convert_secret_key(secret_key)
    legacy = _legacy_cbc_encrypt(key, message)

    assert not legacy.startswith(b"v1.")
    assert _cipher(secret_key).decrypt(legacy) == message
    assert _cipher(secret_key).decrypt(legacy.decode("ascii")) == message


def test_aes_rejects_tampered_ciphertext():
    cipher = _cipher()
    encrypted = cipher.encrypt(b"some secret message").decode("ascii")
    payload = bytearray(base64.b64decode(encrypted[len("v1.") :]))

    # Flip a bit in the nonce, the ciphertext body and the tag: GCM must reject every one of them
    # with an authentication failure (AES-CBC would silently return garbage or a padding error).
    for index in (0, 12, len(payload) - 1):
        tampered = bytearray(payload)
        tampered[index] ^= 0x01
        value = "v1." + base64.b64encode(bytes(tampered)).decode("ascii")
        with pytest.raises(ValueError, match="authentication") as excinfo:
            cipher.decrypt(value)
        assert isinstance(excinfo.value.__cause__, InvalidTag)


@pytest.mark.parametrize(
    "value, message",
    [
        pytest.param("v1.", "malformed", id="empty payload"),
        pytest.param("v1.AAAA", "malformed", id="shorter than nonce and tag"),
        pytest.param("v1.not base64 at all!", "malformed", id="not base64"),
        pytest.param(
            "v9.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "version", id="version"
        ),
        pytest.param(
            "v1$$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", id="old separator"
        ),
    ],
)
def test_aes_rejects_malformed_new_format(value, message):
    with pytest.raises(ValueError, match=message):
        _cipher().decrypt(value)


def test_aes_rejects_value_encrypted_under_other_key():
    encrypted = _cipher("one key").encrypt(b"some secret message")

    with pytest.raises(ValueError, match="authentication") as excinfo:
        _cipher("another key").decrypt(encrypted)
    assert isinstance(excinfo.value.__cause__, InvalidTag)


def test_user_authentication_encrypted_password_round_trip_and_legacy_token():
    # app must be imported first: data.users and app import each other.
    import app  # noqa: F401
    from data.users import UserAuthentication

    config_secret_key = (
        "60819670227914197377449333332023941570310823814007397361459893170384762698201"
    )
    authentication = UserAuthentication()
    authentication.secret_key = convert_secret_key(config_secret_key)
    authentication.config_secret_key = config_secret_key

    # Tokens generated by the new code round trip, and are keyed from the full SECRET_KEY.
    encrypted = authentication.encrypt_user_password("somepassword")
    assert authentication._decrypt_user_password(encrypted) == "somepassword"
    version, nonce, ct = _split(encrypted)
    assert json.loads(
        AESGCM(_hkdf(config_secret_key.encode("utf-8"))).decrypt(nonce, ct, b"v1")
    ) == {"password": "somepassword"}

    # A token generated by an earlier version (AES-CBC) still decrypts.
    legacy = "cLJIuEm7radxwXwqoOG/9yXYxWW8JFCvgssBP3fHDatx/ckLrX9fZ4lZVj6WEv0D"
    assert authentication._decrypt_user_password(legacy) == "password"

    # A tampered or non-token value is treated as "not an encrypted password".
    assert authentication._decrypt_user_password(encrypted[:-4] + b"AAAA") is None
    assert authentication._decrypt_user_password("plainpassword") is None

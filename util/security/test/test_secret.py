import base64
import json
import os
import uuid

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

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


def test_aes_encrypt_writes_versioned_aead_format():
    key = convert_secret_key("somesecretkey")
    encrypted = AESCipher(key).encrypt(b"some secret message")

    assert isinstance(encrypted, bytes)
    assert encrypted.startswith(b"v1$$")
    # Plain base64 (the legacy format) can never contain the separator.
    assert encrypted.decode("ascii").isascii()


def test_aes_encrypt_uses_fresh_nonce():
    cipher = AESCipher(convert_secret_key("somesecretkey"))

    assert cipher.encrypt(b"same message") != cipher.encrypt(b"same message")


def test_aes_new_format_key_is_derived_not_raw_secret():
    key = convert_secret_key("somesecretkey")
    encrypted = AESCipher(key).encrypt(b"some secret message")
    decoded = base64.b64decode(encrypted[len(b"v1$$") :])
    nonce, ct = decoded[:12], decoded[12:]

    # The ciphertext must not open under the raw converted secret key.
    with pytest.raises(Exception):
        AESGCM(key).decrypt(nonce, ct, None)


@pytest.mark.parametrize("as_str", [False, True])
def test_aes_new_format_decrypts_from_bytes_or_str(as_str):
    cipher = AESCipher(convert_secret_key("somesecretkey"))
    encrypted = cipher.encrypt(b"some secret message")
    if as_str:
        encrypted = encrypted.decode("ascii")

    assert cipher.decrypt(encrypted) == b"some secret message"


@pytest.mark.parametrize(
    "secret_key", ["somesecretkey", "255", "123e4567-e89b-12d3-a456-426655440000"]
)
@pytest.mark.parametrize("message", [b"", b"x", b"a" * 15, b"b" * 16, b"c" * 17, b"d" * 1000])
def test_aes_decrypts_legacy_cbc_values(secret_key, message):
    key = convert_secret_key(secret_key)
    legacy = _legacy_cbc_encrypt(key, message)

    assert not legacy.startswith(b"v1$$")
    assert AESCipher(key).decrypt(legacy) == message
    assert AESCipher(key).decrypt(legacy.decode("ascii")) == message


def test_aes_rejects_tampered_ciphertext():
    cipher = AESCipher(convert_secret_key("somesecretkey"))
    encrypted = cipher.encrypt(b"some secret message").decode("ascii")
    payload = bytearray(base64.b64decode(encrypted[len("v1$$") :]))

    # Flip a bit in the nonce, the ciphertext body and the tag.
    for index in (0, 12, len(payload) - 1):
        tampered = bytearray(payload)
        tampered[index] ^= 0x01
        value = "v1$$" + base64.b64encode(bytes(tampered)).decode("ascii")
        with pytest.raises(ValueError):
            cipher.decrypt(value)


@pytest.mark.parametrize(
    "value",
    ["v1$$", "v1$$AAAA", "v1$$not base64 at all!", "v9$$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
)
def test_aes_rejects_malformed_new_format(value):
    with pytest.raises(ValueError):
        AESCipher(convert_secret_key("somesecretkey")).decrypt(value)


def test_aes_rejects_value_encrypted_under_other_key():
    encrypted = AESCipher(convert_secret_key("one key")).encrypt(b"some secret message")

    with pytest.raises(ValueError):
        AESCipher(convert_secret_key("another key")).decrypt(encrypted)


def test_user_authentication_encrypted_password_round_trip_and_legacy_token():
    # app must be imported first: data.users and app import each other.
    import app  # noqa: F401
    from data.users import UserAuthentication

    authentication = UserAuthentication()
    authentication.secret_key = convert_secret_key(
        "60819670227914197377449333332023941570310823814007397361459893170384762698201"
    )

    # Tokens generated by the new code round trip.
    encrypted = authentication.encrypt_user_password("somepassword")
    assert authentication._decrypt_user_password(encrypted) == "somepassword"

    # A token generated by an earlier version (AES-CBC) still decrypts.
    legacy = "cLJIuEm7radxwXwqoOG/9yXYxWW8JFCvgssBP3fHDatx/ckLrX9fZ4lZVj6WEv0D"
    assert authentication._decrypt_user_password(legacy) == "password"

    # A tampered or non-token value is treated as "not an encrypted password".
    assert authentication._decrypt_user_password(encrypted[:-4] + b"AAAA") is None
    assert authentication._decrypt_user_password("plainpassword") is None

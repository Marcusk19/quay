import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Values written by AESCipher.encrypt are "<version>.<base64 payload>". The value is handed to users
# as their encrypted password, which they paste into `docker login`, CI variables, Makefiles and
# compose files, so the separator must survive all of those unquoted: "$" does not (shells and
# Make expand it, compose rewrites "$$"). "." is not special in any of them, and it is outside the
# standard and URL-safe base64 alphabets, so the legacy unauthenticated AES-CBC values (plain
# base64) can never contain it.
_SEPARATOR = b"."
_VERSION_GCM = b"v1"
_GCM_NONCE_LENGTH = 12
_GCM_TAG_LENGTH = 16
_GCM_KEY_INFO = b"quay-aes-cipher-aes-256-gcm-v1"


class AESCipher(object):
    """
    Helper class for encrypting and decrypting data via AES.

    New values are encrypted with AES-256-GCM under a key derived from the given key with HKDF.
    Legacy AES-CBC values (no version marker, no authentication) can still be decrypted so that
    values stored by earlier versions keep working.

    The key is the converted SECRET_KEY (see util.security.secret.convert_secret_key), which is
    what the legacy AES-CBC values are encrypted with. It keeps only 32 bytes of the configured
    SECRET_KEY, so the HKDF input for new values is the full configured SECRET_KEY, passed as
    secret_key. Without it, the HKDF input falls back to key.

    References:
        - https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption.html
        - https://cryptography.io/en/latest/hazmat/primitives/padding.html
        - https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions.html#hkdf
    """

    def __init__(self, key, secret_key=None):
        self.bs = 32
        self.key = key
        if secret_key is None:
            self._kdf_input = key
        elif isinstance(secret_key, bytes):
            self._kdf_input = secret_key
        else:
            self._kdf_input = str(secret_key).encode("utf-8")

    def _derive_gcm_key(self):
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=_GCM_KEY_INFO,
        ).derive(self._kdf_input)

    def encrypt(self, raw):
        assert isinstance(raw, bytes)

        nonce = os.urandom(_GCM_NONCE_LENGTH)
        ct = AESGCM(self._derive_gcm_key()).encrypt(nonce, raw, _VERSION_GCM)

        return _VERSION_GCM + _SEPARATOR + base64.b64encode(nonce + ct)

    def decrypt(self, enc):
        """
        Decrypts a value produced by encrypt (or by the legacy AES-CBC implementation).

        Raises ValueError if the value is malformed or, for the authenticated format, has been
        modified or was encrypted under a different key.
        """
        if isinstance(enc, str):
            enc = enc.encode("utf-8")

        if _SEPARATOR in enc:
            version, payload = enc.split(_SEPARATOR, 1)
            if version != _VERSION_GCM:
                raise ValueError("Invalid encrypted value: unknown version")

            return self._decrypt_gcm(payload)

        return self._decrypt_legacy_cbc(enc)

    def _decrypt_gcm(self, payload):
        try:
            decoded = base64.b64decode(payload, validate=True)
        except binascii.Error as ex:
            raise ValueError("Invalid encrypted value: malformed") from ex

        if len(decoded) < _GCM_NONCE_LENGTH + _GCM_TAG_LENGTH:
            raise ValueError("Invalid encrypted value: malformed")

        nonce = decoded[:_GCM_NONCE_LENGTH]
        ct = decoded[_GCM_NONCE_LENGTH:]
        try:
            return AESGCM(self._derive_gcm_key()).decrypt(nonce, ct, _VERSION_GCM)
        except InvalidTag as ex:
            raise ValueError("Invalid encrypted value: authentication failed") from ex

    def _decrypt_legacy_cbc(self, enc):
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        enc = base64.b64decode(enc)

        iv = enc[: algorithms.AES.block_size // 8]

        cipher = Cipher(algorithms.AES(self.key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        decrypted_padded_data = (
            decryptor.update(enc[algorithms.AES.block_size // 8 :]) + decryptor.finalize()
        )

        return unpadder.update(decrypted_padded_data) + unpadder.finalize()

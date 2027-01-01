from __future__ import annotations

import base64

from qrcf.core.exceptions import AuthenticationError, EncodingError
from qrcf.key_management.password_protection import (
    DEFAULT_PBKDF2_ITERATIONS,
    derive_key_from_password,
)
from qrcf.key_management.secure_random import generate_nonce, generate_salt
from qrcf.symmetric import aes_gcm

_MAGIC = b"QRCF1"
_TAG_RAW = b"K"
_TAG_PASSWORD = b"P"
_SALT_SIZE = 16
_NONCE_SIZE = 12
_TAG_SIZE = 16
_WRAPPING_KEY_SIZE = 32


def export_key(key: bytes) -> str:
    payload = _MAGIC + _TAG_RAW + key
    return base64.urlsafe_b64encode(payload).decode("ascii")


def import_key(data: str) -> bytes:
    try:
        payload = base64.urlsafe_b64decode(data.encode("ascii"))
    except Exception as exc:
        raise EncodingError("not valid QRCF key data") from exc
    header_len = len(_MAGIC) + 1
    if not payload.startswith(_MAGIC) or payload[len(_MAGIC) : header_len] != _TAG_RAW:
        raise EncodingError("not a raw QRCF key export")
    return payload[header_len:]


def export_key_with_password(
    key: bytes, password: bytes, iterations: int = DEFAULT_PBKDF2_ITERATIONS
) -> str:
    salt = generate_salt(_SALT_SIZE)
    nonce = generate_nonce(_NONCE_SIZE)
    wrapping_key = derive_key_from_password(
        password, salt, iterations, _WRAPPING_KEY_SIZE
    )
    wrapped = aes_gcm.encrypt(wrapping_key, nonce, key)
    payload = (
        _MAGIC
        + _TAG_PASSWORD
        + salt
        + iterations.to_bytes(4, "big")
        + nonce
        + wrapped.tag
        + wrapped.ciphertext
    )
    return base64.urlsafe_b64encode(payload).decode("ascii")


def import_key_with_password(data: str, password: bytes) -> bytes:
    try:
        payload = base64.urlsafe_b64decode(data.encode("ascii"))
    except Exception as exc:
        raise EncodingError("not valid QRCF key data") from exc

    header_len = len(_MAGIC) + 1
    if (
        not payload.startswith(_MAGIC)
        or payload[len(_MAGIC) : header_len] != _TAG_PASSWORD
    ):
        raise EncodingError("not a password-protected QRCF key export")

    offset = header_len
    salt = payload[offset : offset + _SALT_SIZE]
    offset += _SALT_SIZE
    iterations = int.from_bytes(payload[offset : offset + 4], "big")
    offset += 4
    nonce = payload[offset : offset + _NONCE_SIZE]
    offset += _NONCE_SIZE
    tag = payload[offset : offset + _TAG_SIZE]
    offset += _TAG_SIZE
    ciphertext = payload[offset:]

    wrapping_key = derive_key_from_password(
        password, salt, iterations, _WRAPPING_KEY_SIZE
    )
    try:
        return aes_gcm.decrypt(wrapping_key, nonce, ciphertext, tag)
    except AuthenticationError as exc:
        raise AuthenticationError("incorrect password or corrupted key data") from exc

from __future__ import annotations

from qrcf.core.exceptions import AuthenticationError
from qrcf.key_management.kdf import hmac_sha3_256
from qrcf.symmetric.base import constant_time_equal


def compute_tamper_evident_tag(data: bytes, key: bytes) -> bytes:
    return hmac_sha3_256(key, data)


def verify_tamper_evident_tag(data: bytes, key: bytes, tag: bytes) -> bool:
    return constant_time_equal(compute_tamper_evident_tag(data, key), tag)


def try_decrypt(
    cipher_module,
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    associated_data: bytes = b"",
):
    try:
        return cipher_module.decrypt(key, nonce, ciphertext, tag, associated_data)
    except AuthenticationError:
        return None

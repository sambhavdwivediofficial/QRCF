from __future__ import annotations

import base64

from qrcf.core.constants import ALG_AES_256_GCM, ALG_CHACHA20_POLY1305
from qrcf.core.exceptions import EncodingError, UnsupportedAlgorithmError
from qrcf.key_management.secure_random import generate_nonce
from qrcf.symmetric import aes_gcm, chacha20_poly1305

_MAGIC = b"QRCFTXT1"
_ALGO_BYTE = {ALG_AES_256_GCM: 0x01, ALG_CHACHA20_POLY1305: 0x02}
_BYTE_ALGO = {v: k for k, v in _ALGO_BYTE.items()}
_CIPHER_MODULES = {ALG_AES_256_GCM: aes_gcm, ALG_CHACHA20_POLY1305: chacha20_poly1305}


def _select_cipher(algorithm: str):
    try:
        return _CIPHER_MODULES[algorithm]
    except KeyError as exc:
        raise UnsupportedAlgorithmError(
            f"unsupported symmetric algorithm: {algorithm}"
        ) from exc


def encrypt_text(
    plaintext: str,
    key: bytes,
    algorithm: str = ALG_AES_256_GCM,
    associated_data: bytes = b"",
) -> str:
    cipher = _select_cipher(algorithm)
    nonce = generate_nonce(12)
    result = cipher.encrypt(key, nonce, plaintext.encode("utf-8"), associated_data)
    payload = (
        _MAGIC
        + bytes([_ALGO_BYTE[algorithm]])
        + nonce
        + result.tag
        + len(associated_data).to_bytes(4, "big")
        + associated_data
        + result.ciphertext
    )
    return base64.urlsafe_b64encode(payload).decode("ascii")


def decrypt_text(blob: str, key: bytes) -> str:
    try:
        payload = base64.urlsafe_b64decode(blob.encode("ascii"))
    except Exception as exc:
        raise EncodingError("not valid QRCF text data") from exc

    if not payload.startswith(_MAGIC):
        raise EncodingError("not a QRCF text export")

    offset = len(_MAGIC)
    algo_byte = payload[offset]
    offset += 1
    algorithm = _BYTE_ALGO.get(algo_byte)
    if algorithm is None:
        raise UnsupportedAlgorithmError(f"unknown algorithm byte: {algo_byte}")

    nonce = payload[offset : offset + 12]
    offset += 12
    tag = payload[offset : offset + 16]
    offset += 16
    aad_len = int.from_bytes(payload[offset : offset + 4], "big")
    offset += 4
    associated_data = payload[offset : offset + aad_len]
    offset += aad_len
    ciphertext = payload[offset:]

    cipher = _select_cipher(algorithm)
    plaintext_bytes = cipher.decrypt(key, nonce, ciphertext, tag, associated_data)
    return plaintext_bytes.decode("utf-8")

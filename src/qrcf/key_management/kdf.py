from __future__ import annotations

from qrcf.core.constants import SHA3_256_RATE_BYTES
from qrcf.primitives.keccak import sha3_256

_OUTPUT_SIZE = 32


def hmac_sha3_256(key: bytes, message: bytes) -> bytes:
    if len(key) > SHA3_256_RATE_BYTES:
        key = sha3_256(key)
    if len(key) < SHA3_256_RATE_BYTES:
        key = key + bytes(SHA3_256_RATE_BYTES - len(key))
    o_key_pad = bytes(k ^ 0x5C for k in key)
    i_key_pad = bytes(k ^ 0x36 for k in key)
    return sha3_256(o_key_pad + sha3_256(i_key_pad + message))


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac_sha3_256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    n = -(-length // _OUTPUT_SIZE)
    t = b""
    okm = b""
    for i in range(1, n + 1):
        t = hmac_sha3_256(prk, t + info + bytes([i]))
        okm += t
    return okm[:length]


def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hkdf_extract(salt, ikm)
    return hkdf_expand(prk, info, length)

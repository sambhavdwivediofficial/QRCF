from __future__ import annotations

from qrcf.core.exceptions import InvalidParameterError
from qrcf.key_management.kdf import hmac_sha3_256

_SHA3_256_OUTPUT_SIZE = 32
DEFAULT_PBKDF2_ITERATIONS = 600_000


def pbkdf2_hmac_sha3_256(
    password: bytes, salt: bytes, iterations: int, dklen: int
) -> bytes:
    if iterations < 1:
        raise InvalidParameterError("iterations must be at least 1")
    if dklen < 1:
        raise InvalidParameterError("dklen must be at least 1")

    def block(index: int) -> bytes:
        u = hmac_sha3_256(password, salt + index.to_bytes(4, "big"))
        result = bytearray(u)
        for _ in range(iterations - 1):
            u = hmac_sha3_256(password, u)
            for i in range(len(result)):
                result[i] ^= u[i]
        return bytes(result)

    blocks_needed = -(-dklen // _SHA3_256_OUTPUT_SIZE)
    output = b""
    for i in range(1, blocks_needed + 1):
        output += block(i)
    return output[:dklen]


def derive_key_from_password(
    password: bytes, salt: bytes, iterations: int, key_size: int
) -> bytes:
    return pbkdf2_hmac_sha3_256(password, salt, iterations, key_size)

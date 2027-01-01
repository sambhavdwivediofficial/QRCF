from __future__ import annotations

from qrcf.core.exceptions import InvalidKeyError, InvalidParameterError


def require_key_size(key: bytes, expected_size: int) -> None:
    if len(key) != expected_size:
        raise InvalidKeyError(f"key must be {expected_size} bytes, got {len(key)}")


def require_nonce_size(nonce: bytes, expected_size: int) -> None:
    if len(nonce) != expected_size:
        raise InvalidParameterError(
            f"nonce must be {expected_size} bytes, got {len(nonce)}"
        )


def constant_time_equal(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    return result == 0

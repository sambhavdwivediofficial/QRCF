from __future__ import annotations

from qrcf.core.exceptions import InvalidParameterError
from qrcf.security_analysis.collision_analysis import (
    birthday_bound_collision_probability,
)


def key_space_bits(key_size_bytes: int) -> int:
    if key_size_bytes < 1:
        raise InvalidParameterError("key_size_bytes must be at least 1")
    return key_size_bytes * 8


def nonce_reuse_probability(nonce_size_bytes: int, number_of_messages: int) -> float:
    if nonce_size_bytes < 1:
        raise InvalidParameterError("nonce_size_bytes must be at least 1")
    return birthday_bound_collision_probability(
        nonce_size_bytes * 8, number_of_messages
    )

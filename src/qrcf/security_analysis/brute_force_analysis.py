from __future__ import annotations

from qrcf.core.exceptions import InvalidParameterError


def keyspace_size(key_size_bits: int) -> int:
    if key_size_bits < 1:
        raise InvalidParameterError("key_size_bits must be at least 1")
    return 2**key_size_bits


def expected_attempts_to_recover(key_size_bits: int) -> float:
    return keyspace_size(key_size_bits) / 2


def estimated_seconds_to_recover(
    key_size_bits: int, attempts_per_second: float
) -> float:
    if attempts_per_second <= 0:
        raise InvalidParameterError("attempts_per_second must be positive")
    return expected_attempts_to_recover(key_size_bits) / attempts_per_second


def estimated_years_to_recover(key_size_bits: int, attempts_per_second: float) -> float:
    return estimated_seconds_to_recover(key_size_bits, attempts_per_second) / (
        60 * 60 * 24 * 365.25
    )

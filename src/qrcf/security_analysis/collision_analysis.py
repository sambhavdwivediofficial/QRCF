from __future__ import annotations

from qrcf.core.exceptions import InvalidParameterError


def birthday_bound_collision_probability(
    output_size_bits: int, number_of_samples: int
) -> float:
    if output_size_bits < 1:
        raise InvalidParameterError("output_size_bits must be at least 1")
    if number_of_samples < 0:
        raise InvalidParameterError("number_of_samples must not be negative")
    space = 2**output_size_bits
    if number_of_samples > space:
        return 1.0
    probability_no_collision = 1.0
    for i in range(number_of_samples):
        probability_no_collision *= (space - i) / space
        if probability_no_collision <= 0:
            return 1.0
    return 1.0 - probability_no_collision


def samples_for_fifty_percent_collision_chance(output_size_bits: int) -> int:
    if output_size_bits < 1:
        raise InvalidParameterError("output_size_bits must be at least 1")
    return round(1.1774 * (2 ** (output_size_bits / 2)))

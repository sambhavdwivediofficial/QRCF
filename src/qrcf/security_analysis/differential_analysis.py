from __future__ import annotations

from qrcf.core.exceptions import InvalidParameterError


def avalanche_effect(transform, input_data: bytes, max_bits: int = 0) -> float:
    if len(input_data) == 0:
        raise InvalidParameterError("input_data must not be empty")
    baseline = transform(input_data)
    total_bits = len(input_data) * 8
    bits_to_test = (
        range(total_bits) if max_bits <= 0 else range(min(max_bits, total_bits))
    )
    fractions = []
    for bit_index in bits_to_test:
        byte_index, bit_offset = divmod(bit_index, 8)
        mutated = bytearray(input_data)
        mutated[byte_index] ^= 1 << bit_offset
        output = transform(bytes(mutated))
        if len(output) != len(baseline):
            raise InvalidParameterError(
                "transform must return output of a fixed length"
            )
        differing = sum(bin(a ^ b).count("1") for a, b in zip(baseline, output))
        fractions.append(differing / (len(baseline) * 8))
    return sum(fractions) / len(fractions)

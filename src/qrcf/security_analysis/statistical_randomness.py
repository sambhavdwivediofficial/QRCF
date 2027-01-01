from __future__ import annotations

import math

from qrcf.core.exceptions import InvalidParameterError


def monobit_frequency_test(data: bytes) -> float:
    if len(data) == 0:
        raise InvalidParameterError("data must not be empty")
    bits = []
    for byte in data:
        for i in range(8):
            bits.append(1 if (byte >> i) & 1 else -1)
    n = len(bits)
    s = abs(sum(bits)) / math.sqrt(n)
    return math.erfc(s / math.sqrt(2))


def runs_test(data: bytes) -> float:
    if len(data) == 0:
        raise InvalidParameterError("data must not be empty")
    bits = []
    for byte in data:
        for i in range(8):
            bits.append((byte >> i) & 1)
    n = len(bits)
    pi = sum(bits) / n
    if abs(pi - 0.5) >= (2 / math.sqrt(n)):
        return 0.0
    runs = 1
    for i in range(1, n):
        if bits[i] != bits[i - 1]:
            runs += 1
    numerator = abs(runs - 2 * n * pi * (1 - pi))
    denominator = 2 * math.sqrt(2 * n) * pi * (1 - pi)
    return math.erfc(numerator / denominator)


def byte_chi_square_statistic(data: bytes) -> float:
    if len(data) < 256:
        raise InvalidParameterError(
            "at least 256 bytes are required for a meaningful chi-square test"
        )
    observed = [0] * 256
    for b in data:
        observed[b] += 1
    expected = len(data) / 256
    return sum(((o - expected) ** 2) / expected for o in observed)

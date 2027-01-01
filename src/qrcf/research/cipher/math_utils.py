from __future__ import annotations

from qrcf.core.exceptions import InvalidParameterError
from qrcf.primitives.keccak import shake256


def sample_uniform_poly(seed: bytes, domain: bytes, degree: int, modulus: int) -> list:
    if modulus >= (1 << 14):
        raise InvalidParameterError("modulus too large for 14-bit rejection sampling")
    stream = shake256(seed + domain, 8 * degree)
    coeffs = [0] * degree
    i = 0
    j = 0
    extra = 0
    while j < degree:
        if i + 1 >= len(stream):
            extra += 1
            stream += shake256(seed + domain + bytes([extra]), 8 * degree)
        chunk = stream[i] | (stream[i + 1] << 8)
        value = chunk & 0x3FFF
        if value < modulus:
            coeffs[j] = value
            j += 1
        i += 2
    return coeffs


def sample_small_poly(
    seed: bytes, domain: bytes, degree: int, modulus: int, eta: int
) -> list:
    stream = shake256(seed + domain, degree * eta // 2 + 8)
    acc = int.from_bytes(stream, "little")
    mask1 = (1 << eta) - 1
    mask2 = (1 << (2 * eta)) - 1
    coeffs = [0] * degree
    for i in range(degree):
        chunk = acc & mask2
        a = bin(chunk & mask1).count("1")
        b = bin((chunk >> eta) & mask1).count("1")
        acc >>= 2 * eta
        coeffs[i] = (a - b) % modulus
    return coeffs


def encode_message(message: bytes, degree: int, modulus: int) -> list:
    if len(message) * 8 != degree:
        raise InvalidParameterError(f"message must be exactly {degree // 8} bytes")
    bits = []
    for byte in message:
        for i in range(8):
            bits.append((byte >> i) & 1)
    half = modulus // 2
    return [half if bit else 0 for bit in bits]


def decode_message(poly: list, modulus: int) -> bytes:
    quarter = modulus // 4
    half = modulus // 2
    bits = []
    for c in poly:
        c = c % modulus
        distance_to_half = min(abs(c - half), modulus - abs(c - half))
        bits.append(1 if distance_to_half < quarter else 0)
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        if bit:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def encode_poly(poly: list) -> bytes:
    out = bytearray()
    for c in poly:
        out += c.to_bytes(2, "little")
    return bytes(out)


def decode_poly(data: bytes, degree: int) -> list:
    return [int.from_bytes(data[2 * i : 2 * i + 2], "little") for i in range(degree)]

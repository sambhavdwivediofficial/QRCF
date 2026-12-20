from __future__ import annotations

from qrcf.core.constants import (
    KECCAK_STATE_SIZE_BYTES,
    SHA3_256_RATE_BYTES,
    SHA3_512_RATE_BYTES,
    SHAKE128_RATE_BYTES,
    SHAKE256_RATE_BYTES,
)
from qrcf.core.exceptions import InvalidParameterError

_LANE_BITS = 64
_LANE_MASK = (1 << _LANE_BITS) - 1
_NUM_ROUNDS = 24

_ROTATION_OFFSETS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_ROUND_CONSTANTS = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

_NIST_HASH_SUFFIX = 0x06
_NIST_SHAKE_SUFFIX = 0x1F


def _rotate_left(value: int, shift: int) -> int:
    shift %= _LANE_BITS
    if shift == 0:
        return value
    return ((value << shift) | (value >> (_LANE_BITS - shift))) & _LANE_MASK


def _bytes_to_lanes(data: bytes) -> list:
    lanes = [[0] * 5 for _ in range(5)]
    for x in range(5):
        for y in range(5):
            offset = 8 * (x + 5 * y)
            lanes[x][y] = int.from_bytes(data[offset:offset + 8], "little")
    return lanes


def _lanes_to_bytes(lanes: list) -> bytes:
    out = bytearray(KECCAK_STATE_SIZE_BYTES)
    for x in range(5):
        for y in range(5):
            offset = 8 * (x + 5 * y)
            out[offset:offset + 8] = lanes[x][y].to_bytes(8, "little")
    return bytes(out)


def _keccak_f1600(state_bytes: bytes) -> bytes:
    lanes = _bytes_to_lanes(state_bytes)

    for round_index in range(_NUM_ROUNDS):
        column_parity = [
            lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4]
            for x in range(5)
        ]
        theta = [
            column_parity[(x - 1) % 5] ^ _rotate_left(column_parity[(x + 1) % 5], 1)
            for x in range(5)
        ]
        for x in range(5):
            for y in range(5):
                lanes[x][y] ^= theta[x]

        rotated = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                rotated[y][(2 * x + 3 * y) % 5] = _rotate_left(
                    lanes[x][y], _ROTATION_OFFSETS[x][y]
                )

        for x in range(5):
            for y in range(5):
                lanes[x][y] = rotated[x][y] ^ (
                    (~rotated[(x + 1) % 5][y]) & rotated[(x + 2) % 5][y] & _LANE_MASK
                )

        lanes[0][0] ^= _ROUND_CONSTANTS[round_index]

    return _lanes_to_bytes(lanes)


def _pad10_star_1(message: bytes, rate_bytes: int, domain_suffix: int) -> bytes:
    padded = bytearray(message)
    padded.append(domain_suffix)
    while len(padded) % rate_bytes != 0:
        padded.append(0)
    padded[-1] |= 0x80
    return bytes(padded)


def _sponge(message: bytes, rate_bytes: int, domain_suffix: int, output_length: int) -> bytes:
    if output_length < 0:
        raise InvalidParameterError("output_length must not be negative")

    state = bytes(KECCAK_STATE_SIZE_BYTES)
    padded = _pad10_star_1(message, rate_bytes, domain_suffix)

    for offset in range(0, len(padded), rate_bytes):
        block = padded[offset:offset + rate_bytes]
        absorbed = bytes(a ^ b for a, b in zip(state, block)) + state[len(block):]
        state = _keccak_f1600(absorbed)

    output = bytearray()
    while len(output) < output_length:
        output += state[:rate_bytes]
        if len(output) < output_length:
            state = _keccak_f1600(state)
    return bytes(output[:output_length])


def sha3_256(message: bytes) -> bytes:
    """Return the 32-byte SHA3-256 digest of message (FIPS 202)."""
    return _sponge(message, SHA3_256_RATE_BYTES, _NIST_HASH_SUFFIX, 32)


def sha3_512(message: bytes) -> bytes:
    """Return the 64-byte SHA3-512 digest of message (FIPS 202)."""
    return _sponge(message, SHA3_512_RATE_BYTES, _NIST_HASH_SUFFIX, 64)


def shake128(message: bytes, output_length: int) -> bytes:
    """Return output_length bytes of SHAKE128 output for message (FIPS 202)."""
    return _sponge(message, SHAKE128_RATE_BYTES, _NIST_SHAKE_SUFFIX, output_length)


def shake256(message: bytes, output_length: int) -> bytes:
    """Return output_length bytes of SHAKE256 output for message (FIPS 202)."""
    return _sponge(message, SHAKE256_RATE_BYTES, _NIST_SHAKE_SUFFIX, output_length)

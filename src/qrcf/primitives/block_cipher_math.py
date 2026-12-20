from __future__ import annotations

_REDUCTION_POLY = 0x11B


def gf_mul(a: int, b: int) -> int:
    result = 0
    x = a
    y = b
    for _ in range(8):
        if y & 1:
            result ^= x
        high_bit_set = x & 0x80
        x = (x << 1) & 0xFF
        if high_bit_set:
            x ^= _REDUCTION_POLY & 0xFF
        y >>= 1
    return result


def gf_pow(a: int, n: int) -> int:
    result = 1
    base = a
    exponent = n
    while exponent > 0:
        if exponent & 1:
            result = gf_mul(result, base)
        base = gf_mul(base, base)
        exponent >>= 1
    return result


def gf_inverse(a: int) -> int:
    if a == 0:
        return 0
    return gf_pow(a, 254)


def _affine_transform(b: int) -> int:
    result = 0
    for i in range(8):
        bit = (
            ((b >> i) & 1)
            ^ ((b >> ((i + 4) % 8)) & 1)
            ^ ((b >> ((i + 5) % 8)) & 1)
            ^ ((b >> ((i + 6) % 8)) & 1)
            ^ ((b >> ((i + 7) % 8)) & 1)
        )
        result |= bit << i
    return result ^ 0x63


def build_sbox() -> tuple:
    return tuple(_affine_transform(gf_inverse(x)) for x in range(256))


def build_inverse_sbox(sbox: tuple) -> tuple:
    inverse = [0] * 256
    for x, y in enumerate(sbox):
        inverse[y] = x
    return tuple(inverse)


def build_rcon(count: int) -> tuple:
    values = [0x01]
    for _ in range(1, count):
        values.append(gf_mul(values[-1], 0x02))
    return tuple(values)


_MIX_MATRIX = (
    (0x02, 0x03, 0x01, 0x01),
    (0x01, 0x02, 0x03, 0x01),
    (0x01, 0x01, 0x02, 0x03),
    (0x03, 0x01, 0x01, 0x02),
)

_INV_MIX_MATRIX = (
    (0x0E, 0x0B, 0x0D, 0x09),
    (0x09, 0x0E, 0x0B, 0x0D),
    (0x0D, 0x09, 0x0E, 0x0B),
    (0x0B, 0x0D, 0x09, 0x0E),
)


def _apply_matrix(column: list, matrix: tuple) -> list:
    return [
        gf_mul(matrix[row][0], column[0])
        ^ gf_mul(matrix[row][1], column[1])
        ^ gf_mul(matrix[row][2], column[2])
        ^ gf_mul(matrix[row][3], column[3])
        for row in range(4)
    ]


def mix_column(column: list) -> list:
    return _apply_matrix(column, _MIX_MATRIX)


def inv_mix_column(column: list) -> list:
    return _apply_matrix(column, _INV_MIX_MATRIX)

import random

from qrcf.primitives.block_cipher_math import (
    build_inverse_sbox,
    build_rcon,
    build_sbox,
    gf_inverse,
    gf_mul,
    inv_mix_column,
    mix_column,
)

REFERENCE_SBOX_ROWS = [
    "63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76",
    "ca 82 c9 7d fa 59 47 f0 ad d4 a2 af 9c a4 72 c0",
    "b7 fd 93 26 36 3f f7 cc 34 a5 e5 f1 71 d8 31 15",
    "04 c7 23 c3 18 96 05 9a 07 12 80 e2 eb 27 b2 75",
    "09 83 2c 1a 1b 6e 5a a0 52 3b d6 b3 29 e3 2f 84",
    "53 d1 00 ed 20 fc b1 5b 6a cb be 39 4a 4c 58 cf",
    "d0 ef aa fb 43 4d 33 85 45 f9 02 7f 50 3c 9f a8",
    "51 a3 40 8f 92 9d 38 f5 bc b6 da 21 10 ff f3 d2",
    "cd 0c 13 ec 5f 97 44 17 c4 a7 7e 3d 64 5d 19 73",
    "60 81 4f dc 22 2a 90 88 46 ee b8 14 de 5e 0b db",
    "e0 32 3a 0a 49 06 24 5c c2 d3 ac 62 91 95 e4 79",
    "e7 c8 37 6d 8d d5 4e a9 6c 56 f4 ea 65 7a ae 08",
    "ba 78 25 2e 1c a6 b4 c6 e8 dd 74 1f 4b bd 8b 8a",
    "70 3e b5 66 48 03 f6 0e 61 35 57 b9 86 c1 1d 9e",
    "e1 f8 98 11 69 d9 8e 94 9b 1e 87 e9 ce 55 28 df",
    "8c a1 89 0d bf e6 42 68 41 99 2d 0f b0 54 bb 16",
]
REFERENCE_SBOX = tuple(
    int(byte, 16) for row in REFERENCE_SBOX_ROWS for byte in row.split()
)


def test_gf_mul_identity_and_zero():
    assert all(gf_mul(a, 0) == 0 for a in range(256))
    assert all(gf_mul(a, 1) == a for a in range(256))


def test_gf_mul_commutative():
    for a in range(0, 256, 7):
        for b in range(0, 256, 11):
            assert gf_mul(a, b) == gf_mul(b, a)


def test_every_nonzero_element_has_inverse():
    assert all(gf_mul(a, gf_inverse(a)) == 1 for a in range(1, 256))
    assert gf_inverse(0) == 0


def test_sbox_matches_published_table():
    assert build_sbox() == REFERENCE_SBOX


def test_inverse_sbox_undoes_sbox():
    sbox = build_sbox()
    inv_sbox = build_inverse_sbox(sbox)
    assert all(inv_sbox[sbox[x]] == x for x in range(256))


def test_rcon_matches_known_values():
    expected = (
        0x01,
        0x02,
        0x04,
        0x08,
        0x10,
        0x20,
        0x40,
        0x80,
        0x1B,
        0x36,
        0x6C,
        0xD8,
        0xAB,
        0x4D,
    )
    assert build_rcon(14) == expected


def test_mix_column_matches_fips_example():
    assert mix_column([0xDB, 0x13, 0x53, 0x45]) == [0x8E, 0x4D, 0xA1, 0xBC]


def test_mix_column_inverse_roundtrip():
    random.seed(123)
    for _ in range(50):
        col = [random.randrange(256) for _ in range(4)]
        assert inv_mix_column(mix_column(col)) == col
        assert mix_column(inv_mix_column(col)) == col

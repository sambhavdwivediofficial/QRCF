import hashlib
import os

import pytest

from qrcf.primitives import keccak


@pytest.mark.parametrize(
    "length", [0, 1, 55, 56, 71, 72, 135, 136, 167, 168, 500, 4096]
)
def test_sha3_256_matches_hashlib(length):
    data = os.urandom(length)
    assert keccak.sha3_256(data) == hashlib.sha3_256(data).digest()


@pytest.mark.parametrize("length", [0, 1, 71, 72, 73, 500, 4096])
def test_sha3_512_matches_hashlib(length):
    data = os.urandom(length)
    assert keccak.sha3_512(data) == hashlib.sha3_512(data).digest()


@pytest.mark.parametrize("output_length", [16, 32, 64, 168, 200, 500])
def test_shake128_matches_hashlib(output_length):
    data = os.urandom(100)
    assert keccak.shake128(data, output_length) == hashlib.shake_128(data).digest(
        output_length
    )


@pytest.mark.parametrize("output_length", [16, 32, 64, 136, 200, 500])
def test_shake256_matches_hashlib(output_length):
    data = os.urandom(100)
    assert keccak.shake256(data, output_length) == hashlib.shake_256(data).digest(
        output_length
    )


def test_known_nist_messages():
    for msg in (b"", b"abc"):
        assert keccak.sha3_256(msg) == hashlib.sha3_256(msg).digest()
        assert keccak.sha3_512(msg) == hashlib.sha3_512(msg).digest()

from __future__ import annotations

from qrcf.core.exceptions import InvalidKeyError
from qrcf.key_management.secure_random import generate_key
from qrcf.primitives.polynomial_ring import PolynomialRing
from qrcf.research.cipher.math_utils import (
    decode_poly,
    encode_message,
    encode_poly,
    sample_small_poly,
    sample_uniform_poly,
)
from qrcf.research.cipher.parameters import ResearchCipherParameters


def encrypt(
    public_key: bytes, message: bytes, parameters: ResearchCipherParameters
) -> bytes:
    expected_size = 32 + 2 * parameters.degree
    if len(public_key) != expected_size:
        raise InvalidKeyError(
            f"public key must be {expected_size} bytes, got {len(public_key)}"
        )

    ring = PolynomialRing(parameters.degree, parameters.modulus)
    seed_a = public_key[:32]
    b = decode_poly(public_key[32:], parameters.degree)
    a = sample_uniform_poly(seed_a, b"A", parameters.degree, parameters.modulus)

    r = sample_small_poly(
        generate_key(32), b"R", parameters.degree, parameters.modulus, parameters.eta
    )
    e1 = sample_small_poly(
        generate_key(32), b"E1", parameters.degree, parameters.modulus, parameters.eta
    )
    e2 = sample_small_poly(
        generate_key(32), b"E2", parameters.degree, parameters.modulus, parameters.eta
    )

    u = ring.add(ring.ntt_mul(a, r), e1)
    m_poly = encode_message(message, parameters.degree, parameters.modulus)
    v = ring.add(ring.add(ring.ntt_mul(b, r), e2), m_poly)

    return encode_poly(u) + encode_poly(v)

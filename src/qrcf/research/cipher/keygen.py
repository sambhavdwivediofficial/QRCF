from __future__ import annotations

from qrcf.core.types import KeyPair
from qrcf.key_management.secure_random import generate_key
from qrcf.primitives.polynomial_ring import PolynomialRing
from qrcf.research.cipher.math_utils import (
    encode_poly,
    sample_small_poly,
    sample_uniform_poly,
)
from qrcf.research.cipher.parameters import ResearchCipherParameters


def keygen(parameters: ResearchCipherParameters) -> KeyPair:
    ring = PolynomialRing(parameters.degree, parameters.modulus)

    seed_a = generate_key(32)
    a = sample_uniform_poly(seed_a, b"A", parameters.degree, parameters.modulus)

    s = sample_small_poly(
        generate_key(32), b"S", parameters.degree, parameters.modulus, parameters.eta
    )
    e = sample_small_poly(
        generate_key(32), b"E", parameters.degree, parameters.modulus, parameters.eta
    )

    b = ring.add(ring.ntt_mul(a, s), e)

    public_key = seed_a + encode_poly(b)
    private_key = encode_poly(s)
    return KeyPair(
        algorithm=parameters.name, public_key=public_key, private_key=private_key
    )

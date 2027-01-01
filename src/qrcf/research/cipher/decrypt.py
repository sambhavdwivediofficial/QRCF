from __future__ import annotations

from qrcf.core.exceptions import InvalidKeyError, InvalidParameterError
from qrcf.primitives.polynomial_ring import PolynomialRing
from qrcf.research.cipher.math_utils import decode_message, decode_poly
from qrcf.research.cipher.parameters import ResearchCipherParameters


def decrypt(
    private_key: bytes, ciphertext: bytes, parameters: ResearchCipherParameters
) -> bytes:
    expected_key_size = 2 * parameters.degree
    expected_ct_size = 4 * parameters.degree
    if len(private_key) != expected_key_size:
        raise InvalidKeyError(
            f"private key must be {expected_key_size} bytes, got {len(private_key)}"
        )
    if len(ciphertext) != expected_ct_size:
        raise InvalidParameterError(
            f"ciphertext must be {expected_ct_size} bytes, got {len(ciphertext)}"
        )

    ring = PolynomialRing(parameters.degree, parameters.modulus)
    s = decode_poly(private_key, parameters.degree)
    half = expected_ct_size // 2
    u = decode_poly(ciphertext[:half], parameters.degree)
    v = decode_poly(ciphertext[half:], parameters.degree)

    noisy = ring.sub(v, ring.ntt_mul(s, u))
    return decode_message(noisy, parameters.modulus)

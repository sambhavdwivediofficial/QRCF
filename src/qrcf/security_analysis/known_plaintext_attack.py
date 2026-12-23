from __future__ import annotations

from qrcf.core.exceptions import InvalidParameterError


def plaintext_ciphertext_bit_agreement(plaintext: bytes, ciphertext: bytes) -> float:
    if len(plaintext) != len(ciphertext):
        raise InvalidParameterError("plaintext and ciphertext must be the same length")
    if len(plaintext) == 0:
        raise InvalidParameterError("plaintext must not be empty")
    matching_bits = 0
    total_bits = len(plaintext) * 8
    for p_byte, c_byte in zip(plaintext, ciphertext):
        xor = p_byte ^ c_byte
        matching_bits += 8 - bin(xor).count("1")
    return matching_bits / total_bits

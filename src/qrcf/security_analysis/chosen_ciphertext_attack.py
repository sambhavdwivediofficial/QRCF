from __future__ import annotations

from qrcf.core.exceptions import InvalidParameterError


def ciphertext_malleability_resistant(
    decrypt_fn, ciphertext: bytes, max_bits_tested: int = 64
) -> bool:
    if len(ciphertext) == 0:
        raise InvalidParameterError("ciphertext must not be empty")
    total_bits = min(len(ciphertext) * 8, max_bits_tested)
    for bit_index in range(total_bits):
        byte_index, bit_offset = divmod(bit_index, 8)
        mutated = bytearray(ciphertext)
        mutated[byte_index] ^= 1 << bit_offset
        if decrypt_fn(bytes(mutated)) is not None:
            return False
    return True

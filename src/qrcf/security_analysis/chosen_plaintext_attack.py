from __future__ import annotations

from qrcf.core.exceptions import InvalidParameterError


def ciphertext_length_distinguishes_plaintexts(
    encrypt_fn, plaintext_a: bytes, plaintext_b: bytes, trials: int
) -> bool:
    if trials < 1:
        raise InvalidParameterError("trials must be at least 1")
    if len(plaintext_a) != len(plaintext_b):
        return True
    lengths = set()
    for _ in range(trials):
        lengths.add(len(encrypt_fn(plaintext_a)))
        lengths.add(len(encrypt_fn(plaintext_b)))
    return len(lengths) > 1

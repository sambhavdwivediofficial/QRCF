from __future__ import annotations

from qrcf.primitives.secure_entropy import random_bytes


def generate_key(size: int) -> bytes:
    return random_bytes(size)


def generate_nonce(size: int) -> bytes:
    return random_bytes(size)


def generate_salt(size: int = 16) -> bytes:
    return random_bytes(size)

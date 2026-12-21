from __future__ import annotations

from qrcf.primitives.keccak import sha3_256
from qrcf.symmetric.base import constant_time_equal


def compute_integrity_hash(data: bytes) -> bytes:
    return sha3_256(data)


def verify_integrity(data: bytes, expected_hash: bytes) -> bool:
    return constant_time_equal(compute_integrity_hash(data), expected_hash)

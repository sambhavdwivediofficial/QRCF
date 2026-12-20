from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AEADCiphertext:
    algorithm: str
    nonce: bytes
    ciphertext: bytes
    tag: bytes
    associated_data: bytes = b""


@dataclass(frozen=True, slots=True)
class KeyPair:
    algorithm: str
    public_key: bytes
    private_key: bytes


@dataclass(frozen=True, slots=True)
class EncapsulationResult:
    algorithm: str
    ciphertext: bytes
    shared_secret: bytes


@dataclass(frozen=True, slots=True)
class Signature:
    algorithm: str
    signature: bytes

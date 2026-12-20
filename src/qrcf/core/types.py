from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AEADCiphertext:
    """Output of an authenticated symmetric encryption (AES-256-GCM or
    ChaCha20-Poly1305): the pieces needed to decrypt and verify, kept
    separate rather than pre-concatenated so callers can store or
    transmit them however their own format requires."""

    algorithm: str
    nonce: bytes
    ciphertext: bytes
    tag: bytes
    associated_data: bytes = b""


@dataclass(frozen=True, slots=True)
class KeyPair:
    """A public/private key pair for an asymmetric mechanism (a KEM or a
    signature scheme). Which algorithm produced it is recorded explicitly,
    since key material alone does not say what it is for."""

    algorithm: str
    public_key: bytes
    private_key: bytes


@dataclass(frozen=True, slots=True)
class EncapsulationResult:
    """Output of a KEM encapsulation: the ciphertext to send to the key
    owner, and the shared secret derived locally. The shared secret never
    travels over the wire."""

    algorithm: str
    ciphertext: bytes
    shared_secret: bytes


@dataclass(frozen=True, slots=True)
class Signature:
    """A detached digital signature over some message, tagged with the
    algorithm that produced it."""

    algorithm: str
    signature: bytes

from __future__ import annotations

from abc import ABC, abstractmethod

from qrcf.core.types import KeyPair, Signature


class DigitalSignatureAlgorithm(ABC):
    algorithm: str

    @abstractmethod
    def keygen(self) -> KeyPair:
        ...

    @abstractmethod
    def sign(self, private_key: bytes, message: bytes) -> Signature:
        ...

    @abstractmethod
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        ...

from __future__ import annotations

from abc import ABC, abstractmethod

from qrcf.core.types import EncapsulationResult, KeyPair


class KeyEncapsulationMechanism(ABC):
    algorithm: str

    @abstractmethod
    def keygen(self) -> KeyPair:
        ...

    @abstractmethod
    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        ...

    @abstractmethod
    def decapsulate(self, private_key: bytes, ciphertext: bytes) -> bytes:
        ...

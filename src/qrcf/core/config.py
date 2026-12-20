from __future__ import annotations

from dataclasses import dataclass, field

from qrcf.core.constants import ALG_AES_256_GCM, ALG_ML_DSA, ALG_ML_KEM


@dataclass(slots=True)
class QRCFConfig:
    """Secure-by-default configuration object, passed explicitly rather
    than read from module-level globals so that two parts of a program
    (or two tests) can never silently share mutable state."""

    default_symmetric_algorithm: str = ALG_AES_256_GCM
    default_kem_algorithm: str = ALG_ML_KEM
    default_signature_algorithm: str = ALG_ML_DSA
    research_parameter_set: str = "research-level1"
    log_level: str = "INFO"
    allow_experimental_algorithms: bool = False
    extra: dict[str, str] = field(default_factory=dict)

    @classmethod
    def secure_defaults(cls) -> "QRCFConfig":
        """The configuration QRCF uses when nothing is specified. Kept as
        a named constructor so callers never have to guess what the
        dataclass defaults currently are."""
        return cls()

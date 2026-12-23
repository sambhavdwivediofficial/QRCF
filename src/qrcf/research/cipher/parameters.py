from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ResearchCipherParameters:
    name: str
    degree: int
    modulus: int
    eta: int


RESEARCH_LEVEL1 = ResearchCipherParameters(
    name="qrcf-research-cipher-level1",
    degree=256,
    modulus=12289,
    eta=2,
)

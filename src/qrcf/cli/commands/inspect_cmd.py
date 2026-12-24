from __future__ import annotations

from qrcf.core import constants
from qrcf.post_quantum import ml_kem
from qrcf.research.cipher.parameters import RESEARCH_LEVEL1


def _run(args) -> None:
    print("Symmetric algorithms:")
    for alg in constants.SYMMETRIC_ALGORITHMS:
        print(f"  {alg}")

    print("Post-quantum key encapsulation mechanisms:")
    for scheme in (ml_kem.ML_KEM_512, ml_kem.ML_KEM_768, ml_kem.ML_KEM_1024):
        p = scheme.parameters
        ek_size = 384 * p.k + 32
        dk_size = 768 * p.k + 96
        ct_size = 32 * (p.du * p.k + p.dv)
        print(f"  {scheme.algorithm}: public_key={ek_size}B private_key={dk_size}B ciphertext={ct_size}B")

    print("Experimental research constructions (NOT for production use):")
    print(
        f"  {RESEARCH_LEVEL1.name}: degree={RESEARCH_LEVEL1.degree} "
        f"modulus={RESEARCH_LEVEL1.modulus} eta={RESEARCH_LEVEL1.eta}"
    )


def register(subparsers) -> None:
    parser = subparsers.add_parser("inspect", help="List available algorithms and parameter sets")
    parser.set_defaults(handler=_run)

from __future__ import annotations


def grover_adjusted_security_bits(classical_key_size_bits: int) -> int:
    return classical_key_size_bits // 2


def report_quantum_security(classical_key_size_bits: int) -> dict:
    return {
        "classical_security_bits": classical_key_size_bits,
        "grover_adjusted_security_bits": grover_adjusted_security_bits(
            classical_key_size_bits
        ),
        "basis": "theoretical estimate from Grover's algorithm's quadratic speedup over classical search; not an actual quantum computation",
    }


def shor_impact_on_classical_pke() -> str:
    return (
        "A sufficiently large fault-tolerant quantum computer running Shor's algorithm "
        "would solve integer factorization and discrete logarithm problems in polynomial "
        "time, completely breaking RSA, classical Diffie-Hellman, and elliptic-curve "
        "cryptography. It gives no known advantage against lattice-based problems such as "
        "Module-LWE (used by ML-KEM) or Ring-LWE (used by this project's research cipher)."
    )

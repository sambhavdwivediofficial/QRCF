from __future__ import annotations

from qrcf.security_analysis.brute_force_analysis import keyspace_size


def report_classical_security(key_size_bits: int) -> dict:
    return {
        "key_size_bits": key_size_bits,
        "keyspace_size": keyspace_size(key_size_bits),
        "classical_security_bits": key_size_bits,
    }

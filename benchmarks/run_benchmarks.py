from __future__ import annotations

import os

from qrcf.benchmarking.report import format_report
from qrcf.benchmarking.runner import time_operation
from qrcf.post_quantum.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
from qrcf.research.cipher.decrypt import decrypt as research_decrypt
from qrcf.research.cipher.encrypt import encrypt as research_encrypt
from qrcf.research.cipher.keygen import keygen as research_keygen
from qrcf.research.cipher.parameters import RESEARCH_LEVEL1
from qrcf.symmetric import aes_gcm, chacha20_poly1305


def main() -> None:
    results = []

    key = os.urandom(32)
    nonce = os.urandom(12)
    plaintext = os.urandom(4096)

    results.append(
        time_operation(
            "AES-256-GCM encrypt (4 KiB)",
            lambda: aes_gcm.encrypt(key, nonce, plaintext),
            iterations=200,
        )
    )
    aes_ciphertext = aes_gcm.encrypt(key, nonce, plaintext)
    results.append(
        time_operation(
            "AES-256-GCM decrypt (4 KiB)",
            lambda: aes_gcm.decrypt(
                key, nonce, aes_ciphertext.ciphertext, aes_ciphertext.tag
            ),
            iterations=200,
        )
    )

    results.append(
        time_operation(
            "ChaCha20-Poly1305 encrypt (4 KiB)",
            lambda: chacha20_poly1305.encrypt(key, nonce, plaintext),
            iterations=200,
        )
    )
    cp_ciphertext = chacha20_poly1305.encrypt(key, nonce, plaintext)
    results.append(
        time_operation(
            "ChaCha20-Poly1305 decrypt (4 KiB)",
            lambda: chacha20_poly1305.decrypt(
                key, nonce, cp_ciphertext.ciphertext, cp_ciphertext.tag
            ),
            iterations=200,
        )
    )

    for scheme in (ML_KEM_512, ML_KEM_768, ML_KEM_1024):
        results.append(
            time_operation(f"{scheme.algorithm} keygen", scheme.keygen, iterations=20)
        )
        keypair = scheme.keygen()
        results.append(
            time_operation(
                f"{scheme.algorithm} encapsulate",
                lambda kp=keypair: scheme.encapsulate(kp.public_key),
                iterations=20,
            )
        )
        encapsulation = scheme.encapsulate(keypair.public_key)
        results.append(
            time_operation(
                f"{scheme.algorithm} decapsulate",
                lambda kp=keypair, enc=encapsulation: scheme.decapsulate(
                    kp.private_key, enc.ciphertext
                ),
                iterations=20,
            )
        )

    results.append(
        time_operation(
            "qrcf-research-cipher-level1 keygen",
            lambda: research_keygen(RESEARCH_LEVEL1),
            iterations=20,
        )
    )
    research_keypair = research_keygen(RESEARCH_LEVEL1)
    message = os.urandom(32)
    results.append(
        time_operation(
            "qrcf-research-cipher-level1 encrypt",
            lambda: research_encrypt(
                research_keypair.public_key, message, RESEARCH_LEVEL1
            ),
            iterations=20,
        )
    )
    research_ciphertext = research_encrypt(
        research_keypair.public_key, message, RESEARCH_LEVEL1
    )
    results.append(
        time_operation(
            "qrcf-research-cipher-level1 decrypt",
            lambda: research_decrypt(
                research_keypair.private_key, research_ciphertext, RESEARCH_LEVEL1
            ),
            iterations=20,
        )
    )

    print(format_report(results))


if __name__ == "__main__":
    main()

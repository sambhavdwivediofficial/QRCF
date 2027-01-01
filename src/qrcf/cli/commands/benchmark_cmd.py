from __future__ import annotations

import os

from qrcf.benchmarking.report import format_report
from qrcf.benchmarking.runner import time_operation
from qrcf.symmetric import aes_gcm, chacha20_poly1305


def _run(args) -> None:
    key = os.urandom(32)
    nonce = os.urandom(12)
    plaintext = os.urandom(args.size)
    results = [
        time_operation(
            "AES-256-GCM encrypt",
            lambda: aes_gcm.encrypt(key, nonce, plaintext),
            iterations=args.iterations,
        ),
        time_operation(
            "ChaCha20-Poly1305 encrypt",
            lambda: chacha20_poly1305.encrypt(key, nonce, plaintext),
            iterations=args.iterations,
        ),
    ]
    print(format_report(results))


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "benchmark", help="Run a quick benchmark of the symmetric ciphers"
    )
    parser.add_argument(
        "--size", type=int, default=4096, help="Plaintext size in bytes"
    )
    parser.add_argument(
        "--iterations", type=int, default=100, help="Number of iterations"
    )
    parser.set_defaults(handler=_run)

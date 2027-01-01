from __future__ import annotations

import os

from qrcf.security_analysis.statistical_randomness import (
    byte_chi_square_statistic,
    monobit_frequency_test,
    runs_test,
)


def _run(args) -> None:
    data = os.urandom(args.sample_size)
    print(
        f"Sample size: {args.sample_size} bytes (from the operating system's secure random source)"
    )
    print(f"Monobit frequency test p-value: {monobit_frequency_test(data):.6f}")
    print(f"Runs test p-value: {runs_test(data):.6f}")
    print(f"Byte chi-square statistic: {byte_chi_square_statistic(data):.4f}")
    print("A p-value below 0.01 suggests the sample does not look random.")


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "analyze", help="Run basic statistical randomness tests on a data sample"
    )
    parser.add_argument(
        "--sample-size",
        type=int,
        default=100_000,
        help="Number of random bytes to test",
    )
    parser.set_defaults(handler=_run)

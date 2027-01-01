from __future__ import annotations

import argparse
import sys

from qrcf.cli.commands import (
    analyze_cmd,
    benchmark_cmd,
    decapsulate_cmd,
    decrypt_cmd,
    diagnostics_cmd,
    encapsulate_cmd,
    encrypt_cmd,
    inspect_cmd,
    keygen_cmd,
    sign_cmd,
    verify_cmd,
    version_cmd,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qrcf", description="Quantum-Resilient Cryptographic Framework"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    version_cmd.register(subparsers)
    diagnostics_cmd.register(subparsers)
    keygen_cmd.register(subparsers)
    encrypt_cmd.register(subparsers)
    decrypt_cmd.register(subparsers)
    encapsulate_cmd.register(subparsers)
    decapsulate_cmd.register(subparsers)
    sign_cmd.register(subparsers)
    verify_cmd.register(subparsers)
    inspect_cmd.register(subparsers)
    analyze_cmd.register(subparsers)
    benchmark_cmd.register(subparsers)

    return parser


def app() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.handler(args)
    except NotImplementedError as exc:
        print(f"Not implemented: {exc}", file=sys.stderr)
        sys.exit(2)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    app()

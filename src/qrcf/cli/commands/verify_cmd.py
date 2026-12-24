from __future__ import annotations


def _run(args) -> None:
    raise NotImplementedError(
        "ML-DSA digital signatures are not yet implemented in this build of QRCF."
    )


def register(subparsers) -> None:
    parser = subparsers.add_parser("verify", help="Verify an ML-DSA signature (not yet implemented)")
    parser.add_argument("--public-key", required=False, help="Base64-encoded verification key")
    parser.add_argument("--message", required=False, help="Message that was signed")
    parser.add_argument("--signature", required=False, help="Base64-encoded signature")
    parser.set_defaults(handler=_run)

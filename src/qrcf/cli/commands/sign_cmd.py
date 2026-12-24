from __future__ import annotations


def _run(args) -> None:
    raise NotImplementedError(
        "ML-DSA digital signatures are not yet implemented in this build of QRCF."
    )


def register(subparsers) -> None:
    parser = subparsers.add_parser("sign", help="Sign a message with ML-DSA (not yet implemented)")
    parser.add_argument("--private-key", required=False, help="Base64-encoded signing key")
    parser.add_argument("--message", required=False, help="Message to sign")
    parser.set_defaults(handler=_run)

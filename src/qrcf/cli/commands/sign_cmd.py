from __future__ import annotations

from qrcf.key_management import key_storage
from qrcf.signatures import ml_dsa

_SCHEMES = {
    "ml-dsa-44": ml_dsa.ML_DSA_44,
    "ml-dsa-65": ml_dsa.ML_DSA_65,
    "ml-dsa-87": ml_dsa.ML_DSA_87,
}


def _run(args) -> None:
    scheme = _SCHEMES[args.algorithm]
    private_key = key_storage.import_key(args.private_key)
    signature = scheme.sign(private_key, args.message.encode("utf-8"))
    print("signature:", key_storage.export_key(signature.signature))


def register(subparsers) -> None:
    parser = subparsers.add_parser("sign", help="Sign a message with ML-DSA")
    parser.add_argument(
        "--algorithm", choices=list(_SCHEMES.keys()), default="ml-dsa-65"
    )
    parser.add_argument(
        "--private-key", required=True, help="Base64-encoded signing key"
    )
    parser.add_argument("--message", required=True, help="Message to sign")
    parser.set_defaults(handler=_run)

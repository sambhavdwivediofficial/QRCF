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
    public_key = key_storage.import_key(args.public_key)
    signature = key_storage.import_key(args.signature)
    valid = scheme.verify(public_key, args.message.encode("utf-8"), signature)
    print("valid:", valid)


def register(subparsers) -> None:
    parser = subparsers.add_parser("verify", help="Verify an ML-DSA signature")
    parser.add_argument(
        "--algorithm", choices=list(_SCHEMES.keys()), default="ml-dsa-65"
    )
    parser.add_argument(
        "--public-key", required=True, help="Base64-encoded verification key"
    )
    parser.add_argument("--message", required=True, help="Message that was signed")
    parser.add_argument("--signature", required=True, help="Base64-encoded signature")
    parser.set_defaults(handler=_run)

from __future__ import annotations

from qrcf.key_management import key_storage
from qrcf.post_quantum import ml_kem

_SCHEMES = {
    "ml-kem-512": ml_kem.ML_KEM_512,
    "ml-kem-768": ml_kem.ML_KEM_768,
    "ml-kem-1024": ml_kem.ML_KEM_1024,
}


def _run(args) -> None:
    scheme = _SCHEMES[args.algorithm]
    public_key = key_storage.import_key(args.public_key)
    result = scheme.encapsulate(public_key)
    print("ciphertext:", key_storage.export_key(result.ciphertext))
    print("shared_secret:", key_storage.export_key(result.shared_secret))


def register(subparsers) -> None:
    parser = subparsers.add_parser("encapsulate", help="Perform ML-KEM encapsulation")
    parser.add_argument(
        "--algorithm", choices=list(_SCHEMES.keys()), default="ml-kem-768"
    )
    parser.add_argument(
        "--public-key", required=True, help="Base64-encoded encapsulation key"
    )
    parser.set_defaults(handler=_run)

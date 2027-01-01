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
    private_key = key_storage.import_key(args.private_key)
    ciphertext = key_storage.import_key(args.ciphertext)
    shared_secret = scheme.decapsulate(private_key, ciphertext)
    print("shared_secret:", key_storage.export_key(shared_secret))


def register(subparsers) -> None:
    parser = subparsers.add_parser("decapsulate", help="Perform ML-KEM decapsulation")
    parser.add_argument(
        "--algorithm", choices=list(_SCHEMES.keys()), default="ml-kem-768"
    )
    parser.add_argument(
        "--private-key", required=True, help="Base64-encoded decapsulation key"
    )
    parser.add_argument(
        "--ciphertext", required=True, help="Base64-encoded KEM ciphertext"
    )
    parser.set_defaults(handler=_run)

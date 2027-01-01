from __future__ import annotations

from qrcf.key_management import key_storage, secure_random
from qrcf.post_quantum import ml_kem
from qrcf.research.cipher.keygen import keygen as research_keygen
from qrcf.research.cipher.parameters import RESEARCH_LEVEL1
from qrcf.signatures import ml_dsa

_KEM_SCHEMES = {
    "ml-kem-512": ml_kem.ML_KEM_512,
    "ml-kem-768": ml_kem.ML_KEM_768,
    "ml-kem-1024": ml_kem.ML_KEM_1024,
}

_SIGNATURE_SCHEMES = {
    "ml-dsa-44": ml_dsa.ML_DSA_44,
    "ml-dsa-65": ml_dsa.ML_DSA_65,
    "ml-dsa-87": ml_dsa.ML_DSA_87,
}


def _run(args) -> None:
    if args.algorithm == "symmetric":
        key = secure_random.generate_key(32)
        print(key_storage.export_key(key))
    elif args.algorithm in _KEM_SCHEMES:
        keypair = _KEM_SCHEMES[args.algorithm].keygen()
        print("public_key:", key_storage.export_key(keypair.public_key))
        print("private_key:", key_storage.export_key(keypair.private_key))
    elif args.algorithm in _SIGNATURE_SCHEMES:
        keypair = _SIGNATURE_SCHEMES[args.algorithm].keygen()
        print("public_key:", key_storage.export_key(keypair.public_key))
        print("private_key:", key_storage.export_key(keypair.private_key))
    else:
        keypair = research_keygen(RESEARCH_LEVEL1)
        print("public_key:", key_storage.export_key(keypair.public_key))
        print("private_key:", key_storage.export_key(keypair.private_key))


def register(subparsers) -> None:
    parser = subparsers.add_parser("keygen", help="Generate a key or key pair")
    parser.add_argument(
        "--algorithm",
        required=True,
        choices=[
            "symmetric",
            *_KEM_SCHEMES.keys(),
            *_SIGNATURE_SCHEMES.keys(),
            "research-cipher",
        ],
        help="Which algorithm to generate a key for",
    )
    parser.set_defaults(handler=_run)

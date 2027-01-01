from __future__ import annotations

from qrcf.core.constants import ALG_AES_256_GCM, ALG_CHACHA20_POLY1305
from qrcf.data_protection import text_cipher
from qrcf.key_management import key_storage

_ALGORITHMS = {
    "aes-256-gcm": ALG_AES_256_GCM,
    "chacha20-poly1305": ALG_CHACHA20_POLY1305,
}


def _run(args) -> None:
    key = key_storage.import_key(args.key)
    blob = text_cipher.encrypt_text(
        args.text, key, algorithm=_ALGORITHMS[args.algorithm]
    )
    print(blob)


def register(subparsers) -> None:
    parser = subparsers.add_parser("encrypt", help="Encrypt a text message")
    parser.add_argument(
        "--algorithm", choices=list(_ALGORITHMS.keys()), default="aes-256-gcm"
    )
    parser.add_argument(
        "--key", required=True, help="Base64-encoded key, as produced by 'qrcf keygen'"
    )
    parser.add_argument("--text", required=True, help="Plaintext message to encrypt")
    parser.set_defaults(handler=_run)

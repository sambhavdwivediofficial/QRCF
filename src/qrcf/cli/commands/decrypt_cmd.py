from __future__ import annotations

from qrcf.data_protection import text_cipher
from qrcf.key_management import key_storage


def _run(args) -> None:
    key = key_storage.import_key(args.key)
    plaintext = text_cipher.decrypt_text(args.blob, key)
    print(plaintext)


def register(subparsers) -> None:
    parser = subparsers.add_parser("decrypt", help="Decrypt a text message")
    parser.add_argument(
        "--key", required=True, help="Base64-encoded key, as produced by 'qrcf keygen'"
    )
    parser.add_argument(
        "--blob", required=True, help="Encrypted blob produced by 'qrcf encrypt'"
    )
    parser.set_defaults(handler=_run)

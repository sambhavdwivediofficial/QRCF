from __future__ import annotations

from qrcf.research.cipher.decrypt import decrypt
from qrcf.research.cipher.encrypt import encrypt
from qrcf.research.cipher.keygen import keygen
from qrcf.research.cipher.parameters import ResearchCipherParameters


def generate_test_vector(parameters: ResearchCipherParameters, message: bytes) -> dict:
    keypair = keygen(parameters)
    ciphertext = encrypt(keypair.public_key, message, parameters)
    return {
        "public_key": keypair.public_key,
        "private_key": keypair.private_key,
        "message": message,
        "ciphertext": ciphertext,
    }


def verify_test_vector(vector: dict, parameters: ResearchCipherParameters) -> bool:
    recovered = decrypt(vector["private_key"], vector["ciphertext"], parameters)
    return recovered == vector["message"]

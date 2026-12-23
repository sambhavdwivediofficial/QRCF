import os

import pytest

from qrcf.core.exceptions import InvalidKeyError, InvalidParameterError
from qrcf.research.cipher.decrypt import decrypt
from qrcf.research.cipher.encrypt import encrypt
from qrcf.research.cipher.keygen import keygen
from qrcf.research.cipher.parameters import RESEARCH_LEVEL1
from qrcf.research.cipher.test_vectors import generate_test_vector, verify_test_vector


def test_encrypt_decrypt_roundtrip():
    for _ in range(50):
        keypair = keygen(RESEARCH_LEVEL1)
        message = os.urandom(32)
        ciphertext = encrypt(keypair.public_key, message, RESEARCH_LEVEL1)
        assert decrypt(keypair.private_key, ciphertext, RESEARCH_LEVEL1) == message


def test_different_keypairs_differ():
    keypair_a = keygen(RESEARCH_LEVEL1)
    keypair_b = keygen(RESEARCH_LEVEL1)
    assert keypair_a.public_key != keypair_b.public_key
    assert keypair_a.private_key != keypair_b.private_key


def test_encryption_is_randomized():
    keypair = keygen(RESEARCH_LEVEL1)
    message = os.urandom(32)
    ciphertext_a = encrypt(keypair.public_key, message, RESEARCH_LEVEL1)
    ciphertext_b = encrypt(keypair.public_key, message, RESEARCH_LEVEL1)
    assert ciphertext_a != ciphertext_b


def test_wrong_private_key_fails_to_recover_message():
    keypair_a = keygen(RESEARCH_LEVEL1)
    keypair_b = keygen(RESEARCH_LEVEL1)
    message = os.urandom(32)
    ciphertext = encrypt(keypair_a.public_key, message, RESEARCH_LEVEL1)
    assert decrypt(keypair_b.private_key, ciphertext, RESEARCH_LEVEL1) != message


def test_malformed_public_key_rejected():
    with pytest.raises(InvalidKeyError):
        encrypt(b"too short", os.urandom(32), RESEARCH_LEVEL1)


def test_malformed_private_key_rejected():
    with pytest.raises(InvalidKeyError):
        decrypt(b"too short", os.urandom(4 * RESEARCH_LEVEL1.degree), RESEARCH_LEVEL1)


def test_malformed_ciphertext_rejected():
    keypair = keygen(RESEARCH_LEVEL1)
    with pytest.raises(InvalidParameterError):
        decrypt(keypair.private_key, b"too short", RESEARCH_LEVEL1)


def test_reproducible_test_vector():
    vector = generate_test_vector(RESEARCH_LEVEL1, b"reproducible test vector message")
    assert verify_test_vector(vector, RESEARCH_LEVEL1)

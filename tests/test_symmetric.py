import os

import pytest

from qrcf.core.exceptions import InvalidKeyError, TamperDetectedError
from qrcf.symmetric import aes_gcm, chacha20_poly1305


@pytest.mark.parametrize("cipher", [aes_gcm, chacha20_poly1305])
@pytest.mark.parametrize("pt_len", [0, 1, 15, 16, 17, 100, 1000])
@pytest.mark.parametrize("aad_len", [0, 16, 100])
def test_encrypt_decrypt_roundtrip(cipher, pt_len, aad_len):
    key = os.urandom(32)
    nonce = os.urandom(12)
    plaintext = os.urandom(pt_len)
    aad = os.urandom(aad_len)
    result = cipher.encrypt(key, nonce, plaintext, aad)
    recovered = cipher.decrypt(key, nonce, result.ciphertext, result.tag, aad)
    assert recovered == plaintext


@pytest.mark.parametrize("cipher", [aes_gcm, chacha20_poly1305])
def test_tampered_ciphertext_rejected(cipher):
    key = os.urandom(32)
    nonce = os.urandom(12)
    result = cipher.encrypt(key, nonce, b"secret message", b"header")
    tampered = bytes([result.ciphertext[0] ^ 1]) + result.ciphertext[1:]
    with pytest.raises(TamperDetectedError):
        cipher.decrypt(key, nonce, tampered, result.tag, b"header")


@pytest.mark.parametrize("cipher", [aes_gcm, chacha20_poly1305])
def test_tampered_tag_rejected(cipher):
    key = os.urandom(32)
    nonce = os.urandom(12)
    result = cipher.encrypt(key, nonce, b"secret message", b"header")
    tampered_tag = bytes([result.tag[0] ^ 1]) + result.tag[1:]
    with pytest.raises(TamperDetectedError):
        cipher.decrypt(key, nonce, result.ciphertext, tampered_tag, b"header")


@pytest.mark.parametrize("cipher", [aes_gcm, chacha20_poly1305])
def test_tampered_associated_data_rejected(cipher):
    key = os.urandom(32)
    nonce = os.urandom(12)
    result = cipher.encrypt(key, nonce, b"secret message", b"header")
    with pytest.raises(TamperDetectedError):
        cipher.decrypt(key, nonce, result.ciphertext, result.tag, b"wrong header")


@pytest.mark.parametrize("cipher", [aes_gcm, chacha20_poly1305])
def test_wrong_key_size_rejected(cipher):
    nonce = os.urandom(12)
    with pytest.raises(InvalidKeyError):
        cipher.encrypt(os.urandom(16), nonce, b"data")


@pytest.mark.parametrize("cipher", [aes_gcm, chacha20_poly1305])
def test_different_nonces_produce_different_ciphertexts(cipher):
    key = os.urandom(32)
    plaintext = b"same message every time"
    r1 = cipher.encrypt(key, os.urandom(12), plaintext)
    r2 = cipher.encrypt(key, os.urandom(12), plaintext)
    assert r1.ciphertext != r2.ciphertext

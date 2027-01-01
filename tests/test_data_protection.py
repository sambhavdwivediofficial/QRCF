import os

import pytest

from qrcf.core.constants import ALG_AES_256_GCM, ALG_CHACHA20_POLY1305
from qrcf.core.exceptions import AuthenticationError, EncodingError
from qrcf.data_protection import file_cipher, integrity, tamper_detection, text_cipher
from qrcf.symmetric import aes_gcm


@pytest.mark.parametrize("algorithm", [ALG_AES_256_GCM, ALG_CHACHA20_POLY1305])
@pytest.mark.parametrize(
    "plaintext",
    ["", "hello world", "a" * 1000, "unicode: नमस्ते 🔐", "line1\nline2\ttab"],
)
def test_text_roundtrip(algorithm, plaintext):
    key = os.urandom(32)
    blob = text_cipher.encrypt_text(
        plaintext, key, algorithm=algorithm, associated_data=b"ctx"
    )
    assert text_cipher.decrypt_text(blob, key) == plaintext


def test_text_wrong_key_rejected():
    key = os.urandom(32)
    blob = text_cipher.encrypt_text("secret", key)
    with pytest.raises(AuthenticationError):
        text_cipher.decrypt_text(blob, os.urandom(32))


def test_text_corrupted_rejected():
    with pytest.raises(EncodingError):
        text_cipher.decrypt_text("not valid base64!!!", os.urandom(32))


@pytest.mark.parametrize("algorithm", [ALG_AES_256_GCM, ALG_CHACHA20_POLY1305])
@pytest.mark.parametrize("size", [0, 1, 1000, 100_000])
def test_file_roundtrip(tmp_path, algorithm, size):
    key = os.urandom(32)
    data = os.urandom(size)
    in_path = tmp_path / "plain.bin"
    enc_path = tmp_path / "enc.bin"
    dec_path = tmp_path / "dec.bin"
    in_path.write_bytes(data)

    file_cipher.encrypt_file(str(in_path), str(enc_path), key, algorithm=algorithm)
    file_cipher.decrypt_file(str(enc_path), str(dec_path), key)

    assert dec_path.read_bytes() == data


def test_file_tamper_detected(tmp_path):
    key = os.urandom(32)
    in_path = tmp_path / "plain.bin"
    enc_path = tmp_path / "enc.bin"
    dec_path = tmp_path / "dec.bin"
    in_path.write_bytes(b"important data")

    file_cipher.encrypt_file(str(in_path), str(enc_path), key)

    data = bytearray(enc_path.read_bytes())
    data[-1] ^= 1
    enc_path.write_bytes(bytes(data))

    with pytest.raises(AuthenticationError):
        file_cipher.decrypt_file(str(enc_path), str(dec_path), key)


def test_integrity_hash_verifies_and_detects_changes():
    data = os.urandom(5000)
    digest = integrity.compute_integrity_hash(data)
    assert integrity.verify_integrity(data, digest)
    assert not integrity.verify_integrity(data + b"x", digest)


def test_tamper_evident_tag_verifies_and_detects_changes():
    key = os.urandom(32)
    data = b"public key material to protect"
    tag = tamper_detection.compute_tamper_evident_tag(data, key)
    assert tamper_detection.verify_tamper_evident_tag(data, key, tag)
    assert not tamper_detection.verify_tamper_evident_tag(data + b"x", key, tag)


def test_try_decrypt_non_throwing_wrapper():
    key = os.urandom(32)
    nonce = os.urandom(12)
    result = aes_gcm.encrypt(key, nonce, b"data")
    assert (
        tamper_detection.try_decrypt(aes_gcm, key, nonce, result.ciphertext, result.tag)
        == b"data"
    )
    bad_tag = bytes([result.tag[0] ^ 1]) + result.tag[1:]
    assert (
        tamper_detection.try_decrypt(aes_gcm, key, nonce, result.ciphertext, bad_tag)
        is None
    )

import hashlib
import hmac as stdlib_hmac
import os

import pytest

from qrcf.core.exceptions import AuthenticationError, EncodingError
from qrcf.key_management import kdf, key_storage, password_protection, secure_random


@pytest.mark.parametrize("key_len", [0, 16, 32, 136, 137, 300])
@pytest.mark.parametrize("msg_len", [0, 1, 100, 1000])
def test_hmac_matches_stdlib(key_len, msg_len):
    key = os.urandom(key_len)
    message = os.urandom(msg_len)
    assert (
        kdf.hmac_sha3_256(key, message)
        == stdlib_hmac.new(key, message, hashlib.sha3_256).digest()
    )


@pytest.mark.parametrize("length", [16, 32, 64, 100])
def test_hkdf_output_length(length):
    okm = kdf.hkdf(os.urandom(16), os.urandom(32), b"context", length)
    assert len(okm) == length


def test_hkdf_deterministic():
    salt, ikm, info = os.urandom(16), os.urandom(32), b"context"
    assert kdf.hkdf(salt, ikm, info, 32) == kdf.hkdf(salt, ikm, info, 32)


@pytest.mark.parametrize("iterations,dklen", [(1, 16), (10, 32), (1000, 48)])
def test_pbkdf2_matches_stdlib(iterations, dklen):
    password = os.urandom(16)
    salt = os.urandom(16)
    got = password_protection.pbkdf2_hmac_sha3_256(password, salt, iterations, dklen)
    ref = hashlib.pbkdf2_hmac("sha3_256", password, salt, iterations, dklen)
    assert got == ref


def test_secure_random_lengths():
    assert len(secure_random.generate_key(32)) == 32
    assert len(secure_random.generate_nonce(12)) == 12
    assert len(secure_random.generate_salt()) == 16


def test_secure_random_calls_differ():
    assert secure_random.generate_key(32) != secure_random.generate_key(32)


def test_key_storage_raw_roundtrip():
    key = secure_random.generate_key(32)
    assert key_storage.import_key(key_storage.export_key(key)) == key


def test_key_storage_password_roundtrip():
    key = secure_random.generate_key(32)
    password = b"correct horse battery staple"
    exported = key_storage.export_key_with_password(key, password, iterations=1000)
    assert key_storage.import_key_with_password(exported, password) == key


def test_key_storage_wrong_password_rejected():
    key = secure_random.generate_key(32)
    exported = key_storage.export_key_with_password(
        key, b"right password", iterations=1000
    )
    with pytest.raises(AuthenticationError):
        key_storage.import_key_with_password(exported, b"wrong password")


def test_key_storage_corrupted_data_rejected():
    with pytest.raises(EncodingError):
        key_storage.import_key("not valid base64!!!")

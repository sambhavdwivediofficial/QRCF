import pytest

from qrcf.core.exceptions import InvalidKeyError
from qrcf.signatures import ml_dsa

SCHEMES = [ml_dsa.ML_DSA_44, ml_dsa.ML_DSA_65, ml_dsa.ML_DSA_87]


@pytest.mark.parametrize("scheme", SCHEMES)
def test_sign_verify_roundtrip(scheme):
    keypair = scheme.keygen()
    signature = scheme.sign(keypair.private_key, b"hello ML-DSA")
    assert scheme.verify(keypair.public_key, b"hello ML-DSA", signature.signature)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_wrong_message_rejected(scheme):
    keypair = scheme.keygen()
    signature = scheme.sign(keypair.private_key, b"hello ML-DSA")
    assert not scheme.verify(
        keypair.public_key, b"different message", signature.signature
    )


@pytest.mark.parametrize("scheme", SCHEMES)
def test_tampered_signature_rejected(scheme):
    keypair = scheme.keygen()
    signature = scheme.sign(keypair.private_key, b"hello ML-DSA")
    tampered = bytearray(signature.signature)
    tampered[0] ^= 1
    assert not scheme.verify(keypair.public_key, b"hello ML-DSA", bytes(tampered))


@pytest.mark.parametrize("scheme", SCHEMES)
def test_wrong_public_key_rejected(scheme):
    keypair_a = scheme.keygen()
    keypair_b = scheme.keygen()
    signature = scheme.sign(keypair_a.private_key, b"hello ML-DSA")
    assert not scheme.verify(keypair_b.public_key, b"hello ML-DSA", signature.signature)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_malformed_private_key_rejected(scheme):
    with pytest.raises(InvalidKeyError):
        scheme.sign(b"too short", b"message")


@pytest.mark.parametrize("scheme", SCHEMES)
def test_malformed_public_key_rejected(scheme):
    with pytest.raises(InvalidKeyError):
        scheme.verify(b"too short", b"message", b"signature")


@pytest.mark.parametrize("scheme", SCHEMES)
def test_wrong_signature_length_rejected_not_raised(scheme):
    keypair = scheme.keygen()
    assert scheme.verify(keypair.public_key, b"hello", b"too short") is False


@pytest.mark.parametrize("scheme", SCHEMES)
def test_different_keypairs_differ(scheme):
    keypair_a = scheme.keygen()
    keypair_b = scheme.keygen()
    assert keypair_a.public_key != keypair_b.public_key
    assert keypair_a.private_key != keypair_b.private_key

import pytest

from qrcf.core.exceptions import InvalidKeyError, InvalidParameterError
from qrcf.post_quantum import ml_kem

SCHEMES = [ml_kem.ML_KEM_512, ml_kem.ML_KEM_768, ml_kem.ML_KEM_1024]


@pytest.mark.parametrize("scheme", SCHEMES)
def test_keygen_produces_correctly_sized_keys(scheme):
    keypair = scheme.keygen()
    k = scheme.parameters.k
    assert len(keypair.public_key) == 384 * k + 32
    assert len(keypair.private_key) == 768 * k + 96


@pytest.mark.parametrize("scheme", SCHEMES)
def test_encapsulate_decapsulate_agree(scheme):
    for _ in range(5):
        keypair = scheme.keygen()
        result = scheme.encapsulate(keypair.public_key)
        recovered = scheme.decapsulate(keypair.private_key, result.ciphertext)
        assert recovered == result.shared_secret


@pytest.mark.parametrize("scheme", SCHEMES)
def test_different_encapsulations_differ(scheme):
    keypair = scheme.keygen()
    result1 = scheme.encapsulate(keypair.public_key)
    result2 = scheme.encapsulate(keypair.public_key)
    assert result1.ciphertext != result2.ciphertext
    assert result1.shared_secret != result2.shared_secret


@pytest.mark.parametrize("scheme", SCHEMES)
def test_tampered_ciphertext_yields_different_shared_secret(scheme):
    keypair = scheme.keygen()
    result = scheme.encapsulate(keypair.public_key)
    tampered = bytes([result.ciphertext[0] ^ 1]) + result.ciphertext[1:]
    recovered = scheme.decapsulate(keypair.private_key, tampered)
    assert recovered != result.shared_secret


@pytest.mark.parametrize("scheme", SCHEMES)
def test_wrong_private_key_yields_different_shared_secret(scheme):
    keypair_a = scheme.keygen()
    keypair_b = scheme.keygen()
    result = scheme.encapsulate(keypair_a.public_key)
    recovered = scheme.decapsulate(keypair_b.private_key, result.ciphertext)
    assert recovered != result.shared_secret


@pytest.mark.parametrize("scheme", SCHEMES)
def test_malformed_public_key_rejected(scheme):
    with pytest.raises(InvalidKeyError):
        scheme.encapsulate(b"too short")


@pytest.mark.parametrize("scheme", SCHEMES)
def test_malformed_private_key_rejected(scheme):
    with pytest.raises(InvalidKeyError):
        scheme.decapsulate(b"too short", b"x" * 10)


@pytest.mark.parametrize("scheme", SCHEMES)
def test_malformed_ciphertext_length_rejected(scheme):
    keypair = scheme.keygen()
    with pytest.raises(InvalidParameterError):
        scheme.decapsulate(keypair.private_key, b"too short")

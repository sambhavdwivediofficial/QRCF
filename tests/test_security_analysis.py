import math
import os

import pytest

from qrcf.core.exceptions import InvalidParameterError
from qrcf.security_analysis import (
    brute_force_analysis,
    chosen_ciphertext_attack,
    chosen_plaintext_attack,
    classical_complexity,
    collision_analysis,
    differential_analysis,
    key_space_analysis,
    known_plaintext_attack,
    quantum_complexity,
    side_channel_assessment,
    statistical_randomness,
)
from qrcf.symmetric import aes_gcm
from qrcf.symmetric.aes_gcm import _encrypt_block, _key_expansion


def test_monobit_test_passes_on_random_data():
    data = os.urandom(10000)
    assert statistical_randomness.monobit_frequency_test(data) >= 0.01


def test_monobit_test_fails_on_constant_data():
    data = bytes(10000)
    assert statistical_randomness.monobit_frequency_test(data) < 0.01


def test_runs_test_returns_probability():
    p = statistical_randomness.runs_test(os.urandom(10000))
    assert 0.0 <= p <= 1.0


def test_chi_square_requires_minimum_sample():
    with pytest.raises(InvalidParameterError):
        statistical_randomness.byte_chi_square_statistic(os.urandom(10))


def test_avalanche_effect_on_aes_block_cipher_near_half():
    key = os.urandom(32)
    round_keys, nr = _key_expansion(key)
    avg = differential_analysis.avalanche_effect(
        lambda block: _encrypt_block(block, round_keys, nr), os.urandom(16)
    )
    assert 0.4 < avg < 0.6


def test_brute_force_keyspace_size():
    assert brute_force_analysis.keyspace_size(8) == 256
    assert brute_force_analysis.expected_attempts_to_recover(8) == 128


def test_collision_birthday_bound_matches_theory():
    n = round(math.sqrt(2**32))
    p = collision_analysis.birthday_bound_collision_probability(32, n)
    assert abs(p - 0.3935) < 0.01


def test_key_space_bits():
    assert key_space_analysis.key_space_bits(32) == 256


def test_known_plaintext_correlation_near_half_for_aead():
    key = os.urandom(32)
    nonce = os.urandom(12)
    plaintext = os.urandom(64)
    ciphertext = aes_gcm.encrypt(key, nonce, plaintext).ciphertext
    correlation = known_plaintext_attack.plaintext_ciphertext_bit_agreement(
        plaintext, ciphertext
    )
    assert 0.4 < correlation < 0.6


def test_chosen_plaintext_equal_length_does_not_leak_length():
    key = os.urandom(32)

    def encrypt_fn(plaintext):
        return aes_gcm.encrypt(key, os.urandom(12), plaintext).ciphertext

    leaks = chosen_plaintext_attack.ciphertext_length_distinguishes_plaintexts(
        encrypt_fn, os.urandom(32), os.urandom(32), trials=10
    )
    assert leaks is False


def test_chosen_ciphertext_malleability_resistant():
    key = os.urandom(32)
    nonce = os.urandom(12)
    result = aes_gcm.encrypt(key, nonce, b"secret message")

    def decrypt_fn(ciphertext):
        try:
            return aes_gcm.decrypt(key, nonce, ciphertext, result.tag)
        except Exception:
            return None

    assert chosen_ciphertext_attack.ciphertext_malleability_resistant(
        decrypt_fn, result.ciphertext
    )


def test_side_channel_timing_variance_reports_expected_keys():
    key = os.urandom(32)
    nonce = os.urandom(12)
    plaintext = os.urandom(64)
    stats = side_channel_assessment.measure_timing_variance(
        lambda: aes_gcm.encrypt(key, nonce, plaintext), trials=20
    )
    assert "mean_seconds" in stats
    assert "coefficient_of_variation" in stats


def test_classical_security_report():
    report = classical_complexity.report_classical_security(256)
    assert report["classical_security_bits"] == 256


def test_quantum_grover_adjustment():
    assert quantum_complexity.grover_adjusted_security_bits(256) == 128

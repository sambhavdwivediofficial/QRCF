import pytest

from qrcf.core.exceptions import InvalidParameterError
from qrcf.primitives.secure_entropy import random_bytes


def test_returns_requested_length():
    for length in [0, 1, 16, 32, 1000]:
        assert len(random_bytes(length)) == length


def test_two_calls_differ():
    assert random_bytes(32) != random_bytes(32)


def test_negative_length_rejected():
    with pytest.raises(InvalidParameterError):
        random_bytes(-1)

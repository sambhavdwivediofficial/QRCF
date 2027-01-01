import random

import pytest

from qrcf.primitives.polynomial_ring import PolynomialRing


def _random_poly(n, q):
    return [random.randrange(q) for _ in range(n)]


@pytest.mark.parametrize(
    "n,q",
    [
        (4, 17),
        (8, 17),
        (16, 97),
        (32, 193),
        (64, 257),
        (128, 257),
        (256, 7681),
        (256, 12289),
    ],
)
def test_ntt_roundtrip(n, q):
    ring = PolynomialRing(n, q)
    for _ in range(5):
        a = _random_poly(n, q)
        assert ring.intt(ring.ntt(a)) == a


@pytest.mark.parametrize(
    "n,q",
    [
        (4, 17),
        (8, 17),
        (16, 97),
        (32, 193),
        (64, 257),
        (128, 257),
        (256, 7681),
        (256, 12289),
    ],
)
def test_ntt_matches_schoolbook(n, q):
    ring = PolynomialRing(n, q)
    for _ in range(10):
        a = _random_poly(n, q)
        b = _random_poly(n, q)
        assert ring.schoolbook_mul(a, b) == ring.ntt_mul(a, b)


@pytest.mark.parametrize("n,q", [(16, 97), (64, 257), (256, 12289)])
def test_ring_axioms(n, q):
    ring = PolynomialRing(n, q)
    a = _random_poly(n, q)
    b = _random_poly(n, q)
    c = _random_poly(n, q)
    zero = ring.zero()
    one = [1] + [0] * (n - 1)

    assert ring.add(a, zero) == a
    assert ring.sub(a, a) == zero
    assert ring.schoolbook_mul(a, zero) == zero
    assert ring.schoolbook_mul(a, one) == a
    assert ring.ntt_mul(a, one) == a
    assert ring.schoolbook_mul(a, ring.add(b, c)) == ring.add(
        ring.schoolbook_mul(a, b), ring.schoolbook_mul(a, c)
    )


def test_negacyclic_wraparound():
    ring = PolynomialRing(4, 17)
    x = [0, 1, 0, 0]
    x_cubed = [0, 0, 0, 1]
    assert ring.schoolbook_mul(x, x_cubed) == [16, 0, 0, 0]

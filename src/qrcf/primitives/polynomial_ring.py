from __future__ import annotations

from qrcf.core.exceptions import InvalidParameterError


def _is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def _factorize(value: int) -> list:
    factors = []
    d = 2
    remaining = value
    while d * d <= remaining:
        if remaining % d == 0:
            factors.append(d)
            while remaining % d == 0:
                remaining //= d
        d += 1 if d == 2 else 2
    if remaining > 1:
        factors.append(remaining)
    return factors


def _find_primitive_root(modulus: int) -> int:
    order = modulus - 1
    factors = _factorize(order)
    for candidate in range(2, modulus):
        if all(pow(candidate, order // f, modulus) != 1 for f in factors):
            return candidate
    raise InvalidParameterError("no primitive root found for modulus")


def _find_primitive_2n_root(degree: int, modulus: int) -> int:
    order = modulus - 1
    two_n = 2 * degree
    if order % two_n != 0:
        raise InvalidParameterError(
            "modulus does not support a full NTT at this degree"
        )
    primitive_root = _find_primitive_root(modulus)
    return pow(primitive_root, order // two_n, modulus)


def _bit_reverse_permute(values: list, degree: int) -> None:
    j = 0
    for i in range(1, degree):
        bit = degree >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            values[i], values[j] = values[j], values[i]


def _ntt_core(values: list, degree: int, modulus: int, powers: list) -> list:
    _bit_reverse_permute(values, degree)
    length = 2
    while length <= degree:
        half = length // 2
        step = degree // length
        for start in range(0, degree, length):
            for k in range(half):
                twiddle = powers[(k * step) % degree]
                upper = values[start + k]
                lower = (values[start + k + half] * twiddle) % modulus
                values[start + k] = (upper + lower) % modulus
                values[start + k + half] = (upper - lower) % modulus
        length *= 2
    return values


class PolynomialRing:
    def __init__(self, degree: int, modulus: int) -> None:
        if not _is_power_of_two(degree):
            raise InvalidParameterError("degree must be a power of two")
        self.degree = degree
        self.modulus = modulus
        self._psi = _find_primitive_2n_root(degree, modulus)
        self._psi_inv = pow(self._psi, modulus - 2, modulus)
        omega = (self._psi * self._psi) % modulus
        omega_inv = pow(omega, modulus - 2, modulus)
        self._omega_powers = [pow(omega, i, modulus) for i in range(degree)]
        self._omega_inv_powers = [pow(omega_inv, i, modulus) for i in range(degree)]
        self._psi_powers = [pow(self._psi, i, modulus) for i in range(degree)]
        self._psi_inv_powers = [pow(self._psi_inv, i, modulus) for i in range(degree)]
        self._degree_inv = pow(degree, modulus - 2, modulus)

    def zero(self) -> list:
        return [0] * self.degree

    def add(self, a: list, b: list) -> list:
        return [(x + y) % self.modulus for x, y in zip(a, b)]

    def sub(self, a: list, b: list) -> list:
        return [(x - y) % self.modulus for x, y in zip(a, b)]

    def negate(self, a: list) -> list:
        return [(-x) % self.modulus for x in a]

    def scalar_mul(self, a: list, scalar: int) -> list:
        return [(x * scalar) % self.modulus for x in a]

    def schoolbook_mul(self, a: list, b: list) -> list:
        n = self.degree
        q = self.modulus
        result = [0] * n
        for i in range(n):
            if a[i] == 0:
                continue
            for j in range(n):
                if b[j] == 0:
                    continue
                k = i + j
                value = (a[i] * b[j]) % q
                if k >= n:
                    k -= n
                    value = (-value) % q
                result[k] = (result[k] + value) % q
        return result

    def ntt(self, a: list) -> list:
        twisted = [(x * p) % self.modulus for x, p in zip(a, self._psi_powers)]
        return _ntt_core(twisted, self.degree, self.modulus, self._omega_powers)

    def intt(self, a: list) -> list:
        raw = _ntt_core(list(a), self.degree, self.modulus, self._omega_inv_powers)
        return [
            ((x * self._degree_inv) % self.modulus) * p % self.modulus
            for x, p in zip(raw, self._psi_inv_powers)
        ]

    def ntt_mul(self, a: list, b: list) -> list:
        a_hat = self.ntt(a)
        b_hat = self.ntt(b)
        c_hat = [(x * y) % self.modulus for x, y in zip(a_hat, b_hat)]
        return self.intt(c_hat)

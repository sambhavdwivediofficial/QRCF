from __future__ import annotations

from dataclasses import dataclass

from qrcf.core.exceptions import InvalidKeyError, InvalidParameterError
from qrcf.core.types import KeyPair, Signature
from qrcf.key_management.secure_random import generate_key
from qrcf.primitives.keccak import shake256
from qrcf.signatures.base import DigitalSignatureAlgorithm

_Q = 8380417
_ROOT = 1753
_D = 13


def _bit_rev8(value: int) -> int:
    result = 0
    for _ in range(8):
        result = (result << 1) | (value & 1)
        value >>= 1
    return result


_ZETAS = tuple(pow(_ROOT, _bit_rev8(i), _Q) for i in range(256))
_N_INV = pow(256, -1, _Q)


def _ntt(f: list) -> list:
    coeffs = list(f)
    k = 0
    length = 128
    while length > 0:
        start = 0
        while start < 256:
            k += 1
            zeta = _ZETAS[k]
            for j in range(start, start + length):
                t = (zeta * coeffs[j + length]) % _Q
                coeffs[j + length] = (coeffs[j] - t) % _Q
                coeffs[j] = (coeffs[j] + t) % _Q
            start += 2 * length
        length >>= 1
    return coeffs


def _intt(f_hat: list) -> list:
    coeffs = list(f_hat)
    k = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            k -= 1
            zeta = (-_ZETAS[k]) % _Q
            for j in range(start, start + length):
                t = coeffs[j]
                coeffs[j] = (t + coeffs[j + length]) % _Q
                coeffs[j + length] = (zeta * (t - coeffs[j + length])) % _Q
            start += 2 * length
        length <<= 1
    return [(c * _N_INV) % _Q for c in coeffs]


def _reduce_mod_pm(r: int, n: int) -> int:
    r = r % n
    if r > (n >> 1):
        r -= n
    return r


def _decompose(r: int, a: int) -> tuple:
    rp = r % _Q
    r0 = _reduce_mod_pm(rp, a)
    if rp - r0 == _Q - 1:
        return 0, r0 - 1
    return (rp - r0) // a, r0


def _high_bits(r: int, a: int) -> int:
    r1, _ = _decompose(r, a)
    return r1


def _low_bits(r: int, a: int) -> int:
    _, r0 = _decompose(r, a)
    return r0


def _power_2_round(r: list) -> tuple:
    power_2 = 1 << _D
    t1, t0 = [], []
    for c in r:
        rr = c % _Q
        r0 = _reduce_mod_pm(rr, power_2)
        t1.append((rr - r0) >> _D)
        t0.append(r0)
    return t1, t0


def _make_hint(z: int, r: int, alpha: int) -> int:
    r1 = _high_bits(r, alpha)
    v1 = _high_bits(r + z, alpha)
    return int(r1 != v1)


def _use_hint(h: int, r: int, alpha: int) -> int:
    m = (_Q - 1) // alpha
    r1, r0 = _decompose(r, alpha)
    if h == 1:
        if r0 > 0:
            return (r1 + 1) % m
        return (r1 - 1) % m
    return r1


def _check_norm_bound(n: int, b: int) -> bool:
    x = n % _Q
    x = ((_Q - 1) >> 1) - x
    x = x ^ (x >> 31)
    x = ((_Q - 1) >> 1) - x
    return x >= b


def _vec_check_norm_bound(polys: list, bound: int) -> bool:
    return any(_check_norm_bound(c, bound) for poly in polys for c in poly)


def _poly_mul_ntt(a: list, b: list) -> list:
    return [(x * y) % _Q for x, y in zip(a, b)]


def _poly_add(a: list, b: list) -> list:
    return [(x + y) % _Q for x, y in zip(a, b)]


def _poly_sub(a: list, b: list) -> list:
    return [(x - y) % _Q for x, y in zip(a, b)]


def _h(data: bytes, length: int) -> bytes:
    return shake256(data, length)


class _XofStream:
    def __init__(self, xof_func, seed: bytes, initial_length: int) -> None:
        self._xof_func = xof_func
        self._seed = seed
        self._length = initial_length
        self._buffer = xof_func(seed, initial_length)
        self._pos = 0

    def read(self, n: int) -> bytes:
        while self._pos + n > len(self._buffer):
            self._length *= 2
            self._buffer = self._xof_func(self._seed, self._length)
        result = self._buffer[self._pos : self._pos + n]
        self._pos += n
        return result


def _sample_matrix_poly(rho: bytes, i: int, j: int) -> list:
    from qrcf.primitives.keccak import shake128

    seed = rho + bytes([j, i])
    xof = _XofStream(shake128, seed, 840)
    coeffs = [0] * 256
    idx = 0
    while idx < 256:
        candidate = int.from_bytes(xof.read(3), "little") & 0x7FFFFF
        if candidate < _Q:
            coeffs[idx] = candidate
            idx += 1
    return coeffs


def _coefficient_from_half_byte(value: int, eta: int):
    if eta == 2:
        if value < 15:
            return 2 - (value % 5)
        return None
    if value < 9:
        return 4 - value
    return None


def _sample_bounded_poly(rho_prime: bytes, i: int, eta: int) -> list:
    seed = rho_prime + i.to_bytes(2, "little")
    xof = _XofStream(shake256, seed, 256)
    coeffs = [0] * 256
    idx = 0
    while idx < 256:
        byte = xof.read(1)[0]
        c0 = _coefficient_from_half_byte(byte % 16, eta)
        if c0 is not None:
            coeffs[idx] = c0
            idx += 1
        if idx < 256:
            c1 = _coefficient_from_half_byte(byte // 16, eta)
            if c1 is not None:
                coeffs[idx] = c1
                idx += 1
    return coeffs


def _sample_mask_poly(rho_prime: bytes, index: int, gamma_1: int) -> list:
    if gamma_1 == (1 << 17):
        bit_count, total_bytes = 18, 576
    else:
        bit_count, total_bytes = 20, 640
    seed = rho_prime + index.to_bytes(2, "little")
    r = int.from_bytes(shake256(seed, total_bytes), "little")
    mask = (1 << bit_count) - 1
    return [gamma_1 - ((r >> (bit_count * i)) & mask) for i in range(256)]


def _sample_in_ball(seed: bytes, tau: int) -> list:
    xof = _XofStream(shake256, seed, 136)
    sign_int = int.from_bytes(xof.read(8), "little")
    coeffs = [0] * 256
    for i in range(256 - tau, 256):
        while True:
            j = xof.read(1)[0]
            if j <= i:
                break
        coeffs[i] = coeffs[j]
        coeffs[j] = 1 - 2 * (sign_int & 1)
        sign_int >>= 1
    return coeffs


def _bit_pack(coeffs: list, n_bits: int, n_bytes: int) -> bytes:
    r = 0
    for c in reversed(coeffs):
        r <<= n_bits
        r |= c
    return r.to_bytes(n_bytes, "little")


def _bit_unpack(data: bytes, n_bits: int) -> list:
    r = int.from_bytes(data, "little")
    mask = (1 << n_bits) - 1
    return [(r >> (n_bits * i)) & mask for i in range(256)]


def _pack_t1(coeffs: list) -> bytes:
    return _bit_pack(coeffs, 10, 320)


def _unpack_t1(data: bytes) -> list:
    return _bit_unpack(data, 10)


def _pack_t0(coeffs: list) -> bytes:
    altered = [(1 << 12) - c for c in coeffs]
    return _bit_pack(altered, 13, 416)


def _unpack_t0(data: bytes) -> list:
    altered = _bit_unpack(data, 13)
    return [(1 << 12) - c for c in altered]


def _pack_s(coeffs: list, eta: int) -> bytes:
    altered = [eta - c for c in coeffs]
    if eta == 2:
        return _bit_pack(altered, 3, 96)
    return _bit_pack(altered, 4, 128)


def _unpack_s(data: bytes, eta: int) -> list:
    altered = _bit_unpack(data, 3 if eta == 2 else 4)
    return [eta - c for c in altered]


def _pack_w(coeffs: list, gamma_2: int) -> bytes:
    if gamma_2 == 95232:
        return _bit_pack(coeffs, 6, 192)
    return _bit_pack(coeffs, 4, 128)


def _unpack_w(data: bytes, gamma_2: int) -> list:
    return _bit_unpack(data, 6 if gamma_2 == 95232 else 4)


def _pack_z(coeffs: list, gamma_1: int) -> bytes:
    altered = [gamma_1 - c for c in coeffs]
    if gamma_1 == (1 << 17):
        return _bit_pack(altered, 18, 576)
    return _bit_pack(altered, 20, 640)


def _unpack_z(data: bytes, gamma_1: int) -> list:
    bit_count = 18 if gamma_1 == (1 << 17) else 20
    altered = _bit_unpack(data, bit_count)
    return [gamma_1 - c for c in altered]


def _pack_h(h: list, omega: int) -> bytes:
    non_zero_positions = [[i for i, c in enumerate(poly) if c == 1] for poly in h]
    packed = []
    offsets = []
    for positions in non_zero_positions:
        packed.extend(positions)
        offsets.append(len(packed))
    padding_len = omega - offsets[-1]
    packed.extend([0] * padding_len)
    return bytes(packed + offsets)


def _unpack_h(h_bytes: bytes, k: int, omega: int) -> list:
    offsets = [0] + list(h_bytes[-k:])
    for i in range(len(offsets) - 1):
        if offsets[i] > offsets[i + 1]:
            raise InvalidParameterError("hint offsets are not monotonically increasing")
    if offsets[-1] > omega:
        raise InvalidParameterError("accumulated hint offsets exceed omega")
    if any(b != 0 for b in h_bytes[offsets[-1] : omega]):
        raise InvalidParameterError("hint padding region is not all zero")

    vectors = []
    for i in range(k):
        positions = list(h_bytes[offsets[i] : offsets[i + 1]])
        coeffs = [0] * 256
        for idx, pos in enumerate(positions):
            if idx > 0 and pos <= positions[idx - 1]:
                raise InvalidParameterError(
                    "hint positions are not strictly increasing"
                )
            coeffs[pos] = 1
        vectors.append(coeffs)
    return vectors


def _sum_hint(h: list) -> int:
    return sum(c for poly in h for c in poly)


def _expand_matrix(rho: bytes, k: int, l: int) -> list:
    return [[_sample_matrix_poly(rho, i, j) for j in range(l)] for i in range(k)]


def _expand_vector(rho_prime: bytes, eta: int, l: int, k: int) -> tuple:
    s1 = [_sample_bounded_poly(rho_prime, i, eta) for i in range(l)]
    s2 = [_sample_bounded_poly(rho_prime, i, eta) for i in range(l, l + k)]
    return s1, s2


def _expand_mask_vector(rho_prime: bytes, kappa: int, gamma_1: int, l: int) -> list:
    return [_sample_mask_poly(rho_prime, kappa + i, gamma_1) for i in range(l)]


def _mat_vec_mul_ntt(matrix: list, vec_hat: list, k: int, l: int) -> list:
    result = []
    for i in range(k):
        acc = [0] * 256
        for j in range(l):
            acc = _poly_add(acc, _poly_mul_ntt(matrix[i][j], vec_hat[j]))
        result.append(acc)
    return result


@dataclass(frozen=True, slots=True)
class MLDSAParameters:
    name: str
    k: int
    l: int
    eta: int
    tau: int
    beta: int
    gamma_1: int
    gamma_2: int
    omega: int
    c_tilde_bytes: int


def _pk_size(params: MLDSAParameters) -> int:
    return 32 + 320 * params.k


def _sk_size(params: MLDSAParameters) -> int:
    s_bytes = 96 if params.eta == 2 else 128
    return 128 + s_bytes * params.l + s_bytes * params.k + 416 * params.k


def _sig_size(params: MLDSAParameters) -> int:
    z_bytes = 18 * 32 if params.gamma_1 == (1 << 17) else 20 * 32
    return params.c_tilde_bytes + params.l * z_bytes + params.omega + params.k


def _pack_pk(rho: bytes, t1: list) -> bytes:
    return rho + b"".join(_pack_t1(p) for p in t1)


def _unpack_pk(pk: bytes, k: int) -> tuple:
    rho = pk[:32]
    t1_bytes = pk[32:]
    t1 = [_unpack_t1(t1_bytes[320 * i : 320 * (i + 1)]) for i in range(k)]
    return rho, t1


def _pack_sk(
    rho: bytes, key: bytes, tr: bytes, s1: list, s2: list, t0: list, eta: int
) -> bytes:
    s1_bytes = b"".join(_pack_s(p, eta) for p in s1)
    s2_bytes = b"".join(_pack_s(p, eta) for p in s2)
    t0_bytes = b"".join(_pack_t0(p) for p in t0)
    return rho + key + tr + s1_bytes + s2_bytes + t0_bytes


def _unpack_sk(sk: bytes, k: int, l: int, eta: int) -> tuple:
    s_bytes = 96 if eta == 2 else 128
    s1_len = s_bytes * l
    s2_len = s_bytes * k
    t0_len = 416 * k

    seed_bytes, vec_bytes = sk[:128], sk[128:]
    rho, key, tr = seed_bytes[:32], seed_bytes[32:64], seed_bytes[64:128]

    s1_bytes = vec_bytes[:s1_len]
    s2_bytes = vec_bytes[s1_len : s1_len + s2_len]
    t0_bytes = vec_bytes[-t0_len:]

    s1 = [_unpack_s(s1_bytes[s_bytes * i : s_bytes * (i + 1)], eta) for i in range(l)]
    s2 = [_unpack_s(s2_bytes[s_bytes * i : s_bytes * (i + 1)], eta) for i in range(k)]
    t0 = [_unpack_t0(t0_bytes[416 * i : 416 * (i + 1)]) for i in range(k)]

    return rho, key, tr, s1, s2, t0


def _pack_sig(c_tilde: bytes, z: list, h: list, gamma_1: int, omega: int) -> bytes:
    return c_tilde + b"".join(_pack_z(p, gamma_1) for p in z) + _pack_h(h, omega)


def _unpack_sig(sig: bytes, params: MLDSAParameters) -> tuple:
    s_bytes = 18 if params.gamma_1 == (1 << 17) else 20
    c_tilde = sig[: params.c_tilde_bytes]
    z_bytes = sig[params.c_tilde_bytes : -(params.k + params.omega)]
    h_bytes = sig[-(params.k + params.omega) :]
    z = [
        _unpack_z(z_bytes[32 * s_bytes * i : 32 * s_bytes * (i + 1)], params.gamma_1)
        for i in range(params.l)
    ]
    h = _unpack_h(h_bytes, params.k, params.omega)
    return c_tilde, z, h


def _keygen_internal(zeta: bytes, params: MLDSAParameters) -> tuple:
    k, l, eta = params.k, params.l, params.eta
    seed_bytes = _h(zeta + bytes([k]) + bytes([l]), 128)
    rho, rho_prime, key = seed_bytes[:32], seed_bytes[32:96], seed_bytes[96:]

    matrix = _expand_matrix(rho, k, l)
    s1, s2 = _expand_vector(rho_prime, eta, l, k)

    s1_hat = [_ntt(p) for p in s1]
    t = [_intt(row) for row in _mat_vec_mul_ntt(matrix, s1_hat, k, l)]
    t = [_poly_add(t[i], s2[i]) for i in range(k)]

    t1, t0 = [], []
    for poly in t:
        p1, p0 = _power_2_round(poly)
        t1.append(p1)
        t0.append(p0)

    pk = _pack_pk(rho, t1)
    tr = _h(pk, 64)
    sk = _pack_sk(rho, key, tr, s1, s2, t0, eta)
    return pk, sk


def _sign_internal(sk: bytes, m: bytes, rnd: bytes, params: MLDSAParameters) -> bytes:
    k, l, eta = params.k, params.l, params.eta
    rho, key, tr, s1, s2, t0 = _unpack_sk(sk, k, l, eta)

    s1_hat = [_ntt(p) for p in s1]
    s2_hat = [_ntt(p) for p in s2]
    t0_hat = [_ntt(p) for p in t0]

    matrix = _expand_matrix(rho, k, l)
    mu = _h(tr + m, 64)
    rho_prime = _h(key + rnd + mu, 64)

    kappa = 0
    alpha = params.gamma_2 * 2

    while True:
        y = _expand_mask_vector(rho_prime, kappa, params.gamma_1, l)
        y_hat = [_ntt(p) for p in y]
        w = [_intt(row) for row in _mat_vec_mul_ntt(matrix, y_hat, k, l)]
        kappa += l

        w1 = [[_high_bits(c, alpha) for c in poly] for poly in w]
        w1_bytes = b"".join(_pack_w(p, params.gamma_2) for p in w1)
        c_tilde = _h(mu + w1_bytes, params.c_tilde_bytes)
        c = _sample_in_ball(c_tilde, params.tau)
        c_hat = _ntt(c)

        c_s1 = [_intt(_poly_mul_ntt(s1_hat[i], c_hat)) for i in range(l)]
        z = [
            [_reduce_mod_pm(a + b, _Q) for a, b in zip(y[i], c_s1[i])] for i in range(l)
        ]
        if _vec_check_norm_bound(z, params.gamma_1 - params.beta):
            continue

        c_s2 = [_intt(_poly_mul_ntt(s2_hat[i], c_hat)) for i in range(k)]
        r0 = [[_low_bits(c, alpha) for c in _poly_sub(w[i], c_s2[i])] for i in range(k)]
        if _vec_check_norm_bound(r0, params.gamma_2 - params.beta):
            continue

        c_t0 = [_intt(_poly_mul_ntt(t0_hat[i], c_hat)) for i in range(k)]
        if _vec_check_norm_bound(c_t0, params.gamma_2):
            continue

        h = []
        for i in range(k):
            neg_c_t0 = [(-x) % _Q for x in c_t0[i]]
            target = _poly_add(_poly_sub(w[i], c_s2[i]), c_t0[i])
            h.append([_make_hint(neg_c_t0[j], target[j], alpha) for j in range(256)])

        if _sum_hint(h) > params.omega:
            continue

        return _pack_sig(c_tilde, z, h, params.gamma_1, params.omega)


def _verify_internal(pk: bytes, m: bytes, sig: bytes, params: MLDSAParameters) -> bool:
    k, l = params.k, params.l
    rho, t1 = _unpack_pk(pk, k)
    try:
        c_tilde, z, h = _unpack_sig(sig, params)
    except InvalidParameterError:
        return False

    if _sum_hint(h) > params.omega:
        return False
    if _vec_check_norm_bound(z, params.gamma_1 - params.beta):
        return False

    matrix = _expand_matrix(rho, k, l)
    tr = _h(pk, 64)
    mu = _h(tr + m, 64)
    c = _sample_in_ball(c_tilde, params.tau)
    c_hat = _ntt(c)
    z_hat = [_ntt(p) for p in z]

    t1_scaled = [[(coef << _D) % _Q for coef in poly] for poly in t1]
    t1_hat = [_ntt(p) for p in t1_scaled]

    az = _mat_vec_mul_ntt(matrix, z_hat, k, l)
    az_minus_ct1 = [
        _intt(_poly_sub(az[i], _poly_mul_ntt(t1_hat[i], c_hat))) for i in range(k)
    ]

    alpha = params.gamma_2 * 2
    w_prime = [
        [_use_hint(h[i][j], az_minus_ct1[i][j], alpha) for j in range(256)]
        for i in range(k)
    ]
    w_prime_bytes = b"".join(_pack_w(p, params.gamma_2) for p in w_prime)
    return c_tilde == _h(mu + w_prime_bytes, params.c_tilde_bytes)


def _encode_message(message: bytes, context: bytes) -> bytes:
    if len(context) > 255:
        raise InvalidParameterError("context must be at most 255 bytes")
    return bytes([0]) + bytes([len(context)]) + context + message


def keygen(parameters: MLDSAParameters) -> KeyPair:
    zeta = generate_key(32)
    pk, sk = _keygen_internal(zeta, parameters)
    return KeyPair(algorithm=parameters.name, public_key=pk, private_key=sk)


def sign(
    private_key: bytes,
    message: bytes,
    parameters: MLDSAParameters,
    context: bytes = b"",
) -> Signature:
    if len(private_key) != _sk_size(parameters):
        raise InvalidKeyError(
            f"private key must be {_sk_size(parameters)} bytes, got {len(private_key)}"
        )
    rnd = generate_key(32)
    m_prime = _encode_message(message, context)
    signature_bytes = _sign_internal(private_key, m_prime, rnd, parameters)
    return Signature(algorithm=parameters.name, signature=signature_bytes)


def verify(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    parameters: MLDSAParameters,
    context: bytes = b"",
) -> bool:
    if len(public_key) != _pk_size(parameters):
        raise InvalidKeyError(
            f"public key must be {_pk_size(parameters)} bytes, got {len(public_key)}"
        )
    if len(signature) != _sig_size(parameters):
        return False
    m_prime = _encode_message(message, context)
    return _verify_internal(public_key, m_prime, signature, parameters)


class MLDSA(DigitalSignatureAlgorithm):
    def __init__(self, parameters: MLDSAParameters) -> None:
        self.algorithm = parameters.name
        self.parameters = parameters

    def keygen(self) -> KeyPair:
        return keygen(self.parameters)

    def sign(self, private_key: bytes, message: bytes) -> Signature:
        return sign(private_key, message, self.parameters)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        return verify(public_key, message, signature, self.parameters)


ML_DSA_44 = MLDSA(MLDSAParameters("ML-DSA-44", 4, 4, 2, 39, 78, 1 << 17, 95232, 80, 32))
ML_DSA_65 = MLDSA(
    MLDSAParameters("ML-DSA-65", 6, 5, 4, 49, 196, 1 << 19, 261888, 55, 48)
)
ML_DSA_87 = MLDSA(
    MLDSAParameters("ML-DSA-87", 8, 7, 2, 60, 120, 1 << 19, 261888, 75, 64)
)

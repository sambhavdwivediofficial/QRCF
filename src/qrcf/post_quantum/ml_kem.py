from __future__ import annotations

from dataclasses import dataclass

from qrcf.core.exceptions import InvalidKeyError, InvalidParameterError
from qrcf.core.types import EncapsulationResult, KeyPair
from qrcf.key_management.secure_random import generate_key
from qrcf.post_quantum.base import KeyEncapsulationMechanism
from qrcf.primitives.keccak import sha3_256, sha3_512, shake128, shake256

_Q = 3329
_ROOT = 17


def _bit_rev7(value: int) -> int:
    result = 0
    for _ in range(7):
        result = (result << 1) | (value & 1)
        value >>= 1
    return result


_ZETAS = tuple(pow(_ROOT, _bit_rev7(i), _Q) for i in range(128))
_N_INV = pow(128, -1, _Q)


def _ntt(f: list) -> list:
    coeffs = list(f)
    k = 1
    length = 128
    while length >= 2:
        start = 0
        while start < 256:
            zeta = _ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = (zeta * coeffs[j + length]) % _Q
                coeffs[j + length] = (coeffs[j] - t) % _Q
                coeffs[j] = (coeffs[j] + t) % _Q
            start += 2 * length
        length //= 2
    return coeffs


def _intt(f_hat: list) -> list:
    coeffs = list(f_hat)
    k = 127
    length = 2
    while length <= 128:
        start = 0
        while start < 256:
            zeta = _ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                t = coeffs[j]
                coeffs[j] = (t + coeffs[j + length]) % _Q
                coeffs[j + length] = (zeta * (coeffs[j + length] - t)) % _Q
            start += 2 * length
        length *= 2
    return [(c * _N_INV) % _Q for c in coeffs]


def _base_case_multiply(a0: int, a1: int, b0: int, b1: int, gamma: int) -> tuple:
    r0 = (a0 * b0 + gamma * a1 * b1) % _Q
    r1 = (a1 * b0 + a0 * b1) % _Q
    return r0, r1


def _multiply_ntts(f_hat: list, g_hat: list) -> list:
    result = [0] * 256
    for i in range(64):
        r0, r1 = _base_case_multiply(
            f_hat[4 * i],
            f_hat[4 * i + 1],
            g_hat[4 * i],
            g_hat[4 * i + 1],
            _ZETAS[64 + i],
        )
        r2, r3 = _base_case_multiply(
            f_hat[4 * i + 2],
            f_hat[4 * i + 3],
            g_hat[4 * i + 2],
            g_hat[4 * i + 3],
            -_ZETAS[64 + i],
        )
        result[4 * i] = r0
        result[4 * i + 1] = r1
        result[4 * i + 2] = r2
        result[4 * i + 3] = r3
    return result


def _poly_add(a: list, b: list) -> list:
    return [(x + y) % _Q for x, y in zip(a, b)]


def _poly_sub(a: list, b: list) -> list:
    return [(x - y) % _Q for x, y in zip(a, b)]


def _compress(value: int, d: int) -> int:
    t = 1 << d
    return ((t * value + (_Q // 2)) // _Q) % t


def _decompress(value: int, d: int) -> int:
    t = 1 << (d - 1)
    return (_Q * value + t) >> d


def _compress_poly(f: list, d: int) -> list:
    return [_compress(c, d) for c in f]


def _decompress_poly(f: list, d: int) -> list:
    return [_decompress(c, d) for c in f]


def _byte_encode(f: list, d: int) -> bytes:
    acc = 0
    for i in range(255, -1, -1):
        acc = (acc << d) | f[i]
    return acc.to_bytes(32 * d, "little")


def _byte_decode(data: bytes, d: int) -> list:
    modulus = _Q if d == 12 else (1 << d)
    acc = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    coeffs = [0] * 256
    for i in range(256):
        coeffs[i] = (acc & mask) % modulus
        acc >>= d
    return coeffs


def _sample_cbd(data: bytes, eta: int) -> list:
    acc = int.from_bytes(data, "little")
    mask1 = (1 << eta) - 1
    mask2 = (1 << (2 * eta)) - 1
    coeffs = [0] * 256
    for i in range(256):
        chunk = acc & mask2
        a = bin(chunk & mask1).count("1")
        b = bin((chunk >> eta) & mask1).count("1")
        acc >>= 2 * eta
        coeffs[i] = (a - b) % _Q
    return coeffs


def _sample_ntt(stream_bytes: bytes) -> list:
    coeffs = [0] * 256
    i = 0
    j = 0
    while j < 256:
        d1 = stream_bytes[i] + 256 * (stream_bytes[i + 1] % 16)
        d2 = (stream_bytes[i + 1] // 16) + 16 * stream_bytes[i + 2]
        if d1 < _Q:
            coeffs[j] = d1
            j += 1
        if d2 < _Q and j < 256:
            coeffs[j] = d2
            j += 1
        i += 3
    return coeffs


def _h(data: bytes) -> bytes:
    return sha3_256(data)


def _g(data: bytes) -> tuple:
    digest = sha3_512(data)
    return digest[:32], digest[32:]


def _j(data: bytes) -> bytes:
    return shake256(data, 32)


def _prf(eta: int, s: bytes, b: bytes) -> bytes:
    return shake256(s + b, eta * 64)


def _xof(rho: bytes, i: bytes, j: bytes) -> bytes:
    return shake128(rho + i + j, 840)


def _generate_matrix(rho: bytes, k: int) -> list:
    matrix = [[None] * k for _ in range(k)]
    for i in range(k):
        for j in range(k):
            matrix[i][j] = _sample_ntt(_xof(rho, bytes([j]), bytes([i])))
    return matrix


def _generate_error_vector(sigma: bytes, eta: int, counter: int, k: int) -> tuple:
    vec = []
    for _ in range(k):
        vec.append(_sample_cbd(_prf(eta, sigma, bytes([counter])), eta))
        counter += 1
    return vec, counter


def _generate_poly(sigma: bytes, eta: int, counter: int) -> tuple:
    return _sample_cbd(_prf(eta, sigma, bytes([counter])), eta), counter + 1


def _mat_vec_mul(matrix: list, vec_hat: list, transpose: bool, k: int) -> list:
    result = []
    for out_idx in range(k):
        acc = [0] * 256
        for in_idx in range(k):
            entry = matrix[in_idx][out_idx] if transpose else matrix[out_idx][in_idx]
            acc = _poly_add(acc, _multiply_ntts(entry, vec_hat[in_idx]))
        result.append(acc)
    return result


def _vec_dot_ntt(u_hat: list, v_hat: list, k: int) -> list:
    acc = [0] * 256
    for i in range(k):
        acc = _poly_add(acc, _multiply_ntts(u_hat[i], v_hat[i]))
    return acc


def _select_bytes(a: bytes, b: bytes, condition: bool) -> bytes:
    mask = 0xFF if condition else 0x00
    return bytes(x ^ (mask & (x ^ y)) for x, y in zip(a, b))


@dataclass(frozen=True, slots=True)
class MLKEMParameters:
    name: str
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int


def _k_pke_keygen(d: bytes, params: MLKEMParameters) -> tuple:
    k, eta1 = params.k, params.eta1
    rho, sigma = _g(d + bytes([k]))
    matrix = _generate_matrix(rho, k)

    counter = 0
    s, counter = _generate_error_vector(sigma, eta1, counter, k)
    e, counter = _generate_error_vector(sigma, eta1, counter, k)

    s_hat = [_ntt(p) for p in s]
    e_hat = [_ntt(p) for p in e]
    t_hat = _mat_vec_mul(matrix, s_hat, False, k)
    t_hat = [_poly_add(t_hat[i], e_hat[i]) for i in range(k)]

    ek_pke = b"".join(_byte_encode(t_hat[i], 12) for i in range(k)) + rho
    dk_pke = b"".join(_byte_encode(s_hat[i], 12) for i in range(k))
    return ek_pke, dk_pke


def _k_pke_encrypt(ek_pke: bytes, m: bytes, r: bytes, params: MLKEMParameters) -> bytes:
    k, eta1, eta2, du, dv = params.k, params.eta1, params.eta2, params.du, params.dv

    t_hat_bytes, rho = ek_pke[:-32], ek_pke[-32:]
    t_hat = [_byte_decode(t_hat_bytes[384 * i : 384 * (i + 1)], 12) for i in range(k)]
    reencoded = b"".join(_byte_encode(t_hat[i], 12) for i in range(k))
    if reencoded != t_hat_bytes:
        raise InvalidKeyError("ML-KEM encapsulation key failed the modulus check")

    matrix = _generate_matrix(rho, k)
    counter = 0
    y, counter = _generate_error_vector(r, eta1, counter, k)
    e1, counter = _generate_error_vector(r, eta2, counter, k)
    e2, counter = _generate_poly(r, eta2, counter)

    y_hat = [_ntt(p) for p in y]
    u = _mat_vec_mul(matrix, y_hat, True, k)
    u = [_intt(u[j]) for j in range(k)]
    u = [_poly_add(u[j], e1[j]) for j in range(k)]

    mu = _decompress_poly(_byte_decode(m, 1), 1)
    v = _intt(_vec_dot_ntt(t_hat, y_hat, k))
    v = _poly_add(_poly_add(v, e2), mu)

    c1 = b"".join(_byte_encode(_compress_poly(u[j], du), du) for j in range(k))
    c2 = _byte_encode(_compress_poly(v, dv), dv)
    return c1 + c2


def _k_pke_decrypt(dk_pke: bytes, c: bytes, params: MLKEMParameters) -> bytes:
    k, du, dv = params.k, params.du, params.dv
    n = k * du * 32
    c1, c2 = c[:n], c[n:]

    u = [
        _decompress_poly(_byte_decode(c1[32 * du * i : 32 * du * (i + 1)], du), du)
        for i in range(k)
    ]
    v = _decompress_poly(_byte_decode(c2, dv), dv)
    s_hat = [_byte_decode(dk_pke[384 * i : 384 * (i + 1)], 12) for i in range(k)]

    u_hat = [_ntt(p) for p in u]
    w = _poly_sub(v, _intt(_vec_dot_ntt(s_hat, u_hat, k)))
    return _byte_encode(_compress_poly(w, 1), 1)


def _keygen_internal(d: bytes, z: bytes, params: MLKEMParameters) -> tuple:
    ek_pke, dk_pke = _k_pke_keygen(d, params)
    ek = ek_pke
    dk = dk_pke + ek + _h(ek) + z
    return ek, dk


def _encaps_internal(ek: bytes, m: bytes, params: MLKEMParameters) -> tuple:
    shared_secret, r = _g(m + _h(ek))
    ciphertext = _k_pke_encrypt(ek, m, r, params)
    return shared_secret, ciphertext


def _decaps_internal(dk: bytes, c: bytes, params: MLKEMParameters) -> bytes:
    k = params.k
    dk_pke = dk[: 384 * k]
    ek_pke = dk[384 * k : 768 * k + 32]
    h = dk[768 * k + 32 : 768 * k + 64]
    z = dk[768 * k + 64 :]

    m_prime = _k_pke_decrypt(dk_pke, c, params)
    k_prime, r_prime = _g(m_prime + h)
    k_bar = _j(z + c)
    c_prime = _k_pke_encrypt(ek_pke, m_prime, r_prime, params)

    return _select_bytes(k_bar, k_prime, c == c_prime)


def keygen(parameters: MLKEMParameters) -> KeyPair:
    d = generate_key(32)
    z = generate_key(32)
    ek, dk = _keygen_internal(d, z, parameters)
    return KeyPair(algorithm=parameters.name, public_key=ek, private_key=dk)


def encapsulate(public_key: bytes, parameters: MLKEMParameters) -> EncapsulationResult:
    expected_ek_size = 384 * parameters.k + 32
    if len(public_key) != expected_ek_size:
        raise InvalidKeyError(
            f"encapsulation key must be {expected_ek_size} bytes, got {len(public_key)}"
        )
    m = generate_key(32)
    shared_secret, ciphertext = _encaps_internal(public_key, m, parameters)
    return EncapsulationResult(
        algorithm=parameters.name, ciphertext=ciphertext, shared_secret=shared_secret
    )


def decapsulate(
    private_key: bytes, ciphertext: bytes, parameters: MLKEMParameters
) -> bytes:
    k = parameters.k
    expected_dk_size = 768 * k + 96
    expected_c_size = 32 * (parameters.du * k + parameters.dv)
    if len(private_key) != expected_dk_size:
        raise InvalidKeyError(
            f"decapsulation key must be {expected_dk_size} bytes, got {len(private_key)}"
        )
    if len(ciphertext) != expected_c_size:
        raise InvalidParameterError(
            f"ciphertext must be {expected_c_size} bytes, got {len(ciphertext)}"
        )

    ek_pke = private_key[384 * k : 768 * k + 32]
    h = private_key[768 * k + 32 : 768 * k + 64]
    if _h(ek_pke) != h:
        raise InvalidKeyError("decapsulation key failed its integrity check")

    return _decaps_internal(private_key, ciphertext, parameters)


class MLKEM(KeyEncapsulationMechanism):
    def __init__(self, parameters: MLKEMParameters) -> None:
        self.algorithm = parameters.name
        self.parameters = parameters

    def keygen(self) -> KeyPair:
        return keygen(self.parameters)

    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        return encapsulate(public_key, self.parameters)

    def decapsulate(self, private_key: bytes, ciphertext: bytes) -> bytes:
        return decapsulate(private_key, ciphertext, self.parameters)


ML_KEM_512 = MLKEM(MLKEMParameters("ML-KEM-512", 2, 3, 2, 10, 4))
ML_KEM_768 = MLKEM(MLKEMParameters("ML-KEM-768", 3, 2, 2, 10, 4))
ML_KEM_1024 = MLKEM(MLKEMParameters("ML-KEM-1024", 4, 2, 2, 11, 5))

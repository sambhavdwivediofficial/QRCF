from __future__ import annotations

from qrcf.core.constants import (
    ALG_CHACHA20_POLY1305,
    CHACHA20_KEY_SIZE,
    CHACHA20_NONCE_SIZE,
)
from qrcf.core.exceptions import TamperDetectedError
from qrcf.core.types import AEADCiphertext
from qrcf.symmetric.base import (
    constant_time_equal,
    require_key_size,
    require_nonce_size,
)

_CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
_MASK32 = 0xFFFFFFFF


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _MASK32


def _quarter_round(state: list, a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 12)
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 7)


def _init_state(key: bytes, counter: int, nonce: bytes) -> list:
    key_words = [int.from_bytes(key[i * 4 : i * 4 + 4], "little") for i in range(8)]
    nonce_words = [int.from_bytes(nonce[i * 4 : i * 4 + 4], "little") for i in range(3)]
    return list(_CONSTANTS) + key_words + [counter] + nonce_words


def _block(key: bytes, counter: int, nonce: bytes) -> bytes:
    original = _init_state(key, counter, nonce)
    working = list(original)
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    output_words = [(working[i] + original[i]) & _MASK32 for i in range(16)]
    return b"".join(w.to_bytes(4, "little") for w in output_words)


def _chacha20(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    output = bytearray()
    block_counter = counter
    for i in range(0, len(data), 64):
        keystream = _block(key, block_counter, nonce)
        chunk = data[i : i + 64]
        output.extend(x ^ y for x, y in zip(chunk, keystream))
        block_counter = (block_counter + 1) & _MASK32
    return bytes(output)


_POLY1305_PRIME = (1 << 130) - 5
_CLAMP_MASK = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def _poly1305_mac(key: bytes, message: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & _CLAMP_MASK
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for i in range(0, len(message), 16):
        block = message[i : i + 16]
        n = int.from_bytes(block, "little") + (1 << (8 * len(block)))
        acc = (acc + n) * r % _POLY1305_PRIME
    acc = (acc + s) % (1 << 128)
    return acc.to_bytes(16, "little")


def _poly1305_key_gen(key: bytes, nonce: bytes) -> bytes:
    return _block(key, 0, nonce)[:32]


def _pad16(data: bytes) -> bytes:
    remainder = len(data) % 16
    if remainder == 0:
        return b""
    return b"\x00" * (16 - remainder)


def _mac_data(associated_data: bytes, ciphertext: bytes) -> bytes:
    return (
        associated_data
        + _pad16(associated_data)
        + ciphertext
        + _pad16(ciphertext)
        + len(associated_data).to_bytes(8, "little")
        + len(ciphertext).to_bytes(8, "little")
    )


def encrypt(
    key: bytes, nonce: bytes, plaintext: bytes, associated_data: bytes = b""
) -> AEADCiphertext:
    require_key_size(key, CHACHA20_KEY_SIZE)
    require_nonce_size(nonce, CHACHA20_NONCE_SIZE)
    otk = _poly1305_key_gen(key, nonce)
    ciphertext = _chacha20(key, 1, nonce, plaintext)
    tag = _poly1305_mac(otk, _mac_data(associated_data, ciphertext))
    return AEADCiphertext(
        algorithm=ALG_CHACHA20_POLY1305,
        nonce=nonce,
        ciphertext=ciphertext,
        tag=tag,
        associated_data=associated_data,
    )


def decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    associated_data: bytes = b"",
) -> bytes:
    require_key_size(key, CHACHA20_KEY_SIZE)
    require_nonce_size(nonce, CHACHA20_NONCE_SIZE)
    otk = _poly1305_key_gen(key, nonce)
    expected_tag = _poly1305_mac(otk, _mac_data(associated_data, ciphertext))
    if not constant_time_equal(expected_tag, tag):
        raise TamperDetectedError("ChaCha20-Poly1305 authentication failed")
    return _chacha20(key, 1, nonce, ciphertext)

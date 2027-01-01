from __future__ import annotations

from qrcf.core.constants import AES_256_KEY_SIZE, ALG_AES_256_GCM, GCM_NONCE_SIZE
from qrcf.core.exceptions import TamperDetectedError
from qrcf.core.types import AEADCiphertext
from qrcf.primitives.block_cipher_math import build_rcon, build_sbox, mix_column
from qrcf.symmetric.base import (
    constant_time_equal,
    require_key_size,
    require_nonce_size,
)

_SBOX = build_sbox()
_RCON = build_rcon(15)


def _sub_word(word: list) -> list:
    return [_SBOX[b] for b in word]


def _rot_word(word: list) -> list:
    return word[1:] + word[:1]


def _key_expansion(key: bytes) -> tuple:
    nk = len(key) // 4
    nr = {4: 10, 6: 12, 8: 14}[nk]
    total_words = 4 * (nr + 1)

    w = [None] * total_words
    for i in range(nk):
        w[i] = list(key[4 * i : 4 * i + 4])

    for i in range(nk, total_words):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = _sub_word(_rot_word(temp))
            temp[0] ^= _RCON[(i // nk) - 1]
        elif nk > 6 and i % nk == 4:
            temp = _sub_word(temp)
        w[i] = [a ^ b for a, b in zip(w[i - nk], temp)]

    round_keys = []
    for round_index in range(nr + 1):
        flat = []
        for word in w[4 * round_index : 4 * round_index + 4]:
            flat.extend(word)
        round_keys.append(flat)
    return round_keys, nr


def _sub_bytes(state: list) -> list:
    return [_SBOX[b] for b in state]


def _shift_rows(state: list) -> list:
    new_state = [0] * 16
    for r in range(4):
        for c in range(4):
            new_state[r + 4 * c] = state[r + 4 * ((c + r) % 4)]
    return new_state


def _mix_columns(state: list) -> list:
    new_state = [0] * 16
    for c in range(4):
        new_state[4 * c : 4 * c + 4] = mix_column(state[4 * c : 4 * c + 4])
    return new_state


def _add_round_key(state: list, round_key: list) -> list:
    return [s ^ k for s, k in zip(state, round_key)]


def _encrypt_block(block: bytes, round_keys: list, nr: int) -> bytes:
    state = list(block)
    state = _add_round_key(state, round_keys[0])
    for round_index in range(1, nr):
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _mix_columns(state)
        state = _add_round_key(state, round_keys[round_index])
    state = _sub_bytes(state)
    state = _shift_rows(state)
    state = _add_round_key(state, round_keys[nr])
    return bytes(state)


_GF128_REDUCTION = 0xE1 << 120


def _gf128_mul(x: bytes, y: bytes) -> bytes:
    x_int = int.from_bytes(x, "big")
    v = int.from_bytes(y, "big")
    z = 0
    for i in range(128):
        if (x_int >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ _GF128_REDUCTION
        else:
            v >>= 1
    return z.to_bytes(16, "big")


def _pad16(data: bytes) -> bytes:
    remainder = len(data) % 16
    if remainder == 0:
        return b""
    return b"\x00" * (16 - remainder)


def _ghash(h: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    y = bytes(16)
    blocks = aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
    for i in range(0, len(blocks), 16):
        block = blocks[i : i + 16]
        y = bytes(a ^ b for a, b in zip(y, block))
        y = _gf128_mul(y, h)
    length_block = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(
        8, "big"
    )
    y = bytes(a ^ b for a, b in zip(y, length_block))
    return _gf128_mul(y, h)


def _inc32(block: bytes) -> bytes:
    prefix = block[:12]
    counter = int.from_bytes(block[12:], "big")
    counter = (counter + 1) % (1 << 32)
    return prefix + counter.to_bytes(4, "big")


def _gctr(round_keys: list, nr: int, icb: bytes, data: bytes) -> bytes:
    if not data:
        return b""
    output = bytearray()
    counter_block = icb
    full_blocks = len(data) // 16
    for i in range(full_blocks):
        keystream = _encrypt_block(counter_block, round_keys, nr)
        block = data[i * 16 : (i + 1) * 16]
        output.extend(x ^ y for x, y in zip(block, keystream))
        counter_block = _inc32(counter_block)
    remainder = len(data) % 16
    if remainder:
        keystream = _encrypt_block(counter_block, round_keys, nr)
        block = data[full_blocks * 16 :]
        output.extend(x ^ y for x, y in zip(block, keystream))
    return bytes(output)


def encrypt(
    key: bytes, nonce: bytes, plaintext: bytes, associated_data: bytes = b""
) -> AEADCiphertext:
    require_key_size(key, AES_256_KEY_SIZE)
    require_nonce_size(nonce, GCM_NONCE_SIZE)
    round_keys, nr = _key_expansion(key)
    h = _encrypt_block(bytes(16), round_keys, nr)
    j0 = nonce + (1).to_bytes(4, "big")
    ciphertext = _gctr(round_keys, nr, _inc32(j0), plaintext)
    s = _ghash(h, associated_data, ciphertext)
    tag = _gctr(round_keys, nr, j0, s)
    return AEADCiphertext(
        algorithm=ALG_AES_256_GCM,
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
    require_key_size(key, AES_256_KEY_SIZE)
    require_nonce_size(nonce, GCM_NONCE_SIZE)
    round_keys, nr = _key_expansion(key)
    h = _encrypt_block(bytes(16), round_keys, nr)
    j0 = nonce + (1).to_bytes(4, "big")
    s = _ghash(h, associated_data, ciphertext)
    expected_tag = _gctr(round_keys, nr, j0, s)
    if not constant_time_equal(expected_tag, tag):
        raise TamperDetectedError("AES-256-GCM authentication failed")
    return _gctr(round_keys, nr, _inc32(j0), ciphertext)

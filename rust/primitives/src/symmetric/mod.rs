use crate::error::{QrcfError, Result};

const CHACHA_CONSTANTS: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

fn rotl32(x: u32, n: u32) -> u32 {
    x.rotate_left(n)
}

fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = rotl32(state[d], 16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = rotl32(state[b], 12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = rotl32(state[d], 8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = rotl32(state[b], 7);
}

fn init_state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&CHACHA_CONSTANTS);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[4 * i],
            key[4 * i + 1],
            key[4 * i + 2],
            key[4 * i + 3],
        ]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([
            nonce[4 * i],
            nonce[4 * i + 1],
            nonce[4 * i + 2],
            nonce[4 * i + 3],
        ]);
    }
    state
}

fn chacha_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let original = init_state(key, counter, nonce);
    let mut working = original;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }
    let mut output = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(original[i]);
        output[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    output
}

fn chacha20_encrypt(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(data.len());
    let mut block_counter = counter;
    for chunk in data.chunks(64) {
        let keystream = chacha_block(key, block_counter, nonce);
        for (i, byte) in chunk.iter().enumerate() {
            output.push(byte ^ keystream[i]);
        }
        block_counter = block_counter.wrapping_add(1);
    }
    output
}

fn poly1305_mac(key: &[u8; 32], message: &[u8]) -> [u8; 16] {
    let mut clamped_r = [0u8; 16];
    clamped_r.copy_from_slice(&key[0..16]);
    clamped_r[3] &= 15;
    clamped_r[7] &= 15;
    clamped_r[11] &= 15;
    clamped_r[15] &= 15;
    clamped_r[4] &= 252;
    clamped_r[8] &= 252;
    clamped_r[12] &= 252;

    let r_int = u128::from_le_bytes(clamped_r);
    let r0 = (r_int & 0x3ffffff) as u64;
    let r1 = ((r_int >> 26) & 0x3ffffff) as u64;
    let r2 = ((r_int >> 52) & 0x3ffffff) as u64;
    let r3 = ((r_int >> 78) & 0x3ffffff) as u64;
    let r4 = ((r_int >> 104) & 0x3ffffff) as u64;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0: u64 = 0;
    let mut h1: u64 = 0;
    let mut h2: u64 = 0;
    let mut h3: u64 = 0;
    let mut h4: u64 = 0;

    for chunk in message.chunks(16) {
        let mut buf = [0u8; 17];
        buf[..chunk.len()].copy_from_slice(chunk);
        buf[chunk.len()] = 1;

        let n_lo = u128::from_le_bytes(buf[0..16].try_into().unwrap());
        let n_hi = buf[16] as u64;

        let c0 = (n_lo & 0x3ffffff) as u64;
        let c1 = ((n_lo >> 26) & 0x3ffffff) as u64;
        let c2 = ((n_lo >> 52) & 0x3ffffff) as u64;
        let c3 = ((n_lo >> 78) & 0x3ffffff) as u64;
        let c4 = (((n_lo >> 104) & 0xffffff) as u64) | (n_hi << 24);

        h0 += c0;
        h1 += c1;
        h2 += c2;
        h3 += c3;
        h4 += c4;

        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        let mut carry = d0 >> 26;
        h0 = (d0 & 0x3ffffff) as u64;
        let d1 = d1 + carry;
        carry = d1 >> 26;
        h1 = (d1 & 0x3ffffff) as u64;
        let d2 = d2 + carry;
        carry = d2 >> 26;
        h2 = (d2 & 0x3ffffff) as u64;
        let d3 = d3 + carry;
        carry = d3 >> 26;
        h3 = (d3 & 0x3ffffff) as u64;
        let d4 = d4 + carry;
        carry = d4 >> 26;
        h4 = (d4 & 0x3ffffff) as u64;
        h0 += (carry * 5) as u64;
        let carry2 = h0 >> 26;
        h0 &= 0x3ffffff;
        h1 += carry2;
    }

    let mut carry;
    carry = h1 >> 26;
    h1 &= 0x3ffffff;
    h2 += carry;
    carry = h2 >> 26;
    h2 &= 0x3ffffff;
    h3 += carry;
    carry = h3 >> 26;
    h3 &= 0x3ffffff;
    h4 += carry;
    carry = h4 >> 26;
    h4 &= 0x3ffffff;
    h0 += carry * 5;
    carry = h0 >> 26;
    h0 &= 0x3ffffff;
    h1 += carry;

    let mut g0 = h0.wrapping_add(5);
    let mut carry_g = g0 >> 26;
    g0 &= 0x3ffffff;
    let mut g1 = h1.wrapping_add(carry_g);
    carry_g = g1 >> 26;
    g1 &= 0x3ffffff;
    let mut g2 = h2.wrapping_add(carry_g);
    carry_g = g2 >> 26;
    g2 &= 0x3ffffff;
    let mut g3 = h3.wrapping_add(carry_g);
    carry_g = g3 >> 26;
    g3 &= 0x3ffffff;
    let g4 = h4.wrapping_add(carry_g).wrapping_sub(1 << 26);

    let use_g = (g4 as i64) >= 0;
    if use_g {
        h0 = g0;
        h1 = g1;
        h2 = g2;
        h3 = g3;
        h4 = g4 & 0x3ffffff;
    }

    let h_combined: u128 = (h0 as u128)
        | ((h1 as u128) << 26)
        | ((h2 as u128) << 52)
        | ((h3 as u128) << 78)
        | ((h4 as u128) << 104);

    let s_int = u128::from_le_bytes(key[16..32].try_into().unwrap());
    let tag = h_combined.wrapping_add(s_int);
    tag.to_le_bytes()
}

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 15] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a,
];

fn gf_mul(a: u8, b: u8) -> u8 {
    let mut result: u8 = 0;
    let mut x = a;
    let mut y = b;
    for _ in 0..8 {
        if y & 1 != 0 {
            result ^= x;
        }
        let high_bit_set = x & 0x80 != 0;
        x <<= 1;
        if high_bit_set {
            x ^= 0x1b;
        }
        y >>= 1;
    }
    result
}

fn mix_column(column: [u8; 4]) -> [u8; 4] {
    let a0 = column[0];
    let a1 = column[1];
    let a2 = column[2];
    let a3 = column[3];
    [
        gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3,
        a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3,
        a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3),
        gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2),
    ]
}

fn sub_word(word: [u8; 4]) -> [u8; 4] {
    [
        SBOX[word[0] as usize],
        SBOX[word[1] as usize],
        SBOX[word[2] as usize],
        SBOX[word[3] as usize],
    ]
}

fn rot_word(word: [u8; 4]) -> [u8; 4] {
    [word[1], word[2], word[3], word[0]]
}

fn key_expansion(key: &[u8; 32]) -> [[u8; 16]; 15] {
    let nk = 8usize;
    let nr = 14usize;
    let total_words = 4 * (nr + 1);
    let mut w: Vec<[u8; 4]> = Vec::with_capacity(total_words);

    for i in 0..nk {
        w.push([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }

    for i in nk..total_words {
        let mut temp = w[i - 1];
        if i % nk == 0 {
            temp = sub_word(rot_word(temp));
            temp[0] ^= RCON[(i / nk) - 1];
        } else if i % nk == 4 {
            temp = sub_word(temp);
        }
        let prev = w[i - nk];
        w.push([
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ]);
    }

    let mut round_keys = [[0u8; 16]; 15];
    for round in 0..=nr {
        for word_idx in 0..4 {
            let word = w[4 * round + word_idx];
            round_keys[round][4 * word_idx..4 * word_idx + 4].copy_from_slice(&word);
        }
    }
    round_keys
}

fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

fn shift_rows(state: &[u8; 16]) -> [u8; 16] {
    let mut new_state = [0u8; 16];
    for r in 0..4 {
        for c in 0..4 {
            new_state[r + 4 * c] = state[r + 4 * ((c + r) % 4)];
        }
    }
    new_state
}

fn mix_columns(state: &[u8; 16]) -> [u8; 16] {
    let mut new_state = [0u8; 16];
    for c in 0..4 {
        let col = [state[4 * c], state[4 * c + 1], state[4 * c + 2], state[4 * c + 3]];
        let mixed = mix_column(col);
        new_state[4 * c..4 * c + 4].copy_from_slice(&mixed);
    }
    new_state
}

fn add_round_key(state: &mut [u8; 16], round_key: &[u8; 16]) {
    for i in 0..16 {
        state[i] ^= round_key[i];
    }
}

fn encrypt_block(block: &[u8; 16], round_keys: &[[u8; 16]; 15], nr: usize) -> [u8; 16] {
    let mut state = *block;
    add_round_key(&mut state, &round_keys[0]);
    for round in 1..nr {
        sub_bytes(&mut state);
        state = shift_rows(&state);
        state = mix_columns(&state);
        add_round_key(&mut state, &round_keys[round]);
    }
    sub_bytes(&mut state);
    state = shift_rows(&state);
    add_round_key(&mut state, &round_keys[nr]);
    state
}

fn gf128_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let x_int = u128::from_be_bytes(*x);
    let mut v = u128::from_be_bytes(*y);
    let mut z: u128 = 0;
    const REDUCTION: u128 = 0xE1u128 << 120;
    for i in 0..128 {
        if (x_int >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        if v & 1 != 0 {
            v = (v >> 1) ^ REDUCTION;
        } else {
            v >>= 1;
        }
    }
    z.to_be_bytes()
}

fn pad16(data: &[u8]) -> Vec<u8> {
    let remainder = data.len() % 16;
    if remainder == 0 {
        Vec::new()
    } else {
        vec![0u8; 16 - remainder]
    }
}

fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    let mut blocks = Vec::with_capacity(aad.len() + ciphertext.len() + 32);
    blocks.extend_from_slice(aad);
    blocks.extend(pad16(aad));
    blocks.extend_from_slice(ciphertext);
    blocks.extend(pad16(ciphertext));

    for chunk in blocks.chunks(16) {
        for i in 0..16 {
            y[i] ^= chunk[i];
        }
        y = gf128_mul(&y, h);
    }

    let aad_bits = (aad.len() as u64) * 8;
    let ct_bits = (ciphertext.len() as u64) * 8;
    let mut length_block = [0u8; 16];
    length_block[0..8].copy_from_slice(&aad_bits.to_be_bytes());
    length_block[8..16].copy_from_slice(&ct_bits.to_be_bytes());
    for i in 0..16 {
        y[i] ^= length_block[i];
    }
    gf128_mul(&y, h)
}

fn inc32(block: &[u8; 16]) -> [u8; 16] {
    let mut new_block = *block;
    let counter = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
    let incremented = counter.wrapping_add(1);
    new_block[12..16].copy_from_slice(&incremented.to_be_bytes());
    new_block
}

fn gctr(round_keys: &[[u8; 16]; 15], nr: usize, icb: &[u8; 16], data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut output = Vec::with_capacity(data.len());
    let mut counter_block = *icb;
    let full_blocks = data.len() / 16;
    for i in 0..full_blocks {
        let keystream = encrypt_block(&counter_block, round_keys, nr);
        for j in 0..16 {
            output.push(data[i * 16 + j] ^ keystream[j]);
        }
        counter_block = inc32(&counter_block);
    }
    let remainder = data.len() % 16;
    if remainder > 0 {
        let keystream = encrypt_block(&counter_block, round_keys, nr);
        for j in 0..remainder {
            output.push(data[full_blocks * 16 + j] ^ keystream[j]);
        }
    }
    output
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result: u8 = 0;
    for i in 0..a.len() {
        result |= a[i] ^ b[i];
    }
    result == 0
}

pub struct AeadResult {
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
}

pub fn aes256_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<AeadResult> {
    if key.len() != 32 {
        return Err(QrcfError::InvalidKey(format!(
            "key must be 32 bytes, got {}",
            key.len()
        )));
    }
    if nonce.len() != 12 {
        return Err(QrcfError::InvalidParameter(format!(
            "nonce must be 12 bytes, got {}",
            nonce.len()
        )));
    }
    let key_arr: [u8; 32] = key.try_into().unwrap();
    let round_keys = key_expansion(&key_arr);
    let nr = 14;

    let h = encrypt_block(&[0u8; 16], &round_keys, nr);
    let mut j0 = [0u8; 16];
    j0[0..12].copy_from_slice(nonce);
    j0[15] = 1;

    let ciphertext = gctr(&round_keys, nr, &inc32(&j0), plaintext);
    let s = ghash(&h, associated_data, &ciphertext);
    let tag_vec = gctr(&round_keys, nr, &j0, &s);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&tag_vec);

    Ok(AeadResult { ciphertext, tag })
}

fn poly1305_key_gen(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let block = chacha_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block[0..32]);
    otk
}

fn mac_data(associated_data: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(associated_data);
    data.extend(pad16(associated_data));
    data.extend_from_slice(ciphertext);
    data.extend(pad16(ciphertext));
    data.extend_from_slice(&(associated_data.len() as u64).to_le_bytes());
    data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    data
}

pub fn chacha20_poly1305_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<AeadResult> {
    if key.len() != 32 {
        return Err(QrcfError::InvalidKey(format!(
            "key must be 32 bytes, got {}",
            key.len()
        )));
    }
    if nonce.len() != 12 {
        return Err(QrcfError::InvalidParameter(format!(
            "nonce must be 12 bytes, got {}",
            nonce.len()
        )));
    }
    let key_arr: [u8; 32] = key.try_into().unwrap();
    let nonce_arr: [u8; 12] = nonce.try_into().unwrap();

    let otk = poly1305_key_gen(&key_arr, &nonce_arr);
    let ciphertext = chacha20_encrypt(&key_arr, 1, &nonce_arr, plaintext);
    let tag = poly1305_mac(&otk, &mac_data(associated_data, &ciphertext));

    Ok(AeadResult { ciphertext, tag })
}

pub fn chacha20_poly1305_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>> {
    if key.len() != 32 {
        return Err(QrcfError::InvalidKey(format!(
            "key must be 32 bytes, got {}",
            key.len()
        )));
    }
    if nonce.len() != 12 {
        return Err(QrcfError::InvalidParameter(format!(
            "nonce must be 12 bytes, got {}",
            nonce.len()
        )));
    }
    let key_arr: [u8; 32] = key.try_into().unwrap();
    let nonce_arr: [u8; 12] = nonce.try_into().unwrap();

    let otk = poly1305_key_gen(&key_arr, &nonce_arr);
    let expected_tag = poly1305_mac(&otk, &mac_data(associated_data, ciphertext));

    if !constant_time_eq(&expected_tag, tag) {
        return Err(QrcfError::AuthenticationFailed(
            "ChaCha20-Poly1305 authentication failed".to_string(),
        ));
    }

    Ok(chacha20_encrypt(&key_arr, 1, &nonce_arr, ciphertext))
}

pub fn aes256_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>> {
    if key.len() != 32 {
        return Err(QrcfError::InvalidKey(format!(
            "key must be 32 bytes, got {}",
            key.len()
        )));
    }
    if nonce.len() != 12 {
        return Err(QrcfError::InvalidParameter(format!(
            "nonce must be 12 bytes, got {}",
            nonce.len()
        )));
    }
    let key_arr: [u8; 32] = key.try_into().unwrap();
    let round_keys = key_expansion(&key_arr);
    let nr = 14;

    let h = encrypt_block(&[0u8; 16], &round_keys, nr);
    let mut j0 = [0u8; 16];
    j0[0..12].copy_from_slice(nonce);
    j0[15] = 1;

    let s = ghash(&h, associated_data, ciphertext);
    let expected_tag = gctr(&round_keys, nr, &j0, &s);

    if !constant_time_eq(&expected_tag, tag) {
        return Err(QrcfError::AuthenticationFailed(
            "AES-256-GCM authentication failed".to_string(),
        ));
    }

    Ok(gctr(&round_keys, nr, &inc32(&j0), ciphertext))
}

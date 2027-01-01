import os
from qrcf.symmetric import aes_gcm

cases = [
    (bytes(32), bytes(12), b'', b''),
    (bytes.fromhex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'), bytes(12), b'hello world this is a test message', b'additional data'),
    (os.urandom(32), os.urandom(12), os.urandom(45), os.urandom(13)),
    (os.urandom(32), os.urandom(12), os.urandom(1), b''),
    (os.urandom(32), os.urandom(12), os.urandom(200), os.urandom(50)),
]

print('use primitives::symmetric::{aes256_gcm_decrypt, aes256_gcm_encrypt};')
print()
print('fn hex_decode(s: &str) -> Vec<u8> {')
print('    (0..s.len())')
print('        .step_by(2)')
print('        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())')
print('        .collect()')
print('}')
print()
print('fn hex_encode(data: &[u8]) -> String {')
print('    data.iter().map(|b| format!("{:02x}", b)).collect()')
print('}')
print()
print('struct Case {')
print('    key: &\'static str,')
print('    nonce: &\'static str,')
print('    pt: &\'static str,')
print('    aad: &\'static str,')
print('    ct: &\'static str,')
print('    tag: &\'static str,')
print('}')
print()
print('const CASES: &[Case] = &[')
for key, nonce, pt, aad in cases:
    r = aes_gcm.encrypt(key, nonce, pt, aad)
    print('    Case {')
    print(f'        key: "{key.hex()}",')
    print(f'        nonce: "{nonce.hex()}",')
    print(f'        pt: "{pt.hex()}",')
    print(f'        aad: "{aad.hex()}",')
    print(f'        ct: "{r.ciphertext.hex()}",')
    print(f'        tag: "{r.tag.hex()}",')
    print('    },')
print('];')
print('''
#[test]
fn test_vectors_match_python_reference() {
    for (i, case) in CASES.iter().enumerate() {
        let key = hex_decode(case.key);
        let nonce = hex_decode(case.nonce);
        let pt = hex_decode(case.pt);
        let aad = hex_decode(case.aad);

        let result = aes256_gcm_encrypt(&key, &nonce, &pt, &aad).expect("encrypt failed");
        assert_eq!(hex_encode(&result.ciphertext), case.ct, "ciphertext mismatch case {}", i);
        assert_eq!(hex_encode(&result.tag), case.tag, "tag mismatch case {}", i);

        let recovered = aes256_gcm_decrypt(&key, &nonce, &result.ciphertext, &result.tag, &aad)
            .expect("decrypt failed");
        assert_eq!(recovered, pt, "roundtrip mismatch case {}", i);
    }
}

#[test]
fn test_tampered_ciphertext_rejected() {
    let key = vec![7u8; 32];
    let nonce = vec![9u8; 12];
    let pt = b"secret message".to_vec();
    let result = aes256_gcm_encrypt(&key, &nonce, &pt, b"").unwrap();
    let mut tampered = result.ciphertext.clone();
    if !tampered.is_empty() {
        tampered[0] ^= 1;
    }
    let outcome = aes256_gcm_decrypt(&key, &nonce, &tampered, &result.tag, b"");
    assert!(outcome.is_err());
}

#[test]
fn test_wrong_key_size_rejected() {
    let short_key = vec![1u8; 16];
    let nonce = vec![0u8; 12];
    let outcome = aes256_gcm_encrypt(&short_key, &nonce, b"data", b"");
    assert!(outcome.is_err());
}

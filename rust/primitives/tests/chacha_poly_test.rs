use primitives::symmetric::{chacha20_poly1305_decrypt, chacha20_poly1305_encrypt};

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

struct Case {
    key: &'static str,
    nonce: &'static str,
    pt: &'static str,
    aad: &'static str,
    ct: &'static str,
    tag: &'static str,
}

const CASES: &[Case] = &[
    Case {
        key: "0000000000000000000000000000000000000000000000000000000000000000",
        nonce: "000000000000000000000000",
        pt: "",
        aad: "",
        ct: "",
        tag: "4eb972c9a8fb3a1b382bb4d36f5ffad1",
    },
    Case {
        key: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        nonce: "000000000000000000000000",
        pt: "68656c6c6f20776f726c64207468697320697320612074657374206d657373616765",
        aad: "6164646974696f6e616c2064617461",
        ct: "70dd2e5dc2c6d1be610d3841db2b2754d8d880d5808d2f399f8cdc7f4f46063d156d",
        tag: "5c7ae70960db85430e6f162d80aa5231",
    },
];

#[test]
fn test_vectors_match_python_reference() {
    for (i, case) in CASES.iter().enumerate() {
        let key = hex_decode(case.key);
        let nonce = hex_decode(case.nonce);
        let pt = hex_decode(case.pt);
        let aad = hex_decode(case.aad);

        let result = chacha20_poly1305_encrypt(&key, &nonce, &pt, &aad).expect("encrypt failed");
        assert_eq!(hex_encode(&result.ciphertext), case.ct, "ciphertext mismatch case {}", i);
        assert_eq!(hex_encode(&result.tag), case.tag, "tag mismatch case {}", i);

        let recovered = chacha20_poly1305_decrypt(&key, &nonce, &result.ciphertext, &result.tag, &aad)
            .expect("decrypt failed");
        assert_eq!(recovered, pt, "roundtrip mismatch case {}", i);
    }
}

#[test]
fn test_tampered_ciphertext_rejected() {
    let key = vec![3u8; 32];
    let nonce = vec![4u8; 12];
    let pt = b"secret message".to_vec();
    let result = chacha20_poly1305_encrypt(&key, &nonce, &pt, b"").unwrap();
    let mut tampered = result.ciphertext.clone();
    if !tampered.is_empty() {
        tampered[0] ^= 1;
    }
    let outcome = chacha20_poly1305_decrypt(&key, &nonce, &tampered, &result.tag, b"");
    assert!(outcome.is_err());
}

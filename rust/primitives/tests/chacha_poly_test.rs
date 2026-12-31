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
    Case {
        key: "887b7595e412bb5e8fc8fc1a7195bdecf79f07b655ae8bbf859c878b9894d07d",
        nonce: "a64d8147a0d53f6929ba2fa4",
        pt: "9860ed1f65612eb89371ca2d0d19ef8ecec195fef0d9756c20a85364f97809ae47174972acbe897e7db97ead59",
        aad: "835e3811fe2cc3701da023a368",
        ct: "3b3178717912e50b8ade15cafcf4ed88a9f6bce9f4bf1ddf0bc8a376bcc2e3bc992221e4e0342ac81a7dba9c61",
        tag: "8c40b5657b24c9248424470b321907c1",
    },
    Case {
        key: "3e11484311d63ddd1c0824777a941930fc3160c43d1c92ca6b6b8771ec8f83c5",
        nonce: "efe33ba8381733f675508c06",
        pt: "38",
        aad: "",
        ct: "33",
        tag: "b29560a1022680fd736c6ecef077f686",
    },
    Case {
        key: "ad317f63a71ba5a972df0808265cef23b0c5e586562402190cfd72c48e206afd",
        nonce: "a34aa2b80cee6797df9dc99a",
        pt: "3b1c59dcad56c04ed715544bb4d03166806ef5402ff614697cec921006cd186ab4442a22affb0b436639b67614d4c9318985329c2fe2be75490d63d083656e30b3df137891e31fa8c5e37b4a758e5cd7be9ecd4d60a7f651327824187ff1d7bd0e5072591817661925e388528082714a3282f2762883b667f0245f1b2e8a022453e5cc48609041bc831a24e707f481f868e0afd9d9ab3d6c703d7d8444f5ff0eb997d33364832ed95feab409c7e3ea91f0b074c3f75de08d71a16454b71b68213fbc2e0cf3895479",
        aad: "3eecacea50e9b3e983d456ac413c92e21eaf2ae23dba88d6c248de8e4a864b098846280af80a732f765d83bec07415a8ec4c",
        ct: "641254c6e3c2fc4411e4dbf025264b4fcd50979d9c3146f6c47e92093756210a928660b7a7b033941131329553ae10e29937c7299eee265009707478e09f1c5428023f8531559cccf1eff527eb132aea8f077cfa2652472fb5216e8bca7fac11ba1470214ab337d074b4dfb2ae90d23ea17e6979f69f12e8cf5673bae20fbabae562cbf3d621ae79156499945e1d4207cd52516b22983cf16d664d016a8ccf851de6800c755100a732f284f56d5759305ee7d86ab3952de43662ff2409f74a7cd0f3b897b579a124",
        tag: "74df31d6566abd1a5d1e5f68bf95c5e7",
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

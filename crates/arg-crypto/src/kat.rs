//! Known-answer tests from outside sources (docs/m1/DESIGN.md section 8.1): Wycheproof and
//! RFC 9106. They live inside the crate so the unlabelled primitives they need stay private.

use serde_json::Value;

use crate::Error;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn groups(doc: &str) -> Vec<Value> {
    let v: Value = serde_json::from_str(doc).unwrap();
    v["testGroups"].as_array().unwrap().clone()
}

/// Wycheproof ECDSA P-256 SHA-256, P1363 (`r || s`). Arg rejects high-S, so a high-S signature
/// that Wycheproof marks valid must be rejected here; every other "valid" case must verify and
/// every "invalid" case must fail.
#[test]
fn wycheproof_ecdsa_p256_sha256_p1363() {
    use p256::ecdsa::Signature;
    use p256::elliptic_curve::scalar::IsHigh;
    let mut checked = 0;
    for g in groups(include_str!(
        "../tests/fixtures/wycheproof/ecdsa_secp256r1_sha256_p1363_test.json"
    )) {
        let pk = hex(g["publicKey"]["uncompressed"].as_str().unwrap());
        let pk: [u8; 65] = pk.try_into().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let msg = hex(t["msg"].as_str().unwrap());
            let sig = hex(t["sig"].as_str().unwrap());
            let result = t["result"].as_str().unwrap();
            let got = crate::ecdsa::verify_unlabelled(&pk, &msg, &sig);
            let high_s = sig.len() == 64
                && Signature::from_slice(&sig)
                    .map(|s| bool::from(s.s().is_high()))
                    .unwrap_or(false);
            match result {
                "valid" if high_s => {
                    assert_eq!(got, Err(Error::BadSignature), "tcId {}", t["tcId"])
                }
                "valid" => assert_eq!(got, Ok(()), "tcId {}", t["tcId"]),
                "invalid" => assert!(got.is_err(), "tcId {}", t["tcId"]),
                _ => {} // "acceptable": either outcome
            }
            checked += 1;
        }
    }
    assert!(checked >= 250, "{checked}");
}

/// Wycheproof ECDH P-256 with uncompressed public points. Arg accepts only 65-byte
/// uncompressed keys on the curve, so compressed or malformed points must fail; for the rest the
/// shared secret must match.
#[test]
fn wycheproof_ecdh_p256_ecpoint() {
    let mut checked = 0;
    for g in groups(include_str!(
        "../tests/fixtures/wycheproof/ecdh_secp256r1_ecpoint_test.json"
    )) {
        for t in g["tests"].as_array().unwrap() {
            let public = hex(t["public"].as_str().unwrap());
            let private = hex(t["private"].as_str().unwrap());
            let shared = hex(t["shared"].as_str().unwrap());
            let result = t["result"].as_str().unwrap();
            // Wycheproof scalars may carry a leading zero byte or be short; normalize to 32.
            let stripped: Vec<u8> = private.iter().copied().skip_while(|b| *b == 0).collect();
            let Ok(sk32) = crate::keys::be_to_32(&stripped) else {
                continue;
            };
            let kp = crate::keys::SoftwareKeyPair::from_private(&sk32).unwrap();
            let got = <[u8; 65]>::try_from(public.as_slice())
                .map_err(|_| Error::Malformed)
                .and_then(|p| kp.ecdh_z(&p));
            match result {
                "valid" => assert_eq!(
                    &got.expect("valid case")[..],
                    &shared[..],
                    "tcId {}",
                    t["tcId"]
                ),
                "invalid" => assert!(got.is_err(), "tcId {}", t["tcId"]),
                _ => {
                    if let Ok(z) = got {
                        assert_eq!(&z[..], &shared[..], "tcId {}", t["tcId"]);
                    }
                }
            }
            checked += 1;
        }
    }
    assert!(checked > 100, "{checked}");
}

fn aead_cases(doc: &str, xchacha: bool) -> usize {
    use chacha20poly1305::{
        AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, XChaCha20Poly1305, XNonce,
    };
    let mut checked = 0;
    for g in groups(doc) {
        for t in g["tests"].as_array().unwrap() {
            let key = hex(t["key"].as_str().unwrap());
            let iv = hex(t["iv"].as_str().unwrap());
            let aad = hex(t["aad"].as_str().unwrap());
            let msg = hex(t["msg"].as_str().unwrap());
            let mut ct = hex(t["ct"].as_str().unwrap());
            ct.extend(hex(t["tag"].as_str().unwrap()));
            let valid = t["result"].as_str().unwrap() == "valid";
            let mut buf = ct.clone();
            let opened = if xchacha {
                match (
                    XChaCha20Poly1305::new_from_slice(&key),
                    <[u8; 24]>::try_from(iv.as_slice()),
                ) {
                    (Ok(c), Ok(n)) => c.decrypt_in_place(&XNonce::from(n), &aad, &mut buf).is_ok(),
                    _ => false,
                }
            } else {
                match (
                    ChaCha20Poly1305::new_from_slice(&key),
                    <[u8; 12]>::try_from(iv.as_slice()),
                ) {
                    (Ok(c), Ok(n)) => c.decrypt_in_place(&Nonce::from(n), &aad, &mut buf).is_ok(),
                    _ => false,
                }
            };
            assert_eq!(opened, valid, "tcId {}", t["tcId"]);
            if valid {
                assert_eq!(buf, msg, "tcId {}", t["tcId"]);
            }
            checked += 1;
        }
    }
    checked
}

#[test]
fn wycheproof_chacha20_poly1305() {
    assert!(
        aead_cases(
            include_str!("../tests/fixtures/wycheproof/chacha20_poly1305_test.json"),
            false
        ) > 100
    );
}

#[test]
fn wycheproof_xchacha20_poly1305() {
    assert!(
        aead_cases(
            include_str!("../tests/fixtures/wycheproof/xchacha20_poly1305_test.json"),
            true
        ) > 100
    );
}

/// RFC 9106 section 5.3, the Argon2id test vector (m = 32 KiB, t = 3, p = 4, with secret and
/// associated data), through the same `argon2` crate ARG-S1 uses.
#[test]
fn rfc9106_argon2id() {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .output_len(32)
        .data(AssociatedData::new(&[0x04; 12]).unwrap())
        .build()
        .unwrap();
    let a =
        Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    a.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out)
        .unwrap();
    assert_eq!(
        out.to_vec(),
        hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    );
}

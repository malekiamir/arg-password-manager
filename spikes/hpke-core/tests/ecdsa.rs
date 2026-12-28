//! ECDSA P-256 / SHA-256 helpers (task e).
//!
//! Known answers from RFC 6979 appendix A.2.5 (https://www.rfc-editor.org/rfc/rfc6979.txt,
//! fetched 2026-11-26, SHA-256 of the file
//! 456e8f17558fdbd206f968b96fc6f1b4a71ea331ab30ad17f711ab3adaa7d701):
//! - message "sample", SHA-256: s = F7CB…, which is above n/2, so this is a published
//!   **high-S** signature;
//! - message "test", SHA-256: s = 019F…, a published **low-S** signature.

mod common;

use arg_spike_hpke_core::{Error, ecdsa_p256};
use common::hex;
use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use sha2::{Digest, Sha256};

const PRIV_X: &str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
const UX: &str = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6";
const UY: &str = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
const SAMPLE_R: &str = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716";
const SAMPLE_S: &str = "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8";
const TEST_R: &str = "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367";
const TEST_S: &str = "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083";
/// P-256 group order n (RFC 6979 A.2.5 "q", RFC 9180 7.1.3).
const N: &str = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";
/// (n-1)/2, the largest low S (docs/spec/00-overview.md 3.5). n is odd, so (n+1)/2 = (n-1)/2 + 1
/// is the smallest high S. Computed with Python integers from N; `low_s_boundary` re-checks them
/// with `sub_be`.
const HALF_N: &str = "7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8";
const HALF_N_PLUS_1: &str = "7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A9";
const N_MINUS_1: &str = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550";

fn public_key() -> Vec<u8> {
    [vec![0x04], hex(UX), hex(UY)].concat()
}

fn rs(r: &str, s: &str) -> Vec<u8> {
    [hex(r), hex(s)].concat()
}

/// Big-endian a - b for 32-byte values with a >= b. Independent of the library under test.
fn sub_be(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = a[i] as i16 - b[i] as i16 - borrow;
        borrow = if d < 0 { 1 } else { 0 };
        if d < 0 {
            d += 256;
        }
        out[i] = d as u8;
    }
    assert_eq!(borrow, 0);
    out
}

#[test]
fn rfc6979_key_pair_is_consistent() {
    let sk = SigningKey::from_slice(&hex(PRIV_X)).unwrap();
    let pk = sk.verifying_key().to_sec1_point(false);
    assert_eq!(pk.as_bytes(), &public_key()[..]);
}

#[test]
fn high_s_signature_is_rejected_then_normalized_and_accepted() {
    let pk = public_key();
    let high = rs(SAMPLE_R, SAMPLE_S);

    // The p256 crate on its own accepts the high-S signature: this is the gap we close.
    let vk = VerifyingKey::from_sec1_bytes(&pk).unwrap();
    let sig = Signature::from_slice(&high).unwrap();
    assert!(vk.verify(b"sample", &sig).is_ok(), "p256 accepts high-S");

    assert_eq!(ecdsa_p256::is_low_s(&high), Ok(false));
    assert_eq!(ecdsa_p256::verify(&pk, b"sample", &high), Err(Error::HighS));

    let low = ecdsa_p256::normalize_low_s(&high).unwrap();
    assert_eq!(&low[..32], &hex(SAMPLE_R)[..], "r unchanged");
    assert_eq!(low[32..], sub_be(&hex(N), &hex(SAMPLE_S)), "s' = n - s");
    assert_eq!(ecdsa_p256::is_low_s(&low), Ok(true));
    assert_eq!(ecdsa_p256::verify(&pk, b"sample", &low), Ok(()));
    assert_eq!(
        ecdsa_p256::normalize_low_s(&low).unwrap(),
        low,
        "idempotent"
    );

    let digest: [u8; 32] = Sha256::digest(b"sample").into();
    assert_eq!(
        ecdsa_p256::verify_prehash(&pk, &digest, &high),
        Err(Error::HighS)
    );
    assert_eq!(ecdsa_p256::verify_prehash(&pk, &digest, &low), Ok(()));
}

#[test]
fn low_s_signature_verifies_and_normalize_leaves_it_alone() {
    let pk = public_key();
    let low = rs(TEST_R, TEST_S);
    assert_eq!(ecdsa_p256::is_low_s(&low), Ok(true));
    assert_eq!(ecdsa_p256::verify(&pk, b"test", &low), Ok(()));
    assert_eq!(&ecdsa_p256::normalize_low_s(&low).unwrap()[..], &low[..]);
}

/// The p256 signer reproduces RFC 6979 exactly, including the high S: it does not normalize.
/// So Arg's signing code (and the chips) must call normalize_low_s.
#[test]
fn p256_signer_does_not_normalize() {
    let sk = SigningKey::from_slice(&hex(PRIV_X)).unwrap();
    let sig: Signature = sk.sign(b"sample");
    assert_eq!(sig.to_bytes().as_slice(), &rs(SAMPLE_R, SAMPLE_S)[..]);
}

#[test]
fn wrong_message_key_or_encoding_is_rejected() {
    let pk = public_key();
    let low = rs(TEST_R, TEST_S);
    assert_eq!(
        ecdsa_p256::verify(&pk, b"tesT", &low),
        Err(Error::InvalidSignature)
    );
    let other = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let other_pk = other
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    assert_eq!(
        ecdsa_p256::verify(&other_pk, b"test", &low),
        Err(Error::InvalidSignature)
    );
    let compressed = VerifyingKey::from_sec1_bytes(&pk)
        .unwrap()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec();
    assert_eq!(
        ecdsa_p256::verify(&compressed, b"test", &low),
        Err(Error::InvalidPublicKey)
    );
    let zero_r = [vec![0u8; 32], hex(TEST_S)].concat();
    let n_s = [hex(TEST_R), hex(N)].concat();
    for (name, sig) in [
        ("63 bytes", low[..63].to_vec()),
        ("65 bytes", [low.clone(), vec![0]].concat()),
        ("r = 0", zero_r),
        ("s = n", n_s),
    ] {
        assert_eq!(
            ecdsa_p256::verify(&pk, b"test", &sig),
            Err(Error::InvalidSignatureEncoding),
            "{name}"
        );
    }
}

/// The low-S boundary, where Rust, Swift and CNG verifiers could disagree: s = (n-1)/2 is low,
/// s = (n+1)/2 is high and normalizes to (n-1)/2, s = n-1 is high and normalizes to 1.
#[test]
fn low_s_boundary() {
    let mut one = [0u8; 32];
    one[31] = 1;
    // The constants, checked independently of the library: (n+1)/2 - (n-1)/2 = 1,
    // n - (n+1)/2 = (n-1)/2 and n - (n-1) = 1.
    assert_eq!(sub_be(&hex(HALF_N_PLUS_1), &hex(HALF_N)), one);
    assert_eq!(sub_be(&hex(N), &hex(HALF_N_PLUS_1))[..], hex(HALF_N)[..]);
    assert_eq!(sub_be(&hex(N), &hex(N_MINUS_1)), one);

    let at = rs(TEST_R, HALF_N);
    assert_eq!(ecdsa_p256::is_low_s(&at), Ok(true), "s = (n-1)/2 is low");
    assert_eq!(&ecdsa_p256::normalize_low_s(&at).unwrap()[..], &at[..]);

    let above = rs(TEST_R, HALF_N_PLUS_1);
    assert_eq!(
        ecdsa_p256::is_low_s(&above),
        Ok(false),
        "s = (n+1)/2 is high"
    );
    assert_eq!(
        &ecdsa_p256::normalize_low_s(&above).unwrap()[..],
        &at[..],
        "n - (n+1)/2 = (n-1)/2"
    );

    let top = rs(TEST_R, N_MINUS_1);
    assert_eq!(ecdsa_p256::is_low_s(&top), Ok(false), "s = n-1 is high");
    let s_one = [hex(TEST_R), one.to_vec()].concat();
    assert_eq!(&ecdsa_p256::normalize_low_s(&top).unwrap()[..], &s_one[..]);
    assert_eq!(ecdsa_p256::is_low_s(&s_one), Ok(true), "s = 1 is low");

    // verify refuses the high side with HighS before any curve arithmetic. The low side is not a
    // valid signature over "test", so it gets past the low-S gate and fails as InvalidSignature.
    let pk = public_key();
    assert_eq!(ecdsa_p256::verify(&pk, b"test", &above), Err(Error::HighS));
    assert_eq!(ecdsa_p256::verify(&pk, b"test", &top), Err(Error::HighS));
    assert_eq!(
        ecdsa_p256::verify(&pk, b"test", &at),
        Err(Error::InvalidSignature)
    );
}

/// DER built by hand, independently of the `der` crate:
/// SEQUENCE { INTEGER r, INTEGER s }, with a 0x00 pad where the top bit is set.
#[test]
fn der_conversion_matches_hand_built_encodings() {
    let mut sample_der = vec![0x30, 0x46, 0x02, 0x21, 0x00];
    sample_der.extend(hex(SAMPLE_R));
    sample_der.extend([0x02, 0x21, 0x00]);
    sample_der.extend(hex(SAMPLE_S));
    assert_eq!(
        &ecdsa_p256::der_to_rs(&sample_der).unwrap()[..],
        &rs(SAMPLE_R, SAMPLE_S)[..]
    );
    assert_eq!(
        ecdsa_p256::rs_to_der(&rs(SAMPLE_R, SAMPLE_S)).unwrap(),
        sample_der
    );

    // s = 019F… has its top bit clear and a non-zero first byte: 32 bytes, no pad.
    let mut test_der = vec![0x30, 0x45, 0x02, 0x21, 0x00];
    test_der.extend(hex(TEST_R));
    test_der.extend([0x02, 0x20]);
    test_der.extend(hex(TEST_S));
    assert_eq!(
        &ecdsa_p256::der_to_rs(&test_der).unwrap()[..],
        &rs(TEST_R, TEST_S)[..]
    );
    assert_eq!(
        ecdsa_p256::rs_to_der(&rs(TEST_R, TEST_S)).unwrap(),
        test_der
    );

    // Short integers: r with a leading zero byte is encoded in 31 bytes.
    let short_r = [vec![0u8], vec![0x11; 31]].concat();
    let sig = [short_r.clone(), hex(TEST_S)].concat();
    let mut short_der = vec![0x30, 0x43, 0x02, 0x1f];
    short_der.extend(&short_r[1..]);
    short_der.extend([0x02, 0x20]);
    short_der.extend(hex(TEST_S));
    assert_eq!(ecdsa_p256::rs_to_der(&sig).unwrap(), short_der);
    assert_eq!(&ecdsa_p256::der_to_rs(&short_der).unwrap()[..], &sig[..]);
}

#[test]
fn der_rejects_non_der_inputs() {
    let mut good = vec![0x30, 0x45, 0x02, 0x21, 0x00];
    good.extend(hex(TEST_R));
    good.extend([0x02, 0x20]);
    good.extend(hex(TEST_S));
    assert!(ecdsa_p256::der_to_rs(&good).is_ok());

    // Non-minimal INTEGER: a 0x00 pad in front of s whose top bit is clear.
    let mut non_minimal = vec![0x30, 0x46, 0x02, 0x21, 0x00];
    non_minimal.extend(hex(TEST_R));
    non_minimal.extend([0x02, 0x21, 0x00]);
    non_minimal.extend(hex(TEST_S));
    // Negative INTEGER: r with its top bit set and no pad.
    let mut negative = vec![0x30, 0x44, 0x02, 0x20];
    negative.extend(hex(TEST_R));
    negative.extend([0x02, 0x20]);
    negative.extend(hex(TEST_S));
    // BER long-form length where short form is required.
    let mut long_len = vec![0x30, 0x81, 0x45, 0x02, 0x21, 0x00];
    long_len.extend(hex(TEST_R));
    long_len.extend([0x02, 0x20]);
    long_len.extend(hex(TEST_S));
    let trailing = [good.clone(), vec![0x00]].concat();
    let mut wrong_tag = good.clone();
    wrong_tag[0] = 0x31;
    let mut zero_r = vec![0x30, 0x25, 0x02, 0x01, 0x00, 0x02, 0x20];
    zero_r.extend(hex(TEST_S));
    // Well-formed DER whose r or s is out of range: r = n, s = n, s = 2^256 - 1.
    let mut r_n = vec![0x30, 0x45, 0x02, 0x21, 0x00];
    r_n.extend(hex(N));
    r_n.extend([0x02, 0x20]);
    r_n.extend(hex(TEST_S));
    let mut s_n = vec![0x30, 0x46, 0x02, 0x21, 0x00];
    s_n.extend(hex(TEST_R));
    s_n.extend([0x02, 0x21, 0x00]);
    s_n.extend(hex(N));
    let mut s_max = vec![0x30, 0x46, 0x02, 0x21, 0x00];
    s_max.extend(hex(TEST_R));
    s_max.extend([0x02, 0x21, 0x00]);
    s_max.extend([0xff; 32]);
    for (name, der) in [
        ("non-minimal integer", non_minimal),
        ("negative integer", negative),
        ("long-form length", long_len),
        ("trailing byte", trailing),
        ("SET instead of SEQUENCE", wrong_tag),
        ("r = 0", zero_r),
        ("r = n", r_n),
        ("s = n", s_n),
        ("s = 2^256 - 1", s_max),
        ("empty", vec![]),
        ("truncated", good[..good.len() - 1].to_vec()),
    ] {
        assert_eq!(
            ecdsa_p256::der_to_rs(&der),
            Err(Error::InvalidSignatureEncoding),
            "{name}"
        );
    }
}

#[test]
fn rs_from_components_pads_and_checks_range() {
    let s = hex(TEST_S);
    let r31 = vec![0x11u8; 31];
    let out = ecdsa_p256::rs_from_components(&r31, &s).unwrap();
    assert_eq!(out[0], 0);
    assert_eq!(&out[1..32], &r31[..]);
    // 33 bytes with a leading zero: the integer is in range, but spec 07 3.2.1 says values
    // longer than 32 bytes fail.
    let r33 = [vec![0u8], hex(TEST_R)].concat();
    assert_eq!(
        ecdsa_p256::rs_from_components(&r33, &s),
        Err(Error::InvalidSignatureEncoding)
    );
    let s33 = [vec![0u8], hex(TEST_S)].concat();
    assert_eq!(
        ecdsa_p256::rs_from_components(&hex(TEST_R), &s33),
        Err(Error::InvalidSignatureEncoding)
    );
    assert_eq!(
        &ecdsa_p256::rs_from_components(&hex(TEST_R), &s).unwrap()[..],
        &rs(TEST_R, TEST_S)[..]
    );
    // Empty r is the integer 0, refused by the range check.
    assert_eq!(
        ecdsa_p256::rs_from_components(&[], &s),
        Err(Error::InvalidSignatureEncoding)
    );
    assert_eq!(
        ecdsa_p256::rs_from_components(&[0u8; 32], &s),
        Err(Error::InvalidSignatureEncoding)
    );
    assert_eq!(
        ecdsa_p256::rs_from_components(&hex(TEST_R), &hex(N)),
        Err(Error::InvalidSignatureEncoding)
    );
    assert_eq!(
        ecdsa_p256::rs_from_components(&[1u8; 33], &s),
        Err(Error::InvalidSignatureEncoding)
    );
}

/// Random keys and messages: roughly half of p256's signatures come out high-S; all verify
/// after normalization and none verifies before it. 128 signatures make "no high-S at all"
/// a 2^-128 event.
#[test]
fn random_signatures_need_normalization_about_half_the_time() {
    let mut high = 0;
    for i in 0u32..128 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&i.to_be_bytes());
        seed[31] = 1;
        let sk = SigningKey::from_slice(&Sha256::digest(seed)).unwrap();
        let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        let msg = format!("message {i}");
        let sig: Signature = sk.sign(msg.as_bytes());
        let bytes = sig.to_bytes();
        if ecdsa_p256::is_low_s(&bytes).unwrap() {
            assert_eq!(ecdsa_p256::verify(&pk, msg.as_bytes(), &bytes), Ok(()));
        } else {
            high += 1;
            assert_eq!(
                ecdsa_p256::verify(&pk, msg.as_bytes(), &bytes),
                Err(Error::HighS)
            );
        }
        let low = ecdsa_p256::normalize_low_s(&bytes).unwrap();
        assert_eq!(ecdsa_p256::verify(&pk, msg.as_bytes(), &low), Ok(()));
        let der = ecdsa_p256::rs_to_der(&low).unwrap();
        assert_eq!(ecdsa_p256::der_to_rs(&der).unwrap(), low);
    }
    assert!(high > 0 && high < 128, "high-S count {high} of 128");
    println!("high-S signatures from the p256 signer: {high} of 128");
}

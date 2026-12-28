//! Cross-path round trips with random keys: everything sealed by the `hpke` crate must open on
//! the library path and on both external-Z paths, with identical plaintext. This is the
//! differential test between the vetted implementation and our composition.

use arg_spike_hpke_core::{
    TAG_LEN,
    external_z::{self, KeyAgreement, SoftwareKeyAgreement},
    hpke_suite, validate_public_key,
};

fn check(info: &[u8], aad: &[u8], pt: &[u8]) {
    let kp = hpke_suite::generate_key_pair();
    let (enc, ct) = hpke_suite::seal(&kp.public_key, info, aad, pt).unwrap();
    assert_eq!(ct.len(), pt.len() + TAG_LEN);

    let lib = hpke_suite::open(&kp.private_key[..], &enc, info, aad, &ct).unwrap();
    assert_eq!(&lib[..], pt);

    let k = SoftwareKeyAgreement::from_private_key(&kp.private_key[..]).unwrap();
    assert_eq!(k.public_key(), kp.public_key);
    let z = k.ecdh_z(&validate_public_key(&enc).unwrap()).unwrap();
    let via_z = external_z::open_with_z(&z, &enc, &kp.public_key, info, aad, &ct).unwrap();
    assert_eq!(&via_z[..], pt);

    let via_trait = external_z::open_with(&k, &enc, info, aad, &ct).unwrap();
    assert_eq!(&via_trait[..], pt);
}

#[test]
fn plaintext_sizes() {
    for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 1000, 65_536] {
        let pt: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        check(b"arg test info", b"arg test aad", &pt);
    }
}

#[test]
fn empty_and_large_info_and_aad() {
    check(b"", b"", b"key material");
    check(&[0xAB; 100_000], b"", b"key material");
    check(b"", &[0xCD; 100_000], b"key material");
}

#[test]
fn many_random_keys() {
    for i in 0..64u32 {
        let info = format!("info {i}");
        let aad = i.to_be_bytes();
        check(info.as_bytes(), &aad, &[i as u8; 32]);
    }
}

#[test]
fn seal_uses_a_fresh_ephemeral_key_each_time() {
    let kp = hpke_suite::generate_key_pair();
    let (enc1, ct1) = hpke_suite::seal(&kp.public_key, b"i", b"a", b"same").unwrap();
    let (enc2, ct2) = hpke_suite::seal(&kp.public_key, b"i", b"a", b"same").unwrap();
    assert_ne!(enc1, enc2);
    assert_ne!(ct1, ct2);
}

/// What the user encryption key (UEK, PLAN.md 3.1) needs: a key pair derived from the account
/// key is usable on both paths. The real derivation label is for the spec; this only shows the
/// mechanism works with a 32-byte input.
#[test]
fn derived_key_pair_round_trips() {
    let account_key = [0x42u8; 32];
    let kp = hpke_suite::derive_key_pair(&account_key).unwrap();
    let again = hpke_suite::derive_key_pair(&account_key).unwrap();
    assert_eq!(kp.public_key, again.public_key);
    assert_eq!(kp.private_key[..], again.private_key[..]);
    let (enc, ct) = hpke_suite::seal(&kp.public_key, b"uek", b"", b"vault key").unwrap();
    let pt = hpke_suite::open(&kp.private_key[..], &enc, b"uek", b"", &ct).unwrap();
    assert_eq!(&pt[..], b"vault key");
}

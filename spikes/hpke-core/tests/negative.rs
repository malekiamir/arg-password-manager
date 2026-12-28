//! Negative tests. Every tampering must fail on every open path:
//! 1. library open with the software private key (`hpke_suite::open`),
//! 2. external-Z open given Z (`external_z::open_with_z`),
//! 3. external-Z open through the `KeyAgreement` trait (`external_z::open_with`).
//!
//! On the external-Z paths Z is recomputed from the tampered `enc` whenever that `enc` is a valid
//! point, as a chip would do, so the test does not pass merely because Z is stale.
//!
//! The trait path's error is compared with its variant (`OpenWithError::Hpke`), so an error from
//! the key-agreement side can never stand in for an expected HPKE error. A recording
//! `KeyAgreement` checks that `open_with` refuses every invalid `enc` without calling the chip.
//!
//! Base case: RFC 9180 A.5.1 (ARG-S1), first encryption.

mod common;

use arg_spike_hpke_core::{
    Error,
    external_z::{self, KeyAgreement, OpenWithError, SoftwareKeyAgreement},
    hpke_suite, validate_public_key,
};
use common::{AEAD_CHACHA20POLY1305, vector};
use p256::elliptic_curve::sec1::ToSec1Point;
use std::cell::Cell;
use zeroize::Zeroizing;

/// An in-place edit applied to one input.
type Edit = fn(&mut Vec<u8>);

struct Case {
    sk: Vec<u8>,
    pk: Vec<u8>,
    enc: Vec<u8>,
    info: Vec<u8>,
    aad: Vec<u8>,
    ct: Vec<u8>,
}

fn base() -> Case {
    let v = vector(AEAD_CHACHA20POLY1305);
    let e = &v.encryptions[0];
    Case {
        sk: v.sk_rm.clone(),
        pk: v.pk_rm.clone(),
        enc: v.enc.clone(),
        info: v.info.clone(),
        aad: e.aad.clone(),
        ct: e.ct.clone(),
    }
}

/// Results of the three paths for one set of inputs. The trait path keeps its own error type.
struct PathResults {
    lib: Result<(), Error>,
    z_path: Result<(), Error>,
    trait_path: Result<(), OpenWithError<Error>>,
}

fn all_paths(c: &Case) -> PathResults {
    let lib = hpke_suite::open(&c.sk, &c.enc, &c.info, &c.aad, &c.ct).map(|_| ());
    let k = SoftwareKeyAgreement::from_private_key(&c.sk).unwrap();
    let z_path = match validate_public_key(&c.enc) {
        Ok(enc) => {
            let z = k.ecdh_z(&enc).unwrap();
            external_z::open_with_z(&z, &c.enc, &c.pk, &c.info, &c.aad, &c.ct).map(|_| ())
        }
        // A chip spike validates enc first and never calls the chip; still run open_with_z
        // with a dummy Z to show it refuses the bad enc on its own.
        Err(_) => {
            external_z::open_with_z(&[1u8; 32], &c.enc, &c.pk, &c.info, &c.aad, &c.ct).map(|_| ())
        }
    };
    let trait_path = external_z::open_with(&k, &c.enc, &c.info, &c.aad, &c.ct).map(|_| ());
    PathResults {
        lib,
        z_path,
        trait_path,
    }
}

fn assert_all_fail(c: &Case, expected: Error, what: &str) {
    let r = all_paths(c);
    assert_eq!(r.lib, Err(expected), "{what}: path library");
    assert_eq!(r.z_path, Err(expected), "{what}: path open_with_z");
    assert_eq!(
        r.trait_path,
        Err(OpenWithError::Hpke(expected)),
        "{what}: path open_with"
    );
}

/// Every invalid `enc` used below: off-curve bit flips and non-canonical encodings.
fn invalid_encs() -> Vec<(String, Vec<u8>)> {
    let b = base();
    let mut out = Vec::new();
    for i in [1usize, 20, 33, 64] {
        let mut enc = b.enc.clone();
        enc[i] ^= 0x01;
        out.push((format!("enc byte {i} flipped"), enc));
    }
    let point = p256::PublicKey::from_sec1_bytes(&b.enc).unwrap();
    let compressed = point.to_sec1_point(true).as_bytes().to_vec();
    let mut hybrid = b.enc.clone();
    hybrid[0] = 0x06 | (b.enc[64] & 1); // SEC1 hybrid form, 0x06 or 0x07
    let mut bad_tag = b.enc.clone();
    bad_tag[0] = 0x05;
    let mut x_too_big = b.enc.clone();
    // x = p, the field modulus: out of range.
    x_too_big[1..33].copy_from_slice(&common::hex(
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    ));
    for (name, enc) in [
        ("compressed", compressed),
        ("hybrid", hybrid),
        ("tag 0x05", bad_tag),
        ("identity", vec![0x00]),
        ("empty", vec![]),
        ("64 bytes", b.enc[1..].to_vec()),
        ("66 bytes", [b.enc.clone(), vec![0]].concat()),
        ("x = p", x_too_big),
        ("all zero 65 bytes", vec![0u8; 65]),
    ] {
        out.push((format!("enc {name}"), enc));
    }
    out
}

#[test]
fn untampered_base_case_opens_on_all_paths() {
    let r = all_paths(&base());
    assert_eq!(r.lib, Ok(()));
    assert_eq!(r.z_path, Ok(()));
    assert_eq!(r.trait_path, Ok(()));
}

// ---------- enc ----------

#[test]
fn tampered_enc_off_curve_fails_everywhere() {
    for i in [1usize, 20, 33, 64] {
        let mut c = base();
        c.enc[i] ^= 0x01;
        assert!(
            validate_public_key(&c.enc).is_err(),
            "byte {i} flip left a valid point"
        );
        assert_all_fail(
            &c,
            Error::InvalidPublicKey,
            &format!("enc byte {i} flipped"),
        );
    }
}

#[test]
fn enc_replaced_by_other_valid_point_fails_everywhere() {
    let mut c = base();
    c.enc = hpke_suite::generate_key_pair().public_key.to_vec();
    assert_all_fail(&c, Error::OpenFailed, "enc replaced by another valid point");
    // The recipient's own public key is also a valid point and also wrong.
    let mut c = base();
    c.enc = c.pk.clone();
    assert_all_fail(&c, Error::OpenFailed, "enc replaced by pkR");
}

#[test]
fn enc_in_non_canonical_encodings_fails_everywhere() {
    let b = base();
    let point = p256::PublicKey::from_sec1_bytes(&b.enc).unwrap();
    let compressed = point.to_sec1_point(true).as_bytes().to_vec();
    assert_eq!(compressed.len(), 33);
    // `p256` on its own accepts the compressed form, so the 65-byte rule is ours. (hpke-rs
    // 0.8.1 with its RustCrypto backend passes enc to this parser without a length check.)
    assert!(p256::PublicKey::from_sec1_bytes(&compressed).is_ok());
    let mut hybrid = b.enc.clone();
    hybrid[0] = 0x06 | (b.enc[64] & 1);
    // `p256` rejects the SEC1 hybrid form by itself (observed 2026-11-26).
    assert!(p256::PublicKey::from_sec1_bytes(&hybrid).is_err());
    for (name, enc) in invalid_encs().into_iter().skip(4) {
        let mut c = base();
        c.enc = enc;
        assert_all_fail(&c, Error::InvalidPublicKey, &name);
    }
}

/// A `KeyAgreement` that counts calls to `ecdh_z` and otherwise behaves as the software key.
struct Recording {
    inner: SoftwareKeyAgreement,
    calls: Cell<u32>,
}

impl KeyAgreement for Recording {
    type Error = Error;
    fn public_key(&self) -> [u8; 65] {
        self.inner.public_key()
    }
    fn ecdh_z(&self, peer: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, Error> {
        self.calls.set(self.calls.get() + 1);
        self.inner.ecdh_z(peer)
    }
}

/// `open_with` must refuse an invalid `enc` itself, before the chip multiplies its static key by
/// it (README, "Chip open sequence", step 1). The software key would also refuse these points,
/// so only the call count and the error variant show where the refusal happened.
#[test]
fn open_with_never_reaches_the_chip_with_an_invalid_enc() {
    let b = base();
    let rec = Recording {
        inner: SoftwareKeyAgreement::from_private_key(&b.sk).unwrap(),
        calls: Cell::new(0),
    };
    // Control: a valid enc reaches the chip exactly once and opens.
    assert!(external_z::open_with(&rec, &b.enc, &b.info, &b.aad, &b.ct).is_ok());
    assert_eq!(rec.calls.get(), 1, "control: one chip call");
    let cases = invalid_encs();
    assert_eq!(cases.len(), 13);
    for (name, enc) in cases {
        rec.calls.set(0);
        assert_eq!(
            external_z::open_with(&rec, &enc, &b.info, &b.aad, &b.ct).map(|_| ()),
            Err(OpenWithError::Hpke(Error::InvalidPublicKey)),
            "{name}"
        );
        assert_eq!(rec.calls.get(), 0, "{name}: the chip was called");
    }
}

/// External-Z only: Z is correct for the original enc, but the enc passed in (and so
/// kem_context) is a different valid point.
#[test]
fn external_z_enc_mismatch_with_z_fails() {
    let b = base();
    let k = SoftwareKeyAgreement::from_private_key(&b.sk).unwrap();
    let z = k.ecdh_z(&b.enc.clone().try_into().unwrap()).unwrap();
    let other = hpke_suite::generate_key_pair().public_key;
    assert_eq!(
        external_z::open_with_z(&z, &other, &b.pk, &b.info, &b.aad, &b.ct).map(|_| ()),
        Err(Error::OpenFailed)
    );
}

// ---------- ciphertext ----------

#[test]
fn tampered_ciphertext_fails_everywhere() {
    let len = base().ct.len();
    for i in [0, 1, len / 2, len - 17, len - 16, len - 1] {
        let mut c = base();
        c.ct[i] ^= 0x80;
        assert_all_fail(&c, Error::OpenFailed, &format!("ct byte {i} flipped"));
    }
    let edits: [(&str, Edit); 5] = [
        ("truncated by 1", |ct| {
            ct.pop();
        }),
        ("extended by 1", |ct| ct.push(0)),
        ("only the tag", |ct| {
            ct.drain(..ct.len() - 16);
        }),
        ("15 bytes", |ct| ct.truncate(15)),
        ("empty", |ct| ct.clear()),
    ];
    for (name, edit) in edits {
        let mut c = base();
        edit(&mut c.ct);
        assert_all_fail(&c, Error::OpenFailed, &format!("ct {name}"));
    }
}

// ---------- info and aad ----------

#[test]
fn tampered_info_fails_everywhere() {
    let edits: [(&str, Edit); 4] = [
        ("bit flipped", |x| x[0] ^= 1),
        ("extended", |x| x.push(0)),
        ("truncated", |x| {
            x.pop();
        }),
        ("emptied", |x| x.clear()),
    ];
    for (name, edit) in edits {
        let mut c = base();
        edit(&mut c.info);
        assert_all_fail(&c, Error::OpenFailed, &format!("info {name}"));
        let mut c = base();
        edit(&mut c.aad);
        assert_all_fail(&c, Error::OpenFailed, &format!("aad {name}"));
    }
}

#[test]
fn info_and_aad_swapped_fails_everywhere() {
    let mut c = base();
    std::mem::swap(&mut c.info, &mut c.aad);
    assert_all_fail(&c, Error::OpenFailed, "info and aad swapped");
}

// ---------- recipient public key in kem_context (external-Z only) ----------

#[test]
fn external_z_wrong_recipient_public_key_fails() {
    let b = base();
    let k = SoftwareKeyAgreement::from_private_key(&b.sk).unwrap();
    let z = k.ecdh_z(&b.enc.clone().try_into().unwrap()).unwrap();
    let open =
        |pk: &[u8]| external_z::open_with_z(&z, &b.enc, pk, &b.info, &b.aad, &b.ct).map(|_| ());
    assert_eq!(open(&b.pk), Ok(()), "control: correct pkR opens");

    let other = hpke_suite::generate_key_pair().public_key;
    assert_eq!(open(&other), Err(Error::OpenFailed), "another valid key");
    assert_eq!(open(&b.enc), Err(Error::OpenFailed), "enc in place of pkR");

    let mut flipped = b.pk.clone();
    flipped[40] ^= 1;
    assert_eq!(
        open(&flipped),
        Err(Error::InvalidPublicKey),
        "off-curve pkR"
    );

    let point = p256::PublicKey::from_sec1_bytes(&b.pk).unwrap();
    let compressed = point.to_sec1_point(true).as_bytes().to_vec();
    assert_eq!(
        open(&compressed),
        Err(Error::InvalidPublicKey),
        "compressed pkR"
    );
}

/// The trait path takes pkR from the key itself; a key whose public_key() lies must fail.
#[test]
fn external_z_key_agreement_reporting_wrong_public_key_fails() {
    struct Liar(SoftwareKeyAgreement, [u8; 65]);
    impl KeyAgreement for Liar {
        type Error = Error;
        fn public_key(&self) -> [u8; 65] {
            self.1
        }
        fn ecdh_z(&self, peer: &[u8; 65]) -> Result<zeroize::Zeroizing<[u8; 32]>, Error> {
            self.0.ecdh_z(peer)
        }
    }
    let b = base();
    let liar = Liar(
        SoftwareKeyAgreement::from_private_key(&b.sk).unwrap(),
        hpke_suite::generate_key_pair().public_key,
    );
    assert_eq!(
        external_z::open_with(&liar, &b.enc, &b.info, &b.aad, &b.ct).map(|_| ()),
        Err(OpenWithError::Hpke(Error::OpenFailed))
    );
}

// ---------- wrong secrets ----------

#[test]
fn wrong_z_or_wrong_private_key_fails() {
    let b = base();
    let k = SoftwareKeyAgreement::from_private_key(&b.sk).unwrap();
    let enc: [u8; 65] = b.enc.clone().try_into().unwrap();
    let mut z = *k.ecdh_z(&enc).unwrap();
    z[31] ^= 1;
    assert_eq!(
        external_z::open_with_z(&z, &b.enc, &b.pk, &b.info, &b.aad, &b.ct).map(|_| ()),
        Err(Error::OpenFailed)
    );
    // Byte order matters. CNG with BCRYPT_KDF_RAW_SECRET returns Z little-endian
    // (learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptderivekey, read
    // 2026-11-26); passed through unreversed, it must fail, not open.
    let mut z_le = *k.ecdh_z(&enc).unwrap();
    z_le.reverse();
    assert_eq!(
        external_z::open_with_z(&z_le, &b.enc, &b.pk, &b.info, &b.aad, &b.ct).map(|_| ()),
        Err(Error::OpenFailed)
    );
    let other = hpke_suite::generate_key_pair();
    assert_eq!(
        hpke_suite::open(&other.private_key[..], &b.enc, &b.info, &b.aad, &b.ct).map(|_| ()),
        Err(Error::OpenFailed)
    );
    let k2 = SoftwareKeyAgreement::from_private_key(&other.private_key[..]).unwrap();
    assert_eq!(
        external_z::open_with(&k2, &b.enc, &b.info, &b.aad, &b.ct).map(|_| ()),
        Err(OpenWithError::Hpke(Error::OpenFailed))
    );
}

#[test]
fn invalid_private_keys_are_refused() {
    let n = common::hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    let b = base();
    for (name, sk) in [
        ("zero", vec![0u8; 32]),
        ("n", n),
        ("31 bytes", vec![1u8; 31]),
    ] {
        assert_eq!(
            hpke_suite::open(&sk, &b.enc, &b.info, &b.aad, &b.ct).map(|_| ()),
            Err(Error::InvalidPrivateKey),
            "{name}"
        );
        assert!(
            SoftwareKeyAgreement::from_private_key(&sk).is_err(),
            "{name}"
        );
    }
}

#[test]
fn seal_refuses_invalid_recipient_keys() {
    let b = base();
    let point = p256::PublicKey::from_sec1_bytes(&b.pk).unwrap();
    let compressed = point.to_sec1_point(true).as_bytes().to_vec();
    let mut off_curve = b.pk.clone();
    off_curve[64] ^= 1;
    for (name, pk) in [
        ("compressed", compressed),
        ("off curve", off_curve),
        ("identity", vec![0]),
    ] {
        assert_eq!(
            hpke_suite::seal(&pk, b"i", b"a", b"p").map(|_| ()),
            Err(Error::InvalidPublicKey),
            "{name}"
        );
    }
}

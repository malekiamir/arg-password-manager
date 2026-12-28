//! RFC 9180 known-answer tests on both paths:
//! - the library path (`hpke_suite`, the `hpke` crate), and
//! - the external-Z path (`external_z`, our composition), with Z computed in software from skRm.
//!
//! Vectors: RFC 9180 A.5.1 (ARG-S1, ChaCha20Poly1305) and A.3.1 (same KEM and KDF, AES-128-GCM).

mod common;

use arg_spike_hpke_core::{
    Error, be_bytes_to_32,
    external_z::{self, KeyAgreement, SoftwareKeyAgreement},
    hpke_suite,
};
use common::{AEAD_AES128GCM, AEAD_CHACHA20POLY1305, FixedRng, Vector, hex, vector, vectors};
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable,
    aead::{Aead as AeadTrait, AesGcm128, ChaCha20Poly1305},
    kdf::HkdfSha256,
    kem::DhP256HkdfSha256,
};

type Kem = DhP256HkdfSha256;

// ---------- DeriveKeyPair (RFC 9180 7.1.3), task (d) ----------

#[test]
fn derive_key_pair_matches_ikm_r_and_ikm_e() {
    for v in vectors() {
        let r = hpke_suite::derive_key_pair(&v.ikm_r).unwrap();
        assert_eq!(&r.private_key[..], &v.sk_rm[..], "skRm, aead {}", v.aead_id);
        assert_eq!(&r.public_key[..], &v.pk_rm[..], "pkRm, aead {}", v.aead_id);
        let e = hpke_suite::derive_key_pair(&v.ikm_e).unwrap();
        assert_eq!(&e.private_key[..], &v.sk_em[..], "skEm, aead {}", v.aead_id);
        assert_eq!(&e.public_key[..], &v.pk_em[..], "pkEm, aead {}", v.aead_id);
        assert_eq!(v.enc, v.pk_em, "enc is the serialized ephemeral public key");
        assert_eq!(
            hpke_suite::public_key_from_private(&v.sk_rm).unwrap()[..],
            v.pk_rm[..]
        );
    }
}

#[test]
fn derive_key_pair_refuses_short_ikm() {
    assert!(hpke_suite::derive_key_pair(&[7u8; 31]).is_err());
    assert!(hpke_suite::derive_key_pair(&[7u8; 32]).is_ok());
}

// ---------- Library path ----------

#[test]
fn library_open_first_encryption_chacha() {
    let v = vector(AEAD_CHACHA20POLY1305);
    let e = &v.encryptions[0];
    let pt = hpke_suite::open(&v.sk_rm, &v.enc, &v.info, &e.aad, &e.ct).unwrap();
    assert_eq!(&pt[..], &e.pt[..]);
}

#[test]
fn library_seal_is_deterministic_given_ikm_e_chacha() {
    let v = vector(AEAD_CHACHA20POLY1305);
    let e = &v.encryptions[0];
    let mut rng = FixedRng::new(&v.ikm_e);
    let (enc, ct) = hpke_suite::seal_with_rng(&v.pk_rm, &v.info, &e.aad, &e.pt, &mut rng).unwrap();
    assert!(
        rng.fully_consumed(),
        "seal drew exactly Nsk bytes of randomness"
    );
    assert_eq!(&enc[..], &v.enc[..]);
    assert_eq!(ct, e.ct);
}

/// Runs the `hpke` crate's full multi-message context against every encryption (sequence
/// numbers 0..=256) and every export of the vector. This checks the crate, not our code.
fn full_context<A: AeadTrait>(v: &Vector) {
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&v.sk_rm).unwrap();
    let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(&v.pk_rm).unwrap();
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&v.enc).unwrap();

    let mut rx =
        hpke::setup_receiver::<A, HkdfSha256, Kem>(&OpModeR::Base, &sk, &enc, &v.info).unwrap();
    for (i, e) in v.encryptions.iter().enumerate() {
        let pt = rx
            .open(&e.ct, &e.aad)
            .unwrap_or_else(|_| panic!("open #{i}"));
        assert_eq!(pt, e.pt, "plaintext #{i}");
    }
    for x in &v.exports {
        let mut out = vec![0u8; x.len];
        rx.export(&x.context, &mut out).unwrap();
        assert_eq!(out, x.value);
    }

    let mut rng = FixedRng::new(&v.ikm_e);
    let (enc2, mut tx) =
        hpke::setup_sender_with_rng::<A, HkdfSha256, Kem>(&OpModeS::Base, &pk, &v.info, &mut rng)
            .unwrap();
    assert_eq!(enc2.to_bytes().as_slice(), &v.enc[..]);
    for (i, e) in v.encryptions.iter().enumerate() {
        assert_eq!(tx.seal(&e.pt, &e.aad).unwrap(), e.ct, "ciphertext #{i}");
    }
}

#[test]
fn library_full_context_chacha_257_messages_and_exports() {
    let v = vector(AEAD_CHACHA20POLY1305);
    assert_eq!(v.encryptions.len(), 257);
    full_context::<ChaCha20Poly1305>(&v);
}

#[test]
fn library_full_context_aes128gcm_257_messages_and_exports() {
    let v = vector(AEAD_AES128GCM);
    assert_eq!(v.encryptions.len(), 257);
    full_context::<AesGcm128>(&v);
}

// ---------- External-Z path ----------

fn software_z(v: &Vector) -> [u8; 32] {
    let k = SoftwareKeyAgreement::from_private_key(&v.sk_rm).unwrap();
    assert_eq!(&k.public_key()[..], &v.pk_rm[..]);
    let enc: [u8; 65] = v.enc.clone().try_into().unwrap();
    *k.ecdh_z(&enc).unwrap()
}

/// The `hpke` crate does not expose raw DH, so Z cannot be cross-checked against it directly.
/// The vectors do not list Z either. Check instead that the recipient-side Z, x(skR * pkE),
/// equals the sender-side Z, x(skE * pkR), both from the vector's keys.
#[test]
fn software_z_is_symmetric() {
    for v in vectors() {
        let from_recipient = software_z(&v);
        let k = SoftwareKeyAgreement::from_private_key(&v.sk_em).unwrap();
        let pk_r: [u8; 65] = v.pk_rm.clone().try_into().unwrap();
        let from_sender = k.ecdh_z(&pk_r).unwrap();
        assert_eq!(from_recipient, *from_sender);
    }
}

#[test]
fn external_z_opens_first_encryption_chacha() {
    let v = vector(AEAD_CHACHA20POLY1305);
    let e = &v.encryptions[0];
    assert_eq!(e.nonce, v.base_nonce, "sequence 0 uses base_nonce");
    let z = software_z(&v);
    let pt = external_z::open_with_z(&z, &v.enc, &v.pk_rm, &v.info, &e.aad, &e.ct).unwrap();
    assert_eq!(&pt[..], &e.pt[..]);
}

#[test]
fn external_z_open_with_key_agreement_trait_chacha() {
    let v = vector(AEAD_CHACHA20POLY1305);
    let e = &v.encryptions[0];
    let k = SoftwareKeyAgreement::from_private_key(&v.sk_rm).unwrap();
    let pt = external_z::open_with(&k, &v.enc, &v.info, &e.aad, &e.ct).unwrap();
    assert_eq!(&pt[..], &e.pt[..]);
}

/// The external-Z path is single-shot: it only ever uses sequence number 0. Later messages of
/// the vector's context (sequence 1..=256) must not open.
#[test]
fn external_z_refuses_later_sequence_numbers() {
    let v = vector(AEAD_CHACHA20POLY1305);
    let z = software_z(&v);
    for (i, e) in v.encryptions.iter().enumerate().skip(1) {
        assert!(
            external_z::open_with_z(&z, &v.enc, &v.pk_rm, &v.info, &e.aad, &e.ct).is_err(),
            "sequence {i} must not open with the sequence-0 nonce"
        );
    }
}

/// The AES-128-GCM vector shares the KEM. Its ciphertext must not open on the ChaCha-only
/// external-Z path (the suite is fixed; there is nothing to negotiate).
#[test]
fn external_z_rejects_aes_vector_ciphertext() {
    let v = vector(AEAD_AES128GCM);
    let e = &v.encryptions[0];
    let z = software_z(&v);
    assert!(external_z::open_with_z(&z, &v.enc, &v.pk_rm, &v.info, &e.aad, &e.ct).is_err());
}

// ---------- Z with a leading zero byte (a short TPM x-coordinate) ----------

/// ikmE = 31 zero bytes || 0x89: the first ikmE of that form whose Z with A.5.1's recipient starts
/// with 0x00. enc and Z were computed independently of this crate (pure-Python P-256 and RFC 9180
/// DeriveKeyPair, which also reproduce A.5.1's skRm, pkRm and enc; 2026-12-08) and are pinned here.
const IKM_E_LEADING_ZERO_Z: &str =
    "0000000000000000000000000000000000000000000000000000000000000089";
const ENC_LEADING_ZERO_Z: &str = "046416ff3c0c4a8f4a8899d6d9b9c5127d5dbfd74ac71c28673c98d82b540b90\
                                  750069950c8b9d22cc59e73c0afcd3e8bcbe38c64ffab6f383177085ff2c050921";
const LEADING_ZERO_Z: &str = "005e32da6dbc20c748f79048862bd1743814311a9086cbeed33f30de253abd46";

/// A TPM may return Z = x(sk · enc) without its leading zero byte (31 bytes here). Left-padded
/// with `be_bytes_to_32`, it must open; right-padded, it must fail. RFC 9180 A.5.1's own Z starts
/// with 0xa6, so this needs a second sender to the A.5.1 recipient.
#[test]
fn external_z_opens_when_z_has_a_leading_zero_byte() {
    let v = vector(AEAD_CHACHA20POLY1305);
    let e = &v.encryptions[0];
    let ikm_e = hex(IKM_E_LEADING_ZERO_Z);
    let mut rng = FixedRng::new(&ikm_e);
    let (enc, ct) = hpke_suite::seal_with_rng(&v.pk_rm, &v.info, &e.aad, &e.pt, &mut rng).unwrap();
    assert!(rng.fully_consumed());
    assert_eq!(&enc[..], &hex(ENC_LEADING_ZERO_Z)[..]);

    // Recipient side and sender side agree on Z, and Z starts with 0x00.
    let recipient = SoftwareKeyAgreement::from_private_key(&v.sk_rm).unwrap();
    let z = *recipient.ecdh_z(&enc).unwrap();
    let ephemeral = hpke_suite::derive_key_pair(&ikm_e).unwrap();
    assert_eq!(&ephemeral.public_key[..], &enc[..]);
    let sender = SoftwareKeyAgreement::from_private_key(&ephemeral.private_key[..]).unwrap();
    let pk_r: [u8; 65] = v.pk_rm.clone().try_into().unwrap();
    assert_eq!(*sender.ecdh_z(&pk_r).unwrap(), z);
    assert_eq!(&z[..], &hex(LEADING_ZERO_Z)[..]);
    assert_eq!(z[0], 0x00);
    assert_ne!(z[1], 0x00, "exactly one leading zero byte");

    // Control: the library path opens it.
    let lib = hpke_suite::open(&v.sk_rm, &enc, &v.info, &e.aad, &ct).unwrap();
    assert_eq!(&lib[..], &e.pt[..]);

    // The 31-byte TPM x, left-padded: opens.
    let tpm_x = &z[1..];
    assert_eq!(tpm_x.len(), 31);
    let left = be_bytes_to_32(tpm_x).unwrap();
    assert_eq!(left, z);
    let pt = external_z::open_with_z(&left, &enc, &v.pk_rm, &v.info, &e.aad, &ct).unwrap();
    assert_eq!(&pt[..], &e.pt[..]);

    // The same 31 bytes, right-padded: must fail.
    let mut right = [0u8; 32];
    right[..31].copy_from_slice(tpm_x);
    assert_eq!(
        external_z::open_with_z(&right, &enc, &v.pk_rm, &v.info, &e.aad, &ct).map(|_| ()),
        Err(Error::OpenFailed)
    );
}

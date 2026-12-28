//! Windows device keys (spec 07 sections 3.1 to 3.3, 3.11, 3.13 and 3.18).
//!
//! The DPAPI tests always run; they write to `%LOCALAPPDATA%\Arg\keystore` and delete what they
//! create. The PCP tests need a TPM 2.0 and create persisted keys in the user's PCP store, so
//! they run only with `ARG_TEST_TPM=1`; otherwise they print "skipped" and pass.

#![cfg(windows)]

use std::path::PathBuf;

use arg_crypto::hpke;
use arg_crypto::label::reg;
use arg_platform::{DeviceKey, Error, KeyRole, KeyStorage, Platform};
use arg_proto::Id;

fn tpm_tests_enabled() -> bool {
    let on = std::env::var("ARG_TEST_TPM").as_deref() == Ok("1");
    if !on {
        eprintln!("skipped: set ARG_TEST_TPM=1 to run the PCP tests (needs a TPM 2.0)");
    }
    on
}

/// Sign, HPKE open and the health check with a fresh pair, as 07 sections 3.2 and 3.3 use them.
fn exercise(p: &Platform, id: &Id, sig: &DeviceKey, enc: &DeviceKey) {
    // Health check (07 section 3.3).
    p.health_check(id, sig, enc).unwrap();

    // Every released signature is low-S and verifies under the pinned key (07 section 3.2.1).
    for i in 0u32..16 {
        let m = i.to_be_bytes();
        let s = p.sign(sig, reg::SIG_VAULT_WRITE, &m).unwrap();
        arg_crypto::ecdsa::verify(sig.public_key().as_bytes(), reg::SIG_VAULT_WRITE, &m, &s)
            .unwrap();
    }

    // The external-Z HPKE open of a box sealed in software (07 section 3.2.3).
    for len in [0usize, 1, 32, 1000] {
        let pt = vec![0xA5u8; len];
        let sealed = hpke::seal(
            reg::HPKE_AK_TO_DEVICE,
            enc.public_key().as_bytes(),
            b"ctx",
            &pt,
        )
        .unwrap();
        let opened = p
            .hpke_open(enc, reg::HPKE_AK_TO_DEVICE, b"ctx", &sealed)
            .unwrap();
        assert_eq!(&opened[..], &pt[..]);
        let mut bad = sealed.clone();
        bad.ciphertext[0] ^= 1;
        assert_eq!(
            p.hpke_open(enc, reg::HPKE_AK_TO_DEVICE, b"ctx", &bad),
            Err(Error::DecryptFailed)
        );
    }
}

/// After deletion, using either key is proof of loss (07 section 3.18), and deleting again is
/// not an error (3.13).
fn delete_then_use(p: &Platform, id: &Id, sig: &DeviceKey, enc: &DeviceKey) {
    p.delete(sig).unwrap();
    p.delete(enc).unwrap();
    assert_eq!(
        p.sign(sig, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::KeyUnavailable)
    );
    let sealed = hpke::seal(
        reg::HPKE_AK_TO_DEVICE,
        enc.public_key().as_bytes(),
        b"ctx",
        b"pt",
    )
    .unwrap();
    assert_eq!(
        p.hpke_open(enc, reg::HPKE_AK_TO_DEVICE, b"ctx", &sealed),
        Err(Error::KeyUnavailable)
    );
    assert_eq!(p.health_check(id, sig, enc), Err(Error::KeyUnavailable));
    p.delete(sig).unwrap();
    p.delete(enc).unwrap();
}

fn dpapi_file(key: &DeviceKey) -> PathBuf {
    let name = std::str::from_utf8(key.reference()).unwrap();
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join("Arg")
        .join("keystore")
        .join(format!("{name}.dpapi"))
}

#[test]
fn dpapi_keys() {
    let p = Platform::for_storage(KeyStorage::Dpapi).unwrap();
    assert_eq!(p.storage(), KeyStorage::Dpapi);
    let id = Id::random().unwrap();
    let sig = p.create(&id, KeyRole::Signing).unwrap();
    let enc = p.create(&id, KeyRole::Encryption).unwrap();
    assert_eq!(sig.reference(), format!("arg-{id}-sig").as_bytes());
    assert_eq!(enc.reference(), format!("arg-{id}-enc").as_bytes());
    assert!(dpapi_file(&sig).is_file());

    exercise(&p, &id, &sig, &enc);
    // A fresh Platform for the same storage reads the stored items.
    let again = Platform::for_storage(KeyStorage::Dpapi).unwrap();
    again.health_check(&id, &sig, &enc).unwrap();

    // An existing item is never overwritten.
    assert_eq!(p.create(&id, KeyRole::Signing), Err(Error::ChipUnavailable));
    again.health_check(&id, &sig, &enc).unwrap();

    delete_then_use(&p, &id, &sig, &enc);
    assert!(!dpapi_file(&sig).exists());
}

#[test]
fn dpapi_damaged_item_is_temporary() {
    let p = Platform::for_storage(KeyStorage::Dpapi).unwrap();
    let id = Id::random().unwrap();
    let sig = p.create(&id, KeyRole::Signing).unwrap();
    let path = dpapi_file(&sig);
    let mut sealed = std::fs::read(&path).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    std::fs::write(&path, &sealed).unwrap();
    // CryptUnprotectData refuses a damaged blob; 07 section 3.18 lists no DPAPI code as proof of
    // loss, so it is temporary.
    let r = p.sign(&sig, reg::SIG_VAULT_WRITE, b"m");
    p.delete(&sig).unwrap();
    assert_eq!(r, Err(Error::ChipUnavailable));
}

#[test]
fn pcp_keys() {
    if !tpm_tests_enabled() {
        return;
    }
    let p = Platform::detect().unwrap();
    assert_eq!(
        p.storage(),
        KeyStorage::Pcp,
        "detect chose DPAPI: the PCP probe keys failed (07 section 3.1)"
    );
    let id = Id::random().unwrap();
    let sig = p.create(&id, KeyRole::Signing).unwrap();
    let enc = p.create(&id, KeyRole::Encryption).unwrap();
    assert_eq!(sig.reference(), format!("arg-{id}-sig").as_bytes());
    assert_eq!(enc.reference(), format!("arg-{id}-enc").as_bytes());

    exercise(&p, &id, &sig, &enc);
    let again = Platform::for_storage(KeyStorage::Pcp).unwrap();
    again.health_check(&id, &sig, &enc).unwrap();

    // A second key of the same name is refused, and the first one is untouched.
    assert_eq!(p.create(&id, KeyRole::Signing), Err(Error::ChipUnavailable));
    again.health_check(&id, &sig, &enc).unwrap();

    // A key paired with another key's pinned public key: the signature does not match (07
    // section 3.1, rule 3; 3.18, class "lost").
    let other_id = Id::random().unwrap();
    let other = p.create(&other_id, KeyRole::Signing).unwrap();
    let swapped = DeviceKey::from_parts(
        KeyStorage::Pcp,
        KeyRole::Signing,
        other.reference().to_vec(),
        *sig.public_key(),
    );
    let r = p.sign(&swapped, reg::SIG_VAULT_WRITE, b"m");
    p.delete(&other).unwrap();
    assert_eq!(r, Err(Error::KeyUnavailable));

    delete_then_use(&p, &id, &sig, &enc);
}

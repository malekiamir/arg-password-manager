//! The common steps of [`Platform`] over the in-memory backend.

use arg_crypto::hpke;
use arg_crypto::label::reg;
use arg_proto::{Id, PublicKey};

use crate::{DeviceKey, Error, KeyRole, KeyStorage, Platform};

fn setup() -> (Platform, Id, DeviceKey, DeviceKey) {
    let p = Platform::software(KeyStorage::Keychain);
    let id = Id::random().unwrap();
    let sig = p.create(&id, KeyRole::Signing).unwrap();
    let enc = p.create(&id, KeyRole::Encryption).unwrap();
    (p, id, sig, enc)
}

#[test]
fn keys_are_named_and_pinned() {
    let (p, id, sig, enc) = setup();
    assert_eq!(sig.reference(), format!("arg-{id}-sig").as_bytes());
    assert_eq!(enc.reference(), format!("arg-{id}-enc").as_bytes());
    assert_eq!(
        (sig.storage(), sig.role()),
        (KeyStorage::Keychain, KeyRole::Signing)
    );
    p.health_check(&id, &sig, &enc).unwrap();
}

#[test]
fn sign_ecdh_and_open() {
    let (p, _, sig, enc) = setup();
    let s = p.sign(&sig, reg::SIG_VAULT_WRITE, b"m").unwrap();
    arg_crypto::ecdsa::verify(sig.public_key().as_bytes(), reg::SIG_VAULT_WRITE, b"m", &s).unwrap();
    assert!(
        arg_crypto::ecdsa::verify(sig.public_key().as_bytes(), reg::SIG_GRANT, b"m", &s).is_err()
    );

    let sealed = hpke::seal(
        reg::HPKE_CACHE_KEY_TO_DEVICE,
        enc.public_key().as_bytes(),
        b"ctx",
        b"secret",
    )
    .unwrap();
    let pt = p
        .hpke_open(&enc, reg::HPKE_CACHE_KEY_TO_DEVICE, b"ctx", &sealed)
        .unwrap();
    assert_eq!(&pt[..], b"secret");
    assert_eq!(
        p.hpke_open(&enc, reg::HPKE_CACHE_KEY_TO_DEVICE, b"other", &sealed),
        Err(Error::DecryptFailed)
    );
    assert_eq!(
        p.hpke_open(&enc, reg::HPKE_ITEM_KEY_TO_DEVICE, b"ctx", &sealed),
        Err(Error::DecryptFailed)
    );
}

#[test]
fn roles_and_storage_are_checked() {
    let (p, _, sig, enc) = setup();
    assert_eq!(
        p.sign(&enc, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::Malformed)
    );
    let peer = PublicKey::new(enc.public_key().as_bytes()).unwrap();
    assert_eq!(p.ecdh_z(&sig, &peer), Err(Error::Malformed));
    let other = Platform::software(KeyStorage::Dpapi);
    assert_eq!(
        other.sign(&sig, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::Malformed)
    );
    assert_eq!(other.delete(&sig), Err(Error::Malformed));
}

#[test]
fn lost_keys_are_reported_as_lost() {
    let (p, id, sig, enc) = setup();
    // A key whose pinned public key is not the chip's: the signature or Z does not match
    // (07 section 3.18, class "lost").
    let swapped_sig = DeviceKey::from_parts(
        sig.storage(),
        sig.role(),
        sig.reference().to_vec(),
        *enc.public_key(),
    );
    assert_eq!(
        p.sign(&swapped_sig, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::KeyUnavailable)
    );
    let swapped_enc = DeviceKey::from_parts(
        enc.storage(),
        enc.role(),
        enc.reference().to_vec(),
        *sig.public_key(),
    );
    assert_eq!(
        p.health_check(&id, &sig, &swapped_enc),
        Err(Error::KeyUnavailable)
    );
    // A deleted key.
    p.delete(&sig).unwrap();
    p.delete(&sig).unwrap();
    assert_eq!(
        p.sign(&sig, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::KeyUnavailable)
    );
    assert_eq!(p.health_check(&id, &sig, &enc), Err(Error::KeyUnavailable));
    // Creating the same name twice fails and leaves the first key alone.
    assert_eq!(
        p.create(&id, KeyRole::Encryption),
        Err(Error::ChipUnavailable)
    );
    p.ecdh_z(&enc, enc.public_key()).unwrap();
}

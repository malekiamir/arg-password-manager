//! Secure Enclave keys on this Mac (spec 07 sections 3.1 to 3.3 and 3.18). Needs a Mac with a
//! Secure Enclave and an unlocked login session.

#![cfg(target_os = "macos")]

use arg_crypto::hpke;
use arg_crypto::label::reg;
use arg_platform::{DeviceKey, Error, KeyRole, KeyStorage, Platform, system};
use arg_proto::Id;

fn se() -> Platform {
    let p = Platform::detect().unwrap();
    assert_eq!(
        p.storage(),
        KeyStorage::SecureEnclave,
        "this test needs a Secure Enclave"
    );
    p
}

/// The system says when the computer was last used, without a question to the user.
#[test]
fn the_time_of_the_last_input() {
    let start = std::time::Instant::now();
    let first = system::since_input().expect("a time");
    std::thread::sleep(std::time::Duration::from_millis(50));
    let second = system::since_input().expect("a time");
    // Later, unless somebody used the Mac in between.
    assert!(
        second > first || second <= start.elapsed(),
        "{first:?} {second:?}"
    );
    system::stay_responsive();
}

#[test]
fn secure_enclave_keys() {
    let p = se();
    let id = Id::random().unwrap();
    let sig = p.create(&id, KeyRole::Signing).unwrap();
    let enc = p.create(&id, KeyRole::Encryption).unwrap();
    assert!(
        (250..700).contains(&sig.reference().len()),
        "{}",
        sig.reference().len()
    );

    // Health check (07 section 3.3).
    p.health_check(&id, &sig, &enc).unwrap();

    // Signatures: the Secure Enclave produces high-S about 40% of the time (00 section 3.5);
    // every released signature verifies, and arg-crypto's verifier rejects high-S.
    for i in 0u32..24 {
        let m = i.to_be_bytes();
        let s = p.sign(&sig, reg::SIG_VAULT_WRITE, &m).unwrap();
        arg_crypto::ecdsa::verify(sig.public_key().as_bytes(), reg::SIG_VAULT_WRITE, &m, &s)
            .unwrap();
    }

    // The external-Z HPKE open (07 section 3.2.3).
    let sealed = hpke::seal(
        reg::HPKE_AK_TO_DEVICE,
        enc.public_key().as_bytes(),
        b"ctx",
        b"account key",
    )
    .unwrap();
    let pt = p
        .hpke_open(&enc, reg::HPKE_AK_TO_DEVICE, b"ctx", &sealed)
        .unwrap();
    assert_eq!(&pt[..], b"account key");
    let mut bad = sealed.clone();
    bad.ciphertext[0] ^= 1;
    assert_eq!(
        p.hpke_open(&enc, reg::HPKE_AK_TO_DEVICE, b"ctx", &bad),
        Err(Error::DecryptFailed)
    );

    // A fresh Platform for the same storage uses the stored blobs.
    let again = Platform::for_storage(KeyStorage::SecureEnclave).unwrap();
    again.health_check(&id, &sig, &enc).unwrap();
}

#[test]
fn damaged_and_swapped_blobs() {
    let p = se();
    let id = Id::random().unwrap();
    let sig = p.create(&id, KeyRole::Signing).unwrap();
    let enc = p.create(&id, KeyRole::Encryption).unwrap();

    // Garbage with a correct hash reaches CryptoKit, which rejects it as corrupt.
    let garbage = vec![7u8; 300];
    let reference = [&arg_crypto::hash::h(&garbage)[..], &garbage[..]].concat();
    let k = DeviceKey::from_parts(
        KeyStorage::SecureEnclave,
        KeyRole::Signing,
        reference,
        *sig.public_key(),
    );
    let r = p.sign(&k, reg::SIG_VAULT_WRITE, b"m");
    assert_eq!(
        r,
        Err(Error::KeyUnavailable),
        "{}",
        arg_platform::diagnostics()
    );

    // Any damaged byte is caught before CryptoKit, which aborts the process on some damaged
    // blobs (src/macos.rs, `SecureEnclave`).
    let reference = sig.reference().to_vec();
    for i in 0..reference.len() {
        let mut b = reference.clone();
        b[i] ^= 0x01;
        let k = DeviceKey::from_parts(
            KeyStorage::SecureEnclave,
            KeyRole::Signing,
            b,
            *sig.public_key(),
        );
        assert_eq!(
            p.sign(&k, reg::SIG_VAULT_WRITE, b"m"),
            Err(Error::KeyUnavailable),
            "byte {i}"
        );
    }
    let short = DeviceKey::from_parts(
        KeyStorage::SecureEnclave,
        KeyRole::Signing,
        reference[..32].to_vec(),
        *sig.public_key(),
    );
    assert_eq!(
        p.sign(&short, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::KeyUnavailable)
    );

    // A blob paired with another key's pinned public key: the signature or Z does not match
    // (07 section 3.1, rule 3; 3.18, class "lost").
    let other = p.create(&id, KeyRole::Signing).unwrap();
    let swapped = DeviceKey::from_parts(
        KeyStorage::SecureEnclave,
        KeyRole::Signing,
        other.reference().to_vec(),
        *sig.public_key(),
    );
    assert_eq!(
        p.sign(&swapped, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::KeyUnavailable)
    );
    let other_enc = p.create(&id, KeyRole::Encryption).unwrap();
    let swapped = DeviceKey::from_parts(
        KeyStorage::SecureEnclave,
        KeyRole::Encryption,
        other_enc.reference().to_vec(),
        *enc.public_key(),
    );
    assert_eq!(
        p.health_check(&id, &sig, &swapped),
        Err(Error::KeyUnavailable)
    );
}

/// Writes to the user's login keychain, so it runs only on request:
/// `cargo test -p arg-platform --test macos -- --ignored keychain`.
#[test]
#[ignore]
fn keychain_items() {
    let p = Platform::for_storage(KeyStorage::Keychain).unwrap();
    let id = Id::random().unwrap();
    let sig = p.create(&id, KeyRole::Signing).unwrap();
    let enc = p.create(&id, KeyRole::Encryption).unwrap();
    let r = p.health_check(&id, &sig, &enc);
    p.delete(&sig).unwrap();
    p.delete(&enc).unwrap();
    r.unwrap();
    assert_eq!(
        p.sign(&sig, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::KeyUnavailable)
    );
}

/// `LK` and `BK` (07 sections 3.1, 3.5 and 3.6): created without a prompt, behind
/// `.biometryCurrentSet` or `.userPresence`, so their blobs carry an access-control list and
/// are larger than a plain key's (t8: 284 bytes without one, 427 or 569 with).
#[test]
fn presence_keys_are_created_without_a_prompt() {
    let p = se();
    let id = Id::random().unwrap();
    let plain = p.create(&id, KeyRole::Encryption).unwrap();
    let lk = p.create_local_key(&id, &Id::random().unwrap()).unwrap();
    let bk = p.create(&id, KeyRole::QuickUnlock).unwrap();
    for k in [&lk, &bk] {
        assert!(
            k.reference().len() > plain.reference().len() + 100,
            "{} vs {}",
            k.reference().len(),
            plain.reference().len()
        );
        // Sealing needs only the public key: no prompt.
        hpke::seal(
            reg::HPKE_LOCAL_UNLOCK,
            k.public_key().as_bytes(),
            b"ctx",
            b"luk",
        )
        .unwrap();
        p.delete(k).unwrap();
    }
    p.delete(&plain).unwrap();
}

/// Opening with `LK` shows the Touch ID or password prompt (07 section 3.5, Open, `chip_hpke`
/// step 2). A person at the Mac runs it: `ARG_TEST_PRESENCE=1 cargo test -p arg-platform --test
/// macos -- --ignored presence`, approves the first prompt and cancels the second.
#[test]
#[ignore = "shows two Touch ID or password prompts; run at the Mac with ARG_TEST_PRESENCE=1"]
fn presence_key_opens_only_after_the_prompt() {
    if std::env::var("ARG_TEST_PRESENCE").as_deref() != Ok("1") {
        eprintln!("skipped: set ARG_TEST_PRESENCE=1");
        return;
    }
    let p = se();
    let id = Id::random().unwrap();
    let lk = p.create_local_key(&id, &Id::random().unwrap()).unwrap();
    let sealed = hpke::seal(
        reg::HPKE_LOCAL_UNLOCK,
        lk.public_key().as_bytes(),
        b"ctx",
        b"luk",
    )
    .unwrap();
    eprintln!("Approve this prompt.");
    let pt = p
        .hpke_open(&lk, reg::HPKE_LOCAL_UNLOCK, b"ctx", &sealed)
        .unwrap();
    assert_eq!(&pt[..], b"luk");
    eprintln!("Cancel this prompt.");
    assert_eq!(
        p.hpke_open(&lk, reg::HPKE_LOCAL_UNLOCK, b"ctx", &sealed),
        Err(Error::ChipUnavailable)
    );
    p.delete(&lk).unwrap();
}

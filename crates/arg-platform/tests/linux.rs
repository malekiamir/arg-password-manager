//! The Linux backends (spec 07 sections 3.1 to 3.4, 3.11 and 3.18).
//!
//! The TPM tests run only with `ARG_TEST_TPM=1`, against `/dev/tpmrm0`, or, in a build with the
//! `swtpm-tests` feature, against the TPM that the environment variable `TCTI` names. CI runs:
//!
//! ```text
//! ARG_TEST_TPM=1 scripts/ci/with-swtpm.sh -- \
//!     cargo test -p arg-platform --features swtpm-tests --test linux -- --nocapture
//! ```
//!
//! The Secret Service test runs only with `ARG_TEST_SECRET_SERVICE=1`, in a session with an
//! unlocked keyring (for example `dbus-run-session` with an unlocked gnome-keyring-daemon); it
//! creates two items in the default collection and deletes them. Without the variables the tests
//! print "skipped" and pass: hosted runners have neither a TPM nor a session bus.

#![cfg(target_os = "linux")]

use std::sync::Mutex;

use arg_crypto::hpke;
use arg_crypto::label::reg;
use arg_platform::{DeviceKey, Error, KeyRole, KeyStorage, Platform};
use arg_proto::Id;

/// swtpm serves one connection at a time and has no resource manager: one TPM test at a time.
static TPM: Mutex<()> = Mutex::new(());

fn enabled(var: &str, what: &str) -> bool {
    if std::env::var(var).as_deref() == Ok("1") {
        true
    } else {
        eprintln!("skipped: set {var}=1 to run {what}");
        false
    }
}

fn tpm() -> Platform {
    let p = Platform::detect().unwrap();
    assert_eq!(
        p.storage(),
        KeyStorage::Esapi,
        "ARG_TEST_TPM=1, but the TPM is not usable (TCTI, ECC P-256 SRK or TPM2_ECDH_ZGen)"
    );
    p
}

/// The reference with one byte changed.
fn altered(key: &DeviceKey, index: usize) -> DeviceKey {
    let mut reference = key.reference().to_vec();
    reference[index] ^= 0x01;
    DeviceKey::from_parts(key.storage(), key.role(), reference, *key.public_key())
}

/// Where the content of TPM2B_PRIVATE starts in a reference (src/linux/esapi.rs,
/// `KeyReference`): u16 format, 34-byte SRK name, u32 length and the public part, u32 length.
fn private_offset(reference: &[u8]) -> usize {
    let public_len = u32::from_be_bytes(reference[36..40].try_into().unwrap()) as usize;
    40 + public_len + 4
}

#[test]
fn tpm_keys() {
    if !enabled("ARG_TEST_TPM", "the TPM tests") {
        return;
    }
    let _one = TPM.lock().unwrap_or_else(|e| e.into_inner());
    let p = tpm();
    let id = Id::random().unwrap();
    let sig = p.create(&id, KeyRole::Signing).unwrap();
    let enc = p.create(&id, KeyRole::Encryption).unwrap();
    for key in [&sig, &enc] {
        let r = key.reference();
        // Format 0x0001, then the SRK name's algorithm, SHA-256.
        assert_eq!(&r[..4], &[0x00, 0x01, 0x00, 0x0B]);
        assert!((150..600).contains(&r.len()), "{}", r.len());
    }
    // Both keys are under the same SRK.
    assert_eq!(sig.reference()[..36], enc.reference()[..36]);

    // Health check (07 section 3.3): SRK name, a signature and Z.
    p.health_check(&id, &sig, &enc).unwrap();

    // TPM signatures may be high-S and their r or s shorter than 32 bytes; every released
    // signature verifies under the pinned key with arg-crypto's verifier, which rejects high-S.
    for i in 0u32..16 {
        let m = i.to_be_bytes();
        let s = p.sign(&sig, reg::SIG_VAULT_WRITE, &m).unwrap();
        arg_crypto::ecdsa::verify(sig.public_key().as_bytes(), reg::SIG_VAULT_WRITE, &m, &s)
            .unwrap();
    }

    // The external-Z HPKE open (07 section 3.2.3) of a box sealed in software.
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

    // A fresh Platform for the same storage re-creates the SRK and loads the stored parts.
    let again = Platform::for_storage(KeyStorage::Esapi).unwrap();
    again.health_check(&id, &sig, &enc).unwrap();

    // Nothing is in the TPM; deleting is the core deleting its files (07 section 3.13).
    p.delete(&sig).unwrap();
    p.delete(&enc).unwrap();
}

#[test]
fn tpm_lost_and_malformed_references() {
    if !enabled("ARG_TEST_TPM", "the TPM tests") {
        return;
    }
    let _one = TPM.lock().unwrap_or_else(|e| e.into_inner());
    let p = tpm();
    let id = Id::random().unwrap();
    let sig = p.create(&id, KeyRole::Signing).unwrap();
    let enc = p.create(&id, KeyRole::Encryption).unwrap();

    // A pinned SRK name that the re-created SRK does not have: the TPM was cleared, or this is
    // another TPM (07 sections 3.3 step 2, 3.12, 3.18). Byte 10 is inside the SHA-256 digest.
    let wrong_srk = altered(&sig, 10);
    assert_eq!(
        p.sign(&wrong_srk, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::KeyUnavailable)
    );
    let wrong_srk_enc = altered(&enc, 10);
    assert_eq!(
        p.health_check(&id, &sig, &wrong_srk_enc),
        Err(Error::KeyUnavailable)
    );

    // A private part whose integrity HMAC fails under the matching SRK: TPM2_Load refuses it
    // with TPM_RC_INTEGRITY (07 section 3.18). The content of TPM2B_PRIVATE starts with the
    // integrity digest (2-byte size, then 32 bytes); byte 10 is inside it.
    let damaged = altered(&sig, private_offset(sig.reference()) + 10);
    assert_eq!(
        p.sign(&damaged, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::KeyUnavailable)
    );

    // References that fail their checks: truncated, and one key's parts used for the other role.
    let truncated = DeviceKey::from_parts(
        KeyStorage::Esapi,
        KeyRole::Signing,
        sig.reference()[..sig.reference().len() - 1].to_vec(),
        *sig.public_key(),
    );
    assert_eq!(
        p.sign(&truncated, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::Malformed)
    );
    let enc_as_sig = DeviceKey::from_parts(
        KeyStorage::Esapi,
        KeyRole::Signing,
        enc.reference().to_vec(),
        *sig.public_key(),
    );
    assert_eq!(
        p.sign(&enc_as_sig, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::Malformed)
    );

    // Another key's parts paired with this key's pinned public key: the signature does not
    // verify under the pinned key (07 section 3.1, rule 3; 3.18).
    let other = p.create(&id, KeyRole::Signing).unwrap();
    let swapped = DeviceKey::from_parts(
        KeyStorage::Esapi,
        KeyRole::Signing,
        other.reference().to_vec(),
        *sig.public_key(),
    );
    assert_eq!(
        p.sign(&swapped, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::KeyUnavailable)
    );

    // The originals still work.
    p.health_check(&id, &sig, &enc).unwrap();
}

#[test]
fn secret_service_items() {
    if !enabled(
        "ARG_TEST_SECRET_SERVICE",
        "the Secret Service test (needs a session bus and an unlocked keyring)",
    ) {
        return;
    }
    let p = Platform::for_storage(KeyStorage::SecretService).unwrap();
    let id = Id::random().unwrap();
    let sig = p.create(&id, KeyRole::Signing).unwrap();
    let enc = p.create(&id, KeyRole::Encryption).unwrap();
    assert_eq!(sig.reference(), format!("arg-{id}-sig").as_bytes());
    // An existing item is an error.
    let again = p.create(&id, KeyRole::Signing).map(|_| ());
    let r = p.health_check(&id, &sig, &enc);
    p.delete(&sig).unwrap();
    p.delete(&enc).unwrap();
    r.unwrap();
    assert_eq!(again, Err(Error::ChipUnavailable));
    // A missing item is proof of loss; deleting it again is not an error.
    assert_eq!(
        p.sign(&sig, reg::SIG_VAULT_WRITE, b"m"),
        Err(Error::KeyUnavailable)
    );
    p.delete(&sig).unwrap();
}

#[test]
fn other_platforms_storage_is_refused() {
    for storage in [
        KeyStorage::SecureEnclave,
        KeyStorage::Keychain,
        KeyStorage::Pcp,
        KeyStorage::Dpapi,
    ] {
        assert_eq!(
            Platform::for_storage(storage).unwrap_err(),
            Error::Malformed,
            "{storage:?}"
        );
    }
}

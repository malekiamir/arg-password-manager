//! The cross-OS sealed-message file (`src/xos.rs`): seal, write, read back, open through the
//! external-Z path with a software key standing in for the chip, and every format check.

use std::path::PathBuf;

use arg_spike_hpke_core::{
    Error,
    external_z::{OpenWithError, SoftwareKeyAgreement},
    hpke_suite,
    xos::{self, FormatError, OpenError, SealedMessage, Sealer},
};
use serde_json::Value;

fn recipient() -> (SoftwareKeyAgreement, [u8; 65]) {
    let kp = hpke_suite::generate_key_pair();
    (
        SoftwareKeyAgreement::from_private_key(&kp.private_key[..]).unwrap(),
        kp.public_key,
    )
}

/// A fresh, empty directory under the system temp directory; removed by the test.
fn scratch_dir(name: &str) -> PathBuf {
    let mut suffix = [0u8; 8];
    suffix.copy_from_slice(&hpke_suite::generate_key_pair().public_key[1..9]);
    let dir = std::env::temp_dir().join(format!(
        "arg-spike-xos-{name}-{}",
        u64::from_be_bytes(suffix)
    ));
    std::fs::create_dir(&dir).unwrap();
    dir
}

#[test]
fn seal_write_read_open_round_trip() {
    let (key, pk) = recipient();
    let msg = xos::seal(&pk).unwrap();
    assert_eq!(msg.recipient_public_key, pk);
    assert_eq!(msg.sealer, Sealer::RustHpke);
    assert_eq!(msg.sealing_os, std::env::consts::OS);
    assert_eq!(msg.ciphertext.len(), xos::PLAINTEXT.len() + 16);

    let text = msg.to_json();
    assert!(text.ends_with('\n'));
    let back = SealedMessage::from_json(&text).unwrap();
    assert_eq!(back, msg);
    assert_eq!(back.open_with(&key), Ok(()));

    // The file names the fixed values, so a reader without this crate can check them.
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["format"], xos::FORMAT);
    assert_eq!(doc["kem_id"], 16);
    assert_eq!(doc["kdf_id"], 1);
    assert_eq!(doc["aead_id"], 3);
    // Hex values computed with Python's hashlib and bytes.hex(), 2026-12-08.
    assert_eq!(
        doc["plaintext_sha256"],
        "367b8efedc2f3c59509f3d0010db663049469e18e0890d59cd8faab2db7b78fd"
    );
    assert_eq!(doc["info"], "6172672d7370696b652f786f732f76312f696e666f");
    assert_eq!(doc["aad"], "6172672d7370696b652f786f732f76312f616164");
}

#[test]
fn tampered_copy_and_wrong_key_are_refused() {
    let (key, pk) = recipient();
    let msg = xos::seal(&pk).unwrap();
    assert_eq!(
        msg.tampered().open_with(&key),
        Err(OpenError::Open(OpenWithError::Hpke(Error::OpenFailed)))
    );
    let (other, _) = recipient();
    assert_eq!(msg.open_with(&other), Err(OpenError::NotForThisKey));
    // An off-curve enc in a file is refused by the open path, before the chip.
    let mut bad = msg.clone();
    bad.enc[64] ^= 1;
    let bad = SealedMessage::from_json(&bad.to_json()).unwrap();
    assert_eq!(
        bad.open_with(&key),
        Err(OpenError::Open(OpenWithError::Hpke(
            Error::InvalidPublicKey
        )))
    );
}

/// What the macOS probe does with CryptoKit's (enc, ciphertext); here the Rust sealer stands in.
#[test]
fn external_sealer_round_trip_and_checks() {
    let (key, pk) = recipient();
    let (enc, ct) = hpke_suite::seal(&pk, xos::INFO, xos::AAD, xos::PLAINTEXT).unwrap();
    let msg = SealedMessage::from_external(Sealer::CryptoKit, &pk, &enc, &ct).unwrap();
    let back = SealedMessage::from_json(&msg.to_json()).unwrap();
    assert_eq!(back.sealer, Sealer::CryptoKit);
    assert_eq!(back.open_with(&key), Ok(()));

    // A sealer that used another plaintext: the open succeeds, the check does not.
    let (enc2, ct2) = hpke_suite::seal(&pk, xos::INFO, xos::AAD, &[0u8; 32]).unwrap();
    let wrong = SealedMessage::from_external(Sealer::CryptoKit, &pk, &enc2, &ct2).unwrap();
    assert_eq!(wrong.open_with(&key), Err(OpenError::WrongPlaintext));
    // Another info: authentication fails.
    let (enc3, ct3) = hpke_suite::seal(&pk, b"other info", xos::AAD, xos::PLAINTEXT).unwrap();
    let wrong = SealedMessage::from_external(Sealer::CryptoKit, &pk, &enc3, &ct3).unwrap();
    assert_eq!(
        wrong.open_with(&key),
        Err(OpenError::Open(OpenWithError::Hpke(Error::OpenFailed)))
    );

    assert_eq!(
        SealedMessage::from_external(Sealer::CryptoKit, &pk[..33], &enc, &ct),
        Err(Error::InvalidPublicKey)
    );
    assert_eq!(
        SealedMessage::from_external(Sealer::CryptoKit, &pk, &enc[..64], &ct),
        Err(Error::InvalidPublicKey)
    );
    assert_eq!(
        SealedMessage::from_external(Sealer::CryptoKit, &pk, &enc, &ct[1..]),
        Err(Error::InvalidLength)
    );
}

#[test]
fn plaintext_check() {
    let (_, pk) = recipient();
    let msg = xos::seal(&pk).unwrap();
    assert!(msg.plaintext_matches(xos::PLAINTEXT));
    assert!(!msg.plaintext_matches(&xos::PLAINTEXT[1..]));
    assert!(!msg.plaintext_matches(b""));
    let mut flipped = xos::PLAINTEXT.to_vec();
    flipped[31] ^= 1;
    assert!(!msg.plaintext_matches(&flipped));
}

/// Each field edited in turn: every edit is refused with the right error.
#[test]
fn every_field_is_checked() {
    let (_, pk) = recipient();
    let text = xos::seal(&pk).unwrap().to_json();
    let doc: Value = serde_json::from_str(&text).unwrap();
    let mut off_curve = doc["recipient_public_key"].as_str().unwrap().to_owned();
    off_curve.replace_range(
        128..130,
        if off_curve.ends_with("00") {
            "01"
        } else {
            "00"
        },
    );
    let upper = doc["enc"].as_str().unwrap().to_uppercase();
    let short_ct = doc["ciphertext"].as_str().unwrap()[2..].to_owned();
    let edits: Vec<(&str, Value, FormatError)> = vec![
        (
            "format",
            "arg-spike-xos-sealed-message-v2".into(),
            FormatError::UnknownFormat,
        ),
        ("format", 1.into(), FormatError::BadField("format")),
        ("kem_id", 17.into(), FormatError::WrongSuite),
        ("kdf_id", 2.into(), FormatError::WrongSuite),
        ("aead_id", 1.into(), FormatError::WrongSuite),
        ("aead_id", "3".into(), FormatError::BadField("aead_id")),
        (
            "recipient_public_key",
            off_curve.into(),
            FormatError::InvalidRecipientKey,
        ),
        (
            "recipient_public_key",
            "04".into(),
            FormatError::InvalidRecipientKey,
        ),
        ("info", "00".into(), FormatError::BadField("info")),
        ("aad", "".into(), FormatError::BadField("aad")),
        ("enc", upper.into(), FormatError::BadField("enc")),
        ("enc", "04".into(), FormatError::BadField("enc")),
        (
            "ciphertext",
            short_ct.into(),
            FormatError::BadField("ciphertext"),
        ),
        (
            "plaintext_sha256",
            "00".repeat(32).into(),
            FormatError::BadField("plaintext_sha256"),
        ),
        ("sealer", "openssl".into(), FormatError::BadField("sealer")),
        ("sealing_os", "".into(), FormatError::BadField("sealing_os")),
        (
            "sealing_os",
            "Mac OS".into(),
            FormatError::BadField("sealing_os"),
        ),
    ];
    for (field, value, want) in edits {
        let mut d = doc.clone();
        d[field] = value.clone();
        assert_eq!(
            SealedMessage::from_json(&d.to_string()),
            Err(want.clone()),
            "{field} = {value}"
        );
        let mut d = doc.clone();
        d.as_object_mut().unwrap().remove(field);
        assert!(
            SealedMessage::from_json(&d.to_string()).is_err(),
            "{field} missing"
        );
    }
    // Unknown fields are ignored.
    let mut d = doc.clone();
    d["comment"] = "made on the build Mac".into();
    assert!(SealedMessage::from_json(&d.to_string()).is_ok());
    for bad in ["", "[]", "not json", "{\"format\": 1"] {
        assert!(SealedMessage::from_json(bad).is_err(), "{bad:?}");
    }
    assert_eq!(SealedMessage::from_json("[]"), Err(FormatError::NotJson));
}

#[test]
fn write_new_and_read_dir() {
    let dir = scratch_dir("rw");
    let (key, pk) = recipient();
    let a = xos::seal(&pk).unwrap();
    let b = SealedMessage::from_external(
        Sealer::CryptoKit,
        &a.recipient_public_key,
        &a.enc,
        &a.ciphertext,
    )
    .unwrap();
    let pa = a.write_new(&dir).unwrap();
    let pb = b.write_new(&dir).unwrap();
    assert_ne!(pa, pb);
    assert!(pa.to_str().unwrap().ends_with(xos::FILE_SUFFIX));
    // Never overwrites.
    assert!(a.write_new(&dir).is_err());
    // Files without the suffix are not read; a broken file is reported, not skipped.
    std::fs::write(dir.join("notes.txt"), "not a message").unwrap();
    let broken = dir.join(format!("broken{}", xos::FILE_SUFFIX));
    std::fs::write(&broken, [0xff, 0xfe]).unwrap();

    let found = xos::read_dir(&dir).unwrap();
    assert_eq!(found.len(), 3);
    let mut opened = 0;
    for (path, parsed) in &found {
        if *path == broken {
            assert_eq!(parsed, &Err(FormatError::NotJson));
        } else {
            let m = parsed.as_ref().unwrap();
            assert_eq!(m.open_with(&key), Ok(()));
            opened += 1;
        }
    }
    assert_eq!(opened, 2);
    std::fs::remove_dir_all(&dir).unwrap();
}

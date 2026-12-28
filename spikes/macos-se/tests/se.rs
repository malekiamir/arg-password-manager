//! Secure Enclave integration tests. They run only with `ARG_TEST_SE=1`, because CI runners are
//! virtual machines without a Secure Enclave; without it each test prints "skipped" and passes.
//!
//! No test triggers a Touch ID or password prompt: keys used here have no access control, every
//! SE call passes `Interaction::NonInteractive`, and the Touch ID-gated keys (`.userPresence`,
//! `.biometryCurrentSet`) are only created, never loaded or used. Loading and using them is
//! manual test A (docs/m0/manual-tests.md), because it needs a person at the Mac.
//!
//! Numbering follows the task list in README.md ("What it tests").

#![cfg(target_os = "macos")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use arg_spike_hpke_core::external_z::{self, SoftwareKeyAgreement};
use arg_spike_hpke_core::xos::{self, SealedMessage, Sealer};
use arg_spike_hpke_core::{Error as HpkeError, ecdsa_p256, hpke_suite};
use arg_spike_macos_se::local_unlock::{self, AK_LEN, Record};
use arg_spike_macos_se::se::{
    self, Access, ErrorCode, Interaction, KeyKind, SeKey, SeKeyAgreement,
};
use arg_spike_macos_se::{hex, state};
use zeroize::Zeroizing;

const NI: Interaction = Interaction::NonInteractive;

fn enabled() -> bool {
    if std::env::var("ARG_TEST_SE").as_deref() == Ok("1") {
        assert!(
            se::is_available(),
            "ARG_TEST_SE=1 but this Mac has no usable Secure Enclave"
        );
        true
    } else {
        eprintln!("skipped: set ARG_TEST_SE=1 to run the Secure Enclave tests");
        false
    }
}

macro_rules! require_se {
    () => {
        if !enabled() {
            return;
        }
    };
}

fn ka_key() -> SeKey {
    SeKey::create(KeyKind::KeyAgreement, Access::None).expect("create SE key-agreement key")
}

fn sig_key() -> SeKey {
    SeKey::create(KeyKind::Signing, Access::None).expect("create SE signing key")
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    getrandom::fill(&mut v).unwrap();
    v
}

fn temp_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("macos-se-{name}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Opens through the external-Z path: SE raw Z, then arg-spike-hpke-core.
fn open_external_z(
    key: &SeKey,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let agreement = SeKeyAgreement {
        key,
        interaction: NI,
    };
    external_z::open_with(&agreement, enc, info, aad, ct).map_err(|e| format!("{e:?}"))
}

#[test]
fn t0_availability_and_suite() {
    require_se!();
    assert!(se::is_available());
    assert!(
        se::hpke_available(),
        "CryptoKit HPKE should complete an ARG-S1 software round trip on macOS 14+"
    );
    let key = ka_key();
    let pk = key.public_key();
    println!(
        "KeyAgreement public key: {} bytes, first byte 0x{:02x}; blob {} bytes",
        pk.len(),
        pk[0],
        key.blob().len()
    );
    assert_eq!(pk[0], 0x04);
    arg_spike_hpke_core::validate_public_key(&pk).expect("SE public key is a valid P-256 point");
}

#[test]
fn t1_rust_seals_cryptokit_se_opens() {
    require_se!();
    let key = ka_key();
    let cases: [(&[u8], &[u8], Vec<u8>); 4] = [
        (b"", b"", b"".to_vec()),
        (b"arg/S1/hpke/ak-to-device", b"ctx", b"account key".to_vec()),
        (b"info", b"", random_bytes(32)),
        (&[0xa5; 300], &[0x5a; 300], random_bytes(65_536)),
    ];
    for (info, aad, pt) in &cases {
        let (enc, ct) = hpke_suite::seal(&key.public_key(), info, aad, pt).unwrap();
        let opened = key.hpke_open(&enc, info, aad, &ct, NI).unwrap();
        assert_eq!(opened.as_slice(), pt.as_slice());
    }
    println!(
        "Rust seal -> CryptoKit HPKE.Recipient(SE key) open: {} cases OK",
        cases.len()
    );
}

#[test]
fn t2_rust_seals_se_raw_z_external_z_opens_same_plaintext() {
    require_se!();
    let key = ka_key();

    // Z from the SE equals Z computed in software from the other side: same bytes, same order.
    let peer = hpke_suite::generate_key_pair();
    let z_se = key.ecdh_z(&peer.public_key, NI).unwrap();
    let z_sw = external_z::KeyAgreement::ecdh_z(
        &SoftwareKeyAgreement::from_private_key(&peer.private_key[..]).unwrap(),
        &key.public_key(),
    )
    .unwrap();
    assert_eq!(*z_se, *z_sw, "SE Z must equal software Z (big-endian x)");
    println!("SE raw Z == software Z: {} bytes", z_se.len());

    for i in 0..20 {
        let pt = random_bytes(1 + i * 37);
        let info = random_bytes(i);
        let aad = random_bytes(2 * i);
        let (enc, ct) = hpke_suite::seal(&key.public_key(), &info, &aad, &pt).unwrap();
        let via_cryptokit = key.hpke_open(&enc, &info, &aad, &ct, NI).unwrap();
        let via_z = open_external_z(&key, &enc, &info, &aad, &ct).unwrap();
        // The same path step by step: Z from the SE for this enc, then open_with_z.
        let z = key.ecdh_z(&enc, NI).unwrap();
        let via_z_direct =
            external_z::open_with_z(&z, &enc, &key.public_key(), &info, &aad, &ct).unwrap();
        assert_eq!(via_cryptokit.as_slice(), pt.as_slice());
        assert_eq!(via_z.as_slice(), pt.as_slice());
        assert_eq!(via_z_direct.as_slice(), pt.as_slice());
    }
    println!("20 messages: CryptoKit path and external-Z path give the same plaintext");
}

#[test]
fn t2b_interop_cryptokit_software_sender() {
    require_se!();
    let key = ka_key();
    // CryptoKit (software HPKE.Sender) seals to the SE key; both SE open paths agree.
    let (enc, ct) =
        se::software_hpke_seal(&key.public_key(), b"info", b"aad", b"from CryptoKit").unwrap();
    assert_eq!(
        key.hpke_open(&enc, b"info", b"aad", &ct, NI)
            .unwrap()
            .as_slice(),
        b"from CryptoKit"
    );
    assert_eq!(
        open_external_z(&key, &enc, b"info", b"aad", &ct)
            .unwrap()
            .as_slice(),
        b"from CryptoKit"
    );
    // CryptoKit seals to a Rust software key; the `hpke` crate opens.
    let kp = hpke_suite::generate_key_pair();
    let (enc, ct) =
        se::software_hpke_seal(&kp.public_key, b"i", b"a", b"to a Rust software key").unwrap();
    assert_eq!(
        hpke_suite::open(&kp.private_key[..], &enc, b"i", b"a", &ct)
            .unwrap()
            .as_slice(),
        b"to a Rust software key"
    );
    println!("CryptoKit software sender -> SE (both paths) and -> Rust `hpke` open: OK");
}

#[test]
fn t3_se_signs_rust_verifies_after_low_s() {
    require_se!();
    let key = sig_key();
    let other = sig_key();
    let mut high_s = 0;
    const N: usize = 40;
    for i in 0..N {
        let message = format!("device-list entry {i}").into_bytes();
        let sig = key.sign(&message, NI).unwrap();
        assert_eq!(
            ecdsa_p256::der_to_rs(&sig.der).unwrap(),
            sig.raw,
            "DER and raw forms must agree"
        );
        if !ecdsa_p256::is_low_s(&sig.raw).unwrap() {
            high_s += 1;
            assert_eq!(
                ecdsa_p256::verify(&key.public_key(), &message, &sig.raw),
                Err(HpkeError::HighS)
            );
        }
        let normalized = ecdsa_p256::normalize_low_s(&sig.raw).unwrap();
        ecdsa_p256::verify(&key.public_key(), &message, &normalized).unwrap();

        let mut tampered = message.clone();
        tampered[0] ^= 1;
        assert_eq!(
            ecdsa_p256::verify(&key.public_key(), &tampered, &normalized),
            Err(HpkeError::InvalidSignature)
        );
        assert_eq!(
            ecdsa_p256::verify(&other.public_key(), &message, &normalized),
            Err(HpkeError::InvalidSignature)
        );
    }
    println!("SE signatures with high S: {high_s} of {N}; all verify after normalization");
}

#[test]
fn t4_tampering_fails_on_every_path() {
    require_se!();
    let key = ka_key();
    let info = b"arg/S1/hpke/ak-to-device".to_vec();
    let aad = b"wrap context".to_vec();
    let pt = b"account key AK_n".to_vec();
    let (enc, ct) = hpke_suite::seal(&key.public_key(), &info, &aad, &pt).unwrap();
    assert!(key.hpke_open(&enc, &info, &aad, &ct, NI).is_ok());

    let other_point = hpke_suite::generate_key_pair().public_key.to_vec();
    let mut enc_x = enc.to_vec();
    enc_x[10] ^= 1; // almost surely off the curve
    let mut enc_tag = enc.to_vec();
    enc_tag[0] = 0x05;
    let mut enc_compressed = vec![0x02 | (enc[64] & 1)];
    enc_compressed.extend_from_slice(&enc[1..33]);
    let mut ct_first = ct.clone();
    ct_first[0] ^= 1;
    let mut ct_tag = ct.clone();
    *ct_tag.last_mut().unwrap() ^= 1;
    let ct_short = ct[..ct.len() - 1].to_vec();
    let mut info_changed = info.clone();
    info_changed[0] ^= 1;
    let mut aad_changed = aad.clone();
    aad_changed[0] ^= 1;

    type Case<'a> = (&'a str, &'a [u8], &'a [u8], &'a [u8], &'a [u8]);
    let cases: [Case; 11] = [
        ("enc: x coordinate bit flipped", &enc_x, &info, &aad, &ct),
        ("enc: tag byte 0x05", &enc_tag, &info, &aad, &ct),
        ("enc: other valid point", &other_point, &info, &aad, &ct),
        (
            "enc: compressed form of the right point",
            &enc_compressed,
            &info,
            &aad,
            &ct,
        ),
        (
            "ciphertext: first byte flipped",
            &enc,
            &info,
            &aad,
            &ct_first,
        ),
        ("ciphertext: tag byte flipped", &enc, &info, &aad, &ct_tag),
        (
            "ciphertext: truncated by one byte",
            &enc,
            &info,
            &aad,
            &ct_short,
        ),
        ("info changed", &enc, &info_changed, &aad, &ct),
        ("aad changed", &enc, &info, &aad_changed, &ct),
        ("info and aad swapped", &enc, &aad, &info, &ct),
        ("info empty", &enc, b"", &aad, &ct),
    ];
    for (name, e, i, a, c) in cases {
        let cryptokit = key.hpke_open(e, i, a, c, NI);
        let ext = open_external_z(&key, e, i, a, c);
        assert!(cryptokit.is_err(), "{name}: CryptoKit path opened");
        assert!(ext.is_err(), "{name}: external-Z path opened");
        println!(
            "{name}: CryptoKit -> {:?}; external-Z -> {}",
            cryptokit.unwrap_err().code,
            ext.unwrap_err()
        );
    }

    // The invalid encodings never reach the Secure Enclave: `external_z::open_with` refuses
    // `enc` before `SeKeyAgreement` forwards it to `SeKey::ecdh_z`, which does not validate.
    let agreement = SeKeyAgreement {
        key: &key,
        interaction: NI,
    };
    for (name, e) in [
        ("enc: x coordinate bit flipped", &enc_x),
        ("enc: tag byte 0x05", &enc_tag),
        ("enc: compressed form of the right point", &enc_compressed),
    ] {
        let r = external_z::open_with(&agreement, e, &info, &aad, &ct);
        assert!(
            matches!(
                r,
                Err(external_z::OpenWithError::Hpke(HpkeError::InvalidPublicKey))
            ),
            "{name}: external-Z path did not refuse enc as an invalid public key"
        );
    }

    // What CryptoKit's own ECDH accepts as a peer point (production validates first anyway).
    for (name, peer) in [
        ("off-curve point", enc_x.as_slice()),
        ("compressed point", enc_compressed.as_slice()),
        ("identity encoding 0x00", &[0u8][..]),
    ] {
        let r = key.ecdh_z(peer, NI);
        assert!(r.is_err(), "SE ECDH accepted {name}");
        println!("SE raw ECDH with {name}: {:?}", r.unwrap_err().code);
    }
}

#[test]
fn t5_blob_on_disk_is_not_a_usable_private_key() {
    require_se!();
    let ka = ka_key();
    let sig = sig_key();
    for key in [&ka, &sig] {
        let blob = key.blob();
        println!(
            "{:?} blob: {} bytes, first 16: {}",
            key.kind(),
            blob.len(),
            hex(&blob[..16])
        );
        assert_ne!(blob.len(), 32, "a raw P-256 scalar is 32 bytes");

        // No 32-byte window of the blob is the private key: none gives the SE public key.
        let mut valid_scalars = 0;
        for window in blob.windows(32) {
            if let Ok(pk) = hpke_suite::public_key_from_private(window) {
                valid_scalars += 1;
                assert_ne!(pk, key.public_key(), "blob contains the raw private key");
            }
        }
        println!(
            "  {} windows of 32 bytes; {} are valid scalars; none matches the public key",
            blob.len() - 31,
            valid_scalars
        );

        // Not PKCS#8 and not SEC1 DER (RustCrypto parsers), and no CryptoKit software parser
        // (raw, x9.63, DER, PEM) accepts it.
        use p256::pkcs8::DecodePrivateKey;
        assert!(p256::SecretKey::from_pkcs8_der(blob).is_err());
        assert!(p256::SecretKey::from_sec1_der(blob).is_err());
        assert_eq!(se::software_private_key_parsers(blob), 0);
        println!("  rejected by p256 PKCS#8 and SEC1 DER parsers and by all CryptoKit parsers");
    }
    // Control: the parser probe does accept a real software private key.
    let kp = hpke_suite::generate_key_pair();
    assert_eq!(se::software_private_key_parsers(&kp.private_key[..]) & 1, 1);

    // A fresh process uses blobs written to disk by this one, through the SE only.
    let dir = temp_dir("t5");
    state::make_state(&dir, b"t5 password").unwrap();
    // Every state file is user-only (README, finding 6).
    {
        use std::os::unix::fs::PermissionsExt;
        let mut names = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let mode = entry.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{:?} has mode {mode:o}", entry.file_name());
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        println!("state files, all mode 600: {}", names.join(", "));
    }
    let bin = env!("CARGO_BIN_EXE_arg-se-spike");
    let out = Command::new(bin)
        .args([
            "check-state",
            dir.to_str().unwrap(),
            "--password",
            "t5 password",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("fresh process, intact state:\n{stdout}");
    assert!(
        out.status.success(),
        "fresh process could not use the state"
    );
    assert!(stdout.contains("chip operations passed 4/4"));
    assert!(stdout.contains("info checks passed 4/4"));

    // The same, after flipping one byte in the middle of each key blob. Observed on macOS 26.3:
    // the blobs still load and report their public key (so loading proves nothing), but every
    // private-key operation fails.
    for blob in [state::DK_ENC_BLOB, state::DK_SIG_BLOB, state::LK_BLOB] {
        let path = dir.join(blob);
        let mut bytes = std::fs::read(&path).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        std::fs::write(&path, bytes).unwrap();
    }
    let out = Command::new(bin)
        .args([
            "check-state",
            dir.to_str().unwrap(),
            "--password",
            "t5 password",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("fresh process, one byte flipped in the middle of each blob:\n{stdout}");
    assert!(!out.status.success());
    assert!(stdout.contains("chip operations passed 0/4"));
    assert!(stdout.contains("control checks passed 1/1"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn t5b_blob_public_key_is_not_authenticated_until_use() {
    require_se!();
    // The blob is a DER attribute dictionary that carries the public key in clear (README,
    // "Blob structure"). Put key B's public key into key A's blob.
    let a = ka_key();
    let b = ka_key();
    let mut blob = a.blob().to_vec();
    let at = blob
        .windows(65)
        .position(|w| w == a.public_key())
        .expect("public key appears in the blob");
    blob[at..at + 65].copy_from_slice(&b.public_key());

    let loaded = SeKey::from_blob(KeyKind::KeyAgreement, blob, NI);
    match &loaded {
        Ok(key) => println!(
            "edited blob loads; reported public key is key B's: {}",
            key.public_key() == b.public_key()
        ),
        Err(e) => println!("edited blob does not load: {e}"),
    }
    // What Arg relies on: no private-key operation succeeds with an edited blob.
    if let Ok(key) = loaded {
        let peer = hpke_suite::generate_key_pair().public_key;
        let r = key.ecdh_z(&peer, NI);
        assert!(r.is_err(), "ECDH succeeded with an edited blob");
        println!("ECDH with the edited blob: {}", r.unwrap_err());
    }
}

#[test]
fn t6_local_unlock_needs_password_and_se_key() {
    require_se!();
    let lk = ka_key();
    let other_lk = ka_key();
    let mut ak = Zeroizing::new([0u8; AK_LEN]);
    getrandom::fill(&mut ak[..]).unwrap();

    let start = Instant::now();
    let record =
        local_unlock::create(b"right password", &lk.public_key(), &ak, [1; 16], [2; 16]).unwrap();
    let create_time = start.elapsed();
    let record = Record::from_bytes(&record.to_bytes()).unwrap();

    let via_cryptokit = |key: &SeKey, record: &Record, pw: &[u8]| {
        local_unlock::open(record, pw, |enc, info, aad, ct| {
            key.hpke_open(enc, info, aad, ct, NI)
        })
    };
    let via_z = |key: &SeKey, record: &Record, pw: &[u8]| {
        local_unlock::open(record, pw, |enc, info, aad, ct| {
            open_external_z(key, enc, info, aad, ct)
        })
    };

    let start = Instant::now();
    assert_eq!(
        *via_cryptokit(&lk, &record, b"right password").unwrap(),
        *ak
    );
    let open_time = start.elapsed();
    assert_eq!(*via_z(&lk, &record, b"right password").unwrap(), *ak);

    // Wrong password with the right SE key: fails on both paths.
    assert_eq!(
        via_cryptokit(&lk, &record, b"wrong password"),
        Err(local_unlock::Error::WrongPassword)
    );
    assert_eq!(
        via_z(&lk, &record, b"wrong password"),
        Err(local_unlock::Error::WrongPassword)
    );
    // Right password with another SE key: fails at the SE layer.
    assert!(matches!(
        via_cryptokit(&other_lk, &record, b"right password"),
        Err(local_unlock::Error::Protector(_))
    ));
    assert!(matches!(
        via_z(&other_lk, &record, b"right password"),
        Err(local_unlock::Error::Protector(_))
    ));
    // Tampered header (user_id byte): the SE layer refuses it before Argon2id runs.
    let mut bytes = record.to_bytes();
    bytes[18] ^= 1;
    let tampered = Record::from_bytes(&bytes).unwrap();
    assert!(matches!(
        via_cryptokit(&lk, &tampered, b"right password"),
        Err(local_unlock::Error::Protector(_))
    ));
    println!(
        "local unlock: create {:.3} s, open (SE + Argon2id) {:.3} s in this {} build",
        create_time.as_secs_f64(),
        open_time.as_secs_f64(),
        if cfg!(debug_assertions) {
            "dev (dependencies at opt-level 2)"
        } else {
            "release"
        }
    );
}

#[test]
fn t7_no_entitlements_or_profile_needed() {
    require_se!();
    // These binaries just created and used SE keys (the other tests, and t5's subprocess).
    for exe in [
        std::env::current_exe().unwrap(),
        PathBuf::from(env!("CARGO_BIN_EXE_arg-se-spike")),
    ] {
        let dv = Command::new("codesign")
            .args(["-dv", "--verbose=2"])
            .arg(&exe)
            .output()
            .unwrap();
        let dv = String::from_utf8_lossy(&dv.stderr).into_owned();
        let ent = Command::new("codesign")
            .args(["-d", "--entitlements", "-"])
            .arg(&exe)
            .output()
            .unwrap();
        let ent_out = String::from_utf8_lossy(&ent.stdout).into_owned();
        println!(
            "{}:\n{dv}entitlements (stdout): {:?}",
            exe.display(),
            ent_out.trim()
        );
        assert!(
            dv.contains("Signature=adhoc"),
            "expected an ad-hoc signature"
        );
        assert!(dv.contains("TeamIdentifier=not set"));
        assert!(
            ent_out.trim().is_empty(),
            "expected no entitlements, got {ent_out}"
        );
    }
}

#[test]
fn t8_gated_key_creation_does_not_prompt() {
    require_se!();
    // Creation only. Loading or using these keys may prompt; that is manual test A.
    for (access, name) in [
        (Access::UserPresence, ".userPresence"),
        (Access::BiometryCurrentSet, ".biometryCurrentSet"),
    ] {
        for kind in [KeyKind::KeyAgreement, KeyKind::Signing] {
            let key = SeKey::create(kind, access).unwrap();
            assert_eq!(key.public_key()[0], 0x04);
            println!(
                "{kind:?} with [.privateKeyUsage, {name}]: created without a prompt; blob {} bytes",
                key.blob().len()
            );
        }
    }
}

#[test]
fn t9_errors_are_reported() {
    require_se!();
    let err = SeKey::from_blob(KeyKind::KeyAgreement, vec![0u8; 284], NI).unwrap_err();
    assert_eq!(err.code, ErrorCode::KeyLoad);
    println!("all-zero blob: {err}");
    let err = SeKey::from_blob(KeyKind::KeyAgreement, Vec::new(), NI).unwrap_err();
    println!("empty blob: {err}");
}

/// Runs `arg-se-spike` with `args`; returns (exit code, stdout, stderr).
fn spike(args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_arg-se-spike"))
        .args(args)
        .envs(env.iter().copied())
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn t10_every_shim_call_runs_in_an_autorelease_pool() {
    require_se!();
    // With OBJC_DEBUG_MISSING_POOLS=YES the Objective-C runtime prints "MISSING POOLS" for each
    // object autoreleased with no pool in place. Before the shim wrapped its functions in
    // autoreleasepool, `bench-se --runs 2` printed 410 such lines (README, finding 12).
    let env = [("OBJC_DEBUG_MISSING_POOLS", "YES")];
    let dir = temp_dir("t10");
    let state_dir = dir.join("state");
    let msgs = dir.join("msgs");
    let s = state_dir.to_str().unwrap();
    let m = msgs.to_str().unwrap();
    let pk_file = state_dir.join(state::DK_ENC_PUB);
    let runs: Vec<(Vec<&str>, i32)> = vec![
        (vec!["info"], 0),
        (vec!["bench-se", "--runs", "3"], 0),
        (vec!["make-state", s, "--password", "t10"], 0),
        (vec!["check-state", s, "--password", "t10"], 0),
        (
            vec!["seal", "--to-file", pk_file.to_str().unwrap(), "--out", m],
            0,
        ),
        (vec!["open-xos", s, m], 0),
        (vec!["touchid-load", s, "--non-interactive"], 0),
        (
            vec![
                "touchid-unlock",
                s,
                "--password",
                "t10",
                "--non-interactive",
                "--external-z",
            ],
            0,
        ),
    ];
    for (args, want) in &runs {
        let (code, _stdout, stderr) = spike(args, &env);
        let missing = stderr.matches("MISSING POOLS").count();
        println!("{}: exit {code}, MISSING POOLS lines: {missing}", args[0]);
        assert_eq!(code, *want, "{args:?} exit code; stderr:\n{stderr}");
        assert_eq!(
            missing, 0,
            "{args:?} autoreleased without a pool:\n{stderr}"
        );
    }
    // Error paths too (the failure messages go through arg_se_last_error): flip one byte in the
    // middle of every blob, as in t5.
    for blob in [state::DK_ENC_BLOB, state::DK_SIG_BLOB, state::LK_BLOB] {
        let path = state_dir.join(blob);
        let mut bytes = std::fs::read(&path).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        std::fs::write(&path, bytes).unwrap();
    }
    let (code, stdout, stderr) = spike(&["check-state", s, "--password", "t10"], &env);
    let missing = stderr.matches("MISSING POOLS").count();
    println!("check-state with edited blobs: exit {code}, MISSING POOLS lines: {missing}");
    assert_eq!(code, 1);
    assert!(stdout.contains("chip operations passed 0/4"));
    assert_eq!(
        missing, 0,
        "error path autoreleased without a pool:\n{stderr}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn t11_cross_os_files_and_touchid_commands_on_keys_without_acl() {
    require_se!();
    let dir = temp_dir("t11");
    let (a, b, msgs, bad) = (
        dir.join("a"),
        dir.join("b"),
        dir.join("msgs"),
        dir.join("bad"),
    );
    let (sa, sb, sm, sbad) = (
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        msgs.to_str().unwrap(),
        bad.to_str().unwrap(),
    );
    for state_dir in [sa, sb] {
        let (code, stdout, _) = spike(&["make-state", state_dir, "--password", "t11"], &[]);
        assert_eq!(code, 0, "{stdout}");
        assert!(stdout.contains("DK_enc public key (dk_enc.pub): 04"));
    }
    let pk_a = std::fs::read(a.join(state::DK_ENC_PUB)).unwrap();
    let pk_b = std::fs::read(b.join(state::DK_ENC_PUB)).unwrap();
    let software = hpke_suite::generate_key_pair();

    // seal: to A by file, to B and to a software key by hex. Each call writes two files.
    let pk_a_file = a.join(state::DK_ENC_PUB);
    let (hex_b, hex_software) = (hex(&pk_b), hex(&software.public_key));
    for args in [
        [
            "seal",
            "--to-file",
            pk_a_file.to_str().unwrap(),
            "--out",
            sm,
        ],
        ["seal", "--to", hex_b.as_str(), "--out", sm],
        ["seal", "--to", hex_software.as_str(), "--out", sm],
    ] {
        let (code, stdout, _) = spike(&args, &[]);
        assert_eq!(code, 0, "{stdout}");
        assert!(stdout.contains("[rust-hpke]") && stdout.contains("[cryptokit]"));
        assert!(stdout.contains("OK: 2 sealed-message files written"));
    }
    let files = xos::read_dir(&msgs).unwrap();
    assert_eq!(files.len(), 6);
    let mut to_software = 0;
    for (path, parsed) in &files {
        let msg = parsed.as_ref().unwrap_or_else(|e| panic!("{path:?}: {e}"));
        assert_eq!(msg.sealing_os, "macos");
        // What another machine would do with the Mac's files: open with its own key (here a
        // software key) through the external-Z path.
        if msg.recipient_public_key == software.public_key {
            let key = SoftwareKeyAgreement::from_private_key(&software.private_key[..]).unwrap();
            msg.open_with(&key).unwrap();
            assert!(msg.tampered().open_with(&key).is_err());
            to_software += 1;
        }
    }
    assert_eq!(
        to_software, 2,
        "one Rust and one CryptoKit file to the software key"
    );
    println!(
        "seal: 6 files (Rust + CryptoKit to A, B and a software key); the software key opens its 2"
    );

    // open-xos in this SE: each kept DK_enc opens its own two files and skips the other four.
    for (state_dir, pk) in [(sa, &pk_a), (sb, &pk_b)] {
        let (code, stdout, _) = spike(&["open-xos", state_dir, sm], &[]);
        println!(
            "open-xos {}:\n{stdout}",
            if pk == &pk_a { "A" } else { "B" }
        );
        assert_eq!(code, 0);
        assert!(stdout.contains("addressed to this DK_enc 2; failed 0; skipped (other key) 4"));
        assert_eq!(stdout.matches("PASS  ").count(), 2);
    }

    // Negative cases: nothing addressed to this key; a message to A with another plaintext; a
    // malformed file.
    std::fs::create_dir_all(&bad).unwrap();
    let (code, stdout, _) = spike(&["open-xos", sa, sbad], &[]);
    assert_eq!(code, 1, "an empty directory must not pass: {stdout}");
    let (enc, ct) = hpke_suite::seal(&pk_a, xos::INFO, xos::AAD, &[0x55; 32]).unwrap();
    SealedMessage::from_external(Sealer::RustHpke, &pk_a, &enc, &ct)
        .unwrap()
        .write_new(&bad)
        .unwrap();
    std::fs::write(bad.join(format!("broken{}", xos::FILE_SUFFIX)), b"{}").unwrap();
    let (code, stdout, _) = spike(&["open-xos", sa, sbad], &[]);
    println!("open-xos A on a wrong-plaintext file and a malformed file:\n{stdout}");
    assert_eq!(code, 1);
    assert!(stdout.contains("WrongPlaintext"));
    assert!(stdout.contains("malformed"));

    // The touchid-* commands on A's LK, which has no access control (so nothing can prompt).
    let (code, stdout, _) = spike(&["touchid-load", sa, "--non-interactive"], &[]);
    assert_eq!(code, 0, "{stdout}");
    for (pw, path_flag, want_ok) in [
        ("t11", "--external-z", true),
        ("wrong", "--external-z", false),
        ("t11", "", true),
    ] {
        let mut args = vec!["touchid-unlock", sa, "--password", pw, "--non-interactive"];
        if !path_flag.is_empty() {
            args.push(path_flag);
        }
        let (code, stdout, _) = spike(&args, &[]);
        println!(
            "touchid-unlock pw={pw} {path_flag}: {}",
            stdout.trim().replace('\n', " | ")
        );
        if want_ok {
            assert_eq!(code, 0, "{stdout}");
            assert!(stdout.contains("OK: local unlock succeeded: AK recovered"));
        } else {
            assert_eq!(code, 1);
            assert!(stdout.contains("FAILED: wrong password"));
        }
        let path = if path_flag.is_empty() {
            "open path: CryptoKit HPKE.Recipient"
        } else {
            "open path: SE raw Z + hpke-core external-Z"
        };
        assert!(stdout.contains(path));
    }
    // A mistyped flag is refused instead of silently choosing the CryptoKit path.
    let (code, _, stderr) = spike(
        &["touchid-unlock", sa, "--password", "t11", "--external_z"],
        &[],
    );
    assert_eq!(code, 2);
    assert!(stderr.contains("unknown option --external_z"));
    std::fs::remove_dir_all(&dir).unwrap();
}

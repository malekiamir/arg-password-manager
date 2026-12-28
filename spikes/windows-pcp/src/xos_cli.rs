//! The `seal` command: one hpke-core cross-OS sealed-message file (`*.xos.json`) to a given
//! P-256 public key, for the cross-OS matrix (docs/m0/manual-tests.md). Software only, so it
//! runs on every OS; `reopen --open DIR` opens such files inside the PCP.
//!
//! The file format, the fixed info, AAD and plaintext, and the seal itself are
//! `arg_spike_hpke_core::xos` (one definition for every spike). Nothing here is cryptography.

use std::path::{Path, PathBuf};

use arg_spike_hpke_core::xos::{self, SealedMessage};
use arg_spike_hpke_core::{PUBLIC_KEY_LEN, validate_public_key};

use crate::report::SealTarget;

/// Parses a public key given as 130 hex digits (either case; surrounding whitespace ignored)
/// and checks that it is a valid uncompressed P-256 point.
pub fn parse_public_key_hex(text: &str) -> Result<[u8; PUBLIC_KEY_LEN], String> {
    let t = text.trim();
    if t.len() != 2 * PUBLIC_KEY_LEN || !t.is_ascii() {
        return Err(format!(
            "expected {} hex digits, got {} characters",
            2 * PUBLIC_KEY_LEN,
            t.len()
        ));
    }
    let bytes: Result<Vec<u8>, _> = (0..t.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&t[i..i + 2], 16))
        .collect();
    let bytes = bytes.map_err(|_| "not hex".to_string())?;
    validate_public_key(&bytes).map_err(|e| format!("not a valid P-256 public key: {e}"))
}

/// Reads the recipient key from `--to` or `--to-file` (65 raw bytes starting with 0x04, or the
/// hex text).
pub fn recipient(target: &SealTarget) -> Result<[u8; PUBLIC_KEY_LEN], String> {
    match target {
        SealTarget::Hex(h) => parse_public_key_hex(h),
        SealTarget::File(path) => {
            let bytes = std::fs::read(path).map_err(|e| format!("reading {path}: {e}"))?;
            if bytes.len() == PUBLIC_KEY_LEN && bytes[0] == 0x04 {
                return validate_public_key(&bytes)
                    .map_err(|e| format!("{path}: not a valid P-256 public key: {e}"));
            }
            let text = String::from_utf8(bytes)
                .map_err(|_| format!("{path}: neither 65 raw bytes nor hex text"))?;
            parse_public_key_hex(&text).map_err(|e| format!("{path}: {e}"))
        }
    }
}

/// Seals [`xos::PLAINTEXT`] to `recipient` with the Rust `hpke` crate ([`xos::seal`]) and
/// writes it as a new file in `out_dir` (created if missing; an existing file is never
/// overwritten). The file is read back and parsed before this returns.
pub fn seal_to(recipient: &[u8; PUBLIC_KEY_LEN], out_dir: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| format!("creating {}: {e}", out_dir.display()))?;
    let msg = xos::seal(recipient).map_err(|e| format!("seal: {e}"))?;
    let path = msg
        .write_new(out_dir)
        .map_err(|e| format!("writing {}: {e}", msg.file_name()))?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("reading back: {e}"))?;
    if SealedMessage::from_json(&text).as_ref() != Ok(&msg) {
        return Err(format!("{} does not read back as written", path.display()));
    }
    Ok(path)
}

/// Entry point for `seal`; returns the process exit code (0 written, 1 not written, 2 bad key).
pub fn run(target: &SealTarget, out_dir: &str) -> u8 {
    let key = match recipient(target) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    match seal_to(&key, Path::new(out_dir)) {
        Ok(path) => {
            println!("{}", path.display());
            eprintln!(
                "sealed {} bytes (hpke-core xos, sealer rust-hpke) to {}",
                xos::PLAINTEXT.len(),
                crate::report::hex(&key)
            );
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arg_spike_hpke_core::external_z::{KeyAgreement, SoftwareKeyAgreement};
    use arg_spike_hpke_core::hpke_suite;

    #[test]
    fn key_parsing() {
        let kp = hpke_suite::generate_key_pair();
        let h = crate::report::hex(&kp.public_key);
        assert_eq!(parse_public_key_hex(&h).unwrap(), kp.public_key);
        assert_eq!(
            parse_public_key_hex(&format!(" {}\n", h.to_uppercase())).unwrap(),
            kp.public_key
        );
        assert!(parse_public_key_hex(&h[..128]).is_err());
        let mut bad = kp.public_key;
        bad[64] ^= 1;
        assert!(
            parse_public_key_hex(&crate::report::hex(&bad)).is_err(),
            "off the curve"
        );
        assert!(parse_public_key_hex(&"zz".repeat(65)).is_err());
    }

    #[test]
    fn seal_writes_a_file_the_recipient_opens() {
        let dir = std::env::temp_dir().join(format!(
            "arg-windows-pcp-seal-test-{}",
            crate::report::hex(&hpke_suite::generate_key_pair().public_key[1..9])
        ));
        let kp = hpke_suite::generate_key_pair();
        let pk_file = dir.join("dk_enc.pub");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&pk_file, kp.public_key).unwrap();
        let key = recipient(&SealTarget::File(pk_file.display().to_string())).unwrap();
        let path = seal_to(&key, &dir.join("out")).unwrap();
        let files = xos::read_dir(&dir.join("out")).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, path);
        let msg = files[0].1.as_ref().unwrap();
        let agent = SoftwareKeyAgreement::from_private_key(&kp.private_key[..]).unwrap();
        assert_eq!(agent.public_key(), kp.public_key);
        assert_eq!(msg.open_with(&agent), Ok(()));
        assert!(msg.tampered().open_with(&agent).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

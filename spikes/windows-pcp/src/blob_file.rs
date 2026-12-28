//! The file `export-blob` writes and `import-blob` reads: one kept PCP key's `OpaqueKeyBlob`
//! (`NCryptExportKey(BCRYPT_OPAQUE_KEY_BLOB)`) with its public key, as JSON. It is the
//! layout-independent half of the copy test (docs/m0/manual-tests.md, test W4): the blob moves
//! as a file the probe wrote, so the result does not depend on where the PCP keeps key files.
//!
//! The blob holds the key's TPM2B_PRIVATE, encrypted and integrity-protected under the
//! exporting TPM's storage key [TPM 2.0 Part 1, not re-read this session], and no plaintext
//! private key. The file holds no EK material. Pure code: unit-tested on every host.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use arg_spike_hpke_core::{PUBLIC_KEY_LEN, validate_public_key};
use serde_json::{Map, Value, json};

use crate::report::{hex, is_run_id};

/// The `format` field.
pub const FORMAT: &str = "arg-windows-pcp-opaque-key-blob";
/// The `version` field.
pub const VERSION: u64 = 1;
/// File-name suffix; `import-blob` reads only files ending in it.
pub const FILE_SUFFIX: &str = ".opaque.json";
/// Largest blob accepted. A PCP blob of a P-256 key is a few hundred bytes [unverified size];
/// the bound only keeps a wrong file from being sent to the PCP.
pub const MAX_BLOB_LEN: usize = 64 * 1024;

/// One exported key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobFile {
    /// Run id of the `--keep` run that made the key.
    pub run_id: String,
    /// `ecdh` or `ecdsa`.
    pub role: String,
    /// The key's PCP name on the exporting machine.
    pub key_name: String,
    /// The key's `Algorithm Name` property on the exporting machine (`ECDH_P256`, `ECDH` or
    /// `ECDSA_P256`), passed to the import as `NCRYPTBUFFER_PKCS_ALG_ID`. Empty if unread.
    pub algorithm: String,
    /// The key's public key, uncompressed SEC1, to check what the imported key computes.
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// The `OpaqueKeyBlob` bytes.
    pub opaque_key_blob: Vec<u8>,
}

fn str_field<'a>(obj: &'a Map<String, Value>, name: &str) -> Result<&'a str, String> {
    obj.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing or non-string field {name}"))
}

fn from_hex(text: &str, field: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err(format!("{field}: not hex"));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| format!("{field}: not hex"))
}

/// A name or algorithm string: printable ASCII without path separators, at most 128 bytes.
fn plain_text(text: &str, field: &str) -> Result<String, String> {
    if text.len() > 128
        || !text
            .chars()
            .all(|c| c.is_ascii_graphic() && c != '/' && c != '\\')
    {
        return Err(format!("{field}: unexpected characters or length"));
    }
    Ok(text.to_string())
}

impl BlobFile {
    /// The file's JSON text.
    pub fn to_json(&self) -> String {
        let doc = json!({
            "format": FORMAT,
            "version": VERSION,
            "run_id": self.run_id,
            "role": self.role,
            "key_name": self.key_name,
            "algorithm": self.algorithm,
            "public_key": hex(&self.public_key),
            "opaque_key_blob": hex(&self.opaque_key_blob),
            "note": "A test key's OpaqueKeyBlob from arg-windows-pcp-probe export-blob. Its private area is encrypted by the exporting TPM. Use: arg-windows-pcp-probe import-blob --dir DIR",
        });
        let mut text = serde_json::to_string_pretty(&doc).expect("a JSON object serializes");
        text.push('\n');
        text
    }

    /// Parses and checks a file's contents. Unknown fields are ignored.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let doc: Value = serde_json::from_str(text).map_err(|_| "not JSON".to_string())?;
        let obj = doc.as_object().ok_or("not a JSON object")?;
        if str_field(obj, "format")? != FORMAT {
            return Err(format!("format is not {FORMAT}"));
        }
        if obj.get("version").and_then(Value::as_u64) != Some(VERSION) {
            return Err(format!("version is not {VERSION}"));
        }
        let run_id = str_field(obj, "run_id")?;
        if !is_run_id(run_id) {
            return Err("run_id: not 8 lowercase hex digits".into());
        }
        let role = str_field(obj, "role")?;
        if role != "ecdh" && role != "ecdsa" {
            return Err(format!("role: neither ecdh nor ecdsa: {role}"));
        }
        let key_name = plain_text(str_field(obj, "key_name")?, "key_name")?;
        let algorithm = str_field(obj, "algorithm")?;
        let algorithm = if algorithm.is_empty() {
            String::new()
        } else {
            plain_text(algorithm, "algorithm")?
        };
        let public = from_hex(str_field(obj, "public_key")?, "public_key")?;
        let public_key = validate_public_key(&public)
            .map_err(|e| format!("public_key: not a valid P-256 public key: {e}"))?;
        let opaque_key_blob = from_hex(str_field(obj, "opaque_key_blob")?, "opaque_key_blob")?;
        if opaque_key_blob.is_empty() || opaque_key_blob.len() > MAX_BLOB_LEN {
            return Err(format!(
                "opaque_key_blob: {} bytes, expected 1 to {MAX_BLOB_LEN}",
                opaque_key_blob.len()
            ));
        }
        Ok(BlobFile {
            run_id: run_id.to_string(),
            role: role.to_string(),
            key_name,
            algorithm,
            public_key,
            opaque_key_blob,
        })
    }

    /// `arg-pcp-<run id>-<role>.opaque.json`.
    pub fn file_name(&self) -> String {
        format!("arg-pcp-{}-{}{FILE_SUFFIX}", self.run_id, self.role)
    }

    /// Writes the file to `dir/<file_name()>`. Never overwrites: an existing file is an error.
    pub fn write_new(&self, dir: &Path) -> io::Result<PathBuf> {
        use std::io::Write;
        let path = dir.join(self.file_name());
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        f.write_all(self.to_json().as_bytes())?;
        f.sync_all()?;
        Ok(path)
    }
}

/// One file found by [`read_dir`]: its path, and the blob file or why it is not one.
pub type DirEntry = (PathBuf, Result<BlobFile, String>);

/// Reads every `*.opaque.json` file directly in `dir`, sorted by name. A file that does not
/// parse is returned with the reason, not skipped.
pub fn read_dir(dir: &Path) -> io::Result<Vec<DirEntry>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let is_match = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(FILE_SUFFIX));
        if is_match && path.is_file() {
            paths.push(path);
        }
    }
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let parsed = match String::from_utf8(fs::read(&path)?) {
            Ok(text) => BlobFile::from_json(&text),
            Err(_) => Err("not UTF-8 text".to_string()),
        };
        out.push((path, parsed));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arg_spike_hpke_core::hpke_suite;

    fn sample() -> BlobFile {
        BlobFile {
            run_id: "0a1b2c3d".into(),
            role: "ecdh".into(),
            key_name: "arg-spike-pcp-0a1b2c3d-ecdh".into(),
            algorithm: "ECDH_P256".into(),
            public_key: hpke_suite::generate_key_pair().public_key,
            opaque_key_blob: b"PCPM\x2e\x00\x00\x00 test bytes".to_vec(),
        }
    }

    #[test]
    fn round_trip_and_checks() {
        let b = sample();
        assert_eq!(BlobFile::from_json(&b.to_json()), Ok(b.clone()));
        assert_eq!(b.file_name(), "arg-pcp-0a1b2c3d-ecdh.opaque.json");
        let with = |field: &str, v: Value| {
            let mut doc: Value = serde_json::from_str(&b.to_json()).unwrap();
            doc[field] = v;
            BlobFile::from_json(&doc.to_string())
        };
        assert!(with("format", json!("other")).is_err());
        assert!(with("version", json!(2)).is_err());
        assert!(with("run_id", json!("0A1B2C3D")).is_err());
        assert!(with("role", json!("rsa")).is_err());
        assert!(with("key_name", json!("..\\x")).is_err());
        assert!(with("algorithm", json!("")).is_ok());
        assert!(with("public_key", json!("04ab")).is_err());
        // A point that is not on the curve.
        let mut off = b.public_key;
        off[64] ^= 1;
        assert!(with("public_key", json!(hex(&off))).is_err());
        assert!(with("opaque_key_blob", json!("")).is_err());
        assert!(with("opaque_key_blob", json!("zz")).is_err());
        assert!(with("opaque_key_blob", json!("ab".repeat(MAX_BLOB_LEN + 1))).is_err());
        assert!(BlobFile::from_json("not json").is_err());
    }

    #[test]
    fn write_never_overwrites_and_read_dir_finds_only_blob_files() {
        let dir = std::env::temp_dir().join(format!(
            "arg-windows-pcp-blob-test-{}-{}",
            std::process::id(),
            crate::report::hex(&hpke_suite::generate_key_pair().public_key[1..5])
        ));
        fs::create_dir_all(&dir).unwrap();
        let b = sample();
        let path = b.write_new(&dir).unwrap();
        assert!(
            b.write_new(&dir).is_err(),
            "an existing file is not overwritten"
        );
        fs::write(dir.join("other.json"), "{}").unwrap();
        fs::write(dir.join("bad.opaque.json"), "{}").unwrap();
        let found = read_dir(&dir).unwrap();
        assert_eq!(found.len(), 2);
        let good: Vec<_> = found.iter().filter(|(_, r)| r.is_ok()).collect();
        assert_eq!(good.len(), 1);
        assert_eq!(good[0].0, path);
        assert_eq!(good[0].1.as_ref().unwrap(), &b);
        fs::remove_dir_all(&dir).unwrap();
    }
}

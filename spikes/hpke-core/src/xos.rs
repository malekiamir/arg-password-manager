//! The cross-OS sealed-message file for the M0 matrix: seal on one OS, open inside the chip on
//! another (PLAN.md section 9, M0 exit criterion 1; the procedure is in docs/m0/manual-tests.md).
//! Test tooling only, not a product format (docs/DECISIONS.md E-04). Every probe (macOS, Windows,
//! Linux) reads and writes files through this module, so there is one definition.
//!
//! One file holds one ARG-S1 HPKE message (base mode, single shot) sealed to one recipient
//! public key. The plaintext is always [`PLAINTEXT`]; the file carries only its SHA-256, so an
//! opener cannot "pass" by reading the plaintext from the file. `info` and `aad` are always
//! [`INFO`] and [`AAD`]. The file is UTF-8 JSON (keys in any order):
//!
//! ```text
//! {
//!   "format": "arg-spike-xos-sealed-message-v1",
//!   "kem_id": 16, "kdf_id": 1, "aead_id": 3,
//!   "recipient_public_key": "04…",  130 hex digits: 65-byte uncompressed SEC1, a valid point
//!   "info": "…",                    hex of INFO
//!   "aad": "…",                     hex of AAD
//!   "enc": "04…",                   130 hex digits (65 bytes; checked on the curve by the open)
//!   "ciphertext": "…",              hex, PLAINTEXT.len() + 16 bytes
//!   "plaintext_sha256": "…",        64 hex digits, SHA-256 of PLAINTEXT
//!   "sealer": "rust-hpke",          or "cryptokit"
//!   "sealing_os": "macos"           std::env::consts::OS of the sealer: macos, windows, linux
//! }
//! ```
//!
//! Hex is lowercase; reading refuses uppercase. Reading checks every field above and ignores any
//! other field. `enc` is only length-checked here: refusing an invalid `enc` before the chip sees
//! it is the open path's job, and part of what the matrix tests.
//!
//! Sealing: [`seal`] (Rust, the `hpke` crate through [`crate::hpke_suite::seal`]), or another
//! sealer's `(enc, ciphertext)` wrapped with [`SealedMessage::from_external`] (the macOS spike's
//! CryptoKit `HPKE.Sender`, called with [`INFO`], [`AAD`] and [`PLAINTEXT`]).
//! Opening: [`SealedMessage::open_with`] with the chip's [`KeyAgreement`]; for the negative
//! control, the same call on [`SealedMessage::tampered`] must fail.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::external_z::{self, KeyAgreement, OpenWithError};
use crate::{
    AEAD_ID, Error, KDF_ID, KEM_ID, PUBLIC_KEY_LEN, TAG_LEN, hpke_suite, validate_public_key,
};

/// Value of the `format` field.
pub const FORMAT: &str = "arg-spike-xos-sealed-message-v1";
/// HPKE `info` of every matrix message.
pub const INFO: &[u8] = b"arg-spike/xos/v1/info";
/// AEAD associated data of every matrix message.
pub const AAD: &[u8] = b"arg-spike/xos/v1/aad";
/// The fixed known plaintext (32 bytes, the size of a wrapped key).
pub const PLAINTEXT: &[u8] = b"arg-spike xos matrix plaintext 1";
/// File names end with this.
pub const FILE_SUFFIX: &str = ".xos.json";

/// Who sealed the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sealer {
    /// The `hpke` crate (rozbb, `=0.15.1`) through [`crate::hpke_suite::seal`]: `"rust-hpke"`.
    RustHpke,
    /// Apple CryptoKit's `HPKE.Sender` (the macOS spike's `se::software_hpke_seal`):
    /// `"cryptokit"`.
    CryptoKit,
}

impl Sealer {
    /// The `sealer` field value.
    pub fn as_str(self) -> &'static str {
        match self {
            Sealer::RustHpke => "rust-hpke",
            Sealer::CryptoKit => "cryptokit",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "rust-hpke" => Some(Sealer::RustHpke),
            "cryptokit" => Some(Sealer::CryptoKit),
            _ => None,
        }
    }
}

/// One matrix message. Build it with [`seal`], [`SealedMessage::from_external`] or
/// [`SealedMessage::from_json`]; those check every field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedMessage {
    /// The key the message is sealed to (65-byte uncompressed SEC1, a valid point).
    pub recipient_public_key: [u8; PUBLIC_KEY_LEN],
    /// The sender's ephemeral public key.
    pub enc: [u8; PUBLIC_KEY_LEN],
    /// `PLAINTEXT.len() + 16` bytes.
    pub ciphertext: Vec<u8>,
    /// Who sealed it.
    pub sealer: Sealer,
    /// `std::env::consts::OS` on the sealing machine.
    pub sealing_os: String,
}

/// Why a file is not a valid matrix message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// Not JSON, or the top level is not an object.
    NotJson,
    /// This field is missing, has the wrong JSON type, is not lowercase hex, has the wrong
    /// length, or has a value this format does not allow.
    BadField(&'static str),
    /// `format` is not [`FORMAT`].
    UnknownFormat,
    /// `kem_id`, `kdf_id` or `aead_id` is not ARG-S1's (16, 1, 3).
    WrongSuite,
    /// `recipient_public_key` is not a valid uncompressed P-256 point.
    InvalidRecipientKey,
}

impl core::fmt::Display for FormatError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FormatError::NotJson => f.write_str("not a JSON object"),
            FormatError::BadField(name) => write!(f, "field `{name}` is missing or invalid"),
            FormatError::UnknownFormat => write!(f, "`format` is not {FORMAT}"),
            FormatError::WrongSuite => f.write_str("suite ids are not ARG-S1 (16, 1, 3)"),
            FormatError::InvalidRecipientKey => {
                f.write_str("`recipient_public_key` is not a valid P-256 point")
            }
        }
    }
}

impl std::error::Error for FormatError {}

/// Why [`SealedMessage::open_with`] did not give [`PLAINTEXT`].
#[derive(Debug, PartialEq, Eq)]
pub enum OpenError<E> {
    /// The opening key's public key is not the file's `recipient_public_key`. Nothing was sent
    /// to the chip.
    NotForThisKey,
    /// [`external_z::open_with`] failed: a bad `enc` (`Hpke(InvalidPublicKey)`, refused before
    /// the chip), a chip error (`KeyAgreement`), or authentication (`Hpke(OpenFailed)`).
    Open(OpenWithError<E>),
    /// The message opened, but not to [`PLAINTEXT`].
    WrongPlaintext,
}

/// Seals [`PLAINTEXT`] to `recipient_public_key` with the Rust `hpke` crate (a fresh ephemeral
/// key from the OS random number generator), recording this machine's OS.
pub fn seal(recipient_public_key: &[u8]) -> Result<SealedMessage, Error> {
    let (enc, ciphertext) = hpke_suite::seal(recipient_public_key, INFO, AAD, PLAINTEXT)?;
    SealedMessage::from_external(Sealer::RustHpke, recipient_public_key, &enc, &ciphertext)
}

impl SealedMessage {
    /// Wraps a message that `sealer` sealed with [`INFO`], [`AAD`] and [`PLAINTEXT`], recording
    /// this machine's OS. Checks the recipient key (a valid point), `enc` (65 bytes) and the
    /// ciphertext length; it cannot check that the sealer used the fixed values (the open does).
    pub fn from_external(
        sealer: Sealer,
        recipient_public_key: &[u8],
        enc: &[u8],
        ciphertext: &[u8],
    ) -> Result<Self, Error> {
        let recipient_public_key = validate_public_key(recipient_public_key)?;
        let enc: [u8; PUBLIC_KEY_LEN] = enc.try_into().map_err(|_| Error::InvalidPublicKey)?;
        if ciphertext.len() != PLAINTEXT.len() + TAG_LEN {
            return Err(Error::InvalidLength);
        }
        Ok(Self {
            recipient_public_key,
            enc,
            ciphertext: ciphertext.to_vec(),
            sealer,
            sealing_os: std::env::consts::OS.to_owned(),
        })
    }

    /// The file contents: pretty-printed JSON with a final newline.
    pub fn to_json(&self) -> String {
        let doc = json!({
            "format": FORMAT,
            "kem_id": KEM_ID,
            "kdf_id": KDF_ID,
            "aead_id": AEAD_ID,
            "recipient_public_key": to_hex(&self.recipient_public_key),
            "info": to_hex(INFO),
            "aad": to_hex(AAD),
            "enc": to_hex(&self.enc),
            "ciphertext": to_hex(&self.ciphertext),
            "plaintext_sha256": to_hex(&Sha256::digest(PLAINTEXT)),
            "sealer": self.sealer.as_str(),
            "sealing_os": self.sealing_os,
        });
        let mut text = serde_json::to_string_pretty(&doc).expect("a JSON object serializes");
        text.push('\n');
        text
    }

    /// Parses and checks a file's contents (see the module documentation for the rules).
    pub fn from_json(text: &str) -> Result<Self, FormatError> {
        let doc: Value = serde_json::from_str(text).map_err(|_| FormatError::NotJson)?;
        let obj = doc.as_object().ok_or(FormatError::NotJson)?;
        if str_field(obj, "format")? != FORMAT {
            return Err(FormatError::UnknownFormat);
        }
        let ids = [("kem_id", KEM_ID), ("kdf_id", KDF_ID), ("aead_id", AEAD_ID)];
        for (name, want) in ids {
            let got = obj
                .get(name)
                .and_then(Value::as_u64)
                .ok_or(FormatError::BadField(name))?;
            if got != u64::from(want) {
                return Err(FormatError::WrongSuite);
            }
        }
        let recipient = hex_field(obj, "recipient_public_key")?;
        let recipient_public_key =
            validate_public_key(&recipient).map_err(|_| FormatError::InvalidRecipientKey)?;
        fixed_field(obj, "info", INFO)?;
        fixed_field(obj, "aad", AAD)?;
        fixed_field(obj, "plaintext_sha256", &Sha256::digest(PLAINTEXT))?;
        let enc: [u8; PUBLIC_KEY_LEN] = hex_field(obj, "enc")?
            .try_into()
            .map_err(|_| FormatError::BadField("enc"))?;
        let ciphertext = hex_field(obj, "ciphertext")?;
        if ciphertext.len() != PLAINTEXT.len() + TAG_LEN {
            return Err(FormatError::BadField("ciphertext"));
        }
        let sealer =
            Sealer::parse(str_field(obj, "sealer")?).ok_or(FormatError::BadField("sealer"))?;
        let sealing_os = str_field(obj, "sealing_os")?;
        let os_ok = !sealing_os.is_empty()
            && sealing_os.len() <= 32
            && sealing_os
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !os_ok {
            return Err(FormatError::BadField("sealing_os"));
        }
        Ok(Self {
            recipient_public_key,
            enc,
            ciphertext,
            sealer,
            sealing_os: sealing_os.to_owned(),
        })
    }

    /// Whether `opened` is the plaintext the file names: its SHA-256 equals the file's
    /// `plaintext_sha256`, which [`SealedMessage::from_json`] only accepts as the SHA-256 of
    /// [`PLAINTEXT`].
    pub fn plaintext_matches(&self, opened: &[u8]) -> bool {
        Sha256::digest(opened)[..] == Sha256::digest(PLAINTEXT)[..]
    }

    /// Opens the message inside `recipient` through the external-Z path
    /// ([`external_z::open_with`]: `enc` is validated before the chip sees it) and checks the
    /// plaintext. Refuses without calling the chip if `recipient.public_key()` (the key pinned
    /// when the chip key was made) is not the file's `recipient_public_key`.
    pub fn open_with<K: KeyAgreement + ?Sized>(
        &self,
        recipient: &K,
    ) -> Result<(), OpenError<K::Error>> {
        if recipient.public_key() != self.recipient_public_key {
            return Err(OpenError::NotForThisKey);
        }
        let opened = external_z::open_with(recipient, &self.enc, INFO, AAD, &self.ciphertext)
            .map_err(OpenError::Open)?;
        if self.plaintext_matches(&opened) {
            Ok(())
        } else {
            Err(OpenError::WrongPlaintext)
        }
    }

    /// A copy with the lowest bit of the first ciphertext byte flipped. Opening it must fail
    /// with `OpenError::Open(OpenWithError::Hpke(Error::OpenFailed))`.
    pub fn tampered(&self) -> Self {
        let mut copy = self.clone();
        copy.ciphertext[0] ^= 0x01;
        copy
    }

    /// A file name for this message: `<sealing_os>-<sealer>-to-<recipient>-<enc>.xos.json`,
    /// where `<recipient>` and `<enc>` are the first 4 bytes of the SHA-256 of each key, in hex.
    pub fn file_name(&self) -> String {
        format!(
            "{}-{}-to-{}-{}{FILE_SUFFIX}",
            self.sealing_os,
            self.sealer.as_str(),
            to_hex(&Sha256::digest(self.recipient_public_key)[..4]),
            to_hex(&Sha256::digest(self.enc)[..4]),
        )
    }

    /// Writes the message to `dir/<file_name()>`. Never overwrites: an existing file is an
    /// error. Returns the path written.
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

/// One file found by [`read_dir`]: its path, and the message or why it is not one.
pub type DirEntry = (PathBuf, Result<SealedMessage, FormatError>);

/// Reads every `*.xos.json` file directly in `dir` (not in subdirectories), sorted by file
/// name. A file that does not parse is returned with its [`FormatError`], not skipped; a file
/// that is not UTF-8 is reported as [`FormatError::NotJson`].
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
            Ok(text) => SealedMessage::from_json(&text),
            Err(_) => Err(FormatError::NotJson),
        };
        out.push((path, parsed));
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

/// Lowercase hex only.
fn from_hex(s: &str) -> Option<Vec<u8>> {
    fn digit(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[hi, lo]| Some((digit(hi)? << 4) | digit(lo)?))
        .collect()
}

fn str_field<'a>(obj: &'a Map<String, Value>, name: &'static str) -> Result<&'a str, FormatError> {
    obj.get(name)
        .and_then(Value::as_str)
        .ok_or(FormatError::BadField(name))
}

fn hex_field(obj: &Map<String, Value>, name: &'static str) -> Result<Vec<u8>, FormatError> {
    from_hex(str_field(obj, name)?).ok_or(FormatError::BadField(name))
}

fn fixed_field(
    obj: &Map<String, Value>,
    name: &'static str,
    want: &[u8],
) -> Result<(), FormatError> {
    if hex_field(obj, name)? == want {
        Ok(())
    } else {
        Err(FormatError::BadField(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_values() {
        assert_eq!(PLAINTEXT.len(), 32);
        assert_eq!(to_hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(from_hex("000fa5ff"), Some(vec![0x00, 0x0f, 0xa5, 0xff]));
        assert_eq!(from_hex("A5"), None, "uppercase is refused");
        assert_eq!(from_hex("a"), None);
        assert_eq!(from_hex("zz"), None);
        assert_eq!(from_hex(""), Some(vec![]));
    }
}

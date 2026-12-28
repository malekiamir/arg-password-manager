//! On-disk spike state: Secure Enclave key blobs, public keys, a sealed message, a signature and a
//! local-unlock record. Used by test 5 (a fresh process opens the state) and by the manual
//! copy-to-another-Mac test (docs/m0/manual-tests.md), through the `arg-se-spike` binary.
//!
//! Also the macOS side of the cross-OS seal-and-open matrix: [`seal_xos`] writes
//! `arg-spike-hpke-core` `xos` files to any P-256 public key, and [`open_xos`] opens such files
//! inside this Mac's SE with a kept `DK_enc` (a `make-state` directory).
//!
//! Nothing here is secret except the key blobs, and those are useless without this Mac's SE.
//! `ak.sha256` stores a hash of the test account key so a checker can confirm a correct unlock.
//!
//! File modes: every file is created user-only (0600), and an existing file is set to 0600
//! when it is rewritten; directories this module creates are 0700. A directory that already
//! exists keeps its mode. Reason: SE blobs are not bound to the binary that created them, so
//! any process of the same user can use them, and whether another local user can is manual
//! test B, variant U1 (README, finding 6; docs/spec/07-platform-keys.md section 3.1, rule 4).

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use arg_spike_hpke_core::xos::{self, SealedMessage, Sealer};
use arg_spike_hpke_core::{PUBLIC_KEY_LEN, ecdsa_p256, external_z, hpke_suite};
use sha2::{Digest, Sha256};

use crate::local_unlock::{self, AK_LEN, Record};
use crate::se::{Access, Interaction, KeyKind, SeKey, SeKeyAgreement};

pub const PLAINTEXT: &[u8] = b"Arg M0 spike: sealed by Rust to DK_enc on the source Mac";
pub const INFO: &[u8] = b"arg-spike/macos-se/state/info";
pub const AAD: &[u8] = b"arg-spike/macos-se/state/aad";
pub const SIGNED_MESSAGE: &[u8] = b"Arg M0 spike: signed by DK_sig on the source Mac";

pub const DK_ENC_BLOB: &str = "dk_enc.blob";
pub const DK_ENC_PUB: &str = "dk_enc.pub";
pub const DK_SIG_BLOB: &str = "dk_sig.blob";
pub const DK_SIG_PUB: &str = "dk_sig.pub";
pub const LK_BLOB: &str = "lk.blob";
pub const LK_PUB: &str = "lk.pub";
pub const HPKE_ENC: &str = "hpke.enc";
pub const HPKE_CT: &str = "hpke.ct";
pub const SIG_RS: &str = "sig.rs";
pub const LU_RECORD: &str = "lu.record";
pub const AK_HASH: &str = "ak.sha256";
/// `touchid-create` only: the access control `LK` was created with, as text.
pub const LK_ACCESS: &str = "lk.access";

/// Mode of every file this module writes.
pub const FILE_MODE: u32 = 0o600;
/// Mode of every directory this module creates.
pub const DIR_MODE: u32 = 0o700;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Writes `dir/name` user-only: created with [`FILE_MODE`], and an existing file is set to it
/// before it is truncated and rewritten.
fn write(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), BoxError> {
    let path = dir.join(name);
    let result = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(FILE_MODE)
            .open(&path)?;
        // `mode` applies only when the file is created; tighten an existing one first.
        f.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
        f.set_len(0)?;
        f.write_all(bytes)?;
        f.sync_all()
    })();
    result.map_err(|e| format!("writing {name}: {e}").into())
}

/// Creates `dir` and any missing parents with [`DIR_MODE`]. An existing directory is left as
/// it is.
fn create_dir(dir: &Path) -> Result<(), BoxError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(dir)
        .map_err(|e| format!("creating {}: {e}", dir.display()).into())
}

fn read(dir: &Path, name: &str) -> Result<Vec<u8>, BoxError> {
    fs::read(dir.join(name)).map_err(|e| format!("reading {name}: {e}").into())
}

fn read_public_key(dir: &Path, name: &str) -> Result<[u8; PUBLIC_KEY_LEN], BoxError> {
    let bytes = read(dir, name)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("{name} is not 65 bytes").into())
}

fn random_16() -> [u8; 16] {
    let mut out = [0u8; 16];
    getrandom::fill(&mut out).expect("OS random number generator");
    out
}

/// Creates a local-unlock record for `lk` and writes it with the hash of a fresh random AK.
fn write_local_unlock(dir: &Path, password: &[u8], lk: &SeKey) -> Result<(), BoxError> {
    let mut ak = zeroize::Zeroizing::new([0u8; AK_LEN]);
    getrandom::fill(&mut ak[..]).map_err(|e| format!("getrandom: {e}"))?;
    let record = local_unlock::create(password, &lk.public_key(), &ak, random_16(), random_16())?;
    write(dir, LU_RECORD, &record.to_bytes())?;
    write(dir, AK_HASH, &Sha256::digest(&ak[..]))?;
    Ok(())
}

/// Creates DK_enc, DK_sig and LK in the SE (no access control, so no prompts), seals
/// [`PLAINTEXT`] to DK_enc with Rust HPKE, signs [`SIGNED_MESSAGE`] with DK_sig, creates a
/// local-unlock record under `password` and LK, and writes everything to `dir`.
pub fn make_state(dir: &Path, password: &[u8]) -> Result<(), BoxError> {
    create_dir(dir)?;
    let dk_enc = SeKey::create(KeyKind::KeyAgreement, Access::None)?;
    let dk_sig = SeKey::create(KeyKind::Signing, Access::None)?;
    let lk = SeKey::create(KeyKind::KeyAgreement, Access::None)?;
    write(dir, DK_ENC_BLOB, dk_enc.blob())?;
    write(dir, DK_ENC_PUB, &dk_enc.public_key())?;
    write(dir, DK_SIG_BLOB, dk_sig.blob())?;
    write(dir, DK_SIG_PUB, &dk_sig.public_key())?;
    write(dir, LK_BLOB, lk.blob())?;
    write(dir, LK_PUB, &lk.public_key())?;

    let (enc, ct) = hpke_suite::seal(&dk_enc.public_key(), INFO, AAD, PLAINTEXT)?;
    write(dir, HPKE_ENC, &enc)?;
    write(dir, HPKE_CT, &ct)?;

    let sig = dk_sig.sign(SIGNED_MESSAGE, Interaction::NonInteractive)?;
    write(dir, SIG_RS, &ecdsa_p256::normalize_low_s(&sig.raw)?)?;

    write_local_unlock(dir, password, &lk)
}

// Minimal DER handling for the blob layout observed on macOS 26.3 (README, "Blob structure"):
// OCTET STRING { SET { SEQUENCE { "rk", ... }, SEQUENCE { "ed", { "acl", ... } } } }.

/// Splits one DER TLV off the front: `(tag, content, rest)`. Definite lengths up to 2 bytes.
fn der_take(bytes: &[u8]) -> Result<(u8, &[u8], &[u8]), BoxError> {
    let (&tag, after_tag) = bytes.split_first().ok_or("DER: empty")?;
    let (&first, after_len) = after_tag.split_first().ok_or("DER: no length")?;
    let (len, body) = match first {
        n if n < 0x80 => (n as usize, after_len),
        0x81 => (
            *after_len.first().ok_or("DER: short")? as usize,
            &after_len[1..],
        ),
        0x82 => {
            let b = after_len.get(..2).ok_or("DER: short")?;
            (u16::from_be_bytes([b[0], b[1]]) as usize, &after_len[2..])
        }
        _ => return Err("DER: unsupported length form".into()),
    };
    if body.len() < len {
        return Err("DER: truncated".into());
    }
    Ok((tag, &body[..len], &body[len..]))
}

fn der_put(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend_from_slice(&[0x81, n as u8]),
        n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// Returns the children of the blob's top-level SET.
fn blob_children(blob: &[u8]) -> Result<Vec<&[u8]>, BoxError> {
    let (tag, octets, rest) = der_take(blob)?;
    if tag != 0x04 || !rest.is_empty() {
        return Err("blob: expected one OCTET STRING".into());
    }
    let (tag, mut set, rest) = der_take(octets)?;
    if tag != 0x31 || !rest.is_empty() {
        return Err("blob: expected one SET".into());
    }
    let mut children = Vec::new();
    while !set.is_empty() {
        let start = set;
        let (_, _, rest) = der_take(set)?;
        children.push(&start[..start.len() - rest.len()]);
        set = rest;
    }
    Ok(children)
}

/// Whether a top-level child is the SEQUENCE whose first element is UTF8String `name`.
fn child_is(child: &[u8], name: &str) -> bool {
    der_take(child)
        .and_then(|(_, seq, _)| der_take(seq))
        .is_ok_and(|(tag, s, _)| tag == 0x0c && s == name.as_bytes())
}

/// Replaces `target`'s `ed` section (which holds its access-control list) with `donor`'s.
/// Manual test C only: shows whether the SE binds a key's ACL to the key.
pub fn graft_acl(target: &[u8], donor: &[u8]) -> Result<Vec<u8>, BoxError> {
    let donor_ed = *blob_children(donor)?
        .iter()
        .find(|c| child_is(c, "ed"))
        .ok_or("donor blob has no ed section")?;
    let mut set = Vec::new();
    let mut replaced = false;
    for child in blob_children(target)? {
        if child_is(child, "ed") {
            set.extend_from_slice(donor_ed);
            replaced = true;
        } else {
            set.extend_from_slice(child);
        }
    }
    if !replaced {
        return Err("target blob has no ed section".into());
    }
    Ok(der_put(0x04, &der_put(0x31, &set)))
}

/// Manual test C: copies the Touch ID state in `src` to `dst`, with LK's ACL replaced by that
/// of a fresh key created without access control. Uses no private key, so it never prompts.
pub fn strip_acl(src: &Path, dst: &Path) -> Result<(), BoxError> {
    create_dir(dst)?;
    let donor = SeKey::create(KeyKind::KeyAgreement, Access::None)?;
    let target = read(src, LK_BLOB)?;
    // Sanity check: re-encoding an unmodified blob reproduces it byte for byte.
    if graft_acl(&target, &target)? != target {
        return Err("DER re-encoding does not reproduce the blob".into());
    }
    write(dst, LK_BLOB, &graft_acl(&target, donor.blob())?)?;
    for name in [LK_PUB, LU_RECORD, AK_HASH] {
        write(dst, name, &read(src, name)?)?;
    }
    Ok(())
}

/// Creates only LK, with `.userPresence` access control, and a local-unlock record for it.
/// Same as [`make_touchid_state_with`] with [`Access::UserPresence`].
pub fn make_touchid_state(dir: &Path, password: &[u8]) -> Result<(), BoxError> {
    make_touchid_state_with(dir, password, Access::UserPresence)
}

/// Creates only LK, with `access`, and a local-unlock record for it; writes the access control
/// used to [`LK_ACCESS`]. Creating the key has not prompted on the M1 (t8); every later use of a
/// gated LK is expected to (manual test A).
pub fn make_touchid_state_with(
    dir: &Path,
    password: &[u8],
    access: Access,
) -> Result<(), BoxError> {
    create_dir(dir)?;
    let lk = SeKey::create(KeyKind::KeyAgreement, access)?;
    write(dir, LK_BLOB, lk.blob())?;
    write(dir, LK_PUB, &lk.public_key())?;
    let name = match access {
        Access::None => "none (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, no flags)",
        Access::UserPresence => {
            "kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence]"
        }
        Access::BiometryCurrentSet => {
            "kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet]"
        }
    };
    write(dir, LK_ACCESS, format!("{name}\n").as_bytes())?;
    write_local_unlock(dir, password, &lk)
}

/// How the SE layer of a local-unlock record is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenPath {
    /// CryptoKit `HPKE.Recipient` with the SE key: the cross-check, not the product path.
    CryptoKit,
    /// SE raw Z ([`SeKeyAgreement`]) and `arg-spike-hpke-core`'s `external_z::open_with`: the
    /// path docs/spec/07-platform-keys.md section 3.2.3 requires in release builds.
    ExternalZ,
}

/// Opens the local-unlock record in `dir` with LK and `password`, through CryptoKit's
/// HPKE.Recipient. Same as [`local_unlock_via`] with [`OpenPath::CryptoKit`].
pub fn local_unlock_with(
    dir: &Path,
    password: &[u8],
    interaction: Interaction,
) -> Result<(), BoxError> {
    local_unlock_via(dir, password, interaction, OpenPath::CryptoKit)
}

/// Opens the local-unlock record in `dir` with LK and `password` through `path`, and checks
/// that the recovered AK matches the stored hash. Either path makes exactly one SE call that
/// uses the private key (CryptoKit's HPKE open, or one raw ECDH), so a Touch ID-gated LK is
/// expected to prompt once; each SE call also loads the blob first (see [`load_lk`]).
pub fn local_unlock_via(
    dir: &Path,
    password: &[u8],
    interaction: Interaction,
    path: OpenPath,
) -> Result<(), BoxError> {
    // Built from the stored blob and public key without asking the SE, so that the only SE
    // call, and therefore the only possible prompt, is the open below. The pinned `lk.pub` is
    // pkRm for the external-Z path (docs/spec/07-platform-keys.md section 3.2.3, step 2).
    let lk = SeKey::from_parts_unchecked(
        KeyKind::KeyAgreement,
        read(dir, LK_BLOB)?,
        read_public_key(dir, LK_PUB)?,
    );
    let record = Record::from_bytes(&read(dir, LU_RECORD)?)?;
    let ak = match path {
        OpenPath::CryptoKit => local_unlock::open(&record, password, |enc, info, aad, ct| {
            lk.hpke_open(enc, info, aad, ct, interaction)
        })?,
        OpenPath::ExternalZ => local_unlock::open(&record, password, |enc, info, aad, ct| {
            let agreement = SeKeyAgreement {
                key: &lk,
                interaction,
            };
            external_z::open_with(&agreement, enc, info, aad, ct).map_err(|e| match e {
                external_z::OpenWithError::Hpke(e) => format!("external-Z open: {e}"),
                external_z::OpenWithError::KeyAgreement(e) => format!("SE raw ECDH: {e}"),
            })
        })?,
    };
    if Sha256::digest(&ak[..]).as_slice() != read(dir, AK_HASH)?.as_slice() {
        return Err("recovered AK does not match ak.sha256".into());
    }
    Ok(())
}

/// Loads `LK`'s blob in `dir` into the SE (CryptoKit `PrivateKey(dataRepresentation:
/// authenticationContext:)`) and uses no private key: the load that 07's open step (1) and
/// health check perform. Compares the public key the blob reports with the pinned `lk.pub`.
/// Whether loading a Touch ID-gated blob shows a dialog is manual test A.
pub fn load_lk(dir: &Path, interaction: Interaction) -> Result<(), BoxError> {
    let key = SeKey::from_blob(KeyKind::KeyAgreement, read(dir, LK_BLOB)?, interaction)?;
    if key.public_key() != read_public_key(dir, LK_PUB)? {
        return Err("lk.blob loads but reports a public key other than lk.pub".into());
    }
    Ok(())
}

/// What a check needs, and whether it counts toward the verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    /// Informational. Loading a blob is NOT proof that this SE can use it: on the source Mac a
    /// blob with one byte flipped still loads and returns its public key (test 5). Not counted.
    Info,
    /// A private-key operation that only the SE which created the blobs can perform. Counted.
    ChipOperation,
    /// Needs no chip and should pass on any Mac. Counted.
    Control,
}

/// One line of [`check_state`] output.
pub struct Check {
    pub name: &'static str,
    pub category: Category,
    pub result: Result<(), String>,
}

fn run(name: &'static str, category: Category, f: impl FnOnce() -> Result<(), BoxError>) -> Check {
    Check {
        name,
        category,
        result: f().map_err(|e| e.to_string()),
    }
}

fn load_checked(dir: &Path, kind: KeyKind, blob: &str, public: &str) -> Result<(), BoxError> {
    let key = SeKey::from_blob(kind, read(dir, blob)?, Interaction::NonInteractive)?;
    if key.public_key() != read_public_key(dir, public)? {
        return Err(format!("{blob} loads but its public key differs from {public}").into());
    }
    Ok(())
}

fn stored_key(dir: &Path, kind: KeyKind, blob: &str, public: &str) -> Result<SeKey, BoxError> {
    Ok(SeKey::from_parts_unchecked(
        kind,
        read(dir, blob)?,
        read_public_key(dir, public)?,
    ))
}

/// Uses the state in `dir` in every way the source Mac could. Every SE call is non-interactive.
pub fn check_state(dir: &Path, password: &[u8]) -> Vec<Check> {
    use Category::{ChipOperation, Control, Info};
    let mut checks = vec![run("Secure Enclave available", Info, || {
        if crate::se::is_available() {
            Ok(())
        } else {
            Err("SecureEnclave.isAvailable is false".into())
        }
    })];
    for (name, kind, blob, public) in [
        (
            "DK_enc blob loads; public key matches",
            KeyKind::KeyAgreement,
            DK_ENC_BLOB,
            DK_ENC_PUB,
        ),
        (
            "DK_sig blob loads; public key matches",
            KeyKind::Signing,
            DK_SIG_BLOB,
            DK_SIG_PUB,
        ),
        (
            "LK blob loads; public key matches",
            KeyKind::KeyAgreement,
            LK_BLOB,
            LK_PUB,
        ),
    ] {
        checks.push(run(name, Info, || load_checked(dir, kind, blob, public)));
    }
    checks.push(run(
        "HPKE open with CryptoKit HPKE.Recipient (DK_enc)",
        ChipOperation,
        || {
            let key = stored_key(dir, KeyKind::KeyAgreement, DK_ENC_BLOB, DK_ENC_PUB)?;
            let enc = read(dir, HPKE_ENC)?;
            let ct = read(dir, HPKE_CT)?;
            let pt = key.hpke_open(&enc, INFO, AAD, &ct, Interaction::NonInteractive)?;
            if pt.as_slice() != PLAINTEXT {
                return Err("wrong plaintext".into());
            }
            Ok(())
        },
    ));
    checks.push(run(
        "HPKE open with SE raw Z + hpke-core external-Z (DK_enc)",
        ChipOperation,
        || {
            let key = stored_key(dir, KeyKind::KeyAgreement, DK_ENC_BLOB, DK_ENC_PUB)?;
            let agreement = SeKeyAgreement {
                key: &key,
                interaction: Interaction::NonInteractive,
            };
            let enc = read(dir, HPKE_ENC)?;
            let ct = read(dir, HPKE_CT)?;
            let pt = external_z::open_with(&agreement, &enc, INFO, AAD, &ct)
                .map_err(|e| format!("{e:?}"))?;
            if pt.as_slice() != PLAINTEXT {
                return Err("wrong plaintext".into());
            }
            Ok(())
        },
    ));
    checks.push(run(
        "SE signs a new message; verifies under dk_sig.pub (DK_sig)",
        ChipOperation,
        || {
            let key = stored_key(dir, KeyKind::Signing, DK_SIG_BLOB, DK_SIG_PUB)?;
            let message = b"fresh message signed by the checking Mac";
            let sig = key.sign(message, Interaction::NonInteractive)?;
            let sig = ecdsa_p256::normalize_low_s(&sig.raw)?;
            ecdsa_p256::verify(&key.public_key(), message, &sig)?;
            Ok(())
        },
    ));
    checks.push(run(
        "Local unlock with the password recovers AK (LK)",
        ChipOperation,
        || local_unlock_with(dir, password, Interaction::NonInteractive),
    ));
    checks.push(run(
        "Stored signature verifies in software",
        Control,
        || {
            ecdsa_p256::verify(
                &read_public_key(dir, DK_SIG_PUB)?,
                SIGNED_MESSAGE,
                &read(dir, SIG_RS)?,
            )?;
            Ok(())
        },
    ));
    checks
}

// The cross-OS seal-and-open matrix (PLAN.md section 9; M0 exit criterion 1). The file format
// is `arg_spike_hpke_core::xos`, shared by the three probes; the procedure is in
// docs/m0/manual-tests.md.

/// Parses a recipient public key given as hex: 130 hex digits (65-byte uncompressed SEC1),
/// either case, surrounding whitespace ignored. Validation as a P-256 point is left to the
/// sealers, which refuse an invalid key.
pub fn parse_public_key_hex(text: &str) -> Result<Vec<u8>, BoxError> {
    let text = text.trim();
    if text.len() != 2 * PUBLIC_KEY_LEN || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "expected {} hex digits (65-byte uncompressed SEC1 public key), got {} characters",
            2 * PUBLIC_KEY_LEN,
            text.len()
        )
        .into());
    }
    let digits = text.as_bytes();
    let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
    for pair in digits.chunks(2) {
        let pair = std::str::from_utf8(pair).expect("ASCII hex digits");
        out.push(u8::from_str_radix(pair, 16).expect("checked hex digits"));
    }
    Ok(out)
}

/// Reads a recipient public key from a file: exactly 65 raw bytes (as `make-state` writes
/// `dk_enc.pub`), or text holding 130 hex digits.
pub fn read_public_key_file(path: &Path) -> Result<Vec<u8>, BoxError> {
    let bytes = fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    if bytes.len() == PUBLIC_KEY_LEN && bytes[0] == 0x04 {
        return Ok(bytes);
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("{}: neither 65 raw bytes nor hex text", path.display()))?;
    parse_public_key_hex(&text)
}

/// Seals [`xos::PLAINTEXT`] to `recipient` twice, once with the Rust `hpke` crate
/// ([`xos::seal`]) and once with CryptoKit's software `HPKE.Sender`
/// ([`crate::se::software_hpke_seal`] with [`xos::INFO`] and [`xos::AAD`]), and writes each as a
/// new `xos` file in `out_dir` (created 0700 if missing; existing files are never overwritten).
/// Each file is read back and parsed before this returns. Uses no Secure Enclave key.
pub fn seal_xos(recipient: &[u8], out_dir: &Path) -> Result<Vec<(Sealer, PathBuf)>, BoxError> {
    create_dir(out_dir)?;
    let rust = xos::seal(recipient).map_err(|e| format!("Rust hpke seal: {e}"))?;
    let (enc, ct) = crate::se::software_hpke_seal(recipient, xos::INFO, xos::AAD, xos::PLAINTEXT)
        .map_err(|e| format!("CryptoKit seal: {e}"))?;
    let cryptokit = SealedMessage::from_external(Sealer::CryptoKit, recipient, &enc, &ct)
        .map_err(|e| format!("CryptoKit output: {e}"))?;
    let mut written = Vec::new();
    for msg in [rust, cryptokit] {
        let path = msg
            .write_new(out_dir)
            .map_err(|e| format!("writing {}: {e}", msg.file_name()))?;
        let text = fs::read_to_string(&path)?;
        if SealedMessage::from_json(&text).as_ref() != Ok(&msg) {
            return Err(format!("{} does not read back as written", path.display()).into());
        }
        written.push((msg.sealer, path));
    }
    Ok(written)
}

/// What [`open_xos`] found for one file.
#[derive(Debug)]
pub enum XosOutcome {
    /// The file does not parse as an `xos` message. Counted as a failure.
    Malformed(String),
    /// Addressed to another key. Not opened, not counted.
    NotForThisKey,
    /// Addressed to this `DK_enc`. Each result is `Ok` when the check passed.
    Opened {
        /// SE raw Z + `external_z::open_with`, then the plaintext check (the product path).
        external_z: Result<(), String>,
        /// CryptoKit `HPKE.Recipient` with the SE key, then the plaintext check (cross-check).
        cryptokit: Result<(), String>,
        /// The copy with one ciphertext bit flipped is refused with `OpenFailed` (external-Z).
        tampered_refused: Result<(), String>,
    },
}

/// One file seen by [`open_xos`].
#[derive(Debug)]
pub struct XosResult {
    pub file: PathBuf,
    /// `sealer` and `sealing_os` from the file, when it parsed.
    pub sealer: Option<String>,
    pub sealing_os: Option<String>,
    pub outcome: XosOutcome,
}

impl XosResult {
    /// Whether this file counts as a failure: malformed, or addressed here and any check failed.
    pub fn failed(&self) -> bool {
        match &self.outcome {
            XosOutcome::Malformed(_) => true,
            XosOutcome::NotForThisKey => false,
            XosOutcome::Opened {
                external_z,
                cryptokit,
                tampered_refused,
            } => external_z.is_err() || cryptokit.is_err() || tampered_refused.is_err(),
        }
    }
}

/// Opens, inside this Mac's SE, every `xos` file in `msg_dir` addressed to the kept `DK_enc` of
/// the `make-state` directory `state_dir`. The recipient key is the pinned `dk_enc.pub`, never
/// one read back from the blob. Every SE call is non-interactive (`make-state` keys have no
/// access control).
pub fn open_xos(state_dir: &Path, msg_dir: &Path) -> Result<Vec<XosResult>, BoxError> {
    let dk_enc = stored_key(state_dir, KeyKind::KeyAgreement, DK_ENC_BLOB, DK_ENC_PUB)?;
    let agreement = SeKeyAgreement {
        key: &dk_enc,
        interaction: Interaction::NonInteractive,
    };
    let entries =
        xos::read_dir(msg_dir).map_err(|e| format!("reading {}: {e}", msg_dir.display()))?;
    let mut results = Vec::with_capacity(entries.len());
    for (file, parsed) in entries {
        let msg = match parsed {
            Ok(msg) => msg,
            Err(e) => {
                results.push(XosResult {
                    file,
                    sealer: None,
                    sealing_os: None,
                    outcome: XosOutcome::Malformed(e.to_string()),
                });
                continue;
            }
        };
        let outcome = if msg.recipient_public_key != dk_enc.public_key() {
            XosOutcome::NotForThisKey
        } else {
            let external_z = msg.open_with(&agreement).map_err(|e| format!("{e:?}"));
            let cryptokit = dk_enc
                .hpke_open(
                    &msg.enc,
                    xos::INFO,
                    xos::AAD,
                    &msg.ciphertext,
                    Interaction::NonInteractive,
                )
                .map_err(|e| e.to_string())
                .and_then(|pt| {
                    if msg.plaintext_matches(&pt) {
                        Ok(())
                    } else {
                        Err("opened, but not to the fixed plaintext".to_string())
                    }
                });
            let tampered_refused = match msg.tampered().open_with(&agreement) {
                Err(xos::OpenError::Open(external_z::OpenWithError::Hpke(
                    arg_spike_hpke_core::Error::OpenFailed,
                ))) => Ok(()),
                Err(e) => Err(format!("refused, but with {e:?} instead of OpenFailed")),
                Ok(()) => Err("the tampered copy opened".to_string()),
            };
            XosOutcome::Opened {
                external_z,
                cryptokit,
                tampered_refused,
            }
        };
        results.push(XosResult {
            file,
            sealer: Some(msg.sealer.as_str().to_string()),
            sealing_os: Some(msg.sealing_os.clone()),
            outcome,
        });
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    //! No Secure Enclave needed.
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "arg-macos-se-state-{name}-{}-{nanos}",
            std::process::id()
        ))
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn files_are_user_only() {
        let parent = scratch("modes");
        let dir = parent.join("state");
        create_dir(&dir).unwrap();
        assert_eq!(mode(&parent), DIR_MODE, "created parent directory");
        assert_eq!(mode(&dir), DIR_MODE, "created directory");

        write(&dir, "new", b"one").unwrap();
        assert_eq!(mode(&dir.join("new")), FILE_MODE, "new file");

        // An existing world-readable file is tightened and fully replaced.
        let old = dir.join("old");
        fs::write(&old, b"a longer old content").unwrap();
        fs::set_permissions(&old, fs::Permissions::from_mode(0o644)).unwrap();
        write(&dir, "old", b"new").unwrap();
        assert_eq!(mode(&old), FILE_MODE, "rewritten file");
        assert_eq!(fs::read(&old).unwrap(), b"new");

        fs::remove_dir_all(&parent).unwrap();
    }

    #[test]
    fn public_key_hex_parsing() {
        let kp = hpke_suite::generate_key_pair();
        let hex = crate::hex(&kp.public_key);
        assert_eq!(parse_public_key_hex(&hex).unwrap(), kp.public_key);
        assert_eq!(
            parse_public_key_hex(&format!("  {}\n", hex.to_uppercase())).unwrap(),
            kp.public_key
        );
        assert!(parse_public_key_hex(&hex[2..]).is_err(), "too short");
        assert!(
            parse_public_key_hex(&format!("{hex}00")).is_err(),
            "too long"
        );
        let mut not_hex = hex.clone();
        not_hex.replace_range(129..130, "g");
        assert!(parse_public_key_hex(&not_hex).is_err(), "not hex");

        let dir = scratch("pubfile");
        create_dir(&dir).unwrap();
        write(&dir, "raw.pub", &kp.public_key).unwrap();
        write(&dir, "hex.txt", format!("{hex}\n").as_bytes()).unwrap();
        assert_eq!(
            read_public_key_file(&dir.join("raw.pub")).unwrap(),
            kp.public_key
        );
        assert_eq!(
            read_public_key_file(&dir.join("hex.txt")).unwrap(),
            kp.public_key
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}

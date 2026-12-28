//! Safe wrappers over the Swift shim (`swift/ArgSE.swift`), which forwards to CryptoKit.
//!
//! Keys are never stored in the keychain. [`SeKey`] holds the `dataRepresentation` blob and the
//! public key; every private-key operation hands the blob back to the Secure Enclave.
//!
//! Prompts: keys created with [`Access::None`] never prompt. Keys created with
//! [`Access::UserPresence`] or [`Access::BiometryCurrentSet`] are expected to prompt (Touch ID,
//! or for `.userPresence` also the login password) on every private-key use; whether
//! [`Interaction::NonInteractive`] suppresses that prompt is manual test A. Automated tests only
//! ever create such keys; loading and using them is left to the manual tests
//! (docs/m0/manual-tests.md).
//!
//! Every shim function runs inside an autorelease pool that it drains before returning
//! (swift/ArgSE.swift), so these wrappers can be called from any Rust thread.

#![allow(unsafe_code)]

use arg_spike_hpke_core::{DH_LEN, PUBLIC_KEY_LEN, external_z};
use zeroize::Zeroizing;

// The C ABI exported by swift/ArgSE.swift with @_cdecl. Swift `Int` is `isize` here.
unsafe extern "C" {
    fn arg_se_is_available() -> i32;
    fn arg_se_hpke_available() -> i32;
    fn arg_se_last_error(out: *mut u8, capacity: isize) -> isize;
    fn arg_se_create_key(
        kind: i32,
        access: i32,
        blob_out: *mut u8,
        blob_capacity: isize,
        blob_len: *mut isize,
        public_out: *mut u8,
    ) -> i32;
    fn arg_se_public_key(
        kind: i32,
        blob: *const u8,
        blob_len: isize,
        interaction: i32,
        public_out: *mut u8,
    ) -> i32;
    fn arg_se_ecdh_z(
        blob: *const u8,
        blob_len: isize,
        peer: *const u8,
        peer_len: isize,
        interaction: i32,
        z_out: *mut u8,
    ) -> i32;
    fn arg_se_sign(
        blob: *const u8,
        blob_len: isize,
        message: *const u8,
        message_len: isize,
        interaction: i32,
        raw_out: *mut u8,
        der_out: *mut u8,
        der_capacity: isize,
        der_len: *mut isize,
    ) -> i32;
    fn arg_se_hpke_open(
        blob: *const u8,
        blob_len: isize,
        enc: *const u8,
        enc_len: isize,
        info: *const u8,
        info_len: isize,
        aad: *const u8,
        aad_len: isize,
        ct: *const u8,
        ct_len: isize,
        interaction: i32,
        pt_out: *mut u8,
        pt_capacity: isize,
        pt_len: *mut isize,
    ) -> i32;
    fn arg_sw_hpke_seal(
        pk: *const u8,
        pk_len: isize,
        info: *const u8,
        info_len: isize,
        aad: *const u8,
        aad_len: isize,
        pt: *const u8,
        pt_len: isize,
        enc_out: *mut u8,
        ct_out: *mut u8,
        ct_capacity: isize,
        ct_len: *mut isize,
    ) -> i32;
    fn arg_sw_private_key_parsers(bytes: *const u8, len: isize) -> i32;
}

/// Which CryptoKit Secure Enclave key type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// `SecureEnclave.P256.KeyAgreement.PrivateKey` (`DK_enc`, `LK`).
    KeyAgreement = 0,
    /// `SecureEnclave.P256.Signing.PrivateKey` (`DK_sig`).
    Signing = 1,
}

/// Access control set when the key is created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// CryptoKit's default: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, no flags. Usable
    /// by the user's processes whenever the user has logged in once since boot. Never prompts.
    None = 0,
    /// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with `[.privateKeyUsage, .userPresence]`:
    /// Touch ID or the login password for every private-key use.
    UserPresence = 1,
    /// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with
    /// `[.privateKeyUsage, .biometryCurrentSet]`: the access control docs/spec/07-platform-keys.md
    /// section 3.1 gives `LK` and `BK` when Touch ID is enrolled. Per Apple's documentation, Touch
    /// ID with the fingers enrolled at creation, no password fallback, and the key is invalidated
    /// when a finger is added or removed; none of that is observed yet (manual test A).
    BiometryCurrentSet = 2,
}

/// Whether an operation may show authentication UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interaction {
    /// No `LAContext` (CryptoKit's default behaviour).
    Default = 0,
    /// An `LAContext` with `interactionNotAllowed = true`: fail instead of prompting.
    NonInteractive = 1,
    /// An `LAContext` that may prompt (manual test only).
    MayPrompt = 2,
}

/// Error categories returned by the shim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// Null pointer or bad argument.
    Argument,
    /// Output buffer too small (handled internally by retrying).
    Buffer,
    /// No Secure Enclave, or CryptoKit HPKE missing (macOS < 14).
    Unavailable,
    /// The SE refused the blob: not created by this SE, or modified.
    KeyLoad,
    /// CryptoKit refused a peer public key or `enc`.
    PublicKey,
    /// The SE operation failed (includes refused or impossible authentication).
    Operation,
    /// HPKE open failed authentication.
    Open,
    /// Key creation failed.
    Create,
    /// A code the Rust side does not know.
    Unknown(i32),
}

impl ErrorCode {
    fn from_raw(code: i32) -> Self {
        match code {
            -1 => Self::Argument,
            -2 => Self::Buffer,
            -3 => Self::Unavailable,
            -4 => Self::KeyLoad,
            -5 => Self::PublicKey,
            -6 => Self::Operation,
            -7 => Self::Open,
            -8 => Self::Create,
            other => Self::Unknown(other),
        }
    }
}

/// An error from the shim with CryptoKit's description of the cause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeError {
    pub code: ErrorCode,
    pub message: String,
}

impl core::fmt::Display for SeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for SeError {}

fn last_error() -> String {
    let mut buf = vec![0u8; 1024];
    // SAFETY: `buf` is valid for writes of `buf.len()` bytes; the shim writes at most that many.
    let full = unsafe { arg_se_last_error(buf.as_mut_ptr(), buf.len() as isize) };
    buf.truncate((full.max(0) as usize).min(buf.len()));
    String::from_utf8_lossy(&buf).into_owned()
}

fn check(code: i32) -> Result<(), SeError> {
    if code == 0 {
        Ok(())
    } else {
        Err(SeError {
            code: ErrorCode::from_raw(code),
            message: last_error(),
        })
    }
}

/// Pointer and length for an input slice. A Rust slice pointer is never null, and the shim
/// treats length 0 as the empty input whatever the pointer.
fn raw(bytes: &[u8]) -> (*const u8, isize) {
    (bytes.as_ptr(), bytes.len() as isize)
}

/// Calls a shim function that writes a variable-length output, retrying once with the exact
/// size if the first buffer was too small.
fn with_output(
    initial: usize,
    mut call: impl FnMut(*mut u8, isize, *mut isize) -> i32,
) -> Result<Vec<u8>, SeError> {
    let mut capacity = initial;
    for _ in 0..2 {
        let mut buf = vec![0u8; capacity];
        let mut len: isize = 0;
        let code = call(buf.as_mut_ptr(), buf.len() as isize, &mut len);
        if code == -2 && len as usize > capacity {
            capacity = len as usize;
            continue;
        }
        check(code)?;
        buf.truncate(len as usize);
        return Ok(buf);
    }
    Err(SeError {
        code: ErrorCode::Buffer,
        message: "output size changed between calls".into(),
    })
}

/// Whether this Mac has a Secure Enclave CryptoKit can use.
pub fn is_available() -> bool {
    // SAFETY: no arguments; reads a CryptoKit property.
    unsafe { arg_se_is_available() == 1 }
}

/// Whether CryptoKit HPKE exists on this OS (macOS 14+) and completes a software round trip
/// (`HPKE.Sender` seal, `HPKE.Recipient` open, fresh software P-256 key) with the ARG-S1 suite.
/// It does not show interoperability with the Rust `hpke` crate (tests t1, t2b do) and does not
/// use the Secure Enclave.
pub fn hpke_available() -> bool {
    // SAFETY: no arguments.
    unsafe { arg_se_hpke_available() == 1 }
}

/// A Secure Enclave key, held as its `dataRepresentation` blob plus its public key.
#[derive(Clone, Debug)]
pub struct SeKey {
    kind: KeyKind,
    blob: Vec<u8>,
    public_key: [u8; PUBLIC_KEY_LEN],
}

/// An SE signature in both encodings CryptoKit returns.
#[derive(Clone, Debug)]
pub struct SeSignature {
    /// r‖s, 64 bytes, exactly as CryptoKit's `rawRepresentation` (S not normalized).
    pub raw: [u8; 64],
    /// ASN.1 DER, as CryptoKit's `derRepresentation`.
    pub der: Vec<u8>,
}

impl SeKey {
    /// Creates a new key inside the Secure Enclave. Has not prompted for any `access` value on
    /// the M1 (t0, t8).
    pub fn create(kind: KeyKind, access: Access) -> Result<Self, SeError> {
        let mut public_key = [0u8; PUBLIC_KEY_LEN];
        let blob = with_output(1024, |out, cap, len| {
            // SAFETY: `out` is valid for `cap` bytes, `len` for one isize, `public_key` for 65.
            unsafe {
                arg_se_create_key(
                    kind as i32,
                    access as i32,
                    out,
                    cap,
                    len,
                    public_key.as_mut_ptr(),
                )
            }
        })?;
        Ok(Self {
            kind,
            blob,
            public_key,
        })
    }

    /// Loads a blob into the Secure Enclave and reads its public key. Fails for a malformed
    /// blob (t9). A modified blob still loads and reports the public key written into it (t5,
    /// t5b), so success proves nothing about the key; only a private-key operation does.
    pub fn from_blob(
        kind: KeyKind,
        blob: Vec<u8>,
        interaction: Interaction,
    ) -> Result<Self, SeError> {
        let mut public_key = [0u8; PUBLIC_KEY_LEN];
        let (ptr, len) = raw(&blob);
        // SAFETY: `ptr` is valid for `len` bytes; `public_key` is valid for 65 bytes.
        check(unsafe {
            arg_se_public_key(
                kind as i32,
                ptr,
                len,
                interaction as i32,
                public_key.as_mut_ptr(),
            )
        })?;
        Ok(Self {
            kind,
            blob,
            public_key,
        })
    }

    /// Wraps a blob and a stored public key without asking the SE. Nothing is checked until the
    /// first private-key operation, which is then the only SE call (and the only possible prompt).
    pub fn from_parts_unchecked(
        kind: KeyKind,
        blob: Vec<u8>,
        public_key: [u8; PUBLIC_KEY_LEN],
    ) -> Self {
        Self {
            kind,
            blob,
            public_key,
        }
    }

    pub fn kind(&self) -> KeyKind {
        self.kind
    }

    /// The `dataRepresentation` blob, as written to disk.
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// The 65-byte uncompressed SEC1 (x9.63) public key.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.public_key
    }

    /// Raw ECDH: Z = x(sk_SE · peer), 32 bytes big-endian, no KDF. `peer` goes to CryptoKit
    /// unchecked (any length), so tests can see what CryptoKit itself accepts. Production code
    /// calls `arg_spike_hpke_core::validate_public_key` first. [`SeKeyAgreement`] does not
    /// validate either: it forwards `peer` here, and `arg_spike_hpke_core::external_z::open_with`
    /// is what validates `enc` before calling it (tests/se.rs, t4).
    pub fn ecdh_z(
        &self,
        peer: &[u8],
        interaction: Interaction,
    ) -> Result<Zeroizing<[u8; DH_LEN]>, SeError> {
        let mut z = Zeroizing::new([0u8; DH_LEN]);
        let (blob, blob_len) = raw(&self.blob);
        let (peer_ptr, peer_len) = raw(peer);
        // SAFETY: inputs valid for their lengths; `z` valid for 32 bytes.
        check(unsafe {
            arg_se_ecdh_z(
                blob,
                blob_len,
                peer_ptr,
                peer_len,
                interaction as i32,
                z.as_mut_ptr(),
            )
        })?;
        Ok(z)
    }

    /// ECDSA P-256 over SHA-256(message), inside the Secure Enclave.
    pub fn sign(&self, message: &[u8], interaction: Interaction) -> Result<SeSignature, SeError> {
        let mut raw_sig = [0u8; 64];
        let (blob, blob_len) = raw(&self.blob);
        let (msg, msg_len) = raw(message);
        let der = with_output(80, |out, cap, len| {
            // SAFETY: inputs valid for their lengths; `raw_sig` 64 bytes; `out` `cap` bytes.
            unsafe {
                arg_se_sign(
                    blob,
                    blob_len,
                    msg,
                    msg_len,
                    interaction as i32,
                    raw_sig.as_mut_ptr(),
                    out,
                    cap,
                    len,
                )
            }
        })?;
        Ok(SeSignature { raw: raw_sig, der })
    }

    /// HPKE single-shot open (base mode, ARG-S1 suite) with CryptoKit's `HPKE.Recipient` and this
    /// SE key. `enc` goes to CryptoKit unchecked (any length).
    pub fn hpke_open(
        &self,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        interaction: Interaction,
    ) -> Result<Zeroizing<Vec<u8>>, SeError> {
        let (blob, blob_len) = raw(&self.blob);
        let (enc_ptr, enc_len) = raw(enc);
        let (info_ptr, info_len) = raw(info);
        let (aad_ptr, aad_len) = raw(aad);
        let (ct_ptr, ct_len) = raw(ciphertext);
        let initial = ciphertext.len().max(1);
        let pt = with_output(initial, |out, cap, len| {
            // SAFETY: every input pointer is valid for its length; `out` for `cap` bytes.
            unsafe {
                arg_se_hpke_open(
                    blob,
                    blob_len,
                    enc_ptr,
                    enc_len,
                    info_ptr,
                    info_len,
                    aad_ptr,
                    aad_len,
                    ct_ptr,
                    ct_len,
                    interaction as i32,
                    out,
                    cap,
                    len,
                )
            }
        })?;
        Ok(Zeroizing::new(pt))
    }
}

/// [`external_z::KeyAgreement`] over an SE key: the chip returns Z, `arg-spike-hpke-core` does
/// the rest of the HPKE open.
pub struct SeKeyAgreement<'a> {
    pub key: &'a SeKey,
    pub interaction: Interaction,
}

impl external_z::KeyAgreement for SeKeyAgreement<'_> {
    type Error = SeError;

    fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.key.public_key
    }

    fn ecdh_z(&self, peer: &[u8; PUBLIC_KEY_LEN]) -> Result<Zeroizing<[u8; DH_LEN]>, SeError> {
        self.key.ecdh_z(peer, self.interaction)
    }
}

/// Interop data point: CryptoKit's software `HPKE.Sender` seals to `recipient_public_key` with
/// the ARG-S1 suite. Returns `(enc, ciphertext)`.
pub fn software_hpke_seal(
    recipient_public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; PUBLIC_KEY_LEN], Vec<u8>), SeError> {
    let mut enc = [0u8; PUBLIC_KEY_LEN];
    let (pk, pk_len) = raw(recipient_public_key);
    let (info_ptr, info_len) = raw(info);
    let (aad_ptr, aad_len) = raw(aad);
    let (pt_ptr, pt_len) = raw(plaintext);
    let ct = with_output(plaintext.len() + 16, |out, cap, len| {
        // SAFETY: inputs valid for their lengths; `enc` 65 bytes; `out` `cap` bytes.
        unsafe {
            arg_sw_hpke_seal(
                pk,
                pk_len,
                info_ptr,
                info_len,
                aad_ptr,
                aad_len,
                pt_ptr,
                pt_len,
                enc.as_mut_ptr(),
                out,
                cap,
                len,
            )
        }
    })?;
    Ok((enc, ct))
}

/// Bit mask of the CryptoKit software P-256 private-key parsers that accept `bytes`:
/// 1 raw scalar, 2 x9.63, 4 DER (SEC1 or PKCS#8), 8 PEM. 0 = none.
pub fn software_private_key_parsers(bytes: &[u8]) -> i32 {
    let (ptr, len) = raw(bytes);
    // SAFETY: `ptr` valid for `len` bytes.
    unsafe { arg_sw_private_key_parsers(ptr, len) }
}

//! macOS: Secure Enclave keys (`0x0004`, 07 section 3.1) and, on Macs without one, Keychain
//! items (`0x0102`, 07 section 3.11), through the Swift shim `swift/ArgPlatform.swift`.

#![allow(unsafe_code)]

use arg_crypto::Secret;
use arg_crypto::label::SigLabel;
use zeroize::Zeroizing;

use crate::keystore::{Keystore, SecretStore};
use crate::{Backend, Error, KeyRole, KeyStorage, RawSignature};

// The shim's return codes (swift/ArgPlatform.swift).
const OK: i32 = 0;
const ERR_ARGUMENT: i32 = -1;
const ERR_BUFFER: i32 = -2;
const ERR_NO_ENCLAVE: i32 = -3;
const ERR_CORRUPT: i32 = -4;
const ERR_NOT_FOUND: i32 = -6;
const ERR_REFUSED: i32 = -8;

// Swift `Int` is `isize`; Swift `Int32` is `i32`.
unsafe extern "C" {
    fn arg_se_is_available() -> i32;
    fn arg_se_create_key(
        kind: i32,
        blob_out: *mut u8,
        blob_capacity: isize,
        blob_length: *mut isize,
        public_out: *mut u8,
    ) -> i32;
    fn arg_se_sign(
        blob: *const u8,
        blob_length: isize,
        message: *const u8,
        message_length: isize,
        raw_out: *mut u8,
    ) -> i32;
    fn arg_se_ecdh_z(
        blob: *const u8,
        blob_length: isize,
        peer: *const u8,
        peer_length: isize,
        z_out: *mut u8,
    ) -> i32;
    fn arg_kc_put(name: *const u8, name_length: isize, secret: *const u8) -> i32;
    fn arg_kc_get(name: *const u8, name_length: isize, out: *mut u8) -> i32;
    fn arg_kc_delete(name: *const u8, name_length: isize) -> i32;
    fn arg_platform_last_error(out: *mut u8, capacity: isize) -> isize;
}

/// Maps a shim code to a failure class (07 section 3.18). "Lost" needs proof: no Secure Enclave
/// on a `0x0004` device, a blob CryptoKit rejects as corrupt, or a missing or malformed keychain
/// item. Everything else is temporary.
fn class(code: i32) -> Error {
    match code {
        ERR_NO_ENCLAVE | ERR_CORRUPT | ERR_NOT_FOUND => Error::KeyUnavailable,
        ERR_ARGUMENT => Error::Malformed,
        ERR_REFUSED => Error::AuthFailed,
        _ => Error::ChipUnavailable,
    }
}

fn check(code: i32) -> Result<(), Error> {
    if code == OK { Ok(()) } else { Err(class(code)) }
}

fn len(b: &[u8]) -> isize {
    // Slices never exceed isize::MAX bytes.
    b.len() as isize
}

/// The calling thread's last failure reason from the shim, for diagnostics. It never contains
/// key material.
pub fn last_error() -> String {
    let mut buf = vec![0u8; 512];
    // SAFETY: `buf` is valid for writes of `buf.len()` bytes; the shim writes at most that many.
    let n = unsafe { arg_platform_last_error(buf.as_mut_ptr(), len(&buf)) };
    buf.truncate(usize::try_from(n).unwrap_or(0).min(512));
    String::from_utf8_lossy(&buf).into_owned()
}

fn se_available() -> bool {
    // SAFETY: no arguments.
    unsafe { arg_se_is_available() == 1 }
}

/// The best backend on this Mac.
pub(crate) fn detect() -> Result<Box<dyn Backend>, Error> {
    if se_available() {
        Ok(Box::new(SecureEnclave))
    } else {
        Ok(Box::new(Keystore(Keychain)))
    }
}

/// The backend for existing keys.
pub(crate) fn for_storage(storage: KeyStorage) -> Result<Box<dyn Backend>, Error> {
    match storage {
        // 07 section 3.18: `SecureEnclave.isAvailable` false on a `0x0004` device is "lost".
        KeyStorage::SecureEnclave if se_available() => Ok(Box::new(SecureEnclave)),
        KeyStorage::SecureEnclave => Err(Error::KeyUnavailable),
        KeyStorage::Keychain => Ok(Box::new(Keystore(Keychain))),
        _ => Err(Error::Malformed),
    }
}

/// Secure Enclave keys. The reference is `SHA-256(blob) || blob`, where `blob` is the key's
/// `dataRepresentation`; the core keeps it in a user-only file, never in the keychain (07
/// section 3.1).
///
/// Why the hash: CryptoKit aborts the whole process, through a `try!` inside
/// `SEP_P256.swift`, on some damaged blobs (one flipped byte was enough on macOS 26.3, test
/// `damaged_and_swapped_blobs`), instead of throwing. The hash turns accidental damage into
/// [`Error::KeyUnavailable`] before CryptoKit sees the blob. It is not a security control: someone
/// who can rewrite the user's files can recompute it, and could delete the files anyway.
pub(crate) struct SecureEnclave;

fn tagged(blob: &[u8]) -> Vec<u8> {
    [&arg_crypto::hash::h(blob)[..], blob].concat()
}

fn untagged(reference: &[u8]) -> Result<&[u8], Error> {
    if reference.len() <= 32 {
        return Err(Error::KeyUnavailable);
    }
    let (tag, blob) = reference.split_at(32);
    if arg_crypto::hash::h(blob)[..] == *tag {
        Ok(blob)
    } else {
        Err(Error::KeyUnavailable)
    }
}

impl Backend for SecureEnclave {
    fn storage(&self) -> KeyStorage {
        KeyStorage::SecureEnclave
    }

    fn create(&self, _name: &str, role: KeyRole) -> Result<(Vec<u8>, [u8; 65]), Error> {
        // LK and BK: key agreement behind user presence (07 section 3.1).
        let kind = match role {
            KeyRole::Encryption => 0,
            KeyRole::Signing => 1,
            KeyRole::LocalUnlock | KeyRole::QuickUnlock => 2,
        };
        let mut blob = vec![0u8; 1024];
        let mut blob_len: isize = 0;
        let mut public = [0u8; 65];
        // SAFETY: `blob` is valid for `blob.len()` bytes, `blob_len` for one isize and `public`
        // for 65 bytes, all for the duration of the call.
        let code = unsafe {
            arg_se_create_key(
                kind,
                blob.as_mut_ptr(),
                len(&blob),
                &mut blob_len,
                public.as_mut_ptr(),
            )
        };
        if code == ERR_BUFFER {
            // Blobs are 284 to 569 bytes (07 section 3.1); a larger one is unexpected.
            return Err(Error::ChipUnavailable);
        }
        check(code)?;
        blob.truncate(usize::try_from(blob_len).map_err(|_| Error::ChipUnavailable)?);
        Ok((tagged(&blob), public))
    }

    fn sign(&self, reference: &[u8], label: SigLabel, m: &[u8]) -> Result<RawSignature, Error> {
        let reference = untagged(reference)?;
        // CryptoKit hashes internally, so it receives `EncLabel(l) || m` (00 section 3.5).
        let message = [label.encoded().as_slice(), m].concat();
        let mut raw = [0u8; 64];
        // SAFETY: both inputs are valid for their lengths and `raw` for 64 bytes.
        let code = unsafe {
            arg_se_sign(
                reference.as_ptr(),
                len(reference),
                message.as_ptr(),
                len(&message),
                raw.as_mut_ptr(),
            )
        };
        check(code)?;
        Ok(RawSignature {
            r: raw[..32].to_vec(),
            s: raw[32..].to_vec(),
        })
    }

    fn ecdh_z(&self, reference: &[u8], peer: &[u8; 65]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let reference = untagged(reference)?;
        let mut z = Zeroizing::new(vec![0u8; 32]);
        // SAFETY: both inputs are valid for their lengths and `z` for 32 bytes.
        let code = unsafe {
            arg_se_ecdh_z(
                reference.as_ptr(),
                len(reference),
                peer.as_ptr(),
                65,
                z.as_mut_ptr(),
            )
        };
        check(code)?;
        Ok(z)
    }

    fn delete(&self, _reference: &[u8]) -> Result<(), Error> {
        // The key exists only as its blob; deleting it is deleting the core's file (07 section
        // 3.13).
        Ok(())
    }
}

/// The file-based login keychain, for Macs without a Secure Enclave (tier C).
pub(crate) struct Keychain;

impl SecretStore for Keychain {
    fn storage(&self) -> KeyStorage {
        KeyStorage::Keychain
    }

    fn put(&self, name: &str, secret: &Secret<32>) -> Result<(), Error> {
        // SAFETY: `name` is valid for its length and the secret for 32 bytes.
        check(unsafe {
            arg_kc_put(
                name.as_ptr(),
                len(name.as_bytes()),
                secret.expose().as_ptr(),
            )
        })
    }

    fn get(&self, name: &str) -> Result<Secret<32>, Error> {
        let mut out = Zeroizing::new([0u8; 32]);
        // SAFETY: `name` is valid for its length and `out` for 32 bytes.
        check(unsafe { arg_kc_get(name.as_ptr(), len(name.as_bytes()), out.as_mut_ptr()) })?;
        Ok(Secret::new(*out))
    }

    fn delete(&self, name: &str) -> Result<(), Error> {
        // SAFETY: `name` is valid for its length.
        check(unsafe { arg_kc_delete(name.as_ptr(), len(name.as_bytes())) })
    }
}

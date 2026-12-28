//! Tier C on Windows (`0x0101`, 07 section 3.11): each scalar protected with DPAPI in user scope
//! (`CryptProtectData`) and kept in its own file, `%LOCALAPPDATA%\Arg\keystore\<name>.dpapi`.
//!
//! DPAPI user scope stops a plain copy of the files to another machine or account; it does not
//! stop any process running as the user, an administrator, or anyone with the login password.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::PathBuf;

use ::windows::Win32::Foundation::{HLOCAL, LocalFree};
use ::windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use ::windows::core::PCWSTR;
use arg_crypto::Secret;
use zeroize::Zeroize;

use crate::keystore::SecretStore;
use crate::{Error, KeyStorage};

/// A buffer that DPAPI allocated with `LocalAlloc`. Dropping it wipes it if it may hold
/// plaintext, then frees it with `LocalFree`.
struct LocalBuffer {
    blob: CRYPT_INTEGER_BLOB,
    plaintext: bool,
}

impl LocalBuffer {
    fn new(plaintext: bool) -> Self {
        Self {
            blob: CRYPT_INTEGER_BLOB::default(),
            plaintext,
        }
    }

    fn bytes(&self) -> &[u8] {
        if self.blob.pbData.is_null() {
            return &[];
        }
        // SAFETY: DPAPI returned `cbData` bytes at `pbData`, owned by this guard until it drops.
        unsafe { core::slice::from_raw_parts(self.blob.pbData, self.blob.cbData as usize) }
    }
}

impl Drop for LocalBuffer {
    fn drop(&mut self) {
        if self.blob.pbData.is_null() {
            return;
        }
        if self.plaintext {
            // SAFETY: as in `bytes`; nothing else refers to the buffer any more.
            unsafe { core::slice::from_raw_parts_mut(self.blob.pbData, self.blob.cbData as usize) }
                .zeroize();
        }
        // SAFETY: DPAPI allocated the buffer with LocalAlloc; it is freed once, here.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.blob.pbData.cast()))) };
    }
}

/// DPAPI-protected items in files under `%LOCALAPPDATA%\Arg\keystore`.
///
/// The files are user-only by inheritance: `%LOCALAPPDATA%` lies in the user's profile, whose
/// ACL grants the user, SYSTEM and Administrators only, and nothing here changes the ACL of the
/// directories or files created below it (07 section 3.1, rule 4).
pub(super) struct Dpapi {
    dir: PathBuf,
}

impl Dpapi {
    /// The store of the current user. Without an absolute `%LOCALAPPDATA%` there is nowhere to
    /// keep items: [`Error::ChipUnavailable`].
    pub(super) fn open() -> Result<Self, Error> {
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or(Error::ChipUnavailable)?);
        if !base.is_absolute() {
            return Err(Error::ChipUnavailable);
        }
        Ok(Self {
            dir: base.join("Arg").join("keystore"),
        })
    }

    /// The file of item `name`. Names are `arg-<hex>-<role>` (07 section 3.1); anything but
    /// ASCII letters, digits, `-` and `_` could leave the directory, so it is
    /// [`Error::Malformed`].
    fn path(&self, name: &str) -> Result<PathBuf, Error> {
        let ok = !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !ok {
            return Err(Error::Malformed);
        }
        Ok(self.dir.join(format!("{name}.dpapi")))
    }
}

impl SecretStore for Dpapi {
    fn storage(&self) -> KeyStorage {
        KeyStorage::Dpapi
    }

    fn put(&self, name: &str, secret: &Secret<32>) -> Result<(), Error> {
        let path = self.path(name)?;
        let input = CRYPT_INTEGER_BLOB {
            cbData: 32,
            // The API takes a mutable pointer but only reads the input.
            pbData: secret.expose().as_ptr().cast_mut(),
        };
        let mut sealed = LocalBuffer::new(false);
        // SAFETY: `input` describes 32 readable bytes that outlive the call; `sealed.blob` is a
        // valid out parameter, and its buffer is freed by `sealed`'s drop.
        unsafe {
            CryptProtectData(
                &input,
                PCWSTR::null(),
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut sealed.blob,
            )
        }
        .map_err(|_| Error::ChipUnavailable)?;

        fs::create_dir_all(&self.dir).map_err(|_| Error::ChipUnavailable)?;
        // Create-new: an existing item is an error, never overwritten.
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|_| Error::ChipUnavailable)?;
        if file
            .write_all(sealed.bytes())
            .and_then(|()| file.sync_all())
            .is_err()
        {
            drop(file);
            // This call created the file, so removing it removes nothing else.
            let _ = fs::remove_file(&path);
            return Err(Error::ChipUnavailable);
        }
        Ok(())
    }

    fn get(&self, name: &str) -> Result<Secret<32>, Error> {
        let path = self.path(name)?;
        let sealed = match fs::read(&path) {
            Ok(b) => b,
            // 07 section 3.18: a missing item is proof of loss.
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(Error::KeyUnavailable),
            Err(_) => return Err(Error::ChipUnavailable),
        };
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(sealed.len()).map_err(|_| Error::ChipUnavailable)?,
            // The API takes a mutable pointer but only reads the input.
            pbData: sealed.as_ptr().cast_mut(),
        };
        let mut out = LocalBuffer::new(true);
        // SAFETY: `input` describes `sealed`, which outlives the call; `out.blob` is a valid out
        // parameter, and its buffer is wiped and freed by `out`'s drop.
        unsafe {
            CryptUnprotectData(
                &input,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out.blob,
            )
        }
        // 07 section 3.18 lists no DPAPI code as proof of loss: a damaged file, a changed user
        // master key or a profile not loaded all stay temporary [unverified codes].
        .map_err(|_| Error::ChipUnavailable)?;
        // Unprotected, but not 32 bytes: the item is not one this store wrote, so the key it
        // held is gone. The copy is in a wiped `Secret`; `out` is wiped when it drops.
        Secret::from_slice(out.bytes()).map_err(|_| Error::KeyUnavailable)
    }

    fn delete(&self, name: &str) -> Result<(), Error> {
        match fs::remove_file(self.path(name)?) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(_) => Err(Error::ChipUnavailable),
        }
    }
}

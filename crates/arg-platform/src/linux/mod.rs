//! Linux: TPM keys through ESAPI over `/dev/tpmrm0` (`0x0003`, 07 section 3.1) and, where the
//! TPM cannot be used, Secret Service items (`0x0103`, tier C, 07 section 3.11).
//!
//! Neither backend needs `unsafe`: tss-esapi and zbus wrap their FFI and sockets, so the crate's
//! `unsafe_code = "deny"` applies here unchanged.
//!
//! Both backends block the calling thread (TPM commands; D-Bus calls through secret-service's
//! blocking API, which must not run inside an async runtime). The core calls them from a
//! blocking thread.

mod esapi;
mod secret_store;

use crate::keystore::Keystore;
use crate::{Backend, Error, KeyStorage, Probe};

// The TCTI override exists for the swtpm tests only (Cargo.toml, feature `swtpm-tests`). Those
// run as debug builds; this stops an optimized build from carrying it by accident.
#[cfg(all(feature = "swtpm-tests", not(debug_assertions)))]
compile_error!(
    "feature `swtpm-tests` lets the environment choose the TPM; never build it for release"
);

/// The best backend on this machine (07 sections 3.1 and 3.11): the TPM if it can be opened, an
/// ECC P-256 SRK created in it and TPM2_ECDH_ZGen is implemented; else the Secret Service if it
/// answers and has a default collection; else [`Error::NoKeystore`].
///
/// A desktop user outside group `tss` cannot open `/dev/tpmrm0` (platforms.md section 5.2), and
/// Flatpak and Snap block it; such users get tier C.
pub(crate) fn detect() -> Result<Box<dyn Backend>, Error> {
    match esapi::probe() {
        Probe::Usable => return Ok(Box::new(esapi::Esapi)),
        Probe::Temporary => return Err(Error::ChipUnavailable),
        Probe::NoChip => {}
    }
    if secret_store::reachable() {
        Ok(Box::new(Keystore(secret_store::SecretServiceStore)))
    } else {
        Err(Error::NoKeystore)
    }
}

/// The backend for existing keys. Unreachable now is [`Error::ChipUnavailable`] (07 section
/// 3.18): a TPM that cannot be opened, or a session bus or Secret Service that does not answer,
/// proves nothing about the keys.
pub(crate) fn for_storage(storage: KeyStorage) -> Result<Box<dyn Backend>, Error> {
    match storage {
        KeyStorage::Esapi => {
            esapi::connect()?;
            Ok(Box::new(esapi::Esapi))
        }
        KeyStorage::SecretService => {
            secret_store::connect()?;
            Ok(Box::new(Keystore(secret_store::SecretServiceStore)))
        }
        _ => Err(Error::Malformed),
    }
}

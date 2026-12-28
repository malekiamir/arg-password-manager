//! Windows: TPM keys through the Platform Crypto Provider (`0x0001`, 07 section 3.1) and, on
//! machines without a usable TPM, DPAPI-protected scalars (`0x0101`, 07 section 3.11).
//!
//! Ported from the M0 spike spikes/windows-pcp, which was cross-compiled but never run on
//! Windows: the call sequences, byte orders and error codes here are [unverified] until manual
//! test W1 (07 section 5.4).

#![allow(unsafe_code)]

mod blobs;
mod dpapi;
mod pcp;

use crate::keystore::Keystore;
use crate::{Backend, Error, KeyStorage, Probe};

/// The best backend on this machine: the PCP if its probe keys pass the checks of 07 section
/// 3.1, else DPAPI, else [`Error::NoKeystore`] (no `%LOCALAPPDATA%` to keep items in).
pub(crate) fn detect() -> Result<Box<dyn Backend>, Error> {
    match pcp::probe() {
        Probe::Usable => return Ok(Box::new(pcp::Pcp)),
        Probe::Temporary => return Err(Error::ChipUnavailable),
        Probe::NoChip => {}
    }
    match dpapi::Dpapi::open() {
        Ok(store) => Ok(Box::new(Keystore(store))),
        Err(_) => Err(Error::NoKeystore),
    }
}

/// The backend for existing keys. A PCP that cannot be opened now is
/// [`Error::ChipUnavailable`] (07 section 3.18: TBS not reachable is temporary).
pub(crate) fn for_storage(storage: KeyStorage) -> Result<Box<dyn Backend>, Error> {
    match storage {
        KeyStorage::Pcp => {
            pcp::Provider::open()?;
            Ok(Box::new(pcp::Pcp))
        }
        KeyStorage::Dpapi => Ok(Box::new(Keystore(dpapi::Dpapi::open()?))),
        _ => Err(Error::Malformed),
    }
}

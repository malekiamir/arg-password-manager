//! For the lock scan (crates/arg-host/tests/lock_scan.rs): a list of every key that passes through
//! this crate, each XOR a random mask, so that the list itself holds none. Never in the apps.

use std::sync::{Mutex, PoisonError};

/// What a key is, and `key XOR mask`.
type Masked = (&'static str, [u8; 32]);

static LIST: Mutex<Option<([u8; 32], Vec<Masked>)>> = Mutex::new(None);

/// Starts a new list.
pub fn start(mask: [u8; 32]) {
    *LIST.lock().unwrap_or_else(PoisonError::into_inner) = Some((mask, Vec::new()));
}

/// The list so far.
pub fn keys() -> Vec<Masked> {
    let list = LIST.lock().unwrap_or_else(PoisonError::into_inner);
    list.as_ref()
        .map(|(_, all)| all.clone())
        .unwrap_or_default()
}

/// Adds a key of at least 32 bytes, if there is a list.
pub(crate) fn note(name: &'static str, key: &[u8]) {
    if let Some((mask, all)) = &mut *LIST.lock().unwrap_or_else(PoisonError::into_inner) {
        all.push((name, core::array::from_fn(|i| key[i] ^ mask[i])));
    }
}

//! `Mac(l, k, m)`: HMAC-SHA256 of `EncLabel(l) || m` (spec 00 section 2.2).

use hmac::{Hmac, KeyInit, Mac as _};
use sha2::Sha256;

use crate::{Error, label::MacLabel};

fn keyed(label: MacLabel, key: &[u8], m: &[u8]) -> Result<Hmac<Sha256>, Error> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error::Malformed)?;
    mac.update(&label.encoded());
    mac.update(m);
    Ok(mac)
}

/// Computes the 32-byte tag.
pub fn mac(label: MacLabel, key: &[u8], m: &[u8]) -> Result<[u8; 32], Error> {
    Ok(keyed(label, key, m)?.finalize().into_bytes().into())
}

/// Checks a tag in constant time. A wrong tag is `Err(BadSignature)`: callers map it to their
/// section's code.
pub fn verify(label: MacLabel, key: &[u8], m: &[u8], tag: &[u8]) -> Result<(), Error> {
    keyed(label, key, m)?
        .verify_slice(tag)
        .map_err(|_| Error::BadSignature)
}

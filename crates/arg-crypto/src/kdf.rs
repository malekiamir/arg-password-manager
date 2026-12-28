//! `Derive` and `DeriveP256` (spec 00 section 2.2).

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Secret, keys::SoftwareKeyPair, label::KdfLabel};

/// `Derive(l, ikm, salt, ctx, L) = HKDF-Expand(HKDF-Extract(salt, ikm), EncLabel(l) || ctx, L)`.
/// An empty `salt` means 32 zero bytes, which is what HKDF does for an absent salt.
pub fn derive(
    label: KdfLabel,
    ikm: &[u8],
    salt: &[u8],
    ctx: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if len == 0 || len > 8160 {
        return Err(Error::Malformed);
    }
    let hk = Hkdf::<Sha256>::new(if salt.is_empty() { None } else { Some(salt) }, ikm);
    let enc = label.encoded();
    let mut out = Zeroizing::new(vec![0u8; len]);
    hk.expand_multi_info(&[&enc, ctx], &mut out)
        .map_err(|_| Error::Malformed)?;
    Ok(out)
}

/// `Derive` with a 32-byte output, the common case.
pub fn derive32(label: KdfLabel, ikm: &[u8], salt: &[u8], ctx: &[u8]) -> Result<Secret<32>, Error> {
    let out = derive(label, ikm, salt, ctx, 32)?;
    Secret::from_slice(&out)
}

/// `DeriveP256(l, ikm, ctx) = DeriveKeyPair(Derive(l, ikm, "", ctx, 32))` of DHKEM(P-256,
/// HKDF-SHA256), RFC 9180 section 7.1.3.
pub fn derive_p256(label: KdfLabel, ikm: &[u8], ctx: &[u8]) -> Result<SoftwareKeyPair, Error> {
    let seed = derive(label, ikm, &[], ctx, 32)?;
    crate::hpke::derive_key_pair(&seed)
}

/// Raw `HKDF-Extract` with SHA-256, for vectors that list intermediate values (spec 01 section
/// 6.3, items 1 to 3). An empty `salt` means 32 zero bytes.
#[cfg(any(test, feature = "test-vectors"))]
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let (prk, _) = Hkdf::<Sha256>::extract(if salt.is_empty() { None } else { Some(salt) }, ikm);
    Zeroizing::new(prk.to_vec())
}

/// Raw `HKDF-Expand` with SHA-256, for vectors.
#[cfg(any(test, feature = "test-vectors"))]
pub fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| Error::Malformed)?;
    let mut out = Zeroizing::new(vec![0u8; len]);
    hk.expand(info, &mut out).map_err(|_| Error::Malformed)?;
    Ok(out)
}

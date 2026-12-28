//! `AeadSeal` and `AeadOpen`: XChaCha20-Poly1305 with `ad = EncLabel(l) || ctx` and a random
//! 24-byte nonce (spec 00 section 2.2).

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::{Error, Secret, label::AeadLabel};

/// Nonce length.
pub const NONCE_LEN: usize = 24;
/// Tag length.
pub const TAG_LEN: usize = 16;

/// `AeadBox` (spec 00 section 4.4): the nonce and the ciphertext with its tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AeadBox {
    /// Random 24-byte nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext followed by the 16-byte tag.
    pub ciphertext: Vec<u8>,
}

fn ad(label: AeadLabel, ctx: &[u8]) -> Vec<u8> {
    let mut a = label.encoded();
    a.extend_from_slice(ctx);
    a
}

/// `AeadSeal(l, k, ctx, pt)` with a fresh random nonce.
pub fn seal(label: AeadLabel, key: &Secret<32>, ctx: &[u8], pt: &[u8]) -> Result<AeadBox, Error> {
    seal_with_nonce(label, key, ctx, pt, crate::random::array()?)
}

/// As [`seal`] with a caller-chosen nonce. **Vectors only**: a repeated nonce under one key
/// breaks confidentiality and integrity.
#[cfg_attr(not(feature = "test-vectors"), doc(hidden))]
pub fn seal_with_nonce(
    label: AeadLabel,
    key: &Secret<32>,
    ctx: &[u8],
    pt: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<AeadBox, Error> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.expose()).map_err(|_| Error::Malformed)?;
    let mut buf = pt.to_vec();
    cipher
        .encrypt_in_place(&XNonce::from(nonce), &ad(label, ctx), &mut buf)
        .map_err(|_| Error::Malformed)?;
    Ok(AeadBox {
        nonce,
        ciphertext: buf,
    })
}

/// `AeadOpen(l, k, ctx, box)`. Any failure is `DecryptFailed`.
pub fn open(
    label: AeadLabel,
    key: &Secret<32>,
    ctx: &[u8],
    sealed: &AeadBox,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if sealed.ciphertext.len() < TAG_LEN {
        return Err(Error::DecryptFailed);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key.expose()).map_err(|_| Error::Malformed)?;
    let mut buf = Zeroizing::new(sealed.ciphertext.clone());
    cipher
        .decrypt_in_place(&XNonce::from(sealed.nonce), &ad(label, ctx), &mut *buf)
        .map_err(|_| Error::DecryptFailed)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reg;

    #[test]
    fn round_trip_and_binding() {
        let k = Secret::<32>::random().unwrap();
        let b = seal(reg::AEAD_ITEM, &k, b"ctx", b"hello").unwrap();
        assert_eq!(b.ciphertext.len(), 5 + TAG_LEN);
        assert_eq!(&open(reg::AEAD_ITEM, &k, b"ctx", &b).unwrap()[..], b"hello");
        assert_eq!(
            open(reg::AEAD_ITEM, &k, b"ctX", &b),
            Err(Error::DecryptFailed)
        );
        assert_eq!(
            open(reg::AEAD_ITEM_KEY, &k, b"ctx", &b),
            Err(Error::DecryptFailed)
        );
        let mut bad = b.clone();
        bad.nonce[0] ^= 1;
        assert_eq!(
            open(reg::AEAD_ITEM, &k, b"ctx", &bad),
            Err(Error::DecryptFailed)
        );
    }
}

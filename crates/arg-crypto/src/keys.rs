//! P-256 public-key and scalar validation (spec 00 sections 3.3 and 3.4) and software key pairs
//! (tier C keys, Recovery Kit keys, user encryption keys, tests).

use p256::elliptic_curve::sec1::ToSec1Point;
use zeroize::Zeroizing;

use crate::{Error, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, Secret};

/// The P-256 field prime `p`, big-endian.
const P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// Checks a public key as spec 00 section 3.4, item 1 requires, before any library sees it:
/// 65 bytes, first byte `0x04`, `X < p`, `Y < p`, then the curve equation. The last check is
/// RustCrypto's decoder on input that already passed the first three, which the decoder checks
/// again; the spec's concern with that decoder (it accepts compressed points) is excluded here.
pub fn validate_public_key(bytes: &[u8]) -> Result<[u8; PUBLIC_KEY_LEN], Error> {
    let arr: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| Error::Malformed)?;
    if arr[0] != 0x04 || arr[1..33] >= P[..] || arr[33..65] >= P[..] {
        return Err(Error::Malformed);
    }
    p256::PublicKey::from_sec1_bytes(&arr).map_err(|_| Error::Malformed)?;
    Ok(arr)
}

/// Left-pads a big-endian integer of at most 32 bytes to exactly 32 (TPM and CNG outputs,
/// spec 07 sections 3.1 and 3.2). Longer input is refused even if its extra bytes are zero.
pub fn be_to_32(bytes: &[u8]) -> Result<[u8; 32], Error> {
    if bytes.len() > 32 {
        return Err(Error::Malformed);
    }
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    Ok(out)
}

/// A P-256 key pair held in software. The private scalar is wiped on drop.
pub struct SoftwareKeyPair {
    private: Secret<PRIVATE_KEY_LEN>,
    public: [u8; PUBLIC_KEY_LEN],
}

impl SoftwareKeyPair {
    /// Loads a private scalar: exactly 32 bytes (no left-padding of shorter input, spec 00
    /// section 3.4, item 3) in `[1, n-1]`.
    pub fn from_private(bytes: &[u8]) -> Result<Self, Error> {
        let arr: [u8; PRIVATE_KEY_LEN] = bytes.try_into().map_err(|_| Error::Malformed)?;
        let sk = p256::SecretKey::from_bytes(&arr.into()).map_err(|_| Error::Malformed)?;
        let public: [u8; PUBLIC_KEY_LEN] = sk
            .public_key()
            .to_sec1_point(false)
            .as_bytes()
            .try_into()
            .map_err(|_| Error::Malformed)?;
        Ok(Self {
            private: Secret::new(arr),
            public,
        })
    }

    /// A fresh random key pair (rejection sampling over the OS generator).
    pub fn generate() -> Result<Self, Error> {
        loop {
            let s = Secret::<PRIVATE_KEY_LEN>::random()?;
            if let Ok(kp) = Self::from_private(s.expose()) {
                return Ok(kp);
            }
        }
    }

    /// The 65-byte uncompressed public key.
    pub fn public(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }

    /// The private scalar. Only for wrapping it into storage or a chip import.
    pub fn private(&self) -> &Secret<PRIVATE_KEY_LEN> {
        &self.private
    }

    /// ECDH: the x-coordinate `Z` of `sk · peer`. The peer key is validated first.
    pub fn ecdh_z(&self, peer: &[u8; PUBLIC_KEY_LEN]) -> Result<Zeroizing<[u8; 32]>, Error> {
        let peer = validate_public_key(peer)?;
        let peer = p256::PublicKey::from_sec1_bytes(&peer).map_err(|_| Error::Malformed)?;
        let sk = p256::SecretKey::from_bytes(&(*self.private.expose()).into())
            .map_err(|_| Error::Malformed)?;
        let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer.as_affine());
        let mut z = Zeroizing::new([0u8; 32]);
        z.copy_from_slice(shared.raw_secret_bytes());
        Ok(z)
    }
}

impl crate::hpke::KeyAgreement for SoftwareKeyPair {
    type Error = Error;
    fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.public
    }
    fn ecdh_z(&self, peer: &[u8; PUBLIC_KEY_LEN]) -> Result<Zeroizing<[u8; 32]>, Error> {
        SoftwareKeyPair::ecdh_z(self, peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_encodings() {
        let kp = SoftwareKeyPair::generate().unwrap();
        let pk = *kp.public();
        assert!(validate_public_key(&pk).is_ok());
        for prefix in [0x00, 0x02, 0x03, 0x06, 0x07] {
            let mut bad = pk;
            bad[0] = prefix;
            assert_eq!(validate_public_key(&bad), Err(Error::Malformed));
        }
        assert_eq!(validate_public_key(&pk[..64]), Err(Error::Malformed));
        let mut off = pk;
        off[64] ^= 1;
        assert_eq!(validate_public_key(&off), Err(Error::Malformed));
        let mut big = pk;
        big[1..33].copy_from_slice(&P);
        assert_eq!(validate_public_key(&big), Err(Error::Malformed));
    }

    #[test]
    fn scalars_must_be_32_bytes_in_range() {
        assert_eq!(
            SoftwareKeyPair::from_private(&[0u8; 32]).err(),
            Some(Error::Malformed)
        );
        assert_eq!(
            SoftwareKeyPair::from_private(&[1u8; 31]).err(),
            Some(Error::Malformed)
        );
        assert_eq!(
            SoftwareKeyPair::from_private(&[0xffu8; 32]).err(),
            Some(Error::Malformed)
        );
        let mut one = [0u8; 32];
        one[31] = 1;
        assert!(SoftwareKeyPair::from_private(&one).is_ok());
    }
}

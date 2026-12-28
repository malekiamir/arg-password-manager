//! M0 spike: the HPKE building block that the chip spikes (macOS Secure Enclave, Windows TPM,
//! Linux TPM) reuse. Throwaway code (docs/DECISIONS.md E-04).
//!
//! Cipher suite ARG-S1 public-key encryption (docs/DECISIONS.md): HPKE (RFC 9180) base mode with
//! DHKEM(P-256, HKDF-SHA256) `0x0010`, HKDF-SHA256 `0x0001` and ChaCha20Poly1305 `0x0003`.
//!
//! | Module | What it does | Whose code does the cryptography |
//! |---|---|---|
//! | [`hpke_suite`] | Seal, open with a software private key, DeriveKeyPair | The `hpke` crate |
//! | [`external_z`] | Open when the chip returns only the raw ECDH secret Z | **Our composition** of `hkdf`, `sha2` and `chacha20poly1305`; needs external review |
//! | [`ecdsa_p256`] | Verify r‖s signatures with low-S enforced, normalize, DER to r‖s | `p256` and `ecdsa` |
//! | [`xos`] | The cross-OS sealed-message file for the M0 seal-and-open matrix (test tooling) | `hpke_suite` and `external_z` |
//!
//! Terms used throughout:
//! - **Z**: the ECDH shared secret, the 32-byte big-endian x-coordinate of `sk · P`.
//! - **enc**: the sender's ephemeral public key, 65-byte uncompressed SEC1.
//! - **pkRm**: the recipient's public key, 65-byte uncompressed SEC1.
//! - **r‖s**: an ECDSA signature as 32-byte big-endian `r` followed by 32-byte big-endian `s`
//!   (IEEE P1363 format).

#![forbid(unsafe_code)]

pub mod ecdsa_p256;
pub mod external_z;
pub mod hpke_suite;
pub mod xos;

/// HPKE KEM identifier: DHKEM(P-256, HKDF-SHA256). RFC 9180 section 7.1.
pub const KEM_ID: u16 = 0x0010;
/// HPKE KDF identifier: HKDF-SHA256. RFC 9180 section 7.2.
pub const KDF_ID: u16 = 0x0001;
/// HPKE AEAD identifier: ChaCha20Poly1305. RFC 9180 section 7.3.
pub const AEAD_ID: u16 = 0x0003;

/// Length of a serialized P-256 public key and of `enc` (Npk = Nenc = 65).
pub const PUBLIC_KEY_LEN: usize = 65;
/// Length of a serialized P-256 private key (Nsk = 32).
pub const PRIVATE_KEY_LEN: usize = 32;
/// Length of the ECDH shared secret Z for P-256 (Ndh = 32).
pub const DH_LEN: usize = 32;
/// Length of the AEAD tag added to every ciphertext (Nt = 16).
pub const TAG_LEN: usize = 16;

/// Errors from this crate. Messages say nothing about secret values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Not a 65-byte uncompressed SEC1 point on P-256 (wrong length, wrong tag, not on the
    /// curve, or the point at infinity).
    InvalidPublicKey,
    /// Not a 32-byte scalar in `[1, n-1]`.
    InvalidPrivateKey,
    /// An input has the wrong length (for example Z, or `ikm` shorter than 32 bytes).
    InvalidLength,
    /// The ciphertext did not authenticate. A wrong key, tampered `enc`, ciphertext, `info` or
    /// `aad`, or a wrong recipient public key all end here; the cause is not distinguishable.
    OpenFailed,
    /// Sealing failed.
    SealFailed,
    /// The signature is well formed but does not verify.
    InvalidSignature,
    /// The signature has `s > n/2`. Arg accepts only low-S signatures.
    HighS,
    /// The signature bytes are malformed (bad DER, wrong length, `r` or `s` zero or `>= n`).
    InvalidSignatureEncoding,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Error::InvalidPublicKey => "invalid P-256 public key",
            Error::InvalidPrivateKey => "invalid P-256 private key",
            Error::InvalidLength => "input has the wrong length",
            Error::OpenFailed => "HPKE open failed",
            Error::SealFailed => "HPKE seal failed",
            Error::InvalidSignature => "ECDSA signature does not verify",
            Error::HighS => "ECDSA signature is not low-S",
            Error::InvalidSignatureEncoding => "malformed ECDSA signature",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for Error {}

/// Checks that `bytes` is a valid P-256 public key in the only encoding ARG-S1 allows:
/// 65-byte uncompressed SEC1 (`0x04 ‖ x ‖ y`), coordinates in range, on the curve, not the point
/// at infinity. This is the partial public-key validation RFC 9180 section 7.1.4 requires.
///
/// Chip spikes must call this on `enc` before handing it to the chip for ECDH, so that the chip
/// never multiplies its static key by an attacker-chosen invalid point.
pub fn validate_public_key(bytes: &[u8]) -> Result<[u8; PUBLIC_KEY_LEN], Error> {
    let arr: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| Error::InvalidPublicKey)?;
    // Length 65 already excludes compressed (33 bytes) and identity (1 byte) encodings; the tag
    // check excludes anything else a parser might accept at this length.
    if arr[0] != 0x04 {
        return Err(Error::InvalidPublicKey);
    }
    // `from_sec1_bytes` checks the coordinates are field elements and the point is on the curve;
    // a `PublicKey` can never be the identity.
    p256::PublicKey::from_sec1_bytes(&arr).map_err(|_| Error::InvalidPublicKey)?;
    Ok(arr)
}

/// Converts a big-endian unsigned integer given in at most 32 bytes to exactly 32 bytes,
/// left-padding with zeros. A buffer longer than 32 bytes is refused with
/// [`Error::InvalidLength`], even if its extra leading bytes are zero (docs/spec/07-platform-keys.md
/// 3.2.1: "left-pad `r`, `s` to 32 bytes; longer values fail"; 3.2.2 step 3: a Z that is not 32
/// bytes after conversion is `KeyUnavailable`). An empty buffer is the integer 0 and becomes 32
/// zero bytes: x = 0 is a valid P-256 x-coordinate, and `r = 0` or `s = 0` is refused later by
/// the signature range check.
///
/// TPM 2.0 returns ECC coordinates and ECDSA `r`, `s` as sized buffers that may be shorter than
/// 32 bytes [unverified for real TPMs; the M0 TPM spikes must check]. Use this to turn them into
/// the fixed-width values this crate takes. Chip callers map [`Error::InvalidLength`] to
/// `KeyUnavailable`.
pub fn be_bytes_to_32(bytes: &[u8]) -> Result<[u8; 32], Error> {
    if bytes.len() > 32 {
        return Err(Error::InvalidLength);
    }
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn be_bytes_to_32_left_pads_and_refuses_longer_buffers() {
        assert_eq!(be_bytes_to_32(&[1]).unwrap()[31], 1);
        assert_eq!(be_bytes_to_32(&[0u8; 0]).unwrap(), [0u8; 32]);
        let mut short = [0u8; 32];
        short[1..].copy_from_slice(&[0xab; 31]);
        assert_eq!(be_bytes_to_32(&[0xab; 31]).unwrap(), short);
        assert_eq!(be_bytes_to_32(&[0xff; 32]).unwrap(), [0xff; 32]);
        // Longer than 32 bytes fails even when the extra leading bytes are zero (spec 07 3.2.1,
        // 3.2.2 step 3).
        let mut long = vec![0u8, 0u8];
        long.extend_from_slice(&[0xff; 32]);
        assert_eq!(be_bytes_to_32(&long), Err(Error::InvalidLength));
        assert_eq!(be_bytes_to_32(&[0u8; 33]), Err(Error::InvalidLength));
        assert_eq!(be_bytes_to_32(&[1u8; 33]), Err(Error::InvalidLength));
    }
}

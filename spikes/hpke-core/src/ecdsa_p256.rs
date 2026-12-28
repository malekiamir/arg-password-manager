//! ECDSA P-256 with SHA-256 helpers for device signatures (`DK_sig`, PLAN.md 3.1).
//!
//! Arg's wire format for signatures is r‖s (64 bytes) with **low S** (`s <= n/2`, n = group
//! order). Without that rule anyone can turn a valid signature `(r, s)` into a second valid
//! signature `(r, n - s)` for the same message. That matters wherever a signature is hashed or
//! used as an identifier, as in the hash-chained device list, roster and vault logs.
//!
//! The `p256` crate (0.14.0) neither produces nor demands low-S: its `NistP256` sets
//! `NORMALIZE_S = false` (`p256-0.14.0/src/ecdsa.rs`). The chips are not known to produce low-S
//! either [unverified]. So every signer must call [`normalize_low_s`] before sending, and every
//! verifier must use [`verify`] or [`verify_prehash`] here, which refuse high-S.
//!
//! Chip formats [unverified; the chip spikes confirm]: the Secure Enclave through
//! `SecKeyCreateSignature` returns ASN.1 DER (use [`der_to_rs`]); CryptoKit also offers
//! `rawRepresentation` (r‖s); CNG returns r‖s; TPM2_Sign returns `r` and `s` as separate sized
//! buffers (use [`rs_from_components`]).

use p256::ecdsa::{
    Signature, VerifyingKey,
    signature::{Verifier, hazmat::PrehashVerifier},
};
use p256::elliptic_curve::scalar::IsHigh;

use crate::{Error, be_bytes_to_32, validate_public_key};

/// Length of an r‖s signature.
pub const SIGNATURE_LEN: usize = 64;

fn parse_rs(signature: &[u8]) -> Result<Signature, Error> {
    // from_slice: exactly 64 bytes, and r, s each in [1, n-1].
    Signature::from_slice(signature).map_err(|_| Error::InvalidSignatureEncoding)
}

fn to_array(sig: &Signature) -> [u8; SIGNATURE_LEN] {
    let mut out = [0u8; SIGNATURE_LEN];
    out.copy_from_slice(&sig.to_bytes());
    out
}

fn verifying_key(public_key: &[u8]) -> Result<VerifyingKey, Error> {
    let pk = validate_public_key(public_key)?;
    VerifyingKey::from_sec1_bytes(&pk).map_err(|_| Error::InvalidPublicKey)
}

fn reject_high_s(sig: &Signature) -> Result<(), Error> {
    if bool::from(sig.s().is_high()) {
        Err(Error::HighS)
    } else {
        Ok(())
    }
}

/// Verifies an r‖s signature over `SHA-256(message)`. Refuses high-S signatures with
/// [`Error::HighS`] before doing any curve arithmetic.
///
/// `public_key` must be 65-byte uncompressed SEC1.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let vk = verifying_key(public_key)?;
    let sig = parse_rs(signature)?;
    reject_high_s(&sig)?;
    vk.verify(message, &sig)
        .map_err(|_| Error::InvalidSignature)
}

/// As [`verify`], for a caller that already holds `SHA-256(message)`, for example because a TPM
/// signed a digest the caller computed.
pub fn verify_prehash(public_key: &[u8], digest: &[u8; 32], signature: &[u8]) -> Result<(), Error> {
    let vk = verifying_key(public_key)?;
    let sig = parse_rs(signature)?;
    reject_high_s(&sig)?;
    vk.verify_prehash(digest, &sig)
        .map_err(|_| Error::InvalidSignature)
}

/// Whether a well-formed r‖s signature already has low S.
pub fn is_low_s(signature: &[u8]) -> Result<bool, Error> {
    let sig = parse_rs(signature)?;
    Ok(!bool::from(sig.s().is_high()))
}

/// Returns the low-S form of an r‖s signature: `(r, n - s)` if `s > n/2`, else unchanged.
/// Both forms verify against the same key and message; only the low-S one passes [`verify`].
pub fn normalize_low_s(signature: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
    let sig = parse_rs(signature)?;
    Ok(to_array(&sig.normalize_s()))
}

/// Converts an ASN.1 DER `ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`) to r‖s.
/// Strict DER only (the `der` crate's rules). Does not normalize S.
pub fn der_to_rs(der: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
    let sig = Signature::from_der(der).map_err(|_| Error::InvalidSignatureEncoding)?;
    Ok(to_array(&sig))
}

/// Converts r‖s to ASN.1 DER, for OS APIs that verify DER (for example `SecKeyVerifySignature`).
pub fn rs_to_der(signature: &[u8]) -> Result<Vec<u8>, Error> {
    let sig = parse_rs(signature)?;
    Ok(sig.to_der().as_bytes().to_vec())
}

/// Builds r‖s from separate big-endian `r` and `s` of at most 32 bytes each, as a TPM returns
/// them: shorter values are left-padded, longer ones are refused even if their extra leading
/// bytes are zero (docs/spec/07-platform-keys.md 3.2.1). Checks both are in `[1, n-1]`. Does not
/// normalize S.
pub fn rs_from_components(r: &[u8], s: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
    let r = be_bytes_to_32(r).map_err(|_| Error::InvalidSignatureEncoding)?;
    let s = be_bytes_to_32(s).map_err(|_| Error::InvalidSignatureEncoding)?;
    let mut out = [0u8; SIGNATURE_LEN];
    out[..32].copy_from_slice(&r);
    out[32..].copy_from_slice(&s);
    parse_rs(&out)?;
    Ok(out)
}

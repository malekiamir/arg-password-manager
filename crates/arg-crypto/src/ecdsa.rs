//! ECDSA P-256 with SHA-256, fixed `r || s`, low-S (spec 00 section 3.5).

use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use p256::elliptic_curve::scalar::IsHigh;
use sha2::{Digest, Sha256};

use crate::{
    Error, PUBLIC_KEY_LEN, SIGNATURE_LEN, keys::SoftwareKeyPair, keys::validate_public_key,
    label::SigLabel,
};

fn labelled(label: SigLabel, m: &[u8]) -> Vec<u8> {
    let mut out = label.encoded();
    out.extend_from_slice(m);
    out
}

/// Parses `r || s` and applies verification steps 1 and 2: 64 bytes, `r` and `s` in `[1, n-1]`,
/// `s <= (n-1)/2`. Every failure is `BadSignature`.
fn parse_low_s(sig: &[u8]) -> Result<Signature, Error> {
    if sig.len() != SIGNATURE_LEN {
        return Err(Error::BadSignature);
    }
    let s = Signature::from_slice(sig).map_err(|_| Error::BadSignature)?;
    if bool::from(s.s().is_high()) {
        return Err(Error::BadSignature);
    }
    Ok(s)
}

fn verify_message(pk: &[u8; PUBLIC_KEY_LEN], message: &[u8], sig: &[u8]) -> Result<(), Error> {
    let s = parse_low_s(sig)?;
    let pk = validate_public_key(pk)?;
    let vk = VerifyingKey::from_sec1_bytes(&pk).map_err(|_| Error::Malformed)?;
    vk.verify(message, &s).map_err(|_| Error::BadSignature)
}

/// `Verify(pk, l, m, sig)`. The key must come from the verifier's own verified state.
pub fn verify(
    pk: &[u8; PUBLIC_KEY_LEN],
    label: SigLabel,
    m: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    verify_message(pk, &labelled(label, m), sig)
}

/// Verification steps 1 and 2 alone: 64 bytes, `r` and `s` in `[1, n-1]`, low-S. Lets a caller
/// that reports its own code for a failed verification (such as `BadPossession`) still report
/// `BadSignature` for a malformed signature (spec 00 section 11, rule 6).
pub fn is_canonical(sig: &[u8]) -> bool {
    parse_low_s(sig).is_ok()
}

/// `Sign(sk, l, m)` with a software key: RFC 6979 deterministic nonce (spec 00 section 11,
/// rule 4), normalized to low-S, and verified before it is returned (section 3.5, signing
/// step 4).
pub fn sign(kp: &SoftwareKeyPair, label: SigLabel, m: &[u8]) -> Result<[u8; SIGNATURE_LEN], Error> {
    let sk =
        SigningKey::from_bytes(&(*kp.private().expose()).into()).map_err(|_| Error::Malformed)?;
    let message = labelled(label, m);
    let sig: Signature = sk.sign(&message);
    let sig = sig.normalize_s();
    let mut out = [0u8; SIGNATURE_LEN];
    out.copy_from_slice(&sig.to_bytes());
    verify_message(kp.public(), &message, &out)?;
    Ok(out)
}

/// `SHA-256(EncLabel(l) || m)`: what a chip that signs digests receives (TPM2_Sign, CNG
/// `NCryptSignHash`; spec 00 section 3.5, signing step 1).
pub fn chip_digest(label: SigLabel, m: &[u8]) -> [u8; 32] {
    Sha256::digest(labelled(label, m)).into()
}

/// Turns a chip's `r` and `s` (each at most 32 bytes, big-endian) into an accepted signature:
/// left-pad, normalize to low-S, then verify against the key the core pinned (signing steps 2
/// to 4). Works for both digest-signing chips and chips that hash internally (CryptoKit).
pub fn finish_chip_signature(
    pk: &[u8; PUBLIC_KEY_LEN],
    label: SigLabel,
    m: &[u8],
    r: &[u8],
    s: &[u8],
) -> Result<[u8; SIGNATURE_LEN], Error> {
    let mut raw = [0u8; SIGNATURE_LEN];
    raw[..32].copy_from_slice(&crate::keys::be_to_32(r).map_err(|_| Error::BadSignature)?);
    raw[32..].copy_from_slice(&crate::keys::be_to_32(s).map_err(|_| Error::BadSignature)?);
    let sig = Signature::from_slice(&raw)
        .map_err(|_| Error::BadSignature)?
        .normalize_s();
    let mut out = [0u8; SIGNATURE_LEN];
    out.copy_from_slice(&sig.to_bytes());
    verify(pk, label, m, &out)?;
    Ok(out)
}

/// Returns `(r, n - s)` of a signature: used by negative vectors (spec 00 section 11, rule 6).
#[cfg(any(test, feature = "test-vectors"))]
pub fn high_s_variant(sig: &[u8; SIGNATURE_LEN]) -> [u8; SIGNATURE_LEN] {
    use p256::elliptic_curve::ops::Neg;
    let s = Signature::from_slice(sig).expect("valid signature");
    let flipped = Signature::from_scalars(s.r(), s.s().neg()).expect("valid scalars");
    let mut out = [0u8; SIGNATURE_LEN];
    out.copy_from_slice(&flipped.to_bytes());
    out
}

#[cfg(test)]
pub(crate) fn verify_unlabelled(
    pk: &[u8; PUBLIC_KEY_LEN],
    m: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    verify_message(pk, m, sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reg;

    #[test]
    fn sign_verify_low_s_and_binding() {
        let kp = SoftwareKeyPair::generate().unwrap();
        let sig = sign(&kp, reg::SIG_VAULT_WRITE, b"tbs").unwrap();
        verify(kp.public(), reg::SIG_VAULT_WRITE, b"tbs", &sig).unwrap();
        assert_eq!(
            verify(kp.public(), reg::SIG_KEY_WRAP, b"tbs", &sig),
            Err(Error::BadSignature)
        );
        assert_eq!(
            verify(kp.public(), reg::SIG_VAULT_WRITE, b"tbS", &sig),
            Err(Error::BadSignature)
        );
        assert_eq!(
            verify(
                kp.public(),
                reg::SIG_VAULT_WRITE,
                b"tbs",
                &high_s_variant(&sig)
            ),
            Err(Error::BadSignature)
        );
        let mut zero_r = sig;
        zero_r[..32].fill(0);
        assert_eq!(
            verify(kp.public(), reg::SIG_VAULT_WRITE, b"tbs", &zero_r),
            Err(Error::BadSignature)
        );
        // RFC 6979: deterministic.
        assert_eq!(sig, sign(&kp, reg::SIG_VAULT_WRITE, b"tbs").unwrap());
    }

    #[test]
    fn chip_path_normalizes_and_pads() {
        let kp = SoftwareKeyPair::generate().unwrap();
        let sig = sign(&kp, reg::SIG_REQUEST, b"m").unwrap();
        let high = high_s_variant(&sig);
        let r = &high[..32];
        let r_short: &[u8] = if r[0] == 0 { &r[1..] } else { r };
        let out = finish_chip_signature(kp.public(), reg::SIG_REQUEST, b"m", r_short, &high[32..])
            .unwrap();
        assert_eq!(out, sig);
        assert_eq!(
            finish_chip_signature(kp.public(), reg::SIG_REQUEST, b"m", &[0u8; 33], &high[32..]),
            Err(Error::BadSignature)
        );
    }
}

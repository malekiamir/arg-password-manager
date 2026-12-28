//! What CNG's `BCRYPT_KDF_HASH` and `BCRYPT_KDF_HMAC` should return for a P-256 agreement, so
//! step 2 can tell whether the PCP derives from Z inside the provider (finding R2-052).
//!
//! Microsoft Learn, `NCryptDeriveKey` (https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptderivekey;
//! the formulas as quoted by the M0 round-2 review, not re-read for this change):
//! `BCRYPT_KDF_HASH` gives `Hash(KDF_SECRET_PREPEND || Z || KDF_SECRET_APPEND)` and
//! `BCRYPT_KDF_HMAC` gives `HMAC-Hash(KDF_HMAC_KEY, KDF_SECRET_PREPEND || Z || KDF_SECRET_APPEND)`.
//! The Remarks say only `BCRYPT_KDF_RAW_SECRET` returns the secret little-endian, so Z enters
//! these KDFs big-endian [unverified for the PCP; this is what the probe measures].
//!
//! RFC 9180 section 4.1 computes `eae_prk = LabeledExtract("", "eae_prk", Z)` =
//! `HKDF-Extract(salt = "", "HPKE-v1" || suite_id || "eae_prk" || Z)` = HMAC-SHA256 with an
//! all-zero key. So `BCRYPT_KDF_HMAC` with `KDF_HMAC_KEY` = 32 zero bytes (HMAC pads a short key
//! with zeros, so this equals the empty salt) and `KDF_SECRET_PREPEND` = [`EAE_PRK_PREPEND`]
//! returns `eae_prk` itself. If the PCP does that, `DK_enc` could stay in the PCP even where
//! `BCRYPT_KDF_RAW_SECRET` is refused; software would do only the LabeledExpand.
//!
//! No new cryptography: HKDF-Extract and SHA-256 come from the `hkdf` and `sha2` crates (the
//! versions hpke-core uses).

use hkdf::HkdfExtract;
use sha2::{Digest, Sha256};

/// `"HPKE-v1" || "KEM" || I2OSP(0x0010, 2) || "eae_prk"`: 19 bytes,
/// hex `48504b452d76314b454d00106561655f70726b`.
pub const EAE_PRK_PREPEND: [u8; 19] = *b"HPKE-v1KEM\x00\x10eae_prk";

/// The `KDF_HMAC_KEY` the probe passes: 32 zero bytes.
pub const ZERO_HMAC_KEY: [u8; 32] = [0u8; 32];

/// RFC 9180 `eae_prk` for DHKEM(P-256, HKDF-SHA256) from Z (32 bytes, big-endian).
pub fn eae_prk(z: &[u8; 32]) -> [u8; 32] {
    let mut ctx = HkdfExtract::<Sha256>::new(Some(&[]));
    ctx.input_ikm(&EAE_PRK_PREPEND);
    ctx.input_ikm(z);
    let (prk, _) = ctx.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

/// What `BCRYPT_KDF_HASH` with `KDF_HASH_ALGORITHM` = SHA256 and no prepend or append should
/// return: SHA-256(Z).
pub fn sha256_of_z(z: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(z).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use arg_spike_hpke_core::external_z::{KeyAgreement, SoftwareKeyAgreement};
    use hkdf::Hkdf;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn prepend_bytes() {
        assert_eq!(
            crate::report::hex(&EAE_PRK_PREPEND),
            "48504b452d76314b454d00106561655f70726b"
        );
    }

    /// RFC 9180 A.3.1 (DHKEM(P-256, HKDF-SHA256), base mode; the shared secret does not depend
    /// on the AEAD), from spikes/hpke-core/tests/fixtures. Z = ECDH(skEm, pkRm); eae_prk from
    /// this module; then LabeledExpand(eae_prk, "shared_secret", enc || pkRm, 32) must give the
    /// vector's shared_secret.
    #[test]
    fn eae_prk_matches_rfc9180_a31() {
        let sk_em = unhex("4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb");
        let pk_rm = unhex(
            "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
        );
        let enc = unhex(
            "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
        );
        let shared = unhex("c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8");
        let pk_r: [u8; 65] = pk_rm.clone().try_into().unwrap();
        let z = SoftwareKeyAgreement::from_private_key(&sk_em)
            .unwrap()
            .ecdh_z(&pk_r)
            .unwrap();
        let prk = eae_prk(&z);
        let hk = Hkdf::<Sha256>::from_prk(&prk).unwrap();
        let mut out = [0u8; 32];
        let len = 32u16.to_be_bytes();
        hk.expand_multi_info(
            &[
                &len,
                b"HPKE-v1",
                b"KEM\x00\x10",
                b"shared_secret",
                &enc,
                &pk_rm,
            ],
            &mut out,
        )
        .unwrap();
        assert_eq!(out.to_vec(), shared);
    }

    /// HMAC with a 32-byte zero key equals HKDF-Extract with an empty salt, which is why the
    /// probe can pass an explicit zero `KDF_HMAC_KEY`.
    #[test]
    fn zero_key_equals_empty_salt() {
        let z = [0x5Au8; 32];
        let mut a = HkdfExtract::<Sha256>::new(Some(&ZERO_HMAC_KEY));
        a.input_ikm(&EAE_PRK_PREPEND);
        a.input_ikm(&z);
        assert_eq!(a.finalize().0[..], eae_prk(&z)[..]);
        assert_eq!(sha256_of_z(&z).to_vec(), Sha256::digest(z).to_vec());
    }
}

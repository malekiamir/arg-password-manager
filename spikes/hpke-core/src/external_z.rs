//! HPKE open when only the raw ECDH shared secret Z is available.
//!
//! ```text
//! +--------------------------------------------------------------------------------------+
//! | OUR OWN COMPOSITION. NEEDS EXTERNAL REVIEW BEFORE ANY PRODUCT USE (PLAN.md 3.7).     |
//! | It re-implements, on top of vetted primitives, the parts of RFC 9180 that the `hpke` |
//! | crate does not expose: DHKEM ExtractAndExpand (section 4.1) and KeySchedule for      |
//! | mode_base (section 5.1), followed by one AEAD open with sequence number 0 (5.2).     |
//! | Primitives used: HKDF-SHA256 (`hkdf` + `sha2`), ChaCha20Poly1305                     |
//! | (`chacha20poly1305`), P-256 point validation and software ECDH (`p256`).             |
//! +--------------------------------------------------------------------------------------+
//! ```
//!
//! Why it exists: on Windows and Linux the TPM computes `Z = x(sk · enc)` and returns Z, never
//! the private key. The `hpke` crate's public open API needs the private key. Its KEM and key
//! schedule hooks (`Kdf::extract_and_expand`, `Kdf::combine_secrets`, `kem::SharedSecret`) are
//! `#[doc(hidden)]`, which is not a stable API, so this module does not use them.
//!
//! Scope is deliberately narrow: ARG-S1 only, base mode only, single-shot open only (one message
//! per `enc`, sequence number 0). No seal: senders use [`crate::hpke_suite::seal`].
//!
//! How a chip spike uses it:
//! 1. [`crate::validate_public_key`] on `enc` (refuse invalid points before the chip sees them).
//! 2. Ask the chip for Z = x-coordinate of `sk_chip · enc`, 32 bytes big-endian, no KDF applied.
//! 3. [`open_with_z`] with Z, `enc`, the chip key's pinned public key, `info`, `aad`, ciphertext.
//!
//! Or implement [`KeyAgreement`] for the chip key and call [`open_with`], which does all three.

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::{Hkdf, HkdfExtract};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::{DH_LEN, Error, PUBLIC_KEY_LEN, TAG_LEN, validate_public_key};

// RFC 9180 section 4: "HPKE-v1".
const VERSION_LABEL: &[u8] = b"HPKE-v1";
// RFC 9180 section 4.1: suite_id = concat("KEM", I2OSP(kem_id, 2)), kem_id = 0x0010.
const KEM_SUITE_ID: [u8; 5] = *b"KEM\x00\x10";
// RFC 9180 section 5.1: suite_id = concat("HPKE", I2OSP(kem_id, 2), I2OSP(kdf_id, 2),
// I2OSP(aead_id, 2)) = "HPKE" 0x0010 0x0001 0x0003.
const HPKE_SUITE_ID: [u8; 10] = *b"HPKE\x00\x10\x00\x01\x00\x03";
// RFC 9180 section 5, Table 1: mode_base = 0x00.
const MODE_BASE: u8 = 0x00;
// Nh for HKDF-SHA256, Nk and Nn for ChaCha20Poly1305 (RFC 9180 sections 7.2 and 7.3).
const NH: usize = 32;
const NK: usize = 32;
const NN: usize = 12;

/// RFC 9180 section 4: `LabeledExtract(salt, label, ikm)` with HKDF-SHA256.
/// `ikm` is fed in parts so that secrets are never copied into a concatenation buffer.
fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; NH]> {
    let mut ctx = HkdfExtract::<Sha256>::new(Some(salt));
    ctx.input_ikm(VERSION_LABEL);
    ctx.input_ikm(suite_id);
    ctx.input_ikm(label);
    ctx.input_ikm(ikm);
    let (mut prk, _) = ctx.finalize();
    let mut out = Zeroizing::new([0u8; NH]);
    out.copy_from_slice(&prk);
    prk.as_mut_slice().zeroize();
    out
}

/// RFC 9180 section 4: `LabeledExpand(prk, label, info, L)` with HKDF-SHA256, `L = out.len()`.
/// `info` is given as parts whose concatenation is the RFC's `info`.
fn labeled_expand(suite_id: &[u8], prk: &[u8; NH], label: &[u8], info: &[&[u8]], out: &mut [u8]) {
    // Callers pass at most 32 bytes, so the u16 conversion and the 255*Nh HKDF limit hold.
    let len = u16::try_from(out.len())
        .expect("output length fits in u16")
        .to_be_bytes();
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("PRK is Nh bytes");
    let mut parts: Vec<&[u8]> = Vec::with_capacity(4 + info.len());
    parts.extend_from_slice(&[&len, VERSION_LABEL, suite_id, label]);
    parts.extend_from_slice(info);
    hk.expand_multi_info(&parts, out)
        .expect("output length is within the HKDF-SHA256 limit");
}

/// RFC 9180 section 4.1: `ExtractAndExpand(dh, kem_context)` with `kem_context = enc ‖ pkRm`,
/// which is what `Decap(enc, skR)` computes once it has `dh = Z`.
pub(crate) fn kem_shared_secret(
    z: &[u8; DH_LEN],
    enc: &[u8; PUBLIC_KEY_LEN],
    pk_rm: &[u8; PUBLIC_KEY_LEN],
) -> Zeroizing<[u8; NH]> {
    let eae_prk = labeled_extract(&KEM_SUITE_ID, b"", b"eae_prk", z);
    let mut shared_secret = Zeroizing::new([0u8; NH]);
    labeled_expand(
        &KEM_SUITE_ID,
        &eae_prk,
        b"shared_secret",
        &[enc, pk_rm],
        &mut shared_secret[..],
    );
    shared_secret
}

/// Output of the base-mode key schedule that open needs. `exporter_secret` is not derived
/// because nothing in ARG-S1 uses the export interface.
pub(crate) struct BaseContext {
    pub(crate) key: Zeroizing<[u8; NK]>,
    pub(crate) base_nonce: Zeroizing<[u8; NN]>,
}

/// RFC 9180 section 5.1: `KeySchedule(mode_base, shared_secret, info, psk = "", psk_id = "")`.
/// VerifyPSKInputs passes trivially: base mode with the default (empty) PSK and PSK id.
pub(crate) fn key_schedule_base(shared_secret: &[u8; NH], info: &[u8]) -> BaseContext {
    let psk_id_hash = labeled_extract(&HPKE_SUITE_ID, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&HPKE_SUITE_ID, b"", b"info_hash", info);
    // key_schedule_context = concat(mode, psk_id_hash, info_hash), passed in parts.
    let mode = [MODE_BASE];
    let context: [&[u8]; 3] = [&mode, &psk_id_hash[..], &info_hash[..]];
    let secret = labeled_extract(&HPKE_SUITE_ID, shared_secret, b"secret", b"");
    let mut key = Zeroizing::new([0u8; NK]);
    labeled_expand(&HPKE_SUITE_ID, &secret, b"key", &context, &mut key[..]);
    let mut base_nonce = Zeroizing::new([0u8; NN]);
    labeled_expand(
        &HPKE_SUITE_ID,
        &secret,
        b"base_nonce",
        &context,
        &mut base_nonce[..],
    );
    BaseContext { key, base_nonce }
}

/// Single-shot HPKE open (RFC 9180 section 6.1, OpenBase) given Z instead of the private key.
///
/// - `z`: x-coordinate of `skR · pkE`, 32 bytes big-endian, exactly as the chip returns it with
///   no KDF applied. A TPM may strip leading zero bytes; pad with [`crate::be_bytes_to_32`].
/// - `enc`: the sender's 65-byte ephemeral public key, as sent with the ciphertext.
/// - `recipient_public_key`: the chip key's 65-byte public key (pkRm), as pinned when the key was
///   created (docs/spec/07-platform-keys.md 3.2.3 step 2), never one read back from a chip or
///   blob. It is bound into `kem_context`; a wrong value makes the open fail, it does not open
///   "something else".
/// - `info`, `aad`, `ciphertext`: as given to the sender's seal.
///
/// Fails with [`Error::InvalidPublicKey`] if `enc` or the recipient key is not a valid
/// uncompressed P-256 point, and [`Error::OpenFailed`] for every other failure.
pub fn open_with_z(
    z: &[u8; DH_LEN],
    enc: &[u8],
    recipient_public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let enc = validate_public_key(enc)?;
    let pk_rm = validate_public_key(recipient_public_key)?;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::OpenFailed);
    }
    let shared_secret = kem_shared_secret(z, &enc, &pk_rm);
    let ctx = key_schedule_base(&shared_secret, info);
    // RFC 9180 section 5.2: nonce = base_nonce XOR I2OSP(seq, Nn); single-shot means seq = 0,
    // so the nonce is base_nonce itself.
    let cipher = ChaCha20Poly1305::new_from_slice(&ctx.key[..]).expect("key is Nk bytes");
    let nonce = Nonce::from(*ctx.base_nonce);
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_in_place(&nonce, aad, &mut *buffer)
        .map_err(|_| Error::OpenFailed)?;
    Ok(buffer)
}

/// A P-256 key-agreement key that can compute Z but may not reveal its private key, such as a
/// TPM or Secure Enclave key. Chip spikes implement this.
pub trait KeyAgreement {
    /// Error from the chip or OS API.
    type Error;

    /// The key's public key, 65-byte uncompressed SEC1: the one pinned in local state when the
    /// key was created (docs/spec/07-platform-keys.md 3.1 rule 3), never one read back from a
    /// chip or blob. [`open_with`] uses it as pkRm.
    fn public_key(&self) -> [u8; PUBLIC_KEY_LEN];

    /// Returns Z, the x-coordinate of `sk · peer`, 32 bytes big-endian, with no KDF applied.
    ///
    /// When called through [`open_with`], `peer` has already passed
    /// [`crate::validate_public_key`] (tests/negative.rs checks that an invalid `enc` never
    /// reaches this method). The signature does not enforce it for other callers, so
    /// implementations should still let the chip validate it too.
    fn ecdh_z(&self, peer: &[u8; PUBLIC_KEY_LEN]) -> Result<Zeroizing<[u8; DH_LEN]>, Self::Error>;
}

/// Error from [`open_with`]: either the HPKE side or the key-agreement implementation failed.
#[derive(Debug, PartialEq, Eq)]
pub enum OpenWithError<E> {
    /// Validation or AEAD failure; see [`Error`].
    Hpke(Error),
    /// The [`KeyAgreement`] implementation failed.
    KeyAgreement(E),
}

/// Validates `enc`, asks `recipient` for Z, then calls [`open_with_z`].
pub fn open_with<K: KeyAgreement + ?Sized>(
    recipient: &K,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OpenWithError<K::Error>> {
    let enc = validate_public_key(enc).map_err(OpenWithError::Hpke)?;
    let pk_rm = recipient.public_key();
    let z = recipient
        .ecdh_z(&enc)
        .map_err(OpenWithError::KeyAgreement)?;
    open_with_z(&z, &enc, &pk_rm, info, aad, ciphertext).map_err(OpenWithError::Hpke)
}

/// Reference [`KeyAgreement`] with the private key in process memory (`p256` ECDH).
///
/// For tests, for checking chip results against software, and as the model for tier C devices.
/// It gives none of the protection of a chip.
pub struct SoftwareKeyAgreement {
    secret: p256::SecretKey,
    public: [u8; PUBLIC_KEY_LEN],
}

impl SoftwareKeyAgreement {
    /// Wraps a 32-byte big-endian private key in `[1, n-1]`.
    pub fn from_private_key(bytes: &[u8]) -> Result<Self, Error> {
        // Exactly Nsk = 32 bytes. `SecretKey::from_slice` would also accept 24..=31 bytes and
        // left-pad them (elliptic-curve 0.14.3, secret_key.rs), which is not the RFC encoding.
        let bytes: &[u8; crate::PRIVATE_KEY_LEN] =
            bytes.try_into().map_err(|_| Error::InvalidPrivateKey)?;
        let secret =
            p256::SecretKey::from_bytes(&(*bytes).into()).map_err(|_| Error::InvalidPrivateKey)?;
        let point =
            p256::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&secret.public_key(), false);
        let public: [u8; PUBLIC_KEY_LEN] = point
            .as_bytes()
            .try_into()
            .map_err(|_| Error::InvalidPrivateKey)?;
        Ok(Self { secret, public })
    }
}

impl KeyAgreement for SoftwareKeyAgreement {
    type Error = Error;

    fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.public
    }

    fn ecdh_z(&self, peer: &[u8; PUBLIC_KEY_LEN]) -> Result<Zeroizing<[u8; DH_LEN]>, Error> {
        let peer = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| Error::InvalidPublicKey)?;
        let shared = p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
        let mut z = Zeroizing::new([0u8; DH_LEN]);
        z.copy_from_slice(shared.raw_secret_bytes());
        Ok(z)
    }
}

#[cfg(test)]
mod tests {
    //! Checks each intermediate value of the composition against RFC 9180 test vectors, so a
    //! failure points at the step that is wrong. The public API is tested in `tests/`.
    use super::*;

    const FIXTURE: &str = include_str!("../tests/fixtures/rfc9180-p256-hkdfsha256-base.json");

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd-length hex");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
            .collect()
    }

    fn vectors() -> Vec<serde_json::Value> {
        let doc: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture parses");
        doc["vectors"].as_array().expect("vectors array").clone()
    }

    fn field(v: &serde_json::Value, name: &str) -> Vec<u8> {
        hex(v[name]
            .as_str()
            .unwrap_or_else(|| panic!("missing field {name}")))
    }

    fn z_from_vector(v: &serde_json::Value) -> Zeroizing<[u8; DH_LEN]> {
        let sk = SoftwareKeyAgreement::from_private_key(&field(v, "skRm")).unwrap();
        let enc: [u8; PUBLIC_KEY_LEN] = field(v, "enc").try_into().unwrap();
        sk.ecdh_z(&enc).unwrap()
    }

    #[test]
    fn suite_ids_match_rfc_encoding() {
        assert_eq!(KEM_SUITE_ID, [0x4b, 0x45, 0x4d, 0x00, 0x10]);
        assert_eq!(
            HPKE_SUITE_ID,
            [0x48, 0x50, 0x4b, 0x45, 0x00, 0x10, 0x00, 0x01, 0x00, 0x03]
        );
        assert_eq!(crate::KEM_ID.to_be_bytes(), [0x00, 0x10]);
        assert_eq!(crate::KDF_ID.to_be_bytes(), [0x00, 0x01]);
        assert_eq!(crate::AEAD_ID.to_be_bytes(), [0x00, 0x03]);
    }

    /// The KEM step does not depend on the AEAD, so both the ChaCha20Poly1305 vector (A.5.1)
    /// and the AES-128-GCM vector (A.3.1) check it.
    #[test]
    fn kem_shared_secret_matches_vectors_for_both_aeads() {
        let vs = vectors();
        assert_eq!(vs.len(), 2);
        for v in &vs {
            let z = z_from_vector(v);
            let enc: [u8; PUBLIC_KEY_LEN] = field(v, "enc").try_into().unwrap();
            let pk_rm: [u8; PUBLIC_KEY_LEN] = field(v, "pkRm").try_into().unwrap();
            let ss = kem_shared_secret(&z, &enc, &pk_rm);
            assert_eq!(
                &ss[..],
                &field(v, "shared_secret")[..],
                "aead_id {}",
                v["aead_id"]
            );
        }
    }

    #[test]
    fn key_schedule_matches_chacha_vector() {
        let v = vectors()
            .into_iter()
            .find(|v| v["aead_id"] == 3)
            .expect("ChaCha20Poly1305 vector present");
        let ss: [u8; NH] = field(&v, "shared_secret").try_into().unwrap();
        let ctx = key_schedule_base(&ss, &field(&v, "info"));
        assert_eq!(&ctx.key[..], &field(&v, "key")[..]);
        assert_eq!(&ctx.base_nonce[..], &field(&v, "base_nonce")[..]);
        // key_schedule_context from the vector equals mode || psk_id_hash || info_hash.
        let ksc = field(&v, "key_schedule_context");
        assert_eq!(ksc[0], MODE_BASE);
        assert_eq!(
            &ksc[1..33],
            &labeled_extract(&HPKE_SUITE_ID, b"", b"psk_id_hash", b"")[..]
        );
        assert_eq!(
            &ksc[33..65],
            &labeled_extract(&HPKE_SUITE_ID, b"", b"info_hash", &field(&v, "info"))[..]
        );
        assert_eq!(
            &labeled_extract(&HPKE_SUITE_ID, &ss, b"secret", b"")[..],
            &field(&v, "secret")[..]
        );
    }
}

//! HPKE base mode, single shot, for ARG-S1: DHKEM(P-256, HKDF-SHA256) `0x0010`, HKDF-SHA256
//! `0x0001`, ChaCha20Poly1305 `0x0003` (RFC 9180; spec 00 section 2.2: `info = EncLabel(l)`,
//! `aad = ctx`).
//!
//! - Sealing, and opening with a software key, go through the `hpke` crate (E-07).
//! - [`open_with`] opens when the recipient's key agreement runs elsewhere, for example in a chip
//!   that returns only the ECDH secret `Z`: the external-Z composition of spec 07 section 3.2.3,
//!   ported from `spikes/hpke-core` (E-04). It recomputes RFC 9180's `ExtractAndExpand`,
//!   `KeySchedule` and the AEAD open from `Z`. It is one of Arg's own compositions and an
//!   external-review target (spec 00 section 2.3, item 4).

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::{Hkdf, HkdfExtract};
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Error, PUBLIC_KEY_LEN, keys::SoftwareKeyPair, keys::validate_public_key, label::HpkeLabel,
};

type Kem = hpke::kem::DhP256HkdfSha256;
type Kdf = hpke::kdf::HkdfSha256;
type Aead = hpke::aead::ChaCha20Poly1305;

/// AEAD tag length (`Nt`).
pub const TAG_LEN: usize = 16;

/// `HpkeBox` (spec 00 section 4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkeBox {
    /// The sender's ephemeral public key, 65-byte uncompressed SEC1.
    pub enc: [u8; PUBLIC_KEY_LEN],
    /// Ciphertext followed by the 16-byte tag.
    pub ciphertext: Vec<u8>,
}

/// RFC 9180 section 7.1.3 `DeriveKeyPair`. `ikm` must be at least 32 bytes.
pub fn derive_key_pair(ikm: &[u8]) -> Result<SoftwareKeyPair, Error> {
    if ikm.len() < 32 {
        return Err(Error::Malformed);
    }
    let (sk, _pk) = Kem::derive_keypair(ikm);
    let bytes = Zeroizing::new(sk.to_bytes());
    SoftwareKeyPair::from_private(&bytes[..])
}

fn parse_pk(pk: &[u8; PUBLIC_KEY_LEN]) -> Result<<Kem as hpke::Kem>::PublicKey, Error> {
    let pk = validate_public_key(pk)?;
    <Kem as hpke::Kem>::PublicKey::from_bytes(&pk).map_err(|_| Error::Malformed)
}

fn to_box(enc: &<Kem as hpke::Kem>::EncappedKey, ct: Vec<u8>) -> HpkeBox {
    let mut e = [0u8; PUBLIC_KEY_LEN];
    e.copy_from_slice(&enc.to_bytes());
    HpkeBox {
        enc: e,
        ciphertext: ct,
    }
}

/// `HpkeSeal(l, pkR, ctx, pt)` with a fresh ephemeral key.
pub fn seal(
    label: HpkeLabel,
    pk_r: &[u8; PUBLIC_KEY_LEN],
    ctx: &[u8],
    pt: &[u8],
) -> Result<HpkeBox, Error> {
    let pk = parse_pk(pk_r)?;
    let (enc, ct) =
        hpke::single_shot_seal::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, &label.encoded(), pt, ctx)
            .map_err(|_| Error::Malformed)?;
    Ok(to_box(&enc, ct))
}

/// As [`seal`] with the ephemeral key `DeriveKeyPair(ikm_e)`, as in the RFC 9180 vectors (spec
/// 00 section 11, rule 4). `ikm_e` MUST be 32 fresh random bytes outside vectors (RFC 9180
/// section 7.1.3 allows `GenerateKeyPair` to be `DeriveKeyPair(random(Nsk))`): reusing it
/// reuses the ephemeral key.
pub fn seal_with_ikm_e(
    label: HpkeLabel,
    pk_r: &[u8; PUBLIC_KEY_LEN],
    ctx: &[u8],
    pt: &[u8],
    ikm_e: &[u8; 32],
) -> Result<HpkeBox, Error> {
    seal_raw_with_ikm_e(&label.encoded(), pk_r, ctx, pt, ikm_e)
}

pub(crate) fn seal_raw_with_ikm_e(
    info: &[u8],
    pk_r: &[u8; PUBLIC_KEY_LEN],
    aad: &[u8],
    pt: &[u8],
    ikm_e: &[u8; 32],
) -> Result<HpkeBox, Error> {
    let pk = parse_pk(pk_r)?;
    let mut rng = FixedRng(ikm_e.to_vec());
    let (enc, ct) = hpke::single_shot_seal_with_rng::<Aead, Kdf, Kem>(
        &OpModeS::Base,
        &pk,
        info,
        pt,
        aad,
        &mut rng,
    )
    .map_err(|_| Error::Malformed)?;
    Ok(to_box(&enc, ct))
}

/// `HpkeOpen(l, skR, ctx, box)` with a software private key.
pub fn open_software(
    label: HpkeLabel,
    recipient: &SoftwareKeyPair,
    ctx: &[u8],
    sealed: &HpkeBox,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(recipient.private().expose())
        .map_err(|_| Error::Malformed)?;
    let enc = validate_public_key(&sealed.enc).map_err(|_| Error::DecryptFailed)?;
    let enc =
        <Kem as hpke::Kem>::EncappedKey::from_bytes(&enc).map_err(|_| Error::DecryptFailed)?;
    hpke::single_shot_open::<Aead, Kdf, Kem>(
        &OpModeR::Base,
        &sk,
        &enc,
        &label.encoded(),
        &sealed.ciphertext,
        ctx,
    )
    .map(Zeroizing::new)
    .map_err(|_| Error::DecryptFailed)
}

/// A recipient key whose ECDH runs elsewhere (a chip, a keystore, or software).
pub trait KeyAgreement {
    /// The error the key's holder reports (for example a chip failure class, spec 07 section
    /// 3.18).
    type Error;
    /// The recipient's 65-byte public key, as the core pinned it.
    fn public_key(&self) -> [u8; PUBLIC_KEY_LEN];
    /// `Z`: the 32-byte x-coordinate of `sk · peer`. `peer` has passed
    /// [`validate_public_key`] before this is called (spec 07 section 3.2.2, step 1).
    fn ecdh_z(&self, peer: &[u8; PUBLIC_KEY_LEN]) -> Result<Zeroizing<[u8; 32]>, Self::Error>;
}

/// An open through [`KeyAgreement`] failed either in HPKE or in the key's holder.
#[derive(Debug, PartialEq, Eq)]
pub enum OpenError<E> {
    /// `DecryptFailed` or `Malformed`.
    Hpke(Error),
    /// The key's holder failed.
    KeyAgreement(E),
}

/// `HpkeOpen` with the key agreement done by `recipient` (spec 07 section 3.2.3).
pub fn open_with<K: KeyAgreement + ?Sized>(
    label: HpkeLabel,
    recipient: &K,
    ctx: &[u8],
    sealed: &HpkeBox,
) -> Result<Zeroizing<Vec<u8>>, OpenError<K::Error>> {
    let enc =
        validate_public_key(&sealed.enc).map_err(|_| OpenError::Hpke(Error::DecryptFailed))?;
    let pk_rm = recipient.public_key();
    let z = recipient.ecdh_z(&enc).map_err(OpenError::KeyAgreement)?;
    open_with_z(&z, &enc, &pk_rm, &label.encoded(), ctx, &sealed.ciphertext)
        .map_err(OpenError::Hpke)
}

// RFC 9180 internals for the external-Z path.
const VERSION_LABEL: &[u8] = b"HPKE-v1";
const KEM_SUITE_ID: [u8; 5] = *b"KEM\x00\x10";
const HPKE_SUITE_ID: [u8; 10] = *b"HPKE\x00\x10\x00\x01\x00\x03";
const MODE_BASE: u8 = 0x00;

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut ctx = HkdfExtract::<Sha256>::new(Some(salt));
    ctx.input_ikm(VERSION_LABEL);
    ctx.input_ikm(suite_id);
    ctx.input_ikm(label);
    ctx.input_ikm(ikm);
    let (mut prk, _) = ctx.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&prk);
    prk.as_mut_slice().zeroize();
    out
}

fn labeled_expand(suite_id: &[u8], prk: &[u8; 32], label: &[u8], info: &[&[u8]], out: &mut [u8]) {
    let len = (out.len() as u16).to_be_bytes();
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("PRK is 32 bytes");
    let mut parts: Vec<&[u8]> = vec![&len, VERSION_LABEL, suite_id, label];
    parts.extend_from_slice(info);
    hk.expand_multi_info(&parts, out)
        .expect("length within the HKDF limit");
}

fn kem_shared_secret(
    z: &[u8; 32],
    enc: &[u8; PUBLIC_KEY_LEN],
    pk_rm: &[u8; PUBLIC_KEY_LEN],
) -> Zeroizing<[u8; 32]> {
    let eae_prk = labeled_extract(&KEM_SUITE_ID, b"", b"eae_prk", z);
    let mut ss = Zeroizing::new([0u8; 32]);
    labeled_expand(
        &KEM_SUITE_ID,
        &eae_prk,
        b"shared_secret",
        &[enc, pk_rm],
        &mut ss[..],
    );
    ss
}

struct BaseContext {
    key: Zeroizing<[u8; 32]>,
    base_nonce: Zeroizing<[u8; 12]>,
}

fn key_schedule_base(shared_secret: &[u8; 32], info: &[u8]) -> BaseContext {
    let psk_id_hash = labeled_extract(&HPKE_SUITE_ID, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&HPKE_SUITE_ID, b"", b"info_hash", info);
    let mode = [MODE_BASE];
    let context: [&[u8]; 3] = [&mode, &psk_id_hash[..], &info_hash[..]];
    let secret = labeled_extract(&HPKE_SUITE_ID, shared_secret, b"secret", b"");
    let mut key = Zeroizing::new([0u8; 32]);
    labeled_expand(&HPKE_SUITE_ID, &secret, b"key", &context, &mut key[..]);
    let mut base_nonce = Zeroizing::new([0u8; 12]);
    labeled_expand(
        &HPKE_SUITE_ID,
        &secret,
        b"base_nonce",
        &context,
        &mut base_nonce[..],
    );
    BaseContext { key, base_nonce }
}

fn open_with_z(
    z: &[u8; 32],
    enc: &[u8; PUBLIC_KEY_LEN],
    pk_rm: &[u8; PUBLIC_KEY_LEN],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    validate_public_key(pk_rm)?;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::DecryptFailed);
    }
    let ss = kem_shared_secret(z, enc, pk_rm);
    let ctx = key_schedule_base(&ss, info);
    let cipher = ChaCha20Poly1305::new_from_slice(&ctx.key[..]).expect("key is 32 bytes");
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_in_place(&Nonce::from(*ctx.base_nonce), aad, &mut *buf)
        .map_err(|_| Error::DecryptFailed)?;
    Ok(buf)
}

/// An RNG that returns fixed bytes, then panics: feeds `ikmE` to `hpke`'s key generation.
struct FixedRng(Vec<u8>);

impl rand_core::TryRng for FixedRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("only fill_bytes is used")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("only fill_bytes is used")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        assert!(dst.len() <= self.0.len(), "fixed randomness exhausted");
        let rest = self.0.split_off(dst.len());
        dst.copy_from_slice(&self.0);
        self.0.zeroize();
        self.0 = rest;
        Ok(())
    }
}
impl rand_core::TryCryptoRng for FixedRng {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reg;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc9180_chacha_vector_through_seal_and_both_open_paths() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/rfc9180-p256-hkdfsha256-base.json"
        ))
        .unwrap();
        let v = doc["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["aead_id"] == 3)
            .unwrap()
            .clone();
        let f = |n: &str| hex(v[n].as_str().unwrap());
        let pk_rm: [u8; 65] = f("pkRm").try_into().unwrap();
        let ikm_e: [u8; 32] = f("ikmE").try_into().unwrap();
        let recipient = SoftwareKeyPair::from_private(&f("skRm")).unwrap();
        assert_eq!(recipient.public(), &pk_rm);
        let derived = derive_key_pair(&f("ikmR")).unwrap();
        assert_eq!(derived.public(), &pk_rm);
        let enc: [u8; 65] = f("enc").try_into().unwrap();
        let z = recipient.ecdh_z(&enc).unwrap();
        assert_eq!(
            &kem_shared_secret(&z, &enc, &pk_rm)[..],
            &f("shared_secret")[..]
        );
        let ss: [u8; 32] = f("shared_secret").try_into().unwrap();
        let ks = key_schedule_base(&ss, &f("info"));
        assert_eq!(&ks.key[..], &f("key")[..]);
        assert_eq!(&ks.base_nonce[..], &f("base_nonce")[..]);
        // The first encryption (sequence number 0) is what single-shot HPKE produces.
        let e0 = &v["encryptions"][0];
        let g = |n: &str| hex(e0[n].as_str().unwrap());
        let sealed = seal_raw_with_ikm_e(&f("info"), &pk_rm, &g("aad"), &g("pt"), &ikm_e).unwrap();
        assert_eq!(sealed.enc, enc);
        assert_eq!(sealed.ciphertext, g("ct"));
        let pt = open_with_z(&z, &enc, &pk_rm, &f("info"), &g("aad"), &g("ct")).unwrap();
        assert_eq!(&pt[..], &g("pt")[..]);
    }

    #[test]
    fn software_and_external_z_paths_agree_and_bind() {
        let kp = SoftwareKeyPair::generate().unwrap();
        let b = seal(reg::HPKE_AK_TO_DEVICE, kp.public(), b"ctx", b"secret").unwrap();
        assert_eq!(
            &open_software(reg::HPKE_AK_TO_DEVICE, &kp, b"ctx", &b).unwrap()[..],
            b"secret"
        );
        assert_eq!(
            &open_with(reg::HPKE_AK_TO_DEVICE, &kp, b"ctx", &b).unwrap()[..],
            b"secret"
        );
        assert_eq!(
            open_software(reg::HPKE_AK_TO_DEVICE, &kp, b"ctX", &b),
            Err(Error::DecryptFailed)
        );
        assert_eq!(
            open_with(reg::HPKE_CACHE_KEY_TO_DEVICE, &kp, b"ctx", &b),
            Err(OpenError::Hpke(Error::DecryptFailed))
        );
        let mut bad = b.clone();
        bad.enc[0] = 0x02;
        assert_eq!(
            open_with(reg::HPKE_AK_TO_DEVICE, &kp, b"ctx", &bad),
            Err(OpenError::Hpke(Error::DecryptFailed))
        );
        let other = SoftwareKeyPair::generate().unwrap();
        assert_eq!(
            open_with(reg::HPKE_AK_TO_DEVICE, &other, b"ctx", &b),
            Err(OpenError::Hpke(Error::DecryptFailed))
        );
    }
}

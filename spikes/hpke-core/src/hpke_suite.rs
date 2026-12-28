//! HPKE for ARG-S1 through the `hpke` crate (rozbb/rust-hpke, pinned `=0.15.1`).
//!
//! This module contains no cryptography of its own. It fixes the cipher suite at compile time
//! (there is no runtime algorithm choice to downgrade), converts between byte arrays and the
//! crate's types, and maps errors.
//!
//! Use it for:
//! - sealing on every OS (the sender never needs a chip);
//! - opening when the recipient private key is in software (the Recovery Kit key, the user
//!   encryption key UEK derived from the account key). Tier C device keys also open here in this
//!   spike, but docs/spec/07-platform-keys.md 3.2.2 routes them through [`crate::external_z`]
//!   with software ECDH;
//! - [`derive_key_pair`], RFC 9180 section 7.1.3, to derive UEK from the account key.
//!
//! When the private key is inside a TPM, use [`crate::external_z`] instead.

use hpke::{
    Deserializable, Kem as _, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::DhP256HkdfSha256, rand_core::CryptoRng,
};
use zeroize::Zeroizing;

use crate::{Error, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, validate_public_key};

type Kem = DhP256HkdfSha256;
type Kdf = HkdfSha256;
type Aead = ChaCha20Poly1305;

type PublicKey = <Kem as hpke::Kem>::PublicKey;
type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
type EncappedKey = <Kem as hpke::Kem>::EncappedKey;

/// A P-256 key pair in byte form. The private key is wiped from memory on drop.
pub struct KeyPair {
    /// 32-byte big-endian scalar.
    pub private_key: Zeroizing<[u8; PRIVATE_KEY_LEN]>,
    /// 65-byte uncompressed SEC1 point.
    pub public_key: [u8; PUBLIC_KEY_LEN],
}

fn key_pair_from(sk: PrivateKey, pk: PublicKey) -> KeyPair {
    let mut private_key = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
    sk.write_exact(&mut private_key[..]);
    let mut public_key = [0u8; PUBLIC_KEY_LEN];
    pk.write_exact(&mut public_key);
    KeyPair {
        private_key,
        public_key,
    }
}

/// Generates a random key pair from the operating system's random number generator.
///
/// Panics if the OS random number generator fails (behaviour of `hpke`'s `gen_keypair`).
pub fn generate_key_pair() -> KeyPair {
    let (sk, pk) = Kem::gen_keypair();
    key_pair_from(sk, pk)
}

/// RFC 9180 section 7.1.3 DeriveKeyPair for DHKEM(P-256, HKDF-SHA256).
///
/// `ikm` must be at least 32 bytes (Nsk). RFC 9180 says it SHOULD be that long and carry that
/// much entropy; this function refuses anything shorter.
pub fn derive_key_pair(ikm: &[u8]) -> Result<KeyPair, Error> {
    if ikm.len() < PRIVATE_KEY_LEN {
        return Err(Error::InvalidLength);
    }
    let (sk, pk) = Kem::derive_keypair(ikm);
    Ok(key_pair_from(sk, pk))
}

/// Computes the 65-byte public key of a 32-byte private key.
pub fn public_key_from_private(private_key: &[u8]) -> Result<[u8; PUBLIC_KEY_LEN], Error> {
    let sk = PrivateKey::from_bytes(private_key).map_err(|_| Error::InvalidPrivateKey)?;
    let mut out = [0u8; PUBLIC_KEY_LEN];
    Kem::sk_to_pk(&sk).write_exact(&mut out);
    Ok(out)
}

fn parse_public_key(bytes: &[u8]) -> Result<PublicKey, Error> {
    // Our own check first (65 bytes, tag 0x04, on curve), then the crate's.
    let arr = validate_public_key(bytes)?;
    PublicKey::from_bytes(&arr).map_err(|_| Error::InvalidPublicKey)
}

/// HPKE single-shot seal (RFC 9180 section 6.1, SealBase) to `recipient_public_key`.
///
/// Returns `(enc, ciphertext)`. The ciphertext is `plaintext.len() + 16` bytes. Every call uses
/// a fresh ephemeral key from the OS random number generator.
pub fn seal(
    recipient_public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; PUBLIC_KEY_LEN], Vec<u8>), Error> {
    let pk = parse_public_key(recipient_public_key)?;
    let (enc, ct) =
        hpke::single_shot_seal::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, info, plaintext, aad)
            .map_err(|_| Error::SealFailed)?;
    Ok((enc_to_array(&enc), ct))
}

/// As [`seal`], with the ephemeral key drawn from `rng`.
///
/// **Testing only.** It exists so the RFC 9180 vectors can fix the ephemeral key (`ikmE`). An RNG
/// that repeats output reuses the ephemeral key and breaks confidentiality.
#[doc(hidden)]
pub fn seal_with_rng(
    recipient_public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<([u8; PUBLIC_KEY_LEN], Vec<u8>), Error> {
    let pk = parse_public_key(recipient_public_key)?;
    let (enc, ct) = hpke::single_shot_seal_with_rng::<Aead, Kdf, Kem>(
        &OpModeS::Base,
        &pk,
        info,
        plaintext,
        aad,
        rng,
    )
    .map_err(|_| Error::SealFailed)?;
    Ok((enc_to_array(&enc), ct))
}

/// HPKE single-shot open (RFC 9180 section 6.1, OpenBase) with a software private key.
pub fn open(
    recipient_private_key: &[u8],
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let sk = PrivateKey::from_bytes(recipient_private_key).map_err(|_| Error::InvalidPrivateKey)?;
    validate_public_key(enc)?;
    let enc = EncappedKey::from_bytes(enc).map_err(|_| Error::InvalidPublicKey)?;
    hpke::single_shot_open::<Aead, Kdf, Kem>(&OpModeR::Base, &sk, &enc, info, ciphertext, aad)
        .map(Zeroizing::new)
        .map_err(|_| Error::OpenFailed)
}

fn enc_to_array(enc: &EncappedKey) -> [u8; PUBLIC_KEY_LEN] {
    let mut out = [0u8; PUBLIC_KEY_LEN];
    enc.write_exact(&mut out);
    out
}

//! Local unlock on a Mac (plan section 3.2): the smallest composition in which **both** the
//! master password and a Secure Enclave key are needed to recover a wrapped account key `AK`.
//!
//! ```text
//! +--------------------------------------------------------------------------------------+
//! | OUR OWN COMPOSITION. NEEDS EXTERNAL REVIEW BEFORE ANY PRODUCT USE (PLAN.md 3.7;      |
//! | docs/spec/00-overview.md section 2.3, item 7). Vetted primitives only: Argon2id      |
//! | (`argon2`), HKDF-SHA256 (`hkdf`), XChaCha20-Poly1305 (`chacha20poly1305`), HPKE      |
//! | base mode (`hpke` through arg-spike-hpke-core; CryptoKit HPKE.Recipient on open).    |
//! +--------------------------------------------------------------------------------------+
//! ```
//!
//! The shape is the plan's own two-layer device wrap, `HPKE.Seal(DK_enc, AEAD(KEK_mp, AK))`
//! (plan section 3.1), with a local Argon2id output in place of `KEK_mp` and a dedicated SE key
//! `LK` in place of `DK_enc`. The helper functions follow docs/spec/00-overview.md section 2.2
//! (`EncLabel`, `Derive`, `AeadSeal`, `HpkeSeal`):
//!
//! ```text
//! header  = u16(suite) || record_id[16] || user_id[16] || device_id[16]
//!           || u16(protector_kind = 0x0002 Secure Enclave) || lu_salt[16]          (68 bytes)
//! S_pw    = Argon2id(P = password, S = lu_salt, m = 65536 KiB, t = 3, p = 4, T = 32, v = 0x13)
//! K_pw    = Derive("arg/S1/kdf/local-unlock-key", S_pw, salt = "", ctx = header, 32)
//! inner   = AeadSeal("arg/S1/aead/local-unlock", K_pw, ctx = header, AK)    nonce || ct (72 bytes)
//! (enc, outer) = HpkeSeal("arg/S1/hpke/local-unlock", pk_LK, ctx = header, inner)
//! record  = header || enc[65] || outer[88]                                           (221 bytes)
//! ```
//!
//! Opening: the SE opens `outer` (CryptoKit HPKE.Recipient, or raw Z plus the external-Z path),
//! then Argon2id on the password gives `K_pw`, which opens `inner`.
//!
//! Why this order (SE outside, password inside): the inner AEAD tag is what confirms a password
//! guess. With the SE layer outside, nobody can test a guess without first getting the SE to
//! open `outer`. With the order reversed, anyone holding the file could test guesses offline.
//!
//! What it does not do (plan section 3.2, "Limits of local unlock"): once the SE has opened
//! `outer` one time (for a Touch ID-gated `LK`, after one Touch ID), `inner` can be attacked
//! offline at the cost of one Argon2id per guess. The SE does not count password failures.

use arg_spike_hpke_core::{PUBLIC_KEY_LEN, hpke_suite};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// ARG-S1 suite code (docs/spec/00-overview.md section 3).
pub const SUITE_ARG_S1: u16 = 0x0001;
/// Protector kind for a Secure Enclave key (docs/spec/02-auth-unlock.md section 2.7).
pub const PROTECTOR_SECURE_ENCLAVE: u16 = 0x0002;

/// Argon2id memory in KiB (64 MiB), ARG-S1.
pub const ARGON2_M_KIB: u32 = 65_536;
/// Argon2id passes, ARG-S1.
pub const ARGON2_T: u32 = 3;
/// Argon2id lanes, ARG-S1.
pub const ARGON2_P: u32 = 4;
/// Argon2id output length.
pub const S_PW_LEN: usize = 32;

pub const LABEL_KDF: &str = "arg/S1/kdf/local-unlock-key";
pub const LABEL_AEAD: &str = "arg/S1/aead/local-unlock";
pub const LABEL_HPKE: &str = "arg/S1/hpke/local-unlock";

/// Account key length.
pub const AK_LEN: usize = 32;
pub const HEADER_LEN: usize = 2 + 16 + 16 + 16 + 2 + 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const INNER_LEN: usize = NONCE_LEN + AK_LEN + TAG_LEN;
const OUTER_LEN: usize = INNER_LEN + TAG_LEN;
/// Length of a serialized record.
pub const RECORD_LEN: usize = HEADER_LEN + PUBLIC_KEY_LEN + OUTER_LEN;

/// Errors. A wrong password and a tampered `inner` are deliberately one error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Wrong length, unknown suite or unknown protector kind.
    Malformed,
    /// The OS random number generator failed.
    Random,
    /// Argon2id refused its parameters (cannot happen with the constants above).
    Kdf,
    /// HPKE seal failed (invalid protector public key).
    Seal,
    /// The protector (the SE) could not open the outer layer: wrong SE, wrong key, tampered
    /// header, `enc` or `outer`, refused authentication.
    Protector(String),
    /// The inner AEAD did not authenticate: a wrong password, or an `inner` that does not
    /// belong to this header. The second needs only one SE open, not a broken outer layer:
    /// whoever has had the SE open `outer` once holds `inner` and can re-seal it to the public
    /// `lk_pub` under any header, because HPKE base mode does not authenticate the sender. Only
    /// the header in `K_pw`'s Derive context and in the inner AEAD's associated data then
    /// rejects the edit (unit tests `inner_layer_binds_header` and
    /// `each_inner_layer_binds_header_alone`).
    WrongPassword,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Malformed => f.write_str("malformed local-unlock record"),
            Error::Random => f.write_str("random number generator failed"),
            Error::Kdf => f.write_str("Argon2id failed"),
            Error::Seal => f.write_str("HPKE seal failed"),
            Error::Protector(e) => write!(f, "protector failed: {e}"),
            Error::WrongPassword => f.write_str("wrong password"),
        }
    }
}

impl std::error::Error for Error {}

/// The authenticated header. Every field is bound into all three layers: the HPKE aad (unit
/// test `tampered_header_fails_at_outer_layer`), `K_pw`'s Derive context and the inner AEAD's
/// associated data (`each_inner_layer_binds_header_alone`, `inner_layer_binds_header`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub suite: u16,
    pub record_id: [u8; 16],
    pub user_id: [u8; 16],
    pub device_id: [u8; 16],
    pub protector_kind: u16,
    pub lu_salt: [u8; 16],
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..2].copy_from_slice(&self.suite.to_be_bytes());
        out[2..18].copy_from_slice(&self.record_id);
        out[18..34].copy_from_slice(&self.user_id);
        out[34..50].copy_from_slice(&self.device_id);
        out[50..52].copy_from_slice(&self.protector_kind.to_be_bytes());
        out[52..68].copy_from_slice(&self.lu_salt);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let b: &[u8; HEADER_LEN] = bytes.try_into().map_err(|_| Error::Malformed)?;
        let header = Self {
            suite: u16::from_be_bytes([b[0], b[1]]),
            record_id: b[2..18].try_into().expect("16 bytes"),
            user_id: b[18..34].try_into().expect("16 bytes"),
            device_id: b[34..50].try_into().expect("16 bytes"),
            protector_kind: u16::from_be_bytes([b[50], b[51]]),
            lu_salt: b[52..68].try_into().expect("16 bytes"),
        };
        if header.suite != SUITE_ARG_S1 || header.protector_kind != PROTECTOR_SECURE_ENCLAVE {
            return Err(Error::Malformed);
        }
        Ok(header)
    }
}

/// A local-unlock record as stored on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub header: Header,
    pub enc: [u8; PUBLIC_KEY_LEN],
    pub outer: Vec<u8>,
}

impl Record {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECORD_LEN);
        out.extend_from_slice(&self.header.encode());
        out.extend_from_slice(&self.enc);
        out.extend_from_slice(&self.outer);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != RECORD_LEN {
            return Err(Error::Malformed);
        }
        let header = Header::decode(&bytes[..HEADER_LEN])?;
        let enc = bytes[HEADER_LEN..HEADER_LEN + PUBLIC_KEY_LEN]
            .try_into()
            .expect("65 bytes");
        Ok(Self {
            header,
            enc,
            outer: bytes[HEADER_LEN + PUBLIC_KEY_LEN..].to_vec(),
        })
    }
}

/// `EncLabel(l) = u32(len(l)) || l` (docs/spec/00-overview.md section 2.1).
pub fn enc_label(label: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + label.len());
    out.extend_from_slice(&(label.len() as u32).to_be_bytes());
    out.extend_from_slice(label.as_bytes());
    out
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| Error::Random)?;
    Ok(out)
}

/// `S_pw = Argon2id(password, salt, m = 64 MiB, t = 3, p = 4, T = 32, v = 0x13)`.
///
/// `argon2` 0.6.0 without its `parallel` feature computes the four lanes one after another on
/// one thread, so this costs four lanes' worth of single-core time.
pub fn argon2id(password: &[u8], salt: &[u8; 16]) -> Result<Zeroizing<[u8; S_PW_LEN]>, Error> {
    let params = argon2::Params::new(ARGON2_M_KIB, ARGON2_T, ARGON2_P, Some(S_PW_LEN))
        .map_err(|_| Error::Kdf)?;
    let kdf = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; S_PW_LEN]);
    kdf.hash_password_into(password, salt, &mut out[..])
        .map_err(|_| Error::Kdf)?;
    Ok(out)
}

/// `Derive(l, ikm, "", ctx, 32) = HKDF-Expand(HKDF-Extract("", ikm), EncLabel(l) || ctx, 32)`.
fn derive(label: &str, ikm: &[u8], ctx: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[&enc_label(label), ctx], &mut out[..])
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// `AeadSeal(l, k, ctx, pt)`: random 24-byte nonce, `ad = EncLabel(l) || ctx`. Returns
/// `nonce || ciphertext || tag`.
fn aead_seal(label: &str, key: &[u8; 32], ctx: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let nonce: [u8; NONCE_LEN] = random()?;
    let mut ad = enc_label(label);
    ad.extend_from_slice(ctx);
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let mut buffer = Zeroizing::new(plaintext.to_vec());
    cipher
        .encrypt_in_place(&XNonce::from(nonce), &ad, &mut *buffer)
        .map_err(|_| Error::Seal)?;
    let mut out = Vec::with_capacity(NONCE_LEN + buffer.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buffer);
    Ok(out)
}

fn aead_open(
    label: &str,
    key: &[u8; 32],
    ctx: &[u8],
    boxed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if boxed.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::WrongPassword);
    }
    let nonce: [u8; NONCE_LEN] = boxed[..NONCE_LEN].try_into().expect("24 bytes");
    let mut ad = enc_label(label);
    ad.extend_from_slice(ctx);
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let mut buffer = Zeroizing::new(boxed[NONCE_LEN..].to_vec());
    cipher
        .decrypt_in_place(&XNonce::from(nonce), &ad, &mut *buffer)
        .map_err(|_| Error::WrongPassword)?;
    Ok(buffer)
}

/// Creates a record that wraps `ak` under both `password` and the SE key whose public key is
/// `lk_public_key`. Needs no SE access: sealing uses only the public key.
pub fn create(
    password: &[u8],
    lk_public_key: &[u8; PUBLIC_KEY_LEN],
    ak: &[u8; AK_LEN],
    user_id: [u8; 16],
    device_id: [u8; 16],
) -> Result<Record, Error> {
    let header = Header {
        suite: SUITE_ARG_S1,
        record_id: random()?,
        user_id,
        device_id,
        protector_kind: PROTECTOR_SECURE_ENCLAVE,
        lu_salt: random()?,
    };
    let ctx = header.encode();
    let s_pw = argon2id(password, &header.lu_salt)?;
    let k_pw = derive(LABEL_KDF, &s_pw[..], &ctx);
    let inner = Zeroizing::new(aead_seal(LABEL_AEAD, &k_pw, &ctx, ak)?);
    let (enc, outer) = hpke_suite::seal(lk_public_key, &enc_label(LABEL_HPKE), &ctx, &inner)
        .map_err(|_| Error::Seal)?;
    Ok(Record { header, enc, outer })
}

/// Opens a record. `protector_open(enc, info, aad, ct)` must HPKE-open the outer layer with the
/// SE key (CryptoKit HPKE.Recipient, or raw Z plus `external_z::open_with`).
///
/// Order: the SE first, then Argon2id. A record from another Mac fails at the first step without
/// spending an Argon2id run.
pub fn open<F, E>(
    record: &Record,
    password: &[u8],
    protector_open: F,
) -> Result<Zeroizing<[u8; AK_LEN]>, Error>
where
    F: FnOnce(&[u8; PUBLIC_KEY_LEN], &[u8], &[u8], &[u8]) -> Result<Zeroizing<Vec<u8>>, E>,
    E: core::fmt::Display,
{
    if record.outer.len() != OUTER_LEN {
        return Err(Error::Malformed);
    }
    let ctx = record.header.encode();
    let inner = protector_open(&record.enc, &enc_label(LABEL_HPKE), &ctx, &record.outer)
        .map_err(|e| Error::Protector(e.to_string()))?;
    let s_pw = argon2id(password, &record.header.lu_salt)?;
    let k_pw = derive(LABEL_KDF, &s_pw[..], &ctx);
    let ak = aead_open(LABEL_AEAD, &k_pw, &ctx, &inner)?;
    if ak.len() != AK_LEN {
        return Err(Error::Malformed);
    }
    let mut out = Zeroizing::new([0u8; AK_LEN]);
    out.copy_from_slice(&ak);
    Ok(out)
}

#[cfg(test)]
mod tests {
    //! The composition with a software protector key, so it runs on any OS without a chip. The
    //! Secure Enclave versions are in tests/se.rs (test 6).
    use super::*;
    use arg_spike_hpke_core::hpke_suite::{KeyPair, generate_key_pair, open as hpke_open};

    type OpenResult = Result<Zeroizing<Vec<u8>>, arg_spike_hpke_core::Error>;

    /// The protector-open closure for a software key pair (stands in for the SE).
    fn software_open(
        kp: &KeyPair,
    ) -> impl FnOnce(&[u8; PUBLIC_KEY_LEN], &[u8], &[u8], &[u8]) -> OpenResult + '_ {
        move |enc, info, aad, ct| hpke_open(&kp.private_key[..], enc, info, aad, ct)
    }

    /// RFC 9106 section 5.3 Argon2id vector (https://www.rfc-editor.org/rfc/rfc9106.txt, read
    /// 2026-11-28): shows the pinned `argon2` build computes Argon2id v0x13 correctly here. The
    /// vector uses a secret and associated data, which Arg does not; the core is the same.
    #[test]
    fn argon2id_matches_rfc9106_vector() {
        let mut builder = argon2::ParamsBuilder::new();
        builder
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(argon2::AssociatedData::new(&[4u8; 12]).unwrap());
        let kdf = argon2::Argon2::new_with_secret(
            &[3u8; 8],
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            builder.build().unwrap(),
        )
        .unwrap();
        let mut tag = [0u8; 32];
        kdf.hash_password_into(&[1u8; 32], &[2u8; 16], &mut tag)
            .unwrap();
        assert_eq!(
            crate::hex(&tag),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    /// The parameters really reach the crate: changing m, t or p changes the output.
    #[test]
    fn argon2id_parameters_are_applied() {
        let salt = [5u8; 16];
        let ours = argon2id(b"pw", &salt).unwrap();
        for (m, t, p) in [(65_536 / 2, 3, 4), (65_536, 2, 4), (65_536, 3, 1)] {
            let params = argon2::Params::new(m, t, p, Some(32)).unwrap();
            let kdf =
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
            let mut other = [0u8; 32];
            kdf.hash_password_into(b"pw", &salt, &mut other).unwrap();
            assert_ne!(other, *ours, "m={m} t={t} p={p} gave the same output");
        }
    }

    #[test]
    fn enc_label_is_length_prefixed() {
        assert_eq!(enc_label("ab"), vec![0, 0, 0, 2, b'a', b'b']);
    }

    #[test]
    fn header_round_trips_and_rejects_unknown_values() {
        let h = Header {
            suite: SUITE_ARG_S1,
            record_id: [1; 16],
            user_id: [2; 16],
            device_id: [3; 16],
            protector_kind: PROTECTOR_SECURE_ENCLAVE,
            lu_salt: [4; 16],
        };
        assert_eq!(Header::decode(&h.encode()).unwrap(), h);
        let mut bad = h.encode();
        bad[1] = 2;
        assert_eq!(Header::decode(&bad), Err(Error::Malformed));
        let mut bad = h.encode();
        bad[51] = 1;
        assert_eq!(Header::decode(&bad), Err(Error::Malformed));
    }

    #[test]
    fn right_password_and_key_open_wrong_ones_fail() {
        let kp = generate_key_pair();
        let other = generate_key_pair();
        let ak = [7u8; AK_LEN];
        let record = create(b"correct horse", &kp.public_key, &ak, [1; 16], [2; 16]).unwrap();
        let bytes = record.to_bytes();
        assert_eq!(bytes.len(), RECORD_LEN);
        let record = Record::from_bytes(&bytes).unwrap();

        let opened = open(&record, b"correct horse", software_open(&kp)).unwrap();
        assert_eq!(*opened, ak);

        assert_eq!(
            open(&record, b"correct horsf", software_open(&kp)),
            Err(Error::WrongPassword)
        );
        assert!(matches!(
            open(&record, b"correct horse", software_open(&other)),
            Err(Error::Protector(_))
        ));
    }

    /// Header offsets of record_id, user_id, device_id and lu_salt.
    const FIELD_OFFSETS: [usize; 4] = [2, 18, 34, 52];

    /// The outer layer: an edited header fails at the HPKE aad, before Argon2id runs. This says
    /// nothing about the inner layers, which are never reached; see the two tests below.
    #[test]
    fn tampered_header_fails_at_outer_layer() {
        let kp = generate_key_pair();
        let record = create(b"pw", &kp.public_key, &[9; AK_LEN], [1; 16], [2; 16]).unwrap();
        for offset in FIELD_OFFSETS {
            let mut bytes = record.to_bytes();
            bytes[offset] ^= 1;
            let tampered = Record::from_bytes(&bytes).unwrap();
            assert!(
                matches!(
                    open(&tampered, b"pw", software_open(&kp)),
                    Err(Error::Protector(_))
                ),
                "header byte {offset}: expected the HPKE layer to refuse it"
            );
        }
    }

    /// The attack 07 accepts: whoever has had the SE open `outer` once holds `inner` and can
    /// re-seal it to the public `lk_pub` under an edited header (HPKE base mode does not
    /// authenticate the sender). The outer layer then opens, and only the header bound into
    /// `K_pw` and the inner AEAD can refuse the edit.
    #[test]
    fn inner_layer_binds_header() {
        let kp = generate_key_pair();
        let ak = [9; AK_LEN];
        let record = create(b"pw", &kp.public_key, &ak, [1; 16], [2; 16]).unwrap();
        let ctx = record.header.encode();
        let info = enc_label(LABEL_HPKE);
        let inner = hpke_open(&kp.private_key[..], &record.enc, &info, &ctx, &record.outer)
            .expect("the outer layer opens with the right key");

        let reseal = |ctx: &[u8; HEADER_LEN]| {
            let (enc, outer) = hpke_suite::seal(&kp.public_key, &info, ctx, &inner).unwrap();
            Record {
                header: Header::decode(ctx).unwrap(),
                enc,
                outer,
            }
        };
        // Control: re-sealing under the unchanged header opens to AK, so the re-seal itself is
        // sound and a failure below comes from the edited header.
        assert_eq!(*open(&reseal(&ctx), b"pw", software_open(&kp)).unwrap(), ak);

        // record_id, user_id, device_id. lu_salt (offset 52) is left out on purpose: it is also
        // the Argon2id salt, so editing it gives a different S_pw and fails whether or not the
        // header is bound; each_inner_layer_binds_header_alone covers its binding.
        for offset in [2usize, 18, 34] {
            let mut tampered_ctx = ctx;
            tampered_ctx[offset] ^= 1;
            assert_eq!(
                open(&reseal(&tampered_ctx), b"pw", software_open(&kp)),
                Err(Error::WrongPassword),
                "header byte {offset}: inner layer accepted an edited header"
            );
        }
    }

    /// Each inner layer binds the header on its own, so the end-to-end test above would still
    /// fail if either binding were dropped: every header byte changes `K_pw` (Derive context),
    /// and the right `K_pw` does not open `inner` under any edited header (AEAD associated
    /// data).
    #[test]
    fn each_inner_layer_binds_header_alone() {
        let kp = generate_key_pair();
        let record = create(b"pw", &kp.public_key, &[9; AK_LEN], [1; 16], [2; 16]).unwrap();
        let ctx = record.header.encode();
        let inner = hpke_open(
            &kp.private_key[..],
            &record.enc,
            &enc_label(LABEL_HPKE),
            &ctx,
            &record.outer,
        )
        .unwrap();
        let s_pw = argon2id(b"pw", &record.header.lu_salt).unwrap();
        let k_pw = derive(LABEL_KDF, &s_pw[..], &ctx);
        assert_eq!(
            *aead_open(LABEL_AEAD, &k_pw, &ctx, &inner).unwrap(),
            [9; AK_LEN]
        );
        for offset in 0..HEADER_LEN {
            let mut tampered_ctx = ctx;
            tampered_ctx[offset] ^= 1;
            assert_ne!(
                *derive(LABEL_KDF, &s_pw[..], &tampered_ctx),
                *k_pw,
                "header byte {offset} not bound into Derive"
            );
            assert_eq!(
                aead_open(LABEL_AEAD, &k_pw, &tampered_ctx, &inner),
                Err(Error::WrongPassword),
                "header byte {offset} not bound into the inner AEAD"
            );
        }
    }
}

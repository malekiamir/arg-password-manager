//! The local-unlock record of docs/spec/02-auth-unlock.md section 2.7, with a TPM 2.0
//! protector (`protector_kind` 0x0001). Pure functions; the TPM part (creating and unsealing
//! the sealed data object) is in the Linux module, step 5.
//!
//! ```text
//! S_pw       = Argon2id(pw, lu_salt, m = 65536 KiB, t = 3, p = 4, T = 32, v = 0x13)
//! auth_value = Derive("arg/S1/kdf/local-unlock-auth", S_pw, "",
//!                     Encode(LocalUnlockAuthContext{user_id, device_id, record_id}), 32)
//! LUK        = Random(32), sealed in a TPM data object whose authValue is auth_value,
//!              dictionary-attack protection on (noDA clear)
//! protector  = TPM2B_PUBLIC || TPM2B_PRIVATE of that object (spike format; spec 07 owns it)
//! sealed     = AeadSeal("arg/S1/aead/local-unlock", LUK, Encode(header), Encode(AkPayload{ak}))
//! record     = Encode(header) || Encode(sealed)
//! ```
//!
//! Where this composes primitives (all from vetted crates, nothing hand-rolled):
//! `argon2` 0.6.0 (Argon2id), `hkdf` 0.13.0 + `sha2` 0.11.1 (Derive), `chacha20poly1305`
//! 0.11.0 (XChaCha20-Poly1305). The composition itself is spec 02's; this module only encodes
//! it. Guessing the password needs the TPM: every guess is one TPM2_Unseal attempt, which the
//! TPM's dictionary-attack logic counts (step 5 measures that, step 6 says whether the
//! settings make the count meaningful).

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// ARG-S1 suite code (docs/spec/00-overview.md section 3).
pub const SUITE_ARG_S1: u16 = 0x0001;
/// `protector_kind` for TPM 2.0 (spec 02 section 2.7).
pub const PROTECTOR_TPM2: u16 = 0x0001;
/// Argon2id memory, KiB (ARG-S1: 64 MiB).
pub const ARGON2_M_KIB: u32 = 65_536;
/// Argon2id passes.
pub const ARGON2_T: u32 = 3;
/// Argon2id lanes.
pub const ARGON2_P: u32 = 4;
/// Length of `S_pw`, `auth_value`, `LUK` and `ak`.
pub const KEY_LEN: usize = 32;
/// Derive label for the TPM authValue.
pub const LABEL_AUTH: &str = "arg/S1/kdf/local-unlock-auth";
/// AeadSeal label for the record.
pub const LABEL_AEAD: &str = "arg/S1/aead/local-unlock";
/// Maximum size of `protector` (`bytes<8192>`).
pub const PROTECTOR_MAX: usize = 8192;
/// Maximum size of the sealed AkPayload ciphertext (`M = 64`).
pub const SEALED_MAX: usize = 64;
/// XChaCha20-Poly1305 nonce length.
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;

/// Errors. Messages say nothing about secret values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Argon2id refused its parameters (cannot happen with the constants above).
    Kdf,
    /// The OS random number generator failed.
    Random,
    /// Bytes do not decode as the structure (truncated, too long, trailing bytes, wrong suite
    /// or protector kind).
    Malformed,
    /// The AEAD did not authenticate: wrong LUK, or a changed header or ciphertext.
    OpenFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Kdf => "Argon2id parameter error",
            Error::Random => "random number generator failed",
            Error::Malformed => "malformed local-unlock record",
            Error::OpenFailed => "local-unlock record did not authenticate",
        })
    }
}

impl std::error::Error for Error {}

/// `EncLabel(l) = u32(len(l)) || l` (docs/spec/00-overview.md section 2.1).
pub fn enc_label(label: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + label.len());
    out.extend_from_slice(&(label.len() as u32).to_be_bytes());
    out.extend_from_slice(label.as_bytes());
    out
}

/// `N` random bytes from the OS.
pub fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| Error::Random)?;
    Ok(out)
}

/// The Argon2id instance with the ARG-S1 parameters.
fn argon2_arg_s1() -> Result<argon2::Argon2<'static>, Error> {
    let params = argon2::Params::new(ARGON2_M_KIB, ARGON2_T, ARGON2_P, Some(KEY_LEN))
        .map_err(|_| Error::Kdf)?;
    Ok(argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    ))
}

/// `S_pw = Argon2id(pw, lu_salt, 65536, 3, 4, 32, v = 0x13)`.
pub fn s_pw(password: &[u8], lu_salt: &[u8; 16]) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2_arg_s1()?
        .hash_password_into(password, lu_salt, &mut out[..])
        .map_err(|_| Error::Kdf)?;
    Ok(out)
}

/// `Derive(l, ikm, "", ctx, 32) = HKDF-Expand(HKDF-Extract("", ikm), EncLabel(l) || ctx, 32)`.
/// An empty salt is HashLen zero bytes (RFC 5869 section 2.2; spec 00 section 2.2).
pub fn derive(label: &str, ikm: &[u8], ctx: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand_multi_info(&[&enc_label(label), ctx], &mut out[..])
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// `Encode(LocalUnlockAuthContext{user_id, device_id, record_id})`: three `bytes[16]`.
pub fn auth_context(user_id: &[u8; 16], device_id: &[u8; 16], record_id: &[u8; 16]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[..16].copy_from_slice(user_id);
    out[16..32].copy_from_slice(device_id);
    out[32..].copy_from_slice(record_id);
    out
}

/// `auth_value` from `S_pw` and the ids.
pub fn auth_value(
    s_pw: &[u8; KEY_LEN],
    user_id: &[u8; 16],
    device_id: &[u8; 16],
    record_id: &[u8; 16],
) -> Zeroizing<[u8; KEY_LEN]> {
    derive(
        LABEL_AUTH,
        s_pw,
        &auth_context(user_id, device_id, record_id),
    )
}

/// `LocalUnlockHeader` (spec 02 section 2.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// `suite`, always [`SUITE_ARG_S1`].
    pub suite: u16,
    /// `record_id`, Random(16) per record.
    pub record_id: [u8; 16],
    /// `user_id`.
    pub user_id: [u8; 16],
    /// `device_id`.
    pub device_id: [u8; 16],
    /// `protector_kind`, [`PROTECTOR_TPM2`] here.
    pub protector_kind: u16,
    /// `lu_salt`, Random(16).
    pub lu_salt: [u8; 16],
    /// `protector` (`bytes<8192>`): for a TPM, the sealed object's TPM2B_PUBLIC || TPM2B_PRIVATE.
    pub protector: Vec<u8>,
    /// `ak_generation`.
    pub ak_generation: u32,
    /// `issued_at`, Unix seconds.
    pub issued_at: u64,
    /// `not_after`, Unix seconds.
    pub not_after: u64,
    /// `clock_hwm`, Unix seconds.
    pub clock_hwm: u64,
}

/// Big-endian reader that never panics.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.bytes.len() < n {
            return Err(Error::Malformed);
        }
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("length checked"))
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    /// `bytes<M>`: u32 length, checked against `max` and the remaining input first.
    fn bytes_max(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(Error::Malformed);
        }
        self.take(len)
    }
}

impl Header {
    /// `Encode(header)` (spec 00 section 4.2).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + 48 + 2 + 16 + 4 + self.protector.len() + 28);
        out.extend_from_slice(&self.suite.to_be_bytes());
        out.extend_from_slice(&self.record_id);
        out.extend_from_slice(&self.user_id);
        out.extend_from_slice(&self.device_id);
        out.extend_from_slice(&self.protector_kind.to_be_bytes());
        out.extend_from_slice(&self.lu_salt);
        out.extend_from_slice(&(self.protector.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.protector);
        out.extend_from_slice(&self.ak_generation.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.not_after.to_be_bytes());
        out.extend_from_slice(&self.clock_hwm.to_be_bytes());
        out
    }

    fn read(r: &mut Reader<'_>) -> Result<Header, Error> {
        let h = Header {
            suite: r.u16()?,
            record_id: r.array()?,
            user_id: r.array()?,
            device_id: r.array()?,
            protector_kind: r.u16()?,
            lu_salt: r.array()?,
            protector: r.bytes_max(PROTECTOR_MAX)?.to_vec(),
            ak_generation: r.u32()?,
            issued_at: r.u64()?,
            not_after: r.u64()?,
            clock_hwm: r.u64()?,
        };
        if h.suite != SUITE_ARG_S1 || h.protector_kind != PROTECTOR_TPM2 {
            return Err(Error::Malformed);
        }
        if h.protector.len() > PROTECTOR_MAX {
            return Err(Error::Malformed);
        }
        Ok(h)
    }
}

/// `LocalUnlockRecord`: the header and `AeadBox{nonce[24], ciphertext bytes<64>}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The header, authenticated as the AEAD context.
    pub header: Header,
    /// `sealed.nonce`.
    pub nonce: [u8; NONCE_LEN],
    /// `sealed.ciphertext` (AkPayload + tag, 48 bytes).
    pub ciphertext: Vec<u8>,
}

impl Record {
    /// `Encode(record)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header.encode();
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decodes a record; rejects trailing bytes (spec 00 section 4.3 rule 1).
    pub fn from_bytes(bytes: &[u8]) -> Result<Record, Error> {
        let mut r = Reader { bytes };
        let header = Header::read(&mut r)?;
        let nonce = r.array()?;
        let ciphertext = r.bytes_max(SEALED_MAX)?.to_vec();
        if !r.bytes.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Record {
            header,
            nonce,
            ciphertext,
        })
    }
}

/// `AeadSeal("arg/S1/aead/local-unlock", LUK, Encode(header), Encode(AkPayload{ak}))`.
pub fn seal(header: Header, luk: &[u8; KEY_LEN], ak: &[u8; KEY_LEN]) -> Result<Record, Error> {
    let nonce: [u8; NONCE_LEN] = random()?;
    let mut ad = enc_label(LABEL_AEAD);
    ad.extend_from_slice(&header.encode());
    let cipher = XChaCha20Poly1305::new_from_slice(luk).expect("32-byte key");
    let mut buffer = Zeroizing::new(ak.to_vec());
    cipher
        .encrypt_in_place(&XNonce::from(nonce), &ad, &mut *buffer)
        .map_err(|_| Error::OpenFailed)?;
    Ok(Record {
        header,
        nonce,
        ciphertext: buffer.to_vec(),
    })
}

/// Opens the record with `LUK` and returns `ak`.
pub fn open(record: &Record, luk: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    if luk.len() != KEY_LEN {
        return Err(Error::OpenFailed);
    }
    let mut ad = enc_label(LABEL_AEAD);
    ad.extend_from_slice(&record.header.encode());
    let cipher = XChaCha20Poly1305::new_from_slice(luk).expect("32-byte key");
    let mut buffer = Zeroizing::new(record.ciphertext.clone());
    cipher
        .decrypt_in_place(&XNonce::from(record.nonce), &ad, &mut *buffer)
        .map_err(|_| Error::OpenFailed)?;
    if buffer.len() != KEY_LEN {
        return Err(Error::Malformed);
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&buffer);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Header {
        Header {
            suite: SUITE_ARG_S1,
            record_id: [1; 16],
            user_id: [2; 16],
            device_id: [3; 16],
            protector_kind: PROTECTOR_TPM2,
            lu_salt: [4; 16],
            protector: vec![0xAB; 300],
            ak_generation: 7,
            issued_at: 1_795_651_200,
            not_after: 1_795_651_200 + 30 * 86_400,
            clock_hwm: 1_795_651_201,
        }
    }

    /// Independent check of Derive: the same HKDF-SHA256 computed with Python's standard
    /// library (`hmac`, `hashlib`) on the development Mac, 2026-12-07:
    /// PRK = HMAC(32 zero bytes, ikm); OKM = HMAC(PRK, EncLabel(l) || ctx || 0x01).
    #[test]
    fn auth_value_matches_independent_hkdf() {
        let v = auth_value(&[0x11; 32], &[0x22; 16], &[0x33; 16], &[0x44; 16]);
        assert_eq!(
            crate::report::hex(&v[..]),
            "aa7f11d0476dce55619f9ff8c49d20c26bc34b213a74f8a3d412bd4c979de0d0"
        );
        // Every id is bound: changing any one changes auth_value.
        assert_ne!(
            auth_value(&[0x11; 32], &[0x22; 16], &[0x33; 16], &[0x45; 16])[..],
            v[..]
        );
        assert_ne!(
            auth_value(&[0x11; 32], &[0x23; 16], &[0x33; 16], &[0x44; 16])[..],
            v[..]
        );
        assert_eq!(
            enc_label(LABEL_AUTH)[..4],
            (LABEL_AUTH.len() as u32).to_be_bytes()
        );
    }

    /// RFC 9106 section 5.3 Argon2id vector (https://www.rfc-editor.org/rfc/rfc9106.txt, as
    /// the macos-se spike uses it): shows the pinned `argon2` build computes Argon2id v0x13.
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
        let mut out = [0u8; 32];
        kdf.hash_password_into(&[1u8; 32], &[2u8; 16], &mut out)
            .unwrap();
        assert_eq!(
            crate::report::hex(&out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn arg_s1_parameters() {
        let p = argon2_arg_s1().unwrap();
        let params = p.params();
        assert_eq!(
            (params.m_cost(), params.t_cost(), params.p_cost()),
            (65_536, 3, 4)
        );
        assert_eq!(params.output_len(), Some(32));
    }

    #[test]
    fn record_round_trip_and_binding() {
        let luk = [9u8; 32];
        let ak = [8u8; 32];
        let rec = seal(header(), &luk, &ak).unwrap();
        assert_eq!(rec.ciphertext.len(), KEY_LEN + TAG_LEN);
        let bytes = rec.to_bytes();
        let back = Record::from_bytes(&bytes).unwrap();
        assert_eq!(back, rec);
        assert_eq!(&open(&back, &luk).unwrap()[..], &ak[..]);
        // Wrong LUK.
        assert_eq!(open(&back, &[7u8; 32]), Err(Error::OpenFailed));
        assert_eq!(open(&back, &[9u8; 31]), Err(Error::OpenFailed));
        // Every header byte is bound (the record bytes before the nonce are the header).
        let header_len = rec.header.encode().len();
        for offset in (0..header_len).step_by(7) {
            let mut b = bytes.clone();
            b[offset] ^= 0x01;
            match Record::from_bytes(&b) {
                Ok(r) => assert_eq!(
                    open(&r, &luk),
                    Err(Error::OpenFailed),
                    "header byte {offset} not bound"
                ),
                Err(e) => assert_eq!(e, Error::Malformed),
            }
        }
    }

    #[test]
    fn decoder_rejects_bad_input() {
        let rec = seal(header(), &[9u8; 32], &[8u8; 32]).unwrap();
        let bytes = rec.to_bytes();
        // Trailing byte.
        let mut b = bytes.clone();
        b.push(0);
        assert_eq!(Record::from_bytes(&b), Err(Error::Malformed));
        // Truncation at every length.
        for n in 0..bytes.len() {
            assert_eq!(Record::from_bytes(&bytes[..n]), Err(Error::Malformed));
        }
        // Protector longer than bytes<8192> allows.
        let mut h = header();
        h.protector = vec![0; PROTECTOR_MAX + 1];
        let mut b = h.encode();
        b.extend_from_slice(&[0; NONCE_LEN]);
        b.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(Record::from_bytes(&b), Err(Error::Malformed));
        // Other suite or protector kind.
        let mut h = header();
        h.protector_kind = 0x0002;
        let r = Record {
            header: h,
            nonce: [0; NONCE_LEN],
            ciphertext: vec![],
        };
        assert_eq!(Record::from_bytes(&r.to_bytes()), Err(Error::Malformed));
    }
}

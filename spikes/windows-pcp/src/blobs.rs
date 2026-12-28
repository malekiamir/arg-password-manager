//! CNG and Platform Crypto Provider byte formats. Pure functions, no Windows calls.
//!
//! Sources (read 2026-11-28):
//! - BCRYPT_ECCKEY_BLOB: https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_ecckey_blob
//!   ("The X and Y coordinates are unsigned integers encoded in big-endian format"). Header
//!   fields are little-endian DWORDs (Windows is little-endian on every supported CPU).
//! - BCRYPT_RSAKEY_BLOB: https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_rsakey_blob
//! - Magic values: the `windows` crate 0.62.2 (`Win32::Security::Cryptography`); `win` checks at
//!   compile time that the constants below equal the crate's.
//! - PCP key blob (`PCP_20_KEY_BLOB`, exported as "OpaqueKeyBlob"): undocumented by Microsoft.
//!   Layout from google/go-attestation `attest/pcp.go` (`keyBlobHeader`, magic 0x4D504350).
//! - WebAuthn attestation statement (`NCRYPT_PCP_TPM_WEB_AUTHN_ATTESTATION_STATEMENT`, magic
//!   'KAWA'): header struct in the `windows` crate; field order and the raw-signature quirk of
//!   version 1 from Chromium `crypto/unexportable_key_win.cc`
//!   (`ParseWebAuthnAttestationStatement`, `ConvertRawToTpmtSignature`).

use serde_json::{Value, json};

use crate::report::hex;

/// `BCRYPT_ECDH_PUBLIC_P256_MAGIC` ("ECK1").
pub const BCRYPT_ECDH_PUBLIC_P256_MAGIC: u32 = 0x314B_4345;
/// `BCRYPT_ECDSA_PUBLIC_P256_MAGIC` ("ECS1").
pub const BCRYPT_ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;
/// `BCRYPT_RSAPUBLIC_MAGIC` ("RSA1").
pub const BCRYPT_RSAPUBLIC_MAGIC: u32 = 0x3141_5352;
/// Magic of a PCP key blob ("PCPM").
pub const PCP_KEY_MAGIC: u32 = 0x4D50_4350;
/// Magic of `NCRYPT_PCP_TPM_WEB_AUTHN_ATTESTATION_STATEMENT` ('KAWA').
pub const WEBAUTHN_STATEMENT_MAGIC: u32 = 0x4B41_5741;

/// Error while parsing a blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobError {
    /// Fewer bytes than the header or the lengths in it require.
    Truncated,
    /// Unexpected magic value.
    BadMagic(u32),
    /// A length field has a value this parser does not accept.
    BadLength(&'static str),
    /// Bytes left over.
    TrailingBytes(usize),
}

impl core::fmt::Display for BlobError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BlobError::Truncated => write!(f, "truncated"),
            BlobError::BadMagic(m) => write!(f, "unexpected magic 0x{m:08X}"),
            BlobError::BadLength(what) => write!(f, "bad length: {what}"),
            BlobError::TrailingBytes(n) => write!(f, "{n} trailing bytes"),
        }
    }
}

fn le_u32(b: &[u8], at: usize) -> Result<u32, BlobError> {
    let s = b.get(at..at + 4).ok_or(BlobError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Builds a BCRYPT_ECCPUBLIC_BLOB for a P-256 point given as 65-byte uncompressed SEC1.
pub fn ecc_public_blob(magic: u32, sec1: &[u8; 65]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + 64);
    v.extend_from_slice(&magic.to_le_bytes());
    v.extend_from_slice(&32u32.to_le_bytes());
    v.extend_from_slice(&sec1[1..]);
    v
}

/// Parses a BCRYPT_ECCPUBLIC_BLOB with 32-byte coordinates. Returns (magic, 65-byte SEC1).
/// It does not check that the point is on the curve; use
/// `arg_spike_hpke_core::validate_public_key` for that.
pub fn parse_ecc_public_blob(blob: &[u8]) -> Result<(u32, [u8; 65]), BlobError> {
    let magic = le_u32(blob, 0)?;
    let cb_key = le_u32(blob, 4)?;
    if cb_key != 32 {
        return Err(BlobError::BadLength("cbKey is not 32"));
    }
    if blob.len() < 72 {
        return Err(BlobError::Truncated);
    }
    if blob.len() > 72 {
        return Err(BlobError::TrailingBytes(blob.len() - 72));
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..].copy_from_slice(&blob[8..72]);
    Ok((magic, sec1))
}

/// An RSA public key from a BCRYPT_RSAPUBLIC_BLOB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaPublic {
    /// BitLength.
    pub bit_length: u32,
    /// Public exponent, big-endian.
    pub exponent: Vec<u8>,
    /// Modulus, big-endian.
    pub modulus: Vec<u8>,
}

/// Parses a BCRYPT_RSAPUBLIC_BLOB: a 24-byte header, then the exponent and the modulus.
pub fn parse_rsa_public_blob(blob: &[u8]) -> Result<RsaPublic, BlobError> {
    let magic = le_u32(blob, 0)?;
    if magic != BCRYPT_RSAPUBLIC_MAGIC {
        return Err(BlobError::BadMagic(magic));
    }
    let bit_length = le_u32(blob, 4)?;
    let cb_exp = le_u32(blob, 8)? as usize;
    let cb_mod = le_u32(blob, 12)? as usize;
    let end = 24usize
        .checked_add(cb_exp)
        .and_then(|v| v.checked_add(cb_mod))
        .ok_or(BlobError::BadLength("lengths overflow"))?;
    if blob.len() < end {
        return Err(BlobError::Truncated);
    }
    if blob.len() > end {
        return Err(BlobError::TrailingBytes(blob.len() - end));
    }
    Ok(RsaPublic {
        bit_length,
        exponent: blob[24..24 + cb_exp].to_vec(),
        modulus: blob[24 + cb_exp..end].to_vec(),
    })
}

/// Header and areas of a PCP key blob (`PCP_20_KEY_BLOB`), the format of the "OpaqueKeyBlob"
/// export: the TPM-wrapped key, not the private key in clear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcpKeyBlob<'a> {
    /// HeaderSize.
    pub header_size: u32,
    /// TPMType.
    pub tpm_type: u32,
    /// Flags.
    pub flags: u32,
    /// The TPM2B_PUBLIC area, including its 2-byte size.
    pub public: &'a [u8],
    /// The TPM2B_PRIVATE area, including its 2-byte size. Encrypted by the TPM's storage key.
    pub private: &'a [u8],
    /// PolicyDigestLen, PCRBindingLen, PCRDigestLen, EncryptedSecretLen, TPM12HostageLen,
    /// PubMigrationLen, PrivMigrationLen: non-zero means the blob has extra sections.
    pub other_lengths: [u32; 7],
}

/// Size of the fixed part of the PCP key blob header: thirteen DWORDs.
pub const PCP_KEY_HEADER_LEN: usize = 13 * 4;

/// Parses a PCP key blob as go-attestation `decodeKeyBlob` does: header, then the public area,
/// then the private area. Bytes after those two areas (policy, PCR binding) are allowed.
pub fn parse_pcp_key_blob(blob: &[u8]) -> Result<PcpKeyBlob<'_>, BlobError> {
    let magic = le_u32(blob, 0)?;
    if magic != PCP_KEY_MAGIC {
        return Err(BlobError::BadMagic(magic));
    }
    let header_size = le_u32(blob, 4)?;
    if (header_size as usize) < PCP_KEY_HEADER_LEN {
        return Err(BlobError::BadLength("HeaderSize below 52"));
    }
    let f: Vec<u32> = (2..13)
        .map(|i| le_u32(blob, i * 4))
        .collect::<Result<_, _>>()?;
    let (tpm_type, flags, pub_len, priv_len) = (f[0], f[1], f[2] as usize, f[3] as usize);
    let start = header_size as usize;
    let pub_end = start
        .checked_add(pub_len)
        .ok_or(BlobError::BadLength("PubLen"))?;
    let priv_end = pub_end
        .checked_add(priv_len)
        .ok_or(BlobError::BadLength("PrivLen"))?;
    if pub_len < 2 || priv_len < 2 {
        return Err(BlobError::BadLength("area shorter than its size field"));
    }
    if blob.len() < priv_end {
        return Err(BlobError::Truncated);
    }
    Ok(PcpKeyBlob {
        header_size,
        tpm_type,
        flags,
        public: &blob[start..pub_end],
        private: &blob[pub_end..priv_end],
        other_lengths: [f[6], f[7], f[8], f[9], f[10], f[4], f[5]],
    })
}

/// A parsed `NCRYPT_PCP_TPM_WEB_AUTHN_ATTESTATION_STATEMENT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAuthnStatement<'a> {
    /// Version (1: raw signature; 2: TPMT_SIGNATURE, per Chromium's comment).
    pub version: u32,
    /// The TPMS_ATTEST from TPM2_Certify.
    pub certify_info: &'a [u8],
    /// The AIK's signature over `certify_info`.
    pub signature: &'a [u8],
    /// The certified key's public area.
    pub tpm_public: &'a [u8],
}

/// Parses a WebAuthn attestation statement claim blob.
pub fn parse_webauthn_statement(blob: &[u8]) -> Result<WebAuthnStatement<'_>, BlobError> {
    let magic = le_u32(blob, 0)?;
    if magic != WEBAUTHN_STATEMENT_MAGIC {
        return Err(BlobError::BadMagic(magic));
    }
    let version = le_u32(blob, 4)?;
    let header_size = le_u32(blob, 8)? as usize;
    if header_size < 24 {
        return Err(BlobError::BadLength("HeaderSize below 24"));
    }
    let lens = [
        le_u32(blob, 12)? as usize,
        le_u32(blob, 16)? as usize,
        le_u32(blob, 20)? as usize,
    ];
    let mut at = header_size;
    let mut parts: [&[u8]; 3] = [&[]; 3];
    for (i, n) in lens.iter().enumerate() {
        let end = at.checked_add(*n).ok_or(BlobError::BadLength("length"))?;
        parts[i] = blob.get(at..end).ok_or(BlobError::Truncated)?;
        at = end;
    }
    if blob.len() > at {
        return Err(BlobError::TrailingBytes(blob.len() - at));
    }
    Ok(WebAuthnStatement {
        version,
        certify_info: parts[0],
        signature: parts[1],
        tpm_public: parts[2],
    })
}

/// A neutral summary of a claim blob whose container format may be unknown: length, the first
/// four bytes as a little-endian DWORD and as text, and the first six DWORDs (most CNG blob
/// headers are six DWORDs).
pub fn claim_summary(blob: &[u8]) -> Value {
    let words: Vec<String> = blob
        .as_chunks::<4>()
        .0
        .iter()
        .take(6)
        .map(|c| format!("0x{:08X}", u32::from_le_bytes(*c)))
        .collect();
    let magic_text: String = blob
        .iter()
        .take(4)
        .rev()
        .map(|b| {
            if b.is_ascii_graphic() {
                *b as char
            } else {
                '.'
            }
        })
        .collect();
    json!({
        "len": blob.len(),
        "magic_text": magic_text,
        "header_dwords_le": words,
        "first_16_bytes": hex(&blob[..blob.len().min(16)]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecc_blob_round_trip() {
        let mut sec1 = [0u8; 65];
        sec1[0] = 4;
        for (i, b) in sec1[1..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let blob = ecc_public_blob(BCRYPT_ECDH_PUBLIC_P256_MAGIC, &sec1);
        assert_eq!(blob.len(), 72);
        assert_eq!(&blob[..8], &[0x45, 0x43, 0x4B, 0x31, 32, 0, 0, 0]); // "ECK1", 32
        assert_eq!(&blob[8..40], &sec1[1..33], "X is big-endian, unchanged");
        let (magic, back) = parse_ecc_public_blob(&blob).unwrap();
        assert_eq!(magic, BCRYPT_ECDH_PUBLIC_P256_MAGIC);
        assert_eq!(back, sec1);
        let mut wrong = blob.clone();
        wrong[4] = 48;
        assert_eq!(
            parse_ecc_public_blob(&wrong),
            Err(BlobError::BadLength("cbKey is not 32"))
        );
        assert_eq!(
            parse_ecc_public_blob(&blob[..71]),
            Err(BlobError::Truncated)
        );
        let mut long = blob.clone();
        long.push(0);
        assert_eq!(
            parse_ecc_public_blob(&long),
            Err(BlobError::TrailingBytes(1))
        );
    }

    #[test]
    fn rsa_blob_parses() {
        let mut b = Vec::new();
        for v in [BCRYPT_RSAPUBLIC_MAGIC, 2048, 3, 256, 0, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&[1, 0, 1]);
        b.extend_from_slice(&[0xC3; 256]);
        let k = parse_rsa_public_blob(&b).unwrap();
        assert_eq!(k.bit_length, 2048);
        assert_eq!(k.exponent, vec![1, 0, 1]);
        assert_eq!(k.modulus.len(), 256);
        assert_eq!(parse_rsa_public_blob(&b[..100]), Err(BlobError::Truncated));
        let mut bad = b.clone();
        bad[0] = 0;
        assert!(matches!(
            parse_rsa_public_blob(&bad),
            Err(BlobError::BadMagic(_))
        ));
    }

    #[test]
    fn pcp_key_blob_parses() {
        let mut b = Vec::new();
        // magic, HeaderSize, TPMType, Flags, PubLen, PrivLen, then seven zero lengths.
        for v in [PCP_KEY_MAGIC, 52, 2, 0, 4, 3, 0, 0, 0, 0, 0, 0, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&[0, 2, 0xAA, 0xBB]); // public
        b.extend_from_slice(&[0, 1, 0xCC]); // private
        b.extend_from_slice(&[0xDD]); // an extra section is allowed
        let k = parse_pcp_key_blob(&b).unwrap();
        assert_eq!(k.tpm_type, 2);
        assert_eq!(k.public, &[0, 2, 0xAA, 0xBB]);
        assert_eq!(k.private, &[0, 1, 0xCC]);
        assert_eq!(&b[..4], b"PCPM");
        let mut short = b.clone();
        short.truncate(55);
        assert_eq!(parse_pcp_key_blob(&short), Err(BlobError::Truncated));
        let mut hs = b.clone();
        hs[4] = 8;
        assert!(matches!(
            parse_pcp_key_blob(&hs),
            Err(BlobError::BadLength(_))
        ));
    }

    #[test]
    fn webauthn_statement_parses() {
        let mut b = Vec::new();
        for v in [WEBAUTHN_STATEMENT_MAGIC, 1, 24, 3, 2, 1] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&[1, 2, 3, 4, 5, 6]);
        let s = parse_webauthn_statement(&b).unwrap();
        assert_eq!(s.version, 1);
        assert_eq!(s.certify_info, &[1, 2, 3]);
        assert_eq!(s.signature, &[4, 5]);
        assert_eq!(s.tpm_public, &[6]);
        assert_eq!(&b[..4], b"AWAK", "'KAWA' as a little-endian DWORD");
        assert_eq!(
            parse_webauthn_statement(&b[..28]),
            Err(BlobError::Truncated)
        );
        let mut long = b.clone();
        long.push(7);
        assert_eq!(
            parse_webauthn_statement(&long),
            Err(BlobError::TrailingBytes(1))
        );
        let v = claim_summary(&b);
        assert_eq!(v["magic_text"], "KAWA");
        assert_eq!(v["header_dwords_le"][0], "0x4B415741");
        assert_eq!(v["len"], 30);
    }
}

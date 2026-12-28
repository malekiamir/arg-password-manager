//! CNG and TPM byte formats the PCP backend reads: `BCRYPT_ECCPUBLIC_BLOB`, the PCP key blob
//! that `NCryptExportKey(BCRYPT_OPAQUE_KEY_BLOB)` returns, and the ECC `TPMT_PUBLIC` inside it.
//! Pure functions, no Windows calls.
//!
//! Ported from the M0 spike: spikes/windows-pcp/src/blobs.rs (`ecc_public_blob`,
//! `parse_ecc_public_blob`, `parse_pcp_key_blob`) and src/tpm.rs (`Reader`,
//! `parse_tpmt_public`, `strip_tpm2b_public`, the `TPMA_OBJECT` bits), cut down to ECC keys.
//! Sources, as the spike cites them (read 2026-11-28):
//! - `BCRYPT_ECCKEY_BLOB`: Microsoft Learn, "The X and Y coordinates are unsigned integers
//!   encoded in big-endian format"; the header DWORDs are little-endian.
//! - PCP key blob (`PCP_20_KEY_BLOB`): undocumented by Microsoft; layout from google/go-attestation
//!   `attest/pcp.go` (`keyBlobHeader`, magic `0x4D504350`).
//! - `TPMT_PUBLIC`: tpm2-tss `include/tss2/tss2_tpm2_types.h` (TCG TPM 2.0 Part 2). TPM integers
//!   are big-endian.

/// Magic of a PCP key blob ("PCPM").
const PCP_KEY_MAGIC: u32 = 0x4D50_4350;
/// The fixed part of the PCP key blob header: thirteen DWORDs.
const PCP_KEY_HEADER_LEN: usize = 13 * 4;

/// `TPM_ALG_ECC`.
const ALG_ECC: u16 = 0x0023;
/// `TPM_ALG_NULL`.
const ALG_NULL: u16 = 0x0010;
/// `TPM_ALG_ECDAA`, the one ECC scheme whose details are not a single hash algorithm.
const ALG_ECDAA: u16 = 0x001A;
/// `TPM_ECC_NIST_P256`.
const TPM_ECC_NIST_P256: u16 = 0x0003;

/// `TPMA_OBJECT` bit fixedTPM: the object cannot be duplicated out of this TPM.
pub(super) const ATTR_FIXED_TPM: u32 = 0x0000_0002;
/// `TPMA_OBJECT` bit sensitiveDataOrigin: the TPM generated the private key.
pub(super) const ATTR_SENSITIVE_DATA_ORIGIN: u32 = 0x0000_0020;
/// `TPMA_OBJECT` bit noDA: the object is exempt from dictionary-attack lockout.
pub(super) const ATTR_NO_DA: u32 = 0x0000_0400;

/// A `BCRYPT_ECCPUBLIC_BLOB` for a P-256 point: magic, `cbKey` = 32, then X and Y.
pub(super) fn ecc_public_blob(magic: u32, sec1: &[u8; 65]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + 64);
    v.extend_from_slice(&magic.to_le_bytes());
    v.extend_from_slice(&32u32.to_le_bytes());
    v.extend_from_slice(&sec1[1..]);
    v
}

/// Parses a `BCRYPT_ECCPUBLIC_BLOB` with 32-byte coordinates into (magic, 65-byte SEC1 point).
/// The point is not validated here; `Platform::create` does that (00 section 3.4).
pub(super) fn parse_ecc_public_blob(blob: &[u8]) -> Option<(u32, [u8; 65])> {
    if blob.len() != 72 || le_u32(blob, 4)? != 32 {
        return None;
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..].copy_from_slice(&blob[8..]);
    Some((le_u32(blob, 0)?, sec1))
}

/// The check of 07 section 3.1 on a key's `OpaqueKeyBlob`: its `TPMT_PUBLIC` is an ECC P-256
/// key whose point equals `exported` (the key's `BCRYPT_ECCPUBLIC_BLOB`), with fixedTPM and
/// sensitiveDataOrigin set. Returns the key's `TPMA_OBJECT`, or `None` if the blob does not parse
/// or a check fails.
pub(super) fn check_opaque_blob(opaque: &[u8], exported: &[u8; 65]) -> Option<u32> {
    let public = pcp_public_area(opaque)?;
    let key = parse_ecc_public(strip_tpm2b(public))?;
    let required = ATTR_FIXED_TPM | ATTR_SENSITIVE_DATA_ORIGIN;
    (key.attributes & required == required && key.p256_sec1()? == *exported)
        .then_some(key.attributes)
}

fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// The public area (a `TPM2B_PUBLIC`, size field included) of a PCP key blob, parsed as
/// go-attestation `decodeKeyBlob` does: the header, then the public area, then the private area.
/// Bytes after the two areas (policy, PCR binding) are allowed.
fn pcp_public_area(blob: &[u8]) -> Option<&[u8]> {
    if le_u32(blob, 0)? != PCP_KEY_MAGIC {
        return None;
    }
    let header_size = usize::try_from(le_u32(blob, 4)?).ok()?;
    if header_size < PCP_KEY_HEADER_LEN || blob.len() < PCP_KEY_HEADER_LEN {
        return None;
    }
    // DWORDs 2 to 5: TPMType, Flags, PubLen, PrivLen.
    let pub_len = usize::try_from(le_u32(blob, 16)?).ok()?;
    let priv_len = usize::try_from(le_u32(blob, 20)?).ok()?;
    if pub_len < 2 || priv_len < 2 {
        return None;
    }
    let pub_end = header_size.checked_add(pub_len)?;
    if blob.len() < pub_end.checked_add(priv_len)? {
        return None;
    }
    blob.get(header_size..pub_end)
}

/// Accepts a `TPM2B_PUBLIC` (u16 size, then `TPMT_PUBLIC`) or a bare `TPMT_PUBLIC` and returns the
/// `TPMT_PUBLIC`. The `TPM2B` form is chosen only when its size field matches exactly and the
/// rest parses, as the spike's `strip_tpm2b_public` does.
fn strip_tpm2b(bytes: &[u8]) -> &[u8] {
    if let [hi, lo, rest @ ..] = bytes
        && usize::from(u16::from_be_bytes([*hi, *lo])) == rest.len()
        && parse_ecc_public(rest).is_some()
    {
        return rest;
    }
    bytes
}

/// The fields of an ECC `TPMT_PUBLIC` that the check reads.
struct EccPublic<'a> {
    attributes: u32,
    curve: u16,
    x: &'a [u8],
    y: &'a [u8],
}

impl EccPublic<'_> {
    /// The 65-byte uncompressed point of a P-256 key, coordinates left-padded to 32 bytes (07
    /// section 3.1, rule 2). `None` for another curve or a coordinate longer than 32 bytes.
    fn p256_sec1(&self) -> Option<[u8; 65]> {
        if self.curve != TPM_ECC_NIST_P256 {
            return None;
        }
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&arg_crypto::keys::be_to_32(self.x).ok()?);
        out[33..].copy_from_slice(&arg_crypto::keys::be_to_32(self.y).ok()?);
        Some(out)
    }
}

/// Parses an ECC `TPMT_PUBLIC` that fills all of `bytes`: type, nameAlg, objectAttributes,
/// authPolicy, `TPMS_ECC_PARMS` (symmetric, scheme, curveID, kdf) and the unique point.
fn parse_ecc_public(bytes: &[u8]) -> Option<EccPublic<'_>> {
    let mut r = Reader(bytes);
    if r.u16()? != ALG_ECC {
        return None;
    }
    let _name_alg = r.u16()?;
    let attributes = r.u32()?;
    let _auth_policy = r.tpm2b()?;
    // TPMT_SYM_DEF_OBJECT: keyBits and mode follow any algorithm but NULL.
    if r.u16()? != ALG_NULL {
        r.u16()?;
        r.u16()?;
    }
    r.scheme()?;
    let curve = r.u16()?;
    r.scheme()?;
    let x = r.tpm2b()?;
    let y = r.tpm2b()?;
    r.0.is_empty().then_some(EccPublic {
        attributes,
        curve,
        x,
        y,
    })
}

/// A big-endian cursor.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.bytes(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let b = self.bytes(4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A `TPM2B`: a u16 size, then that many bytes.
    fn tpm2b(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.bytes(usize::from(n))
    }

    /// A `TPMT_ECC_SCHEME` or `TPMT_KDF_SCHEME`: the selector, then its details. NULL has none,
    /// ECDAA has hashAlg and count, every other scheme a `TPMS_SCHEME_HASH`.
    fn scheme(&mut self) -> Option<()> {
        match self.u16()? {
            ALG_NULL => {}
            ALG_ECDAA => {
                self.u16()?;
                self.u16()?;
            }
            _ => {
                self.u16()?;
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `TPM_ALG_SHA256`, `TPM_ALG_ECDSA`.
    const SHA256: u16 = 0x000B;
    const ECDSA: u16 = 0x0018;

    fn point() -> [u8; 65] {
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        for (i, b) in sec1[1..].iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
        sec1
    }

    /// An ECDSA P-256 `TPMT_PUBLIC` built field by field, as the spike's test does.
    fn tpmt_public(attributes: u32, curve: u16, x: &[u8], y: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        for w in [ALG_ECC, SHA256] {
            v.extend_from_slice(&w.to_be_bytes());
        }
        v.extend_from_slice(&attributes.to_be_bytes());
        for w in [0, ALG_NULL, ECDSA, SHA256, curve, ALG_NULL] {
            v.extend_from_slice(&w.to_be_bytes());
        }
        for c in [x, y] {
            v.extend_from_slice(&(c.len() as u16).to_be_bytes());
            v.extend_from_slice(c);
        }
        v
    }

    fn pcp_blob(public: &[u8], tpm2b: bool) -> Vec<u8> {
        let mut area = Vec::new();
        if tpm2b {
            area.extend_from_slice(&(public.len() as u16).to_be_bytes());
        }
        area.extend_from_slice(public);
        let mut b = Vec::new();
        // Magic, HeaderSize, TPMType, Flags, PubLen, PrivLen, then seven zero lengths.
        for v in [
            PCP_KEY_MAGIC,
            52,
            2,
            0,
            area.len() as u32,
            3,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&area);
        b.extend_from_slice(&[0, 1, 0xCC]);
        b
    }

    // fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, sign.
    const ATTRS: u32 = 0x0004_0072;

    #[test]
    fn ecc_public_blob_round_trip() {
        let sec1 = point();
        let blob = ecc_public_blob(0x3153_4345, &sec1);
        assert_eq!(&blob[..8], b"ECS1\x20\0\0\0");
        assert_eq!(parse_ecc_public_blob(&blob), Some((0x3153_4345, sec1)));
        assert_eq!(parse_ecc_public_blob(&blob[..71]), None);
        let mut wide = blob.clone();
        wide[4] = 48;
        assert_eq!(parse_ecc_public_blob(&wide), None);
    }

    #[test]
    fn opaque_blob_check() {
        let sec1 = point();
        let public = tpmt_public(ATTRS, TPM_ECC_NIST_P256, &sec1[1..33], &sec1[33..]);
        assert_eq!(
            check_opaque_blob(&pcp_blob(&public, true), &sec1),
            Some(ATTRS)
        );
        assert_eq!(
            check_opaque_blob(&pcp_blob(&public, false), &sec1),
            Some(ATTRS)
        );
        let with_no_da = tpmt_public(
            ATTRS | ATTR_NO_DA,
            TPM_ECC_NIST_P256,
            &sec1[1..33],
            &sec1[33..],
        );
        let attrs = check_opaque_blob(&pcp_blob(&with_no_da, true), &sec1).unwrap();
        assert_ne!(attrs & ATTR_NO_DA, 0);
    }

    #[test]
    fn short_coordinates_are_left_padded() {
        let mut sec1 = point();
        sec1[1] = 0;
        let public = tpmt_public(ATTRS, TPM_ECC_NIST_P256, &sec1[2..33], &sec1[33..]);
        assert_eq!(
            check_opaque_blob(&pcp_blob(&public, true), &sec1),
            Some(ATTRS)
        );
    }

    #[test]
    fn failed_checks() {
        let sec1 = point();
        let blob =
            |attrs, curve| pcp_blob(&tpmt_public(attrs, curve, &sec1[1..33], &sec1[33..]), true);
        // Missing fixedTPM or sensitiveDataOrigin, another curve, another point.
        assert_eq!(
            check_opaque_blob(&blob(ATTRS & !ATTR_FIXED_TPM, TPM_ECC_NIST_P256), &sec1),
            None
        );
        assert_eq!(
            check_opaque_blob(
                &blob(ATTRS & !ATTR_SENSITIVE_DATA_ORIGIN, TPM_ECC_NIST_P256),
                &sec1
            ),
            None
        );
        assert_eq!(check_opaque_blob(&blob(ATTRS, 0x0004), &sec1), None);
        let mut other = sec1;
        other[64] ^= 1;
        assert_eq!(
            check_opaque_blob(&blob(ATTRS, TPM_ECC_NIST_P256), &other),
            None
        );
        // Bad magic, truncation, trailing bytes inside the public area, a 33-byte coordinate.
        let good = blob(ATTRS, TPM_ECC_NIST_P256);
        let mut bad = good.clone();
        bad[0] ^= 1;
        assert_eq!(check_opaque_blob(&bad, &sec1), None);
        assert_eq!(check_opaque_blob(&good[..good.len() - 1], &sec1), None);
        let mut long = tpmt_public(ATTRS, TPM_ECC_NIST_P256, &sec1[1..33], &sec1[33..]);
        long.push(0);
        assert_eq!(check_opaque_blob(&pcp_blob(&long, false), &sec1), None);
        let mut x33 = vec![0u8];
        x33.extend_from_slice(&sec1[1..33]);
        let padded = tpmt_public(ATTRS, TPM_ECC_NIST_P256, &x33, &sec1[33..]);
        assert_eq!(check_opaque_blob(&pcp_blob(&padded, true), &sec1), None);
    }
}

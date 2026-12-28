//! TPM 2.0 byte formats the probe parses itself, as a verifier would: TPM2B framing, the start
//! of TPMT_PUBLIC (type, nameAlg, attributes), the ECC public point, object names, and
//! TPMS_ATTEST for TPM2_Certify. Pure functions, unit-tested on every host.
//!
//! The point of parsing these here rather than trusting tss-esapi's structures: step 8 checks
//! attestation evidence the way a server would, from bytes only. Constants and field order are
//! from tss2_tpm2_types.h (tpm2-tss 4.1.3, read 2026-12-07: TPMT_PUBLIC, TPMS_ECC_PARMS,
//! TPMS_ECC_POINT, TPMS_ATTEST, TPMS_CLOCK_INFO, TPMS_CERTIFY_INFO). The marshalling rules for
//! unions (a TPM_ALG_NULL selector has no body; ECDSA, ECDH and KDF schemes carry one hash
//! algorithm) are from TPM 2.0 Part 2 as recalled [unverified]; steps 2 and 8 on Linux compare
//! these parsers with tss-esapi's own marshalling of real TPM output, which checks them.

use sha2::{Digest, Sha256};

/// TPM_GENERATED_VALUE, the magic at the start of every TPMS_ATTEST.
pub const TPM_GENERATED_VALUE: u32 = 0xff54_4347;
/// TPM_ST_ATTEST_CERTIFY.
pub const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
/// TPM_ALG_RSA.
pub const ALG_RSA: u16 = 0x0001;
/// TPM_ALG_KEYEDHASH.
pub const ALG_KEYEDHASH: u16 = 0x0008;
/// TPM_ALG_SHA256.
pub const ALG_SHA256: u16 = 0x000B;
/// TPM_ALG_NULL.
pub const ALG_NULL: u16 = 0x0010;
/// TPM_ALG_ECC.
pub const ALG_ECC: u16 = 0x0023;
/// TPM_ECC_NIST_P256.
pub const ECC_NIST_P256: u16 = 0x0003;

/// TPMA_OBJECT bits and their specification names.
pub const OBJECT_ATTRIBUTES: [(u32, &str); 15] = [
    (0x0000_0002, "fixedTPM"),
    (0x0000_0004, "stClear"),
    (0x0000_0010, "fixedParent"),
    (0x0000_0020, "sensitiveDataOrigin"),
    (0x0000_0040, "userWithAuth"),
    (0x0000_0080, "adminWithPolicy"),
    (0x0000_0100, "firmwareLimited"),
    (0x0000_0200, "svnLimited"),
    (0x0000_0400, "noDA"),
    (0x0000_0800, "encryptedDuplication"),
    (0x0001_0000, "restricted"),
    (0x0002_0000, "decrypt"),
    (0x0004_0000, "sign"),
    (0x0008_0000, "x509sign"),
    (0x0000_0001, "reserved_bit0"),
];

/// fixedTPM.
pub const FIXED_TPM: u32 = 0x0000_0002;
/// fixedParent.
pub const FIXED_PARENT: u32 = 0x0000_0010;
/// sensitiveDataOrigin.
pub const SENSITIVE_DATA_ORIGIN: u32 = 0x0000_0020;
/// userWithAuth.
pub const USER_WITH_AUTH: u32 = 0x0000_0040;
/// noDA.
pub const NO_DA: u32 = 0x0000_0400;
/// adminWithPolicy.
pub const ADMIN_WITH_POLICY: u32 = 0x0000_0080;
/// restricted.
pub const RESTRICTED: u32 = 0x0001_0000;
/// decrypt.
pub const DECRYPT: u32 = 0x0002_0000;
/// sign (TPMA_OBJECT_SIGN_ENCRYPT).
pub const SIGN: u32 = 0x0004_0000;
/// TPM_ALG_ECDSA.
pub const ALG_ECDSA: u16 = 0x0018;

/// Parse failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

impl core::fmt::Display for Malformed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "malformed TPM structure: {}", self.0)
    }
}

impl std::error::Error for Malformed {}

/// Names of the attribute bits set in `attrs`.
pub fn attribute_names(attrs: u32) -> Vec<&'static str> {
    OBJECT_ATTRIBUTES
        .iter()
        .filter(|(bit, _)| attrs & bit != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// TPM2B framing: u16 big-endian size, then the bytes.
pub fn tpm2b(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + content.len());
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(content);
    out
}

/// Big-endian reader that never panics.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Starts reading `bytes`.
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader { rest: bytes }
    }
    /// Bytes not read yet.
    pub fn rest(&self) -> &'a [u8] {
        self.rest
    }
    fn take(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], Malformed> {
        if self.rest.len() < n {
            return Err(Malformed(what));
        }
        let (h, t) = self.rest.split_at(n);
        self.rest = t;
        Ok(h)
    }
    /// u8.
    pub fn u8(&mut self, what: &'static str) -> Result<u8, Malformed> {
        Ok(self.take(1, what)?[0])
    }
    /// u16 big-endian.
    pub fn u16(&mut self, what: &'static str) -> Result<u16, Malformed> {
        let b = self.take(2, what)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    /// u32 big-endian.
    pub fn u32(&mut self, what: &'static str) -> Result<u32, Malformed> {
        let b = self.take(4, what)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// u64 big-endian.
    pub fn u64(&mut self, what: &'static str) -> Result<u64, Malformed> {
        let b = self.take(8, what)?;
        Ok(u64::from_be_bytes(b.try_into().expect("8 bytes")))
    }
    /// One TPM2B: its content.
    pub fn tpm2b(&mut self, what: &'static str) -> Result<&'a [u8], Malformed> {
        let n = self.u16(what)? as usize;
        self.take(n, what)
    }
}

/// The local-unlock `protector` for a TPM (spike format, spec 07 to decide):
/// `TPM2B_PUBLIC || TPM2B_PRIVATE`, i.e. the sealed object's marshalled TPMT_PUBLIC and its
/// TPM2B_PRIVATE content, each with a u16 size. This is also what tpm2-tools writes to
/// `.pub` and `.priv` files [unverified for tpm2-tools; see README].
pub fn protector_encode(tpmt_public: &[u8], private: &[u8]) -> Vec<u8> {
    let mut out = tpm2b(tpmt_public);
    out.extend_from_slice(&tpm2b(private));
    out
}

/// Inverse of [`protector_encode`]; rejects trailing bytes.
pub fn protector_decode(bytes: &[u8]) -> Result<(&[u8], &[u8]), Malformed> {
    let mut r = Reader::new(bytes);
    let public = r.tpm2b("protector public")?;
    let private = r.tpm2b("protector private")?;
    if !r.rest().is_empty() {
        return Err(Malformed("protector trailing bytes"));
    }
    Ok((public, private))
}

/// Name of an object with nameAlg SHA-256: `u16(TPM_ALG_SHA256) || SHA-256(TPMT_PUBLIC)`.
pub fn object_name_sha256(tpmt_public: &[u8]) -> Vec<u8> {
    let mut out = ALG_SHA256.to_be_bytes().to_vec();
    out.extend_from_slice(&Sha256::digest(tpmt_public));
    out
}

/// The fixed start of TPMT_PUBLIC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicHeader {
    /// `type` (TPM_ALG_ECC, TPM_ALG_KEYEDHASH, ...).
    pub alg: u16,
    /// `nameAlg`.
    pub name_alg: u16,
    /// `objectAttributes`.
    pub attributes: u32,
    /// `authPolicy` length (0 = no policy).
    pub auth_policy_len: usize,
}

/// Reads type, nameAlg, objectAttributes and authPolicy from a TPMT_PUBLIC.
pub fn parse_public_header(tpmt: &[u8]) -> Result<(PublicHeader, Reader<'_>), Malformed> {
    let mut r = Reader::new(tpmt);
    let alg = r.u16("type")?;
    let name_alg = r.u16("nameAlg")?;
    let attributes = r.u32("objectAttributes")?;
    let auth_policy_len = r.tpm2b("authPolicy")?.len();
    Ok((
        PublicHeader {
            alg,
            name_alg,
            attributes,
            auth_policy_len,
        },
        r,
    ))
}

/// An ECC NIST P-256 TPMT_PUBLIC, parsed: the header, TPMS_ECC_PARMS and the point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EccPublic {
    /// type, nameAlg, objectAttributes, authPolicy length.
    pub header: PublicHeader,
    /// `parameters.symmetric.algorithm` (TPM_ALG_NULL for a signing or ECDH key).
    pub symmetric: u16,
    /// `parameters.scheme.scheme` (TPM_ALG_ECDSA, TPM_ALG_ECDH, TPM_ALG_NULL, ...).
    pub scheme: u16,
    /// `parameters.scheme.details.hashAlg`, absent when the scheme is TPM_ALG_NULL.
    pub scheme_hash: Option<u16>,
    /// `parameters.kdf.scheme`.
    pub kdf: u16,
    /// The public point as 65-byte uncompressed SEC1, short coordinates left-padded.
    pub point: [u8; 65],
}

/// Parses an ECC TPMT_PUBLIC on NIST P-256: the header, then TPMS_ECC_PARMS (symmetric,
/// scheme, curveID, kdf), then TPMS_ECC_POINT; rejects another type or curve and trailing bytes.
pub fn parse_ecc_p256(tpmt: &[u8]) -> Result<EccPublic, Malformed> {
    let (header, mut r) = parse_public_header(tpmt)?;
    if header.alg != ALG_ECC {
        return Err(Malformed("not an ECC key"));
    }
    // TPMT_SYM_DEF_OBJECT: algorithm, then keyBits and mode unless TPM_ALG_NULL.
    let symmetric = r.u16("symmetric.algorithm")?;
    if symmetric != ALG_NULL {
        r.u16("symmetric.keyBits")?;
        r.u16("symmetric.mode")?;
    }
    // TPMT_ECC_SCHEME: scheme, then hashAlg unless TPM_ALG_NULL.
    let scheme = r.u16("scheme")?;
    let scheme_hash = if scheme != ALG_NULL {
        Some(r.u16("scheme.hashAlg")?)
    } else {
        None
    };
    if r.u16("curveID")? != ECC_NIST_P256 {
        return Err(Malformed("curve is not NIST P-256"));
    }
    // TPMT_KDF_SCHEME.
    let kdf = r.u16("kdf")?;
    if kdf != ALG_NULL {
        r.u16("kdf.hashAlg")?;
    }
    let x = r.tpm2b("unique.x")?;
    let y = r.tpm2b("unique.y")?;
    if !r.rest().is_empty() {
        return Err(Malformed("TPMT_PUBLIC trailing bytes"));
    }
    let x = arg_spike_hpke_core::be_bytes_to_32(x).map_err(|_| Malformed("x too long"))?;
    let y = arg_spike_hpke_core::be_bytes_to_32(y).map_err(|_| Malformed("y too long"))?;
    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1..33].copy_from_slice(&x);
    point[33..].copy_from_slice(&y);
    Ok(EccPublic {
        header,
        symmetric,
        scheme,
        scheme_hash,
        kdf,
        point,
    })
}

/// For an ECC TPMT_PUBLIC on NIST P-256: the public point as 65-byte uncompressed SEC1,
/// with short coordinates left-padded ([`parse_ecc_p256`]).
pub fn ecc_p256_point(tpmt: &[u8]) -> Result<[u8; 65], Malformed> {
    Ok(parse_ecc_p256(tpmt)?.point)
}

/// Checks an AK's TPMT_PUBLIC as a verifier must before trusting anything it signs
/// (docs/spec/07-platform-keys.md section 3.9 step 5): ECC P-256, nameAlg SHA-256, scheme
/// ECDSA with SHA-256; restricted, sign, fixedTPM, fixedParent and sensitiveDataOrigin set;
/// decrypt clear; a valid point. Returns the point, which is the key to verify statements with.
/// `restricted` is what stops a client from presenting an ordinary TPM signing key as its AK
/// and signing a forged TPMS_ATTEST with it: a restricted key signs only digests the TPM
/// computed itself. The AK's name is `object_name_sha256` of the same bytes.
pub fn check_ak_public(tpmt: &[u8]) -> Result<[u8; 65], Malformed> {
    let p = parse_ecc_p256(tpmt)?;
    if p.header.name_alg != ALG_SHA256 {
        return Err(Malformed("AK nameAlg is not SHA-256"));
    }
    if p.scheme != ALG_ECDSA || p.scheme_hash != Some(ALG_SHA256) {
        return Err(Malformed("AK scheme is not ECDSA with SHA-256"));
    }
    let required = RESTRICTED | SIGN | FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN;
    if p.header.attributes & required != required {
        return Err(Malformed(
            "AK lacks restricted, sign, fixedTPM, fixedParent or sensitiveDataOrigin",
        ));
    }
    if p.header.attributes & DECRYPT != 0 {
        return Err(Malformed("AK has decrypt set"));
    }
    arg_spike_hpke_core::validate_public_key(&p.point)
        .map_err(|_| Malformed("AK point is not a valid P-256 point"))?;
    Ok(p.point)
}

/// What a certified object is, for [`check_certified_object`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertifiedKind {
    /// The device signing key.
    DkSig,
    /// The device key-agreement key.
    DkEnc,
    /// The local-unlock sealed data object.
    SealedObject,
}

/// Checks the TPMT_PUBLIC of a certified object against the rules a verifier applies once the
/// certify statement's signature, nonce and name check out.
/// - `DkSig`, `DkEnc`: docs/spec/07-platform-keys.md section 3.9 step 6.1: ECC P-256, the point
///   equals the pinned key, fixedTPM and sensitiveDataOrigin set, restricted clear, sign set
///   and decrypt clear for `DK_sig`, the reverse for `DK_enc`; plus noDA set, from the
///   creation rule of section 3.1 (spec 02 section 3.12: usable during lockout).
/// - `SealedObject`: section 3.5 (Create, `tpm_sealed`): KeyedHash; fixedTPM, fixedParent and
///   userWithAuth set; noDA, sensitiveDataOrigin and adminWithPolicy clear; and, because it is
///   a data object, restricted, sign and decrypt clear.
///
/// Returns why the object fails, if it does.
pub fn check_certified_object(
    kind: CertifiedKind,
    tpmt: &[u8],
    pinned_point: Option<&[u8; 65]>,
) -> Result<(), &'static str> {
    let set = |attrs: u32, bits: u32| attrs & bits == bits;
    let clear = |attrs: u32, bits: u32| attrs & bits == 0;
    match kind {
        CertifiedKind::DkSig | CertifiedKind::DkEnc => {
            let p = parse_ecc_p256(tpmt).map_err(|m| m.0)?;
            let a = p.header.attributes;
            if pinned_point != Some(&p.point) {
                return Err("the certified point is not the pinned key");
            }
            if !set(a, FIXED_TPM | SENSITIVE_DATA_ORIGIN) {
                return Err("fixedTPM or sensitiveDataOrigin clear");
            }
            if !clear(a, RESTRICTED) {
                return Err("restricted set");
            }
            let (want, not) = if kind == CertifiedKind::DkSig {
                (SIGN, DECRYPT)
            } else {
                (DECRYPT, SIGN)
            };
            if !set(a, want) || !clear(a, not) {
                return Err("sign and decrypt do not match the key's role");
            }
            if !set(a, NO_DA) {
                return Err("noDA clear");
            }
            Ok(())
        }
        CertifiedKind::SealedObject => {
            let (h, _) = parse_public_header(tpmt).map_err(|m| m.0)?;
            let a = h.attributes;
            if h.alg != ALG_KEYEDHASH {
                return Err("not a KeyedHash object");
            }
            if !set(a, FIXED_TPM | FIXED_PARENT | USER_WITH_AUTH) {
                return Err("fixedTPM, fixedParent or userWithAuth clear");
            }
            if !clear(
                a,
                NO_DA | SENSITIVE_DATA_ORIGIN | ADMIN_WITH_POLICY | RESTRICTED | SIGN | DECRYPT,
            ) {
                return Err(
                    "noDA, sensitiveDataOrigin, adminWithPolicy, restricted, sign or decrypt set",
                );
            }
            Ok(())
        }
    }
}

/// TPMS_ATTEST of type TPM_ST_ATTEST_CERTIFY, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifyAttest {
    /// `qualifiedSigner`: qualified name of the signing key.
    pub qualified_signer: Vec<u8>,
    /// `extraData`: the verifier's nonce.
    pub extra_data: Vec<u8>,
    /// `clockInfo.clock`, ms.
    pub clock: u64,
    /// `clockInfo.resetCount`.
    pub reset_count: u32,
    /// `clockInfo.restartCount`.
    pub restart_count: u32,
    /// `clockInfo.safe`.
    pub safe: bool,
    /// `firmwareVersion`.
    pub firmware_version: u64,
    /// `attested.certify.name`: name of the certified object.
    pub name: Vec<u8>,
    /// `attested.certify.qualifiedName`.
    pub qualified_name: Vec<u8>,
}

/// Parses a TPMS_ATTEST that must be a TPM2_Certify result; rejects trailing bytes.
pub fn parse_certify_attest(bytes: &[u8]) -> Result<CertifyAttest, Malformed> {
    let mut r = Reader::new(bytes);
    if r.u32("magic")? != TPM_GENERATED_VALUE {
        return Err(Malformed("magic is not TPM_GENERATED_VALUE"));
    }
    if r.u16("type")? != TPM_ST_ATTEST_CERTIFY {
        return Err(Malformed("type is not TPM_ST_ATTEST_CERTIFY"));
    }
    let a = CertifyAttest {
        qualified_signer: r.tpm2b("qualifiedSigner")?.to_vec(),
        extra_data: r.tpm2b("extraData")?.to_vec(),
        clock: r.u64("clock")?,
        reset_count: r.u32("resetCount")?,
        restart_count: r.u32("restartCount")?,
        safe: match r.u8("safe")? {
            0 => false,
            1 => true,
            _ => return Err(Malformed("safe is not a TPMI_YES_NO")),
        },
        firmware_version: r.u64("firmwareVersion")?,
        name: r.tpm2b("certify.name")?.to_vec(),
        qualified_name: r.tpm2b("certify.qualifiedName")?.to_vec(),
    };
    if !r.rest().is_empty() {
        return Err(Malformed("TPMS_ATTEST trailing bytes"));
    }
    Ok(a)
}

/// What a verifier concludes from one TPM2_Certify result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifyCheck {
    /// The AK's signature over SHA-256(TPMS_ATTEST) verifies (after low-S normalization).
    pub signature_ok: bool,
    /// The TPM's signature was high-S before normalization.
    pub signature_was_high_s: bool,
    /// `extraData` equals the verifier's nonce.
    pub nonce_ok: bool,
    /// The certified name equals SHA-256 name of the TPMT_PUBLIC the client sent.
    pub name_ok: bool,
    /// Attribute bits from that TPMT_PUBLIC (trusted only if `name_ok`).
    pub attributes: u32,
    /// The parsed attestation.
    pub attest: CertifyAttest,
}

/// Verifies one TPM2_Certify result as a server would: `attest` (TPMS_ATTEST bytes) and
/// `signature` (r‖s, 64 bytes) from the TPM, `ak_public` (65 bytes; the caller must take it
/// from [`check_ak_public`], never from a key it has not checked), `nonce` the verifier chose,
/// `object_tpmt_public` the certified key's TPMT_PUBLIC as the client claims it. The object's
/// attributes are only returned here; [`check_certified_object`] judges them. Not checked:
/// `qualifiedSigner` against the AK's qualified name, and the clock fields.
pub fn check_certify(
    attest: &[u8],
    signature: &[u8; 64],
    ak_public: &[u8; 65],
    nonce: &[u8],
    object_tpmt_public: &[u8],
) -> Result<CertifyCheck, Malformed> {
    use arg_spike_hpke_core::ecdsa_p256;
    let parsed = parse_certify_attest(attest)?;
    let high_s = !ecdsa_p256::is_low_s(signature).map_err(|_| Malformed("signature encoding"))?;
    let normalized =
        ecdsa_p256::normalize_low_s(signature).map_err(|_| Malformed("signature encoding"))?;
    let digest: [u8; 32] = Sha256::digest(attest).into();
    let signature_ok = ecdsa_p256::verify_prehash(ak_public, &digest, &normalized).is_ok();
    let (header, _) = parse_public_header(object_tpmt_public)?;
    Ok(CertifyCheck {
        signature_ok,
        signature_was_high_s: high_s,
        nonce_ok: parsed.extra_data == nonce,
        name_ok: header.name_alg == ALG_SHA256
            && parsed.name == object_name_sha256(object_tpmt_public),
        attributes: header.attributes,
        attest: parsed,
    })
}

/// True if `needle` occurs in `haystack` (used to check that an EK public key appears inside
/// the EK certificate's DER without an X.509 parser; a match is strong evidence, not a parse).
pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arg_spike_hpke_core::hpke_suite::generate_key_pair;

    /// A TPMT_PUBLIC for an unrestricted ECDSA P-256 key, built by hand from Part 2.
    fn ecc_public(point: &[u8; 65], attrs: u32) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&ALG_ECC.to_be_bytes());
        t.extend_from_slice(&ALG_SHA256.to_be_bytes());
        t.extend_from_slice(&attrs.to_be_bytes());
        t.extend_from_slice(&tpm2b(&[]));
        t.extend_from_slice(&ALG_NULL.to_be_bytes()); // symmetric
        t.extend_from_slice(&0x0018u16.to_be_bytes()); // TPM_ALG_ECDSA
        t.extend_from_slice(&ALG_SHA256.to_be_bytes());
        t.extend_from_slice(&ECC_NIST_P256.to_be_bytes());
        t.extend_from_slice(&ALG_NULL.to_be_bytes()); // kdf
        // A TPM may send a coordinate shorter than 32 bytes: strip one leading zero if present.
        let x = &point[1..33];
        let x = if x[0] == 0 { &x[1..] } else { x };
        t.extend_from_slice(&tpm2b(x));
        t.extend_from_slice(&tpm2b(&point[33..]));
        t
    }

    #[test]
    fn attribute_names_and_framing() {
        assert_eq!(
            attribute_names(0x0006_0472),
            vec![
                "fixedTPM",
                "fixedParent",
                "sensitiveDataOrigin",
                "userWithAuth",
                "noDA",
                "decrypt",
                "sign"
            ]
        );
        assert_eq!(tpm2b(&[1, 2]), vec![0, 2, 1, 2]);
        let p = protector_encode(&[1, 2, 3], &[4]);
        assert_eq!(p, vec![0, 3, 1, 2, 3, 0, 1, 4]);
        assert_eq!(
            protector_decode(&p).unwrap(),
            (&[1u8, 2, 3][..], &[4u8][..])
        );
        assert!(protector_decode(&p[..7]).is_err());
        let mut long = p.clone();
        long.push(0);
        assert!(protector_decode(&long).is_err());
    }

    #[test]
    fn ecc_point_and_name() {
        let kp = generate_key_pair();
        let t = ecc_public(
            &kp.public_key,
            FIXED_TPM | FIXED_PARENT | NO_DA | 0x0004_0000,
        );
        assert_eq!(ecc_p256_point(&t).unwrap(), kp.public_key);
        let (h, _) = parse_public_header(&t).unwrap();
        assert_eq!(h.attributes & NO_DA, NO_DA);
        let name = object_name_sha256(&t);
        assert_eq!(name.len(), 34);
        assert_eq!(&name[..2], &[0x00, 0x0B]);
        // Truncated or extended TPMT_PUBLIC is refused.
        assert!(ecc_p256_point(&t[..t.len() - 1]).is_err());
        let mut longer = t.clone();
        longer.push(0);
        assert!(ecc_p256_point(&longer).is_err());
    }

    /// Builds a TPMS_ATTEST for TPM2_Certify by hand, signs it with a software key standing
    /// in for the AK, and runs the verifier.
    #[test]
    fn certify_verification() {
        use p256_signer::sign_prehash;
        let ak = generate_key_pair();
        let dk = generate_key_pair();
        let dk_public = ecc_public(&dk.public_key, FIXED_TPM | FIXED_PARENT);
        let nonce = [7u8; 32];
        let mut a = Vec::new();
        a.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
        a.extend_from_slice(&TPM_ST_ATTEST_CERTIFY.to_be_bytes());
        a.extend_from_slice(&tpm2b(&[0xAA; 34]));
        a.extend_from_slice(&tpm2b(&nonce));
        a.extend_from_slice(&123_456u64.to_be_bytes());
        a.extend_from_slice(&5u32.to_be_bytes());
        a.extend_from_slice(&2u32.to_be_bytes());
        a.push(1);
        a.extend_from_slice(&0x0002_0000_0000_0001u64.to_be_bytes());
        a.extend_from_slice(&tpm2b(&object_name_sha256(&dk_public)));
        a.extend_from_slice(&tpm2b(&[0xBB; 34]));
        let digest: [u8; 32] = Sha256::digest(&a).into();
        let sig = sign_prehash(&ak.private_key[..], &digest);
        let c = check_certify(&a, &sig, &ak.public_key, &nonce, &dk_public).unwrap();
        assert!(c.signature_ok && c.nonce_ok && c.name_ok);
        assert_eq!(c.attest.reset_count, 5);
        assert_eq!(
            c.attributes & (FIXED_TPM | FIXED_PARENT),
            FIXED_TPM | FIXED_PARENT
        );
        // Wrong nonce, wrong object, tampered attestation, wrong signer.
        assert!(
            !check_certify(&a, &sig, &ak.public_key, &[8u8; 32], &dk_public)
                .unwrap()
                .nonce_ok
        );
        let other = ecc_public(&generate_key_pair().public_key, FIXED_TPM);
        assert!(
            !check_certify(&a, &sig, &ak.public_key, &nonce, &other)
                .unwrap()
                .name_ok
        );
        let mut t = a.clone();
        t[20] ^= 1;
        assert!(
            !check_certify(&t, &sig, &ak.public_key, &nonce, &dk_public)
                .unwrap()
                .signature_ok
        );
        assert!(
            !check_certify(&a, &sig, &dk.public_key, &nonce, &dk_public)
                .unwrap()
                .signature_ok
        );
        // Not a certify structure.
        let mut wrong_type = a.clone();
        wrong_type[5] = 0x18; // TPM_ST_ATTEST_QUOTE
        assert!(check_certify(&wrong_type, &sig, &ak.public_key, &nonce, &dk_public).is_err());
        let mut wrong_magic = a.clone();
        wrong_magic[0] = 0;
        assert!(parse_certify_attest(&wrong_magic).is_err());
        a.push(0);
        assert!(parse_certify_attest(&a).is_err());
    }

    /// The AK check of spec 07 section 3.9 step 5: tss-esapi's AK template passes; every
    /// required attribute cleared in turn, decrypt set, another scheme or nameAlg, and an
    /// off-curve point are refused. Restricted clear is the forgery case: an ordinary TPM
    /// signing key could sign a hand-made TPMS_ATTEST.
    #[test]
    fn ak_public_check() {
        let kp = generate_key_pair();
        let ak_attrs = FIXED_TPM
            | FIXED_PARENT
            | SENSITIVE_DATA_ORIGIN
            | USER_WITH_AUTH
            | NO_DA
            | RESTRICTED
            | SIGN;
        let good = ecc_public(&kp.public_key, ak_attrs);
        assert_eq!(check_ak_public(&good).unwrap(), kp.public_key);
        let p = parse_ecc_p256(&good).unwrap();
        assert_eq!(
            (p.symmetric, p.scheme, p.scheme_hash, p.kdf),
            (ALG_NULL, ALG_ECDSA, Some(ALG_SHA256), ALG_NULL)
        );
        assert_eq!(
            check_ak_public(&ecc_public(&kp.public_key, ak_attrs & !RESTRICTED)),
            Err(Malformed(
                "AK lacks restricted, sign, fixedTPM, fixedParent or sensitiveDataOrigin"
            )),
            "an unrestricted signing key is not an AK"
        );
        for bit in [SIGN, FIXED_TPM, FIXED_PARENT, SENSITIVE_DATA_ORIGIN] {
            assert!(check_ak_public(&ecc_public(&kp.public_key, ak_attrs & !bit)).is_err());
        }
        assert!(check_ak_public(&ecc_public(&kp.public_key, ak_attrs | DECRYPT)).is_err());
        // Scheme ECDH instead of ECDSA (type 0..2, nameAlg 2..4, attributes 4..8, empty
        // authPolicy 8..10, symmetric 10..12, scheme 12..14, its hash 14..16), hash SHA-1,
        // nameAlg SHA-1.
        let mut ecdh = good.clone();
        ecdh[12..14].copy_from_slice(&0x0019u16.to_be_bytes());
        assert_eq!(parse_ecc_p256(&ecdh).unwrap().scheme, 0x0019);
        assert!(check_ak_public(&ecdh).is_err());
        let mut scheme_sha1 = good.clone();
        scheme_sha1[14..16].copy_from_slice(&0x0004u16.to_be_bytes());
        assert!(check_ak_public(&scheme_sha1).is_err());
        let mut sha1 = good.clone();
        sha1[2..4].copy_from_slice(&0x0004u16.to_be_bytes());
        assert!(check_ak_public(&sha1).is_err());
        let mut off = kp.public_key;
        off[64] ^= 1;
        assert!(check_ak_public(&ecc_public(&off, ak_attrs)).is_err());
    }

    /// Spec 07 section 3.9 step 6.1 (and 3.1's noDA) for the device keys, section 3.5 for the
    /// sealed object.
    #[test]
    fn certified_object_attributes() {
        let kp = generate_key_pair();
        let base = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | NO_DA;
        let sig = ecc_public(&kp.public_key, base | SIGN);
        let enc = ecc_public(&kp.public_key, base | DECRYPT);
        let pin = Some(&kp.public_key);
        assert_eq!(
            check_certified_object(CertifiedKind::DkSig, &sig, pin),
            Ok(())
        );
        assert_eq!(
            check_certified_object(CertifiedKind::DkEnc, &enc, pin),
            Ok(())
        );
        assert!(
            check_certified_object(CertifiedKind::DkSig, &enc, pin).is_err(),
            "role"
        );
        assert!(
            check_certified_object(CertifiedKind::DkEnc, &sig, pin).is_err(),
            "role"
        );
        let other = generate_key_pair().public_key;
        assert!(check_certified_object(CertifiedKind::DkSig, &sig, Some(&other)).is_err());
        assert!(check_certified_object(CertifiedKind::DkSig, &sig, None).is_err());
        for (bit, what) in [
            (FIXED_TPM, "fixedTPM"),
            (SENSITIVE_DATA_ORIGIN, "sensitiveDataOrigin"),
            (NO_DA, "noDA"),
        ] {
            let t = ecc_public(&kp.public_key, (base | SIGN) & !bit);
            assert!(
                check_certified_object(CertifiedKind::DkSig, &t, pin).is_err(),
                "{what}"
            );
        }
        let restricted = ecc_public(&kp.public_key, base | SIGN | RESTRICTED);
        assert!(check_certified_object(CertifiedKind::DkSig, &restricted, pin).is_err());

        let sealed = |attrs: u32| {
            let mut t = Vec::new();
            t.extend_from_slice(&ALG_KEYEDHASH.to_be_bytes());
            t.extend_from_slice(&ALG_SHA256.to_be_bytes());
            t.extend_from_slice(&attrs.to_be_bytes());
            t.extend_from_slice(&tpm2b(&[]));
            t.extend_from_slice(&ALG_NULL.to_be_bytes()); // TPMS_KEYEDHASH_PARMS: scheme NULL
            t.extend_from_slice(&tpm2b(&[0x5A; 32])); // unique
            t
        };
        let ok = FIXED_TPM | FIXED_PARENT | USER_WITH_AUTH;
        assert_eq!(
            check_certified_object(CertifiedKind::SealedObject, &sealed(ok), None),
            Ok(())
        );
        for bad in [
            NO_DA,
            SENSITIVE_DATA_ORIGIN,
            ADMIN_WITH_POLICY,
            SIGN,
            DECRYPT,
        ] {
            assert!(
                check_certified_object(CertifiedKind::SealedObject, &sealed(ok | bad), None)
                    .is_err()
            );
        }
        for missing in [FIXED_TPM, FIXED_PARENT, USER_WITH_AUTH] {
            assert!(
                check_certified_object(CertifiedKind::SealedObject, &sealed(ok & !missing), None)
                    .is_err()
            );
        }
        assert!(check_certified_object(CertifiedKind::SealedObject, &sig, None).is_err());
    }

    #[test]
    fn substring_search() {
        assert!(contains(b"abcdef", b"cde"));
        assert!(!contains(b"abcdef", b"ce"));
        assert!(!contains(b"abc", b""));
        assert!(!contains(b"ab", b"abc"));
    }

    /// Test-only ECDSA signer (RustCrypto `p256` through the dev-dependency), standing in for
    /// the TPM's AK.
    mod p256_signer {
        pub fn sign_prehash(private_key: &[u8], digest: &[u8; 32]) -> [u8; 64] {
            use p256::ecdsa::signature::hazmat::PrehashSigner;
            let sk = p256::ecdsa::SigningKey::from_slice(private_key).expect("key");
            let sig: p256::ecdsa::Signature = sk.sign_prehash(digest).expect("sign");
            sig.to_bytes().into()
        }
    }
}

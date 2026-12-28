//! TPM 2.0 wire format: the parts the probe builds or reads by hand.
//!
//! Constants and structure layouts are taken from tpm2-tss `include/tss2/tss2_tpm2_types.h`
//! (https://github.com/tpm2-software/tpm2-tss, master, read 2026-11-28), which transcribes the
//! TCG TPM 2.0 Library specification, Part 2. The TPM2_GetCapability parameter order
//! (capability, property, propertyCount) follows tpm2-tss
//! `src/tss2-sys/api/Tss2_Sys_GetCapability.c`. Object names (nameAlg followed by the nameAlg
//! hash of the marshalled TPMT_PUBLIC) follow `iesys_get_name` in
//! `src/tss2-esys/esys_iutil.c`. All TPM integers are big-endian.
//!
//! This module only encodes and parses bytes. It contains no cryptography except SHA-256 for
//! object names.

use sha2::{Digest, Sha256};

/// `TPM_ST_NO_SESSIONS`: tag of a command or response without authorization sessions.
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
/// `TPM_GENERATED_VALUE`: first field of every TPMS_ATTEST the TPM signs ("\xffTCG").
pub const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
/// `TPM_ST_ATTEST_CERTIFY`: TPMS_ATTEST type produced by TPM2_Certify.
pub const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
/// `TPM_ST_ATTEST_QUOTE`: TPMS_ATTEST type produced by TPM2_Quote.
pub const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
/// `TPM_ECC_NIST_P256`.
pub const TPM_ECC_NIST_P256: u16 = 0x0003;

/// Capability selectors (`TPM_CAP`).
pub mod cap {
    /// TPML_ALG_PROPERTY.
    pub const ALGS: u32 = 0x0000_0000;
    /// TPML_CCA.
    pub const COMMANDS: u32 = 0x0000_0002;
    /// TPML_TAGGED_TPM_PROPERTY.
    pub const TPM_PROPERTIES: u32 = 0x0000_0006;
    /// TPML_ECC_CURVE.
    pub const ECC_CURVES: u32 = 0x0000_0008;
}

/// Command codes (`TPM_CC`).
pub mod cc {
    /// `TPM_CC_FIRST` (TPM2_NV_UndefineSpaceSpecial): start of a command listing.
    pub const FIRST: u32 = 0x0000_011F;
    /// TPM2_CreatePrimary.
    pub const CREATE_PRIMARY: u32 = 0x0000_0131;
    /// TPM2_DictionaryAttackLockReset.
    pub const DICTIONARY_ATTACK_LOCK_RESET: u32 = 0x0000_0139;
    /// TPM2_ActivateCredential.
    pub const ACTIVATE_CREDENTIAL: u32 = 0x0000_0147;
    /// TPM2_Certify.
    pub const CERTIFY: u32 = 0x0000_0148;
    /// TPM2_Create.
    pub const CREATE: u32 = 0x0000_0153;
    /// TPM2_ECDH_ZGen: the fallback ECDH path through TBS.
    pub const ECDH_ZGEN: u32 = 0x0000_0154;
    /// TPM2_Load.
    pub const LOAD: u32 = 0x0000_0157;
    /// TPM2_Quote.
    pub const QUOTE: u32 = 0x0000_0158;
    /// TPM2_RSA_Decrypt.
    pub const RSA_DECRYPT: u32 = 0x0000_0159;
    /// TPM2_Sign.
    pub const SIGN: u32 = 0x0000_015D;
    /// TPM2_ECDH_KeyGen.
    pub const ECDH_KEYGEN: u32 = 0x0000_0163;
    /// TPM2_FlushContext.
    pub const FLUSH_CONTEXT: u32 = 0x0000_0165;
    /// TPM2_LoadExternal.
    pub const LOAD_EXTERNAL: u32 = 0x0000_0167;
    /// TPM2_MakeCredential.
    pub const MAKE_CREDENTIAL: u32 = 0x0000_0168;
    /// TPM2_GetCapability.
    pub const GET_CAPABILITY: u32 = 0x0000_017A;

    /// Commands whose presence the report calls out by name.
    pub const NOTABLE: &[(u32, &str)] = &[
        (CREATE_PRIMARY, "TPM2_CreatePrimary"),
        (
            DICTIONARY_ATTACK_LOCK_RESET,
            "TPM2_DictionaryAttackLockReset",
        ),
        (ACTIVATE_CREDENTIAL, "TPM2_ActivateCredential"),
        (CERTIFY, "TPM2_Certify"),
        (CREATE, "TPM2_Create"),
        (ECDH_ZGEN, "TPM2_ECDH_ZGen"),
        (LOAD, "TPM2_Load"),
        (QUOTE, "TPM2_Quote"),
        (RSA_DECRYPT, "TPM2_RSA_Decrypt"),
        (SIGN, "TPM2_Sign"),
        (ECDH_KEYGEN, "TPM2_ECDH_KeyGen"),
        (LOAD_EXTERNAL, "TPM2_LoadExternal"),
        (MAKE_CREDENTIAL, "TPM2_MakeCredential"),
        (GET_CAPABILITY, "TPM2_GetCapability"),
    ];
}

/// Algorithm identifiers (`TPM_ALG_ID`).
pub mod alg {
    pub const RSA: u16 = 0x0001;
    pub const SHA1: u16 = 0x0004;
    pub const HMAC: u16 = 0x0005;
    pub const AES: u16 = 0x0006;
    pub const KEYEDHASH: u16 = 0x0008;
    pub const XOR: u16 = 0x000A;
    pub const SHA256: u16 = 0x000B;
    pub const SHA384: u16 = 0x000C;
    pub const SHA512: u16 = 0x000D;
    pub const NULL: u16 = 0x0010;
    pub const RSASSA: u16 = 0x0014;
    pub const RSAES: u16 = 0x0015;
    pub const RSAPSS: u16 = 0x0016;
    pub const OAEP: u16 = 0x0017;
    pub const ECDSA: u16 = 0x0018;
    pub const ECDH: u16 = 0x0019;
    pub const ECDAA: u16 = 0x001A;
    pub const ECSCHNORR: u16 = 0x001C;
    pub const ECC: u16 = 0x0023;
    pub const SYMCIPHER: u16 = 0x0025;
    pub const CFB: u16 = 0x0043;

    /// Name of an algorithm identifier, for the report.
    pub fn name(id: u16) -> Option<&'static str> {
        Some(match id {
            RSA => "RSA",
            SHA1 => "SHA1",
            HMAC => "HMAC",
            AES => "AES",
            KEYEDHASH => "KEYEDHASH",
            XOR => "XOR",
            SHA256 => "SHA256",
            SHA384 => "SHA384",
            SHA512 => "SHA512",
            NULL => "NULL",
            RSASSA => "RSASSA",
            RSAES => "RSAES",
            RSAPSS => "RSAPSS",
            OAEP => "OAEP",
            ECDSA => "ECDSA",
            ECDH => "ECDH",
            ECDAA => "ECDAA",
            ECSCHNORR => "ECSCHNORR",
            ECC => "ECC",
            SYMCIPHER => "SYMCIPHER",
            CFB => "CFB",
            _ => return None,
        })
    }
}

/// TPM property tags (`TPM_PT`).
pub mod pt {
    pub const FIXED: u32 = 0x100;
    pub const FAMILY_INDICATOR: u32 = 0x100;
    pub const LEVEL: u32 = 0x101;
    pub const REVISION: u32 = 0x102;
    pub const DAY_OF_YEAR: u32 = 0x103;
    pub const YEAR: u32 = 0x104;
    pub const MANUFACTURER: u32 = 0x105;
    pub const VENDOR_STRING_1: u32 = 0x106;
    pub const VENDOR_STRING_2: u32 = 0x107;
    pub const VENDOR_STRING_3: u32 = 0x108;
    pub const VENDOR_STRING_4: u32 = 0x109;
    pub const VENDOR_TPM_TYPE: u32 = 0x10A;
    pub const FIRMWARE_VERSION_1: u32 = 0x10B;
    pub const FIRMWARE_VERSION_2: u32 = 0x10C;
    pub const MODES: u32 = 0x12D;
    pub const MAX_CAP_BUFFER: u32 = 0x12E;
    pub const VAR: u32 = 0x200;
    pub const PERMANENT: u32 = 0x200;
    pub const STARTUP_CLEAR: u32 = 0x201;
    pub const LOCKOUT_COUNTER: u32 = 0x20E;
    pub const MAX_AUTH_FAIL: u32 = 0x20F;
    pub const LOCKOUT_INTERVAL: u32 = 0x210;
    pub const LOCKOUT_RECOVERY: u32 = 0x211;
    pub const NV_WRITE_RECOVERY: u32 = 0x212;

    /// Name of a property tag, for the report.
    pub fn name(tag: u32) -> Option<&'static str> {
        Some(match tag {
            FAMILY_INDICATOR => "TPM_PT_FAMILY_INDICATOR",
            LEVEL => "TPM_PT_LEVEL",
            REVISION => "TPM_PT_REVISION",
            DAY_OF_YEAR => "TPM_PT_DAY_OF_YEAR",
            YEAR => "TPM_PT_YEAR",
            MANUFACTURER => "TPM_PT_MANUFACTURER",
            VENDOR_STRING_1 => "TPM_PT_VENDOR_STRING_1",
            VENDOR_STRING_2 => "TPM_PT_VENDOR_STRING_2",
            VENDOR_STRING_3 => "TPM_PT_VENDOR_STRING_3",
            VENDOR_STRING_4 => "TPM_PT_VENDOR_STRING_4",
            VENDOR_TPM_TYPE => "TPM_PT_VENDOR_TPM_TYPE",
            FIRMWARE_VERSION_1 => "TPM_PT_FIRMWARE_VERSION_1",
            FIRMWARE_VERSION_2 => "TPM_PT_FIRMWARE_VERSION_2",
            MODES => "TPM_PT_MODES",
            MAX_CAP_BUFFER => "TPM_PT_MAX_CAP_BUFFER",
            PERMANENT => "TPM_PT_PERMANENT",
            STARTUP_CLEAR => "TPM_PT_STARTUP_CLEAR",
            LOCKOUT_COUNTER => "TPM_PT_LOCKOUT_COUNTER",
            MAX_AUTH_FAIL => "TPM_PT_MAX_AUTH_FAIL",
            LOCKOUT_INTERVAL => "TPM_PT_LOCKOUT_INTERVAL",
            LOCKOUT_RECOVERY => "TPM_PT_LOCKOUT_RECOVERY",
            NV_WRITE_RECOVERY => "TPM_PT_NV_WRITE_RECOVERY",
            _ => return None,
        })
    }
}

/// Error while parsing TPM bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Fewer bytes than the structure needs.
    Truncated,
    /// The response tag is not TPM_ST_NO_SESSIONS.
    BadTag(u16),
    /// The response's size field disagrees with the number of bytes received.
    SizeMismatch {
        /// Value of the size field.
        declared: u32,
        /// Bytes actually received.
        actual: usize,
    },
    /// The TPM returned a non-zero response code.
    TpmError(u32),
    /// The response is for a different capability than requested.
    CapabilityMismatch {
        /// Requested.
        expected: u32,
        /// Returned.
        got: u32,
    },
    /// Bytes left over after the structure.
    TrailingBytes(usize),
    /// A field has a value this parser does not support.
    Unsupported(&'static str),
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ParseError::Truncated => write!(f, "truncated"),
            ParseError::BadTag(t) => write!(f, "bad tag 0x{t:04X}"),
            ParseError::SizeMismatch { declared, actual } => {
                write!(f, "size field {declared}, received {actual} bytes")
            }
            ParseError::TpmError(rc) => write!(f, "TPM response code 0x{rc:08X}"),
            ParseError::CapabilityMismatch { expected, got } => {
                write!(f, "asked for capability {expected}, got {got}")
            }
            ParseError::TrailingBytes(n) => write!(f, "{n} trailing bytes"),
            ParseError::Unsupported(what) => write!(f, "unsupported {what}"),
        }
    }
}

/// Big-endian cursor over a byte slice.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Starts at the beginning of `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    /// Bytes not yet read.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Current offset from the start.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Reads `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        if self.remaining() < n {
            return Err(ParseError::Truncated);
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    /// Reads one byte.
    pub fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(self.bytes(1)?[0])
    }

    /// Reads a big-endian u16.
    pub fn u16(&mut self) -> Result<u16, ParseError> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// Reads a big-endian u32.
    pub fn u32(&mut self) -> Result<u32, ParseError> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a big-endian u64.
    pub fn u64(&mut self) -> Result<u64, ParseError> {
        let b = self.bytes(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    /// Reads a TPM2B: a u16 size followed by that many bytes. Returns the bytes.
    pub fn tpm2b(&mut self) -> Result<&'a [u8], ParseError> {
        let n = self.u16()? as usize;
        self.bytes(n)
    }

    /// Fails if any bytes are left.
    pub fn finish(&self) -> Result<(), ParseError> {
        match self.remaining() {
            0 => Ok(()),
            n => Err(ParseError::TrailingBytes(n)),
        }
    }
}

/// Builds a TPM2_GetCapability command (22 bytes, no sessions).
pub fn get_capability_command(capability: u32, property: u32, property_count: u32) -> [u8; 22] {
    let mut c = [0u8; 22];
    c[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    c[2..6].copy_from_slice(&22u32.to_be_bytes());
    c[6..10].copy_from_slice(&cc::GET_CAPABILITY.to_be_bytes());
    c[10..14].copy_from_slice(&capability.to_be_bytes());
    c[14..18].copy_from_slice(&property.to_be_bytes());
    c[18..22].copy_from_slice(&property_count.to_be_bytes());
    c
}

/// Checks a no-session response header (tag, size, response code) and returns the parameter
/// bytes after it.
pub fn parse_response_header(resp: &[u8]) -> Result<&[u8], ParseError> {
    let mut r = Reader::new(resp);
    let tag = r.u16()?;
    let size = r.u32()?;
    let rc = r.u32()?;
    if size as usize != resp.len() {
        return Err(ParseError::SizeMismatch {
            declared: size,
            actual: resp.len(),
        });
    }
    if rc != 0 {
        return Err(ParseError::TpmError(rc));
    }
    if tag != TPM_ST_NO_SESSIONS {
        return Err(ParseError::BadTag(tag));
    }
    Ok(&resp[10..])
}

/// Decoded `TPMS_CAPABILITY_DATA`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityData {
    /// `TPM_CAP_ALGS`: (algorithm, TPMA_ALGORITHM).
    Algorithms(Vec<(u16, u32)>),
    /// `TPM_CAP_COMMANDS`: TPMA_CC values; the command code is the low 16 bits.
    Commands(Vec<u32>),
    /// `TPM_CAP_TPM_PROPERTIES`: (property tag, value).
    Properties(Vec<(u32, u32)>),
    /// `TPM_CAP_ECC_CURVES`: curve identifiers.
    EccCurves(Vec<u16>),
}

/// A decoded TPM2_GetCapability response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityResponse {
    /// `moreData`: the TPM has more entries after the last one returned.
    pub more_data: bool,
    /// The entries.
    pub data: CapabilityData,
}

/// Parses a complete TPM2_GetCapability response for `expected_capability`.
pub fn parse_get_capability_response(
    resp: &[u8],
    expected_capability: u32,
) -> Result<CapabilityResponse, ParseError> {
    let params = parse_response_header(resp)?;
    let mut r = Reader::new(params);
    let more_data = r.u8()? != 0;
    let capability = r.u32()?;
    if capability != expected_capability {
        return Err(ParseError::CapabilityMismatch {
            expected: expected_capability,
            got: capability,
        });
    }
    let count = r.u32()? as usize;
    // Each entry is at least 2 bytes; refuse counts the buffer cannot hold before allocating.
    if count > r.remaining() / 2 {
        return Err(ParseError::Truncated);
    }
    let data = match capability {
        cap::ALGS => {
            let mut v = Vec::with_capacity(count);
            for _ in 0..count {
                v.push((r.u16()?, r.u32()?));
            }
            CapabilityData::Algorithms(v)
        }
        cap::COMMANDS => {
            let mut v = Vec::with_capacity(count);
            for _ in 0..count {
                v.push(r.u32()?);
            }
            CapabilityData::Commands(v)
        }
        cap::TPM_PROPERTIES => {
            let mut v = Vec::with_capacity(count);
            for _ in 0..count {
                v.push((r.u32()?, r.u32()?));
            }
            CapabilityData::Properties(v)
        }
        cap::ECC_CURVES => {
            let mut v = Vec::with_capacity(count);
            for _ in 0..count {
                v.push(r.u16()?);
            }
            CapabilityData::EccCurves(v)
        }
        _ => return Err(ParseError::Unsupported("capability")),
    };
    r.finish()?;
    Ok(CapabilityResponse { more_data, data })
}

/// The start value for the next TPM2_GetCapability call after `data`, when `moreData` was set:
/// one past the last entry returned. `None` if `data` is empty.
pub fn next_property(data: &CapabilityData) -> Option<u32> {
    match data {
        CapabilityData::Algorithms(v) => v.last().map(|(a, _)| u32::from(*a) + 1),
        CapabilityData::Commands(v) => v.last().map(|c| (c & 0xFFFF) + 1),
        CapabilityData::Properties(v) => v.last().map(|(t, _)| t + 1),
        CapabilityData::EccCurves(v) => v.last().map(|c| u32::from(*c) + 1),
    }
}

/// Four ASCII characters packed big-endian into a u32 (TPM_PT_MANUFACTURER, vendor strings),
/// with NUL and non-printable bytes dropped.
pub fn four_cc(v: u32) -> String {
    v.to_be_bytes()
        .iter()
        .filter(|b| b.is_ascii_graphic() || **b == b' ')
        .map(|b| *b as char)
        .collect()
}

/// Decoded `TPMA_PERMANENT` (TPM_PT_PERMANENT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermanentAttributes {
    /// Bit 0: TPM2_HierarchyChangeAuth with ownerAuth has run since the last TPM2_Clear.
    pub owner_auth_set: bool,
    /// Bit 1: endorsementAuth has been changed.
    pub endorsement_auth_set: bool,
    /// Bit 2: lockoutAuth has been changed. Clear means lockoutAuth is still the empty value.
    pub lockout_auth_set: bool,
    /// Bit 8: TPM2_Clear is disabled.
    pub disable_clear: bool,
    /// Bit 9: the TPM is in dictionary-attack lockout now.
    pub in_lockout: bool,
    /// Bit 10: the endorsement primary seed was generated by the TPM itself.
    pub tpm_generated_eps: bool,
}

/// Decodes TPMA_PERMANENT.
pub fn decode_permanent(v: u32) -> PermanentAttributes {
    PermanentAttributes {
        owner_auth_set: v & 0x0000_0001 != 0,
        endorsement_auth_set: v & 0x0000_0002 != 0,
        lockout_auth_set: v & 0x0000_0004 != 0,
        disable_clear: v & 0x0000_0100 != 0,
        in_lockout: v & 0x0000_0200 != 0,
        tpm_generated_eps: v & 0x0000_0400 != 0,
    }
}

/// Decoded `TPMA_STARTUP_CLEAR` (TPM_PT_STARTUP_CLEAR).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartupClear {
    /// Bit 0: platform hierarchy enabled.
    pub ph_enable: bool,
    /// Bit 1: storage (owner) hierarchy enabled.
    pub sh_enable: bool,
    /// Bit 2: endorsement hierarchy enabled.
    pub eh_enable: bool,
    /// Bit 3: platform NV enabled.
    pub ph_enable_nv: bool,
    /// Bit 31: the last shutdown was orderly.
    pub orderly: bool,
}

/// Decodes TPMA_STARTUP_CLEAR.
pub fn decode_startup_clear(v: u32) -> StartupClear {
    StartupClear {
        ph_enable: v & 0x1 != 0,
        sh_enable: v & 0x2 != 0,
        eh_enable: v & 0x4 != 0,
        ph_enable_nv: v & 0x8 != 0,
        orderly: v & 0x8000_0000 != 0,
    }
}

/// Dictionary-attack (DA) parameters and what they allow, from TPM_PT_* values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaSummary {
    /// TPM_PT_MAX_AUTH_FAIL: failures before lockout.
    pub max_auth_fail: Option<u32>,
    /// TPM_PT_LOCKOUT_INTERVAL: seconds before the failure counter goes down by one.
    pub lockout_interval_s: Option<u32>,
    /// TPM_PT_LOCKOUT_RECOVERY: seconds after a failed lockoutAuth before it may be tried again.
    pub lockout_recovery_s: Option<u32>,
    /// TPM_PT_LOCKOUT_COUNTER: current failure count.
    pub lockout_counter: Option<u32>,
    /// Upper bound on wrong guesses in the first 24 hours from a zero counter, for an attacker
    /// who cannot reset the counter: `max_auth_fail + floor(86400 / lockout_interval)`.
    /// `None` when the interval is zero or a value is missing.
    pub guesses_first_24h: Option<u64>,
    /// Steady-state wrong guesses per 24 hours after that: `floor(86400 / lockout_interval)`.
    pub guesses_per_24h_after: Option<u64>,
}

/// Finds a property value in a list of (tag, value).
pub fn property(props: &[(u32, u32)], tag: u32) -> Option<u32> {
    props.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v)
}

/// Computes [`DaSummary`]. This is arithmetic on the reported values, not a measurement: it
/// assumes the counter is never reset (Windows keeps lockoutAuth by default, so an
/// administrator can reset it; docs/research/platforms.md section 3.3).
pub fn da_summary(props: &[(u32, u32)]) -> DaSummary {
    let max_auth_fail = property(props, pt::MAX_AUTH_FAIL);
    let lockout_interval_s = property(props, pt::LOCKOUT_INTERVAL);
    let per_day = match lockout_interval_s {
        Some(i) if i > 0 => Some(86_400 / u64::from(i)),
        _ => None,
    };
    DaSummary {
        max_auth_fail,
        lockout_interval_s,
        lockout_recovery_s: property(props, pt::LOCKOUT_RECOVERY),
        lockout_counter: property(props, pt::LOCKOUT_COUNTER),
        guesses_first_24h: match (max_auth_fail, per_day) {
            (Some(m), Some(d)) => Some(u64::from(m) + d),
            _ => None,
        },
        guesses_per_24h_after: per_day,
    }
}

/// Names of the set bits in a `TPMA_OBJECT`.
pub fn object_attribute_names(v: u32) -> Vec<&'static str> {
    const BITS: &[(u32, &str)] = &[
        (0x0000_0002, "fixedTPM"),
        (0x0000_0004, "stClear"),
        (0x0000_0010, "fixedParent"),
        (0x0000_0020, "sensitiveDataOrigin"),
        (0x0000_0040, "userWithAuth"),
        (0x0000_0080, "adminWithPolicy"),
        (0x0000_0400, "noDA"),
        (0x0000_0800, "encryptedDuplication"),
        (0x0001_0000, "restricted"),
        (0x0002_0000, "decrypt"),
        (0x0004_0000, "sign"),
        (0x0008_0000, "x509sign"),
    ];
    BITS.iter()
        .filter(|(bit, _)| v & bit != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// `TPMA_OBJECT` bit fixedTPM: the object cannot be duplicated out of this TPM.
pub const ATTR_FIXED_TPM: u32 = 0x0000_0002;
/// `TPMA_OBJECT` bit fixedParent.
pub const ATTR_FIXED_PARENT: u32 = 0x0000_0010;
/// `TPMA_OBJECT` bit sensitiveDataOrigin: the TPM generated the private key.
pub const ATTR_SENSITIVE_DATA_ORIGIN: u32 = 0x0000_0020;
/// `TPMA_OBJECT` bit noDA: not subject to dictionary-attack protection.
pub const ATTR_NO_DA: u32 = 0x0000_0400;

/// Algorithm-specific part of a TPMT_PUBLIC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicDetail {
    /// `TPM_ALG_ECC`.
    Ecc {
        /// TPMT_SYM_DEF_OBJECT algorithm (NULL for non-storage keys).
        symmetric: u16,
        /// TPMT_ECC_SCHEME scheme (ECDSA, ECDH or NULL).
        scheme: u16,
        /// Hash of the scheme, if the scheme has one.
        scheme_hash: Option<u16>,
        /// TPMI_ECC_CURVE.
        curve: u16,
        /// TPMT_KDF_SCHEME scheme.
        kdf: u16,
        /// x coordinate as stored (may be shorter than 32 bytes).
        x: Vec<u8>,
        /// y coordinate as stored.
        y: Vec<u8>,
    },
    /// `TPM_ALG_RSA`.
    Rsa {
        /// TPMT_SYM_DEF_OBJECT algorithm.
        symmetric: u16,
        /// TPMT_RSA_SCHEME scheme.
        scheme: u16,
        /// Hash of the scheme, if any.
        scheme_hash: Option<u16>,
        /// keyBits.
        key_bits: u16,
        /// exponent (0 means 65537).
        exponent: u32,
        /// Modulus length in bytes.
        modulus_len: usize,
    },
}

/// A parsed TPMT_PUBLIC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TpmtPublic {
    /// type.
    pub alg: u16,
    /// nameAlg.
    pub name_alg: u16,
    /// objectAttributes.
    pub attributes: u32,
    /// Length of authPolicy (0 means no policy).
    pub auth_policy_len: usize,
    /// Parameters and unique.
    pub detail: PublicDetail,
}

impl TpmtPublic {
    /// For an ECC P-256 key, the 65-byte uncompressed SEC1 public key.
    pub fn p256_sec1(&self) -> Option<[u8; 65]> {
        match &self.detail {
            PublicDetail::Ecc { curve, x, y, .. } if *curve == TPM_ECC_NIST_P256 => {
                let x = arg_spike_hpke_core::be_bytes_to_32(x).ok()?;
                let y = arg_spike_hpke_core::be_bytes_to_32(y).ok()?;
                let mut out = [0u8; 65];
                out[0] = 0x04;
                out[1..33].copy_from_slice(&x);
                out[33..].copy_from_slice(&y);
                Some(out)
            }
            _ => None,
        }
    }
}

/// Reads TPMT_SYM_DEF_OBJECT and returns its algorithm.
fn read_sym_def_object(r: &mut Reader<'_>) -> Result<u16, ParseError> {
    let a = r.u16()?;
    if a != alg::NULL {
        // keyBits and mode, each a u16 for every block cipher (XOR is not allowed here).
        r.u16()?;
        r.u16()?;
    }
    Ok(a)
}

/// Reads a TPMT_*_SCHEME (selector plus details) and returns (scheme, hash).
fn read_scheme(r: &mut Reader<'_>) -> Result<(u16, Option<u16>), ParseError> {
    let s = r.u16()?;
    match s {
        alg::NULL => Ok((s, None)),
        // TPMS_SCHEME_ECDAA: hashAlg and count.
        alg::ECDAA => {
            let h = r.u16()?;
            r.u16()?;
            Ok((s, Some(h)))
        }
        // Every other asymmetric or KDF scheme carries a TPMS_SCHEME_HASH.
        _ => Ok((s, Some(r.u16()?))),
    }
}

/// Parses a TPMT_PUBLIC that occupies all of `bytes`.
pub fn parse_tpmt_public(bytes: &[u8]) -> Result<TpmtPublic, ParseError> {
    let mut r = Reader::new(bytes);
    let alg_id = r.u16()?;
    let name_alg = r.u16()?;
    let attributes = r.u32()?;
    let auth_policy_len = r.tpm2b()?.len();
    let detail = match alg_id {
        alg::ECC => {
            let symmetric = read_sym_def_object(&mut r)?;
            let (scheme, scheme_hash) = read_scheme(&mut r)?;
            let curve = r.u16()?;
            let (kdf, _) = read_scheme(&mut r)?;
            let x = r.tpm2b()?.to_vec();
            let y = r.tpm2b()?.to_vec();
            PublicDetail::Ecc {
                symmetric,
                scheme,
                scheme_hash,
                curve,
                kdf,
                x,
                y,
            }
        }
        alg::RSA => {
            let symmetric = read_sym_def_object(&mut r)?;
            let (scheme, scheme_hash) = read_scheme(&mut r)?;
            let key_bits = r.u16()?;
            let exponent = r.u32()?;
            let modulus_len = r.tpm2b()?.len();
            PublicDetail::Rsa {
                symmetric,
                scheme,
                scheme_hash,
                key_bits,
                exponent,
                modulus_len,
            }
        }
        _ => return Err(ParseError::Unsupported("public key type")),
    };
    r.finish()?;
    Ok(TpmtPublic {
        alg: alg_id,
        name_alg,
        attributes,
        auth_policy_len,
        detail,
    })
}

/// Accepts either a TPM2B_PUBLIC (u16 size, then TPMT_PUBLIC) or a bare TPMT_PUBLIC and returns
/// the TPMT_PUBLIC bytes. The TPM2B form is chosen only when its size field matches exactly.
pub fn strip_tpm2b_public(bytes: &[u8]) -> &[u8] {
    if bytes.len() >= 2 {
        let n = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
        if n + 2 == bytes.len() && parse_tpmt_public(&bytes[2..]).is_ok() {
            return &bytes[2..];
        }
    }
    bytes
}

/// The TPM object name of a TPMT_PUBLIC: nameAlg (2 bytes) followed by nameAlg's hash of the
/// TPMT_PUBLIC bytes. Only SHA-256 is supported; `None` for other name algorithms.
pub fn object_name(tpmt_public: &[u8], name_alg: u16) -> Option<Vec<u8>> {
    if name_alg != alg::SHA256 {
        return None;
    }
    let mut out = name_alg.to_be_bytes().to_vec();
    out.extend_from_slice(&Sha256::digest(tpmt_public));
    Some(out)
}

/// A parsed TPMS_ATTEST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attest {
    /// type (TPM_ST_ATTEST_*).
    pub attest_type: u16,
    /// qualifiedSigner (the signing key's qualified name).
    pub qualified_signer: Vec<u8>,
    /// extraData: the caller's nonce or qualifying data.
    pub extra_data: Vec<u8>,
    /// clockInfo.clock (milliseconds).
    pub clock: u64,
    /// clockInfo.resetCount.
    pub reset_count: u32,
    /// clockInfo.restartCount.
    pub restart_count: u32,
    /// clockInfo.safe.
    pub safe: bool,
    /// firmwareVersion.
    pub firmware_version: u64,
    /// For TPM_ST_ATTEST_CERTIFY: (name, qualifiedName) of the certified object.
    pub certified: Option<(Vec<u8>, Vec<u8>)>,
    /// Bytes of `attested` for other types (not decoded).
    pub other_attested_len: usize,
}

/// Parses a TPMS_ATTEST that occupies all of `bytes`.
pub fn parse_attest(bytes: &[u8]) -> Result<Attest, ParseError> {
    let mut r = Reader::new(bytes);
    if r.u32()? != TPM_GENERATED_VALUE {
        return Err(ParseError::Unsupported("TPMS_ATTEST magic"));
    }
    let attest_type = r.u16()?;
    let qualified_signer = r.tpm2b()?.to_vec();
    let extra_data = r.tpm2b()?.to_vec();
    let clock = r.u64()?;
    let reset_count = r.u32()?;
    let restart_count = r.u32()?;
    let safe = r.u8()? != 0;
    let firmware_version = r.u64()?;
    let (certified, other_attested_len) = if attest_type == TPM_ST_ATTEST_CERTIFY {
        let name = r.tpm2b()?.to_vec();
        let qualified = r.tpm2b()?.to_vec();
        r.finish()?;
        (Some((name, qualified)), 0)
    } else {
        let n = r.remaining();
        r.bytes(n)?;
        (None, n)
    };
    Ok(Attest {
        attest_type,
        qualified_signer,
        extra_data,
        clock,
        reset_count,
        restart_count,
        safe,
        firmware_version,
        certified,
        other_attested_len,
    })
}

/// Offsets in `blob` where the 4-byte TPM_GENERATED_VALUE appears. Used to locate a
/// TPMS_ATTEST inside a claim blob whose container format is not documented.
pub fn find_generated_magic(blob: &[u8]) -> Vec<usize> {
    let magic = TPM_GENERATED_VALUE.to_be_bytes();
    blob.windows(4)
        .enumerate()
        .filter(|(_, w)| *w == magic)
        .map(|(i, _)| i)
        .collect()
}

/// A parsed TPMT_SIGNATURE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TpmtSignature {
    /// ECDSA (or another ECC scheme with r and s): r and s as stored.
    Ecc {
        /// sigAlg.
        sig_alg: u16,
        /// hash.
        hash: u16,
        /// r.
        r: Vec<u8>,
        /// s.
        s: Vec<u8>,
    },
    /// RSASSA or RSAPSS.
    Rsa {
        /// sigAlg.
        sig_alg: u16,
        /// hash.
        hash: u16,
        /// The signature value.
        sig: Vec<u8>,
    },
}

/// Parses a TPMT_SIGNATURE that occupies all of `bytes`.
pub fn parse_tpmt_signature(bytes: &[u8]) -> Result<TpmtSignature, ParseError> {
    let mut r = Reader::new(bytes);
    let sig_alg = r.u16()?;
    let hash = r.u16()?;
    let out = match sig_alg {
        alg::ECDSA | alg::ECDAA | alg::ECSCHNORR => TpmtSignature::Ecc {
            sig_alg,
            hash,
            r: r.tpm2b()?.to_vec(),
            s: r.tpm2b()?.to_vec(),
        },
        alg::RSASSA | alg::RSAPSS => TpmtSignature::Rsa {
            sig_alg,
            hash,
            sig: r.tpm2b()?.to_vec(),
        },
        _ => return Err(ParseError::Unsupported("signature algorithm")),
    };
    r.finish()?;
    Ok(out)
}

/// The base code of a TPM_RC, without its parameter, handle or session number, so it can be
/// named. Format-one codes (bit 7 set) keep bit 7 and bits 0-5; format-zero codes keep bits
/// 0-11 (TPM 2.0 Part 2, TPM_RC). Windows reports a TPM error passed through as
/// `0x80280000 | base` (the `TPM_20_E_*` HRESULTs).
pub fn tpm_rc_base(rc: u32) -> u32 {
    if rc & 0x80 != 0 {
        rc & 0xBF
    } else {
        rc & 0xFFF
    }
}

/// Whether an HRESULT is in the TPM facilities: `0x8028xxxx` (TPM_20_E_* and TPM_E_*, errors
/// from the TPM or the TPM software stack) or `0x8029xxxx` (TBS and PCP errors).
pub fn is_tpm_class_hresult(code: u32) -> bool {
    matches!(code & 0xFFFF_0000, 0x8028_0000 | 0x8029_0000)
}

/// `TPM_E_PCP_WRONG_PARENT`: the PCP found that a key's parent is not this TPM's storage key.
pub const TPM_E_PCP_WRONG_PARENT: u32 = 0x8029_040E;

/// TPM_RC_AUTH_FAIL (format one): the authorization HMAC check failed (DA-counted).
pub const RC_AUTH_FAIL: u32 = 0x08E;
/// TPM_RC_BAD_AUTH (format one): the authorization check failed (not DA-counted).
pub const RC_BAD_AUTH: u32 = 0x0A2;

/// Whether an HRESULT is the TPM itself refusing a key it was given: a TPM 2.0 error response
/// code passed through by the PCP (`0x80280000 | rc`, rc below `0x1000`), or
/// `TPM_E_PCP_WRONG_PARENT`. Narrower than [`is_tpm_class_hresult`], which also counts TBS
/// errors (`0x80284xxx`) and the PCP's own parameter and support errors (`0x8029xxxx`, for
/// example `TPM_E_PCP_INVALID_PARAMETER`). Also excluded:
/// - TPM warnings (format zero with `TPM_RC_WARN`, such as TPM_RC_RETRY or TPM_RC_LOCKOUT),
///   which are transient;
/// - TPM_RC_AUTH_FAIL and TPM_RC_BAD_AUTH, which mean the TPM accepted the object and refused
///   only its authorization.
///
/// `import-blob` counts only these as evidence that a key blob is bound to another TPM; the
/// expected one is TPM_RC_INTEGRITY from TPM2_Load [unverified until manual test W4].
pub fn is_tpm_refusal_hresult(code: u32) -> bool {
    if code == TPM_E_PCP_WRONG_PARENT {
        return true;
    }
    if code & 0xFFFF_F000 != 0x8028_0000 {
        return false;
    }
    let rc = code & 0xFFF;
    let warning = rc & 0x80 == 0 && rc & 0x900 == 0x900;
    let auth = matches!(tpm_rc_base(rc), RC_AUTH_FAIL | RC_BAD_AUTH);
    !warning && !auth
}

/// `TPM_RH_NULL`: the NULL hierarchy, where TPM2_LoadExternal puts a public-only object.
pub const TPM_RH_NULL: u32 = 0x4000_0007;

/// authPolicy of the TCG default EK templates (PolicySecret(TPM_RH_ENDORSEMENT), SHA-256):
/// SHA-256(SHA-256(0^32 || TPM_CC_PolicySecret || TPM_RH_ENDORSEMENT) || ""), recomputed on
/// 2026-12-08 from that definition.
pub const EK_POLICY_A_SHA256: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
    0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64, 0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
];

/// objectAttributes of the TCG RSA EK template L-1: fixedTPM, fixedParent, sensitiveDataOrigin,
/// adminWithPolicy, restricted, decrypt.
pub const EK_ATTRIBUTES: u32 = 0x0003_00B2;

/// The TPMT_PUBLIC of an RSA-2048 EK built from the TCG EK Credential Profile default template
/// L-1 (nameAlg SHA-256, [`EK_ATTRIBUTES`], [`EK_POLICY_A_SHA256`], AES-128-CFB, no scheme,
/// 2048 bits) and the EK's modulus. The template values are the ones tpm2-tools and
/// go-attestation use [the TCG profile itself not re-read this session]. `exponent` 65537 is
/// written as 0 (the TPM's encoding of the default). `None` unless the modulus is 256 bytes.
pub fn ek_rsa2048_default_public(modulus: &[u8], exponent: u32) -> Option<Vec<u8>> {
    if modulus.len() != 256 {
        return None;
    }
    let mut v = Vec::with_capacity(10 + 32 + 16 + 256);
    v.extend_from_slice(&alg::RSA.to_be_bytes());
    v.extend_from_slice(&alg::SHA256.to_be_bytes());
    v.extend_from_slice(&EK_ATTRIBUTES.to_be_bytes());
    v.extend_from_slice(&32u16.to_be_bytes());
    v.extend_from_slice(&EK_POLICY_A_SHA256);
    v.extend_from_slice(&alg::AES.to_be_bytes());
    v.extend_from_slice(&128u16.to_be_bytes());
    v.extend_from_slice(&alg::CFB.to_be_bytes());
    v.extend_from_slice(&alg::NULL.to_be_bytes());
    v.extend_from_slice(&2048u16.to_be_bytes());
    let e = if exponent == 65_537 { 0 } else { exponent };
    v.extend_from_slice(&e.to_be_bytes());
    v.extend_from_slice(&256u16.to_be_bytes());
    v.extend_from_slice(modulus);
    Some(v)
}

/// A command without sessions: header (tag, size, command code) and `body`.
fn command(code: u32, body: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(10 + body.len());
    c.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    c.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
    c.extend_from_slice(&code.to_be_bytes());
    c.extend_from_slice(body);
    c
}

fn push_tpm2b(v: &mut Vec<u8>, bytes: &[u8]) {
    v.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    v.extend_from_slice(bytes);
}

/// TPM2_LoadExternal of a public area only (empty inPrivate) into `hierarchy`. Needs no
/// authorization.
pub fn load_external_public_command(tpmt_public: &[u8], hierarchy: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + tpmt_public.len());
    body.extend_from_slice(&0u16.to_be_bytes());
    push_tpm2b(&mut body, tpmt_public);
    body.extend_from_slice(&hierarchy.to_be_bytes());
    command(cc::LOAD_EXTERNAL, &body)
}

/// Parses a TPM2_LoadExternal response: (objectHandle, name).
pub fn parse_load_external_response(resp: &[u8]) -> Result<(u32, Vec<u8>), ParseError> {
    let mut r = Reader::new(parse_response_header(resp)?);
    let handle = r.u32()?;
    let name = r.tpm2b()?.to_vec();
    r.finish()?;
    Ok((handle, name))
}

/// TPM2_MakeCredential(handle, credential, objectName). Needs no authorization.
pub fn make_credential_command(handle: u32, credential: &[u8], object_name: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + credential.len() + object_name.len());
    body.extend_from_slice(&handle.to_be_bytes());
    push_tpm2b(&mut body, credential);
    push_tpm2b(&mut body, object_name);
    command(cc::MAKE_CREDENTIAL, &body)
}

/// Output of TPM2_MakeCredential, each field with its 2-byte TPM2B size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MadeCredential {
    /// TPM2B_ID_OBJECT credentialBlob.
    pub id_object: Vec<u8>,
    /// TPM2B_ENCRYPTED_SECRET secret.
    pub encrypted_secret: Vec<u8>,
}

impl MadeCredential {
    /// The value for `NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY`: TPM2B_ID_OBJECT followed by
    /// TPM2B_ENCRYPTED_SECRET, as google/go-attestation passes it (`key_windows.go`,
    /// `activateCredential`: `append(in.Credential, in.Secret...)`, both built by go-tpm
    /// `credactivation.Generate` with their u16 size prefixes; read 2026-12-08).
    pub fn activation_blob(&self) -> Vec<u8> {
        let mut v = self.id_object.clone();
        v.extend_from_slice(&self.encrypted_secret);
        v
    }
}

/// Parses a TPM2_MakeCredential response.
pub fn parse_make_credential_response(resp: &[u8]) -> Result<MadeCredential, ParseError> {
    let params = parse_response_header(resp)?;
    let mut r = Reader::new(params);
    let a = r.position();
    r.tpm2b()?;
    let b = r.position();
    r.tpm2b()?;
    let c = r.position();
    r.finish()?;
    Ok(MadeCredential {
        id_object: params[a..b].to_vec(),
        encrypted_secret: params[b..c].to_vec(),
    })
}

/// TPM2_FlushContext(handle). The handle is a parameter, not in the handle area.
pub fn flush_context_command(handle: u32) -> Vec<u8> {
    command(cc::FLUSH_CONTEXT, &handle.to_be_bytes())
}

/// Checks a response that carries no parameters.
pub fn parse_empty_response(resp: &[u8]) -> Result<(), ParseError> {
    Reader::new(parse_response_header(resp)?).finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(params: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        v.extend_from_slice(&((10 + params.len()) as u32).to_be_bytes());
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(params);
        v
    }

    #[test]
    fn get_capability_command_bytes() {
        let c = get_capability_command(cap::TPM_PROPERTIES, pt::VAR, 0x20);
        assert_eq!(
            c,
            [
                0x80, 0x01, // TPM_ST_NO_SESSIONS
                0x00, 0x00, 0x00, 0x16, // commandSize = 22
                0x00, 0x00, 0x01, 0x7A, // TPM_CC_GetCapability
                0x00, 0x00, 0x00, 0x06, // TPM_CAP_TPM_PROPERTIES
                0x00, 0x00, 0x02, 0x00, // property = TPM_PT_VAR
                0x00, 0x00, 0x00, 0x20, // propertyCount
            ]
        );
    }

    #[test]
    fn properties_response_and_da_summary() {
        let mut p = vec![0u8]; // moreData = NO
        p.extend_from_slice(&cap::TPM_PROPERTIES.to_be_bytes());
        let props = [
            (pt::PERMANENT, 0x0000_0404u32), // lockoutAuthSet, tpmGeneratedEPS
            (pt::LOCKOUT_COUNTER, 0),
            (pt::MAX_AUTH_FAIL, 32),
            (pt::LOCKOUT_INTERVAL, 600),
            (pt::LOCKOUT_RECOVERY, 86_400),
        ];
        p.extend_from_slice(&(props.len() as u32).to_be_bytes());
        for (t, v) in props {
            p.extend_from_slice(&t.to_be_bytes());
            p.extend_from_slice(&v.to_be_bytes());
        }
        let r = parse_get_capability_response(&resp(&p), cap::TPM_PROPERTIES).unwrap();
        assert!(!r.more_data);
        let CapabilityData::Properties(list) = &r.data else {
            panic!("wrong variant")
        };
        assert_eq!(list.as_slice(), props.as_slice());
        let perm = decode_permanent(property(list, pt::PERMANENT).unwrap());
        assert!(perm.lockout_auth_set && perm.tpm_generated_eps);
        assert!(!perm.owner_auth_set && !perm.in_lockout && !perm.disable_clear);
        let da = da_summary(list);
        assert_eq!(da.max_auth_fail, Some(32));
        assert_eq!(da.guesses_per_24h_after, Some(144));
        assert_eq!(da.guesses_first_24h, Some(176));
        assert_eq!(da.lockout_recovery_s, Some(86_400));
        assert_eq!(next_property(&r.data), Some(pt::LOCKOUT_RECOVERY + 1));
    }

    #[test]
    fn zero_interval_gives_no_estimate() {
        let da = da_summary(&[(pt::MAX_AUTH_FAIL, 3), (pt::LOCKOUT_INTERVAL, 0)]);
        assert_eq!(da.guesses_first_24h, None);
        assert_eq!(da.guesses_per_24h_after, None);
        assert_eq!(da_summary(&[]).max_auth_fail, None);
    }

    #[test]
    fn other_capability_responses() {
        // Algorithms with moreData set.
        let mut p = vec![1u8];
        p.extend_from_slice(&cap::ALGS.to_be_bytes());
        p.extend_from_slice(&2u32.to_be_bytes());
        p.extend_from_slice(&[0x00, 0x18, 0, 0, 0x05, 0x00, 0x00, 0x19, 0, 0, 0x05, 0x00]);
        let r = parse_get_capability_response(&resp(&p), cap::ALGS).unwrap();
        assert!(r.more_data);
        assert_eq!(
            r.data,
            CapabilityData::Algorithms(vec![(alg::ECDSA, 0x500), (alg::ECDH, 0x500)])
        );
        assert_eq!(next_property(&r.data), Some(0x1A));
        // Commands: TPMA_CC with attribute bits above the command index.
        let mut p = vec![0u8];
        p.extend_from_slice(&cap::COMMANDS.to_be_bytes());
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&0x0240_0154u32.to_be_bytes());
        let r = parse_get_capability_response(&resp(&p), cap::COMMANDS).unwrap();
        assert_eq!(r.data, CapabilityData::Commands(vec![0x0240_0154]));
        assert_eq!(next_property(&r.data), Some(cc::ECDH_ZGEN + 1));
        // ECC curves.
        let mut p = vec![0u8];
        p.extend_from_slice(&cap::ECC_CURVES.to_be_bytes());
        p.extend_from_slice(&2u32.to_be_bytes());
        p.extend_from_slice(&[0x00, 0x03, 0x00, 0x04]);
        let r = parse_get_capability_response(&resp(&p), cap::ECC_CURVES).unwrap();
        assert_eq!(r.data, CapabilityData::EccCurves(vec![3, 4]));
    }

    #[test]
    fn malformed_responses_are_rejected() {
        // TPM error: a 10-byte header with a non-zero code (TPM_RC_VALUE | parameter 1 = 0x2C4).
        let mut e = Vec::new();
        e.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        e.extend_from_slice(&10u32.to_be_bytes());
        e.extend_from_slice(&0x2C4u32.to_be_bytes());
        assert_eq!(
            parse_get_capability_response(&e, cap::ALGS),
            Err(ParseError::TpmError(0x2C4))
        );
        // Size field wrong.
        let mut p = resp(&[0, 0, 0, 0, 6, 0, 0, 0, 0]);
        p[5] = 99;
        assert!(matches!(
            parse_get_capability_response(&p, cap::TPM_PROPERTIES),
            Err(ParseError::SizeMismatch { declared: 99, .. })
        ));
        // Wrong capability echoed.
        let p = resp(&[0, 0, 0, 0, 8, 0, 0, 0, 0]);
        assert_eq!(
            parse_get_capability_response(&p, cap::TPM_PROPERTIES),
            Err(ParseError::CapabilityMismatch {
                expected: 6,
                got: 8
            })
        );
        // Count larger than the data.
        let p = resp(&[0, 0, 0, 0, 6, 0, 0, 0, 5, 0, 0, 1, 0]);
        assert_eq!(
            parse_get_capability_response(&p, cap::TPM_PROPERTIES),
            Err(ParseError::Truncated)
        );
        // Trailing bytes.
        let p = resp(&[0, 0, 0, 0, 8, 0, 0, 0, 1, 0, 3, 0xEE]);
        assert_eq!(
            parse_get_capability_response(&p, cap::ECC_CURVES),
            Err(ParseError::TrailingBytes(1))
        );
        // Bad tag.
        let mut p = resp(&[0, 0, 0, 0, 8, 0, 0, 0, 0]);
        p[0] = 0x80;
        p[1] = 0x02;
        assert_eq!(
            parse_get_capability_response(&p, cap::ECC_CURVES),
            Err(ParseError::BadTag(0x8002))
        );
        assert_eq!(parse_response_header(&[0x80]), Err(ParseError::Truncated));
    }

    #[test]
    fn helpers() {
        assert_eq!(four_cc(0x494E_5443), "INTC");
        assert_eq!(four_cc(0x414D_4400), "AMD");
        assert_eq!(four_cc(0x4946_5820), "IFX ");
        let sc = decode_startup_clear(0x8000_0007);
        assert!(sc.ph_enable && sc.sh_enable && sc.eh_enable && !sc.ph_enable_nv && sc.orderly);
        assert_eq!(
            object_attribute_names(0x0004_0472),
            vec![
                "fixedTPM",
                "fixedParent",
                "sensitiveDataOrigin",
                "userWithAuth",
                "noDA",
                "sign"
            ]
        );
        assert_eq!(pt::name(pt::MAX_AUTH_FAIL), Some("TPM_PT_MAX_AUTH_FAIL"));
        assert_eq!(alg::name(alg::ECDH), Some("ECDH"));
        assert_eq!(alg::name(0x7777), None);
    }

    /// A P-256 ECDSA signing key's TPMT_PUBLIC, built field by field.
    fn ecc_public(x: &[u8], y: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&alg::ECC.to_be_bytes());
        v.extend_from_slice(&alg::SHA256.to_be_bytes());
        v.extend_from_slice(&0x0004_0072u32.to_be_bytes()); // fixedTPM fixedParent sDO userWithAuth sign
        v.extend_from_slice(&0u16.to_be_bytes()); // empty authPolicy
        v.extend_from_slice(&alg::NULL.to_be_bytes()); // symmetric
        v.extend_from_slice(&alg::ECDSA.to_be_bytes()); // scheme
        v.extend_from_slice(&alg::SHA256.to_be_bytes()); // scheme hash
        v.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
        v.extend_from_slice(&alg::NULL.to_be_bytes()); // kdf
        v.extend_from_slice(&(x.len() as u16).to_be_bytes());
        v.extend_from_slice(x);
        v.extend_from_slice(&(y.len() as u16).to_be_bytes());
        v.extend_from_slice(y);
        v
    }

    #[test]
    fn tpmt_public_ecc_parses_and_names() {
        let x = [0x11u8; 32];
        let mut y = [0x22u8; 32];
        y[0] = 0;
        // A TPM may store y without its leading zero byte.
        let pubv = ecc_public(&x, &y[1..]);
        let p = parse_tpmt_public(&pubv).unwrap();
        assert_eq!(p.alg, alg::ECC);
        assert_eq!(p.attributes & ATTR_FIXED_TPM, ATTR_FIXED_TPM);
        let PublicDetail::Ecc {
            scheme,
            scheme_hash,
            curve,
            ..
        } = &p.detail
        else {
            panic!("not ECC")
        };
        assert_eq!(
            (*scheme, *scheme_hash, *curve),
            (alg::ECDSA, Some(alg::SHA256), 3)
        );
        let sec1 = p.p256_sec1().unwrap();
        assert_eq!(sec1[0], 4);
        assert_eq!(&sec1[1..33], &x);
        assert_eq!(&sec1[33..], &y);
        // TPM2B wrapper is stripped only when the size matches.
        let mut wrapped = (pubv.len() as u16).to_be_bytes().to_vec();
        wrapped.extend_from_slice(&pubv);
        assert_eq!(strip_tpm2b_public(&wrapped), pubv.as_slice());
        assert_eq!(strip_tpm2b_public(&pubv), pubv.as_slice());
        // Name: 0x000B || SHA-256(TPMT_PUBLIC).
        let name = object_name(&pubv, p.name_alg).unwrap();
        assert_eq!(name.len(), 34);
        assert_eq!(&name[..2], &[0x00, 0x0B]);
        assert_eq!(&name[2..], Sha256::digest(&pubv).as_slice());
        assert_eq!(object_name(&pubv, alg::SHA1), None);
        // Trailing garbage is refused.
        let mut extra = pubv.clone();
        extra.push(0);
        assert_eq!(parse_tpmt_public(&extra), Err(ParseError::TrailingBytes(1)));
    }

    #[test]
    fn tpmt_public_rsa_parses() {
        let mut v = Vec::new();
        v.extend_from_slice(&alg::RSA.to_be_bytes());
        v.extend_from_slice(&alg::SHA256.to_be_bytes());
        v.extend_from_slice(&0x0002_0072u32.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes());
        v.extend_from_slice(&alg::NULL.to_be_bytes());
        v.extend_from_slice(&alg::OAEP.to_be_bytes());
        v.extend_from_slice(&alg::SHA256.to_be_bytes());
        v.extend_from_slice(&2048u16.to_be_bytes());
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&256u16.to_be_bytes());
        v.extend_from_slice(&[0xAB; 256]);
        let p = parse_tpmt_public(&v).unwrap();
        assert_eq!(
            p.detail,
            PublicDetail::Rsa {
                symmetric: alg::NULL,
                scheme: alg::OAEP,
                scheme_hash: Some(alg::SHA256),
                key_bits: 2048,
                exponent: 0,
                modulus_len: 256
            }
        );
        assert_eq!(p.p256_sec1(), None);
    }

    #[test]
    fn attest_and_signature_parse() {
        let mut a = Vec::new();
        a.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
        a.extend_from_slice(&TPM_ST_ATTEST_CERTIFY.to_be_bytes());
        a.extend_from_slice(&[0, 2, 0xAA, 0xBB]); // qualifiedSigner
        a.extend_from_slice(&[0, 3, 1, 2, 3]); // extraData
        a.extend_from_slice(&7u64.to_be_bytes()); // clock
        a.extend_from_slice(&1u32.to_be_bytes()); // resetCount
        a.extend_from_slice(&2u32.to_be_bytes()); // restartCount
        a.push(1); // safe
        a.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        a.extend_from_slice(&[0, 2, 0x00, 0x0B]); // name (truncated for the test)
        a.extend_from_slice(&[0, 1, 0x55]); // qualifiedName
        let at = parse_attest(&a).unwrap();
        assert_eq!(at.attest_type, TPM_ST_ATTEST_CERTIFY);
        assert_eq!(at.extra_data, vec![1, 2, 3]);
        assert_eq!(at.certified, Some((vec![0x00, 0x0B], vec![0x55])));
        assert!(at.safe);
        assert_eq!((at.reset_count, at.restart_count, at.clock), (1, 2, 7));
        let mut blob = vec![9u8; 5];
        blob.extend_from_slice(&a);
        assert_eq!(find_generated_magic(&blob), vec![5]);
        let mut bad = a.clone();
        bad[0] = 0;
        assert!(parse_attest(&bad).is_err());

        let mut s = Vec::new();
        s.extend_from_slice(&alg::ECDSA.to_be_bytes());
        s.extend_from_slice(&alg::SHA256.to_be_bytes());
        s.extend_from_slice(&[0, 2, 1, 2, 0, 1, 3]);
        assert_eq!(
            parse_tpmt_signature(&s).unwrap(),
            TpmtSignature::Ecc {
                sig_alg: alg::ECDSA,
                hash: alg::SHA256,
                r: vec![1, 2],
                s: vec![3]
            }
        );
        let mut s = Vec::new();
        s.extend_from_slice(&alg::RSASSA.to_be_bytes());
        s.extend_from_slice(&alg::SHA256.to_be_bytes());
        s.extend_from_slice(&[0, 1, 9]);
        assert!(matches!(
            parse_tpmt_signature(&s).unwrap(),
            TpmtSignature::Rsa { sig, .. } if sig == vec![9]
        ));
        assert!(parse_tpmt_signature(&[0, 1, 0, 0xB]).is_err());
    }

    #[test]
    fn tpm_rc_names_and_classes() {
        // TPM_RC_VALUE (0x084) on parameter 2: 0x2C4.
        assert_eq!(tpm_rc_base(0x2C4), 0x084);
        // TPM_RC_ECC_POINT (0x0A7) on parameter 1: 0x1E7.
        assert_eq!(tpm_rc_base(0x1E7), 0x0A7);
        // Format zero is unchanged: TPM_RC_LOCKOUT 0x921, TPM_RC_COMMAND_CODE 0x143.
        assert_eq!(tpm_rc_base(0x921), 0x921);
        assert_eq!(tpm_rc_base(0x143), 0x143);
        assert!(is_tpm_class_hresult(0x8028_0084));
        assert!(is_tpm_class_hresult(0x8029_0102));
        assert!(
            !is_tpm_class_hresult(0x8009_0016),
            "NTE_BAD_KEYSET is not a TPM error"
        );
        // The narrower class used by import-blob.
        assert!(is_tpm_refusal_hresult(0x8028_009F), "TPM_RC_INTEGRITY");
        assert!(
            is_tpm_refusal_hresult(0x8028_02DF),
            "TPM_RC_INTEGRITY on parameter 2"
        );
        assert!(is_tpm_refusal_hresult(0x8028_0084), "TPM_RC_VALUE");
        assert!(
            is_tpm_refusal_hresult(0x8029_040E),
            "TPM_E_PCP_WRONG_PARENT"
        );
        assert!(
            !is_tpm_refusal_hresult(0x8028_0921),
            "TPM_RC_LOCKOUT is a warning"
        );
        assert!(
            !is_tpm_refusal_hresult(0x8028_0922),
            "TPM_RC_RETRY is a warning"
        );
        assert!(!is_tpm_refusal_hresult(0x8028_4002), "TBS_E_BAD_PARAMETER");
        assert!(
            !is_tpm_refusal_hresult(0x8029_0403),
            "TPM_E_PCP_INVALID_PARAMETER"
        );
        assert!(
            !is_tpm_refusal_hresult(0x8029_0405),
            "TPM_E_PCP_NOT_SUPPORTED"
        );
        assert!(!is_tpm_refusal_hresult(0x8009_0005), "NTE_BAD_DATA");
        assert!(!is_tpm_refusal_hresult(0x8028_008E), "TPM_RC_AUTH_FAIL");
        assert!(
            !is_tpm_refusal_hresult(0x8028_098E),
            "TPM_RC_AUTH_FAIL, session 1"
        );
        assert!(!is_tpm_refusal_hresult(0x8028_00A2), "TPM_RC_BAD_AUTH");
    }

    #[test]
    fn ek_template_and_credential_commands() {
        let modulus = [0xC5u8; 256];
        let ek = ek_rsa2048_default_public(&modulus, 65_537).unwrap();
        assert_eq!(ek.len(), 2 + 2 + 4 + 2 + 32 + 6 + 2 + 2 + 4 + 2 + 256);
        let p = parse_tpmt_public(&ek).unwrap();
        assert_eq!(
            (p.alg, p.name_alg, p.attributes),
            (alg::RSA, alg::SHA256, 0x0003_00B2)
        );
        assert_eq!(
            object_attribute_names(p.attributes),
            vec![
                "fixedTPM",
                "fixedParent",
                "sensitiveDataOrigin",
                "adminWithPolicy",
                "restricted",
                "decrypt"
            ]
        );
        assert_eq!(
            p.detail,
            PublicDetail::Rsa {
                symmetric: alg::AES,
                scheme: alg::NULL,
                scheme_hash: None,
                key_bits: 2048,
                exponent: 0,
                modulus_len: 256
            }
        );
        assert_eq!(&ek[10..42], &EK_POLICY_A_SHA256);
        // AES-128-CFB after the policy.
        assert_eq!(&ek[42..48], &[0x00, 0x06, 0x00, 0x80, 0x00, 0x43]);
        assert_eq!(
            ek_rsa2048_default_public(&modulus, 3).unwrap()[52..56],
            [0, 0, 0, 3]
        );
        assert_eq!(ek_rsa2048_default_public(&[1; 255], 65_537), None);

        let c = load_external_public_command(&[0xAA, 0xBB], TPM_RH_NULL);
        assert_eq!(
            c,
            [
                0x80, 0x01, 0, 0, 0, 20, 0, 0, 0x01, 0x67, // header, TPM_CC_LoadExternal
                0, 0, // inPrivate: empty
                0, 2, 0xAA, 0xBB, // inPublic
                0x40, 0, 0, 0x07, // TPM_RH_NULL
            ]
        );
        let mut p = vec![0x80, 0x00, 0x00, 0x01]; // objectHandle
        p.extend_from_slice(&[0, 3, 0x00, 0x0B, 0x77]); // name
        assert_eq!(
            parse_load_external_response(&resp(&p)),
            Ok((0x8000_0001, vec![0x00, 0x0B, 0x77]))
        );

        let c = make_credential_command(0x8000_0001, &[1, 2], &[3]);
        assert_eq!(
            c,
            [
                0x80, 0x01, 0, 0, 0, 21, 0, 0, 0x01, 0x68, // header, TPM_CC_MakeCredential
                0x80, 0, 0, 1, // handle
                0, 2, 1, 2, // credential
                0, 1, 3, // objectName
            ]
        );
        let p = [0, 3, 9, 9, 9, 0, 2, 8, 8];
        let m = parse_make_credential_response(&resp(&p)).unwrap();
        assert_eq!(m.id_object, vec![0, 3, 9, 9, 9]);
        assert_eq!(m.encrypted_secret, vec![0, 2, 8, 8]);
        assert_eq!(m.activation_blob(), p.to_vec());
        assert_eq!(
            parse_make_credential_response(&resp(&p[..8])),
            Err(ParseError::Truncated)
        );

        assert_eq!(
            flush_context_command(0x8000_0001),
            [0x80, 0x01, 0, 0, 0, 14, 0, 0, 0x01, 0x65, 0x80, 0, 0, 1]
        );
        assert_eq!(parse_empty_response(&resp(&[])), Ok(()));
        assert_eq!(
            parse_empty_response(&resp(&[0])),
            Err(ParseError::TrailingBytes(1))
        );
    }
}

//! Decoding of TSS2_RC response codes into names for the report.
//!
//! A TSS2_RC is 32 bits: bits 23..16 name the software layer that produced it (0 = the TPM
//! itself), the low 16 bits are the code. Layer numbers and the TSS base codes are from
//! tss2_common.h, TPM codes and their offsets from tss2_tpm2_types.h (tpm2-tss 4.1.3, read
//! 2026-12-07). TPM codes come in two formats (TPM 2.0 Part 2, "TPM_RC"): format zero (bit 7
//! clear) and format one (bit 7 set), which also says which handle, session or parameter the
//! error refers to.

/// Bit 7: format-one response code.
const RC_FMT1: u32 = 0x080;
/// Bit 8: format-zero code defined in TPM 2.0 (not TPM 1.2).
const RC_VER1: u32 = 0x100;
/// Bit 10 of a format-zero code: vendor-defined.
const RC_VENDOR: u32 = 0x400;
/// Bit 11 of a format-zero code: a warning.
const RC_WARN_BIT: u32 = 0x800;
/// Bit 6 of a format-one code: the error refers to a parameter.
const RC_P: u32 = 0x040;
/// Bit 11 of a format-one code with P clear: the error refers to a session (else a handle).
const RC_S: u32 = 0x800;

/// TPM_RC_INITIALIZE: TPM2_Startup has not been sent.
pub const TPM_RC_INITIALIZE: u32 = 0x100;
/// TPM_RC_LOCKOUT: DA lockout (format-zero warning).
pub const TPM_RC_LOCKOUT: u32 = 0x921;
/// TPM_RC_AUTH_FAIL (format one, error number 0x0E) without handle/session/parameter bits.
pub const TPM_RC_AUTH_FAIL: u32 = 0x08E;
/// TPM_RC_BAD_AUTH (format one, 0x22): authorization failure on a DA-exempt entity.
pub const TPM_RC_BAD_AUTH: u32 = 0x0A2;
/// TPM_RC_ECC_POINT (format one, 0x27).
pub const TPM_RC_ECC_POINT: u32 = 0x0A7;
/// TPM_RC_INTEGRITY (format one, 0x1F).
pub const TPM_RC_INTEGRITY: u32 = 0x09F;
/// TPM_RC_HANDLE (format one, 0x0B).
pub const TPM_RC_HANDLE: u32 = 0x08B;

/// Layer number (bits 23..16) of a TSS2_RC.
pub fn layer(rc: u32) -> u8 {
    ((rc >> 16) & 0xff) as u8
}

/// Name of a layer number (tss2_common.h: TSS2_*_RC_LAYER).
pub fn layer_name(layer: u8) -> &'static str {
    match layer {
        0 => "tpm",
        6 => "feature",
        7 => "esapi",
        8 => "sys",
        9 => "mu",
        10 => "tcti",
        11 => "resmgr",
        12 => "resmgr-tpm",
        _ => "unknown-layer",
    }
}

/// For a TPM-format code (layer 0, or 12 = a TPM code passed on by a resource manager):
/// the base code with the handle/session/parameter number removed, so it can be compared with
/// the TPM_RC_* constants above. Format-zero codes are returned unchanged.
pub fn tpm_base(rc: u32) -> u32 {
    let code = rc & 0xffff;
    if code & RC_FMT1 != 0 {
        RC_FMT1 | (code & 0x3f)
    } else {
        code
    }
}

/// For a format-one TPM code: which handle, session or parameter it refers to.
pub fn tpm_fmt1_subject(rc: u32) -> Option<String> {
    let code = rc & 0xffff;
    if code & RC_FMT1 == 0 {
        return None;
    }
    let n = (code >> 8) & 0xf;
    Some(if code & RC_P != 0 {
        format!("parameter {n}")
    } else if code & RC_S != 0 {
        format!("session {}", n & 0x7)
    } else if n == 0 {
        "unspecified".to_string()
    } else {
        format!("handle {n}")
    })
}

/// Name of a TPM-format code, `None` if unknown.
pub fn tpm_name(rc: u32) -> Option<&'static str> {
    let code = rc & 0xffff;
    if code & RC_FMT1 != 0 {
        let name = match code & 0x3f {
            0x01 => "TPM_RC_ASYMMETRIC",
            0x02 => "TPM_RC_ATTRIBUTES",
            0x03 => "TPM_RC_HASH",
            0x04 => "TPM_RC_VALUE",
            0x05 => "TPM_RC_HIERARCHY",
            0x07 => "TPM_RC_KEY_SIZE",
            0x08 => "TPM_RC_MGF",
            0x09 => "TPM_RC_MODE",
            0x0A => "TPM_RC_TYPE",
            0x0B => "TPM_RC_HANDLE",
            0x0C => "TPM_RC_KDF",
            0x0D => "TPM_RC_RANGE",
            0x0E => "TPM_RC_AUTH_FAIL",
            0x0F => "TPM_RC_NONCE",
            0x10 => "TPM_RC_PP",
            0x12 => "TPM_RC_SCHEME",
            0x15 => "TPM_RC_SIZE",
            0x16 => "TPM_RC_SYMMETRIC",
            0x17 => "TPM_RC_TAG",
            0x18 => "TPM_RC_SELECTOR",
            0x1A => "TPM_RC_INSUFFICIENT",
            0x1B => "TPM_RC_SIGNATURE",
            0x1C => "TPM_RC_KEY",
            0x1D => "TPM_RC_POLICY_FAIL",
            0x1F => "TPM_RC_INTEGRITY",
            0x20 => "TPM_RC_TICKET",
            0x21 => "TPM_RC_RESERVED_BITS",
            0x22 => "TPM_RC_BAD_AUTH",
            0x23 => "TPM_RC_EXPIRED",
            0x24 => "TPM_RC_POLICY_CC",
            0x25 => "TPM_RC_BINDING",
            0x26 => "TPM_RC_CURVE",
            0x27 => "TPM_RC_ECC_POINT",
            0x28 => "TPM_RC_FW_LIMITED",
            0x29 => "TPM_RC_SVN_LIMITED",
            _ => return None,
        };
        return Some(name);
    }
    if code == 0 {
        return Some("TPM_RC_SUCCESS");
    }
    if code == 0x01E {
        return Some("TPM_RC_BAD_TAG");
    }
    if code & RC_VER1 == 0 || code & RC_VENDOR != 0 {
        return None;
    }
    let number = code & 0x7f;
    if code & RC_WARN_BIT != 0 {
        return Some(match number {
            0x01 => "TPM_RC_CONTEXT_GAP",
            0x02 => "TPM_RC_OBJECT_MEMORY",
            0x03 => "TPM_RC_SESSION_MEMORY",
            0x04 => "TPM_RC_MEMORY",
            0x05 => "TPM_RC_SESSION_HANDLES",
            0x06 => "TPM_RC_OBJECT_HANDLES",
            0x07 => "TPM_RC_LOCALITY",
            0x08 => "TPM_RC_YIELDED",
            0x09 => "TPM_RC_CANCELED",
            0x0A => "TPM_RC_TESTING",
            0x10..=0x16 => "TPM_RC_REFERENCE_Hx",
            0x18..=0x1E => "TPM_RC_REFERENCE_Sx",
            0x20 => "TPM_RC_NV_RATE",
            0x21 => "TPM_RC_LOCKOUT",
            0x22 => "TPM_RC_RETRY",
            0x23 => "TPM_RC_NV_UNAVAILABLE",
            _ => return None,
        });
    }
    Some(match number {
        0x00 => "TPM_RC_INITIALIZE",
        0x01 => "TPM_RC_FAILURE",
        0x03 => "TPM_RC_SEQUENCE",
        0x0B => "TPM_RC_PRIVATE",
        0x19 => "TPM_RC_HMAC",
        0x20 => "TPM_RC_DISABLED",
        0x21 => "TPM_RC_EXCLUSIVE",
        0x24 => "TPM_RC_AUTH_TYPE",
        0x25 => "TPM_RC_AUTH_MISSING",
        0x26 => "TPM_RC_POLICY",
        0x27 => "TPM_RC_PCR",
        0x28 => "TPM_RC_PCR_CHANGED",
        0x2D => "TPM_RC_UPGRADE",
        0x2E => "TPM_RC_TOO_MANY_CONTEXTS",
        0x2F => "TPM_RC_AUTH_UNAVAILABLE",
        0x30 => "TPM_RC_REBOOT",
        0x31 => "TPM_RC_UNBALANCED",
        0x42 => "TPM_RC_COMMAND_SIZE",
        0x43 => "TPM_RC_COMMAND_CODE",
        0x44 => "TPM_RC_AUTHSIZE",
        0x45 => "TPM_RC_AUTH_CONTEXT",
        0x46 => "TPM_RC_NV_RANGE",
        0x47 => "TPM_RC_NV_SIZE",
        0x48 => "TPM_RC_NV_LOCKED",
        0x49 => "TPM_RC_NV_AUTHORIZATION",
        0x4A => "TPM_RC_NV_UNINITIALIZED",
        0x4B => "TPM_RC_NV_SPACE",
        0x4C => "TPM_RC_NV_DEFINED",
        0x50 => "TPM_RC_BAD_CONTEXT",
        0x51 => "TPM_RC_CPHASH",
        0x52 => "TPM_RC_PARENT",
        0x53 => "TPM_RC_NEEDS_TEST",
        0x54 => "TPM_RC_NO_RESULT",
        0x55 => "TPM_RC_SENSITIVE",
        _ => return None,
    })
}

/// Name of a TSS base code (low 16 bits of a code from a software layer; tss2_common.h,
/// TSS2_BASE_RC_*).
pub fn tss_base_name(code: u32) -> Option<&'static str> {
    Some(match code & 0xffff {
        1 => "TSS2_BASE_RC_GENERAL_FAILURE",
        2 => "TSS2_BASE_RC_NOT_IMPLEMENTED",
        3 => "TSS2_BASE_RC_BAD_CONTEXT",
        4 => "TSS2_BASE_RC_ABI_MISMATCH",
        5 => "TSS2_BASE_RC_BAD_REFERENCE",
        6 => "TSS2_BASE_RC_INSUFFICIENT_BUFFER",
        7 => "TSS2_BASE_RC_BAD_SEQUENCE",
        8 => "TSS2_BASE_RC_NO_CONNECTION",
        9 => "TSS2_BASE_RC_TRY_AGAIN",
        10 => "TSS2_BASE_RC_IO_ERROR",
        11 => "TSS2_BASE_RC_BAD_VALUE",
        12 => "TSS2_BASE_RC_NOT_PERMITTED",
        13 => "TSS2_BASE_RC_INVALID_SESSIONS",
        14 => "TSS2_BASE_RC_NO_DECRYPT_PARAM",
        15 => "TSS2_BASE_RC_NO_ENCRYPT_PARAM",
        16 => "TSS2_BASE_RC_BAD_SIZE",
        17 => "TSS2_BASE_RC_MALFORMED_RESPONSE",
        18 => "TSS2_BASE_RC_INSUFFICIENT_CONTEXT",
        19 => "TSS2_BASE_RC_INSUFFICIENT_RESPONSE",
        20 => "TSS2_BASE_RC_INCOMPATIBLE_TCTI",
        21 => "TSS2_BASE_RC_NOT_SUPPORTED",
        22 => "TSS2_BASE_RC_BAD_TCTI_STRUCTURE",
        23 => "TSS2_BASE_RC_MEMORY",
        24 => "TSS2_BASE_RC_BAD_TR",
        25 => "TSS2_BASE_RC_MULTIPLE_DECRYPT_SESSIONS",
        26 => "TSS2_BASE_RC_MULTIPLE_ENCRYPT_SESSIONS",
        27 => "TSS2_BASE_RC_RSP_AUTH_FAILED",
        _ => return None,
    })
}

/// One-line description: `layer: NAME (subject)`, e.g. `tpm: TPM_RC_AUTH_FAIL (session 1)`.
pub fn describe(rc: u32) -> String {
    let l = layer(rc);
    let lname = layer_name(l);
    let tpm_format = l == 0 || l == 12;
    let name = if tpm_format {
        tpm_name(rc)
    } else {
        tss_base_name(rc)
    }
    .unwrap_or("unknown code");
    match tpm_format.then(|| tpm_fmt1_subject(rc)).flatten() {
        Some(s) => format!("{lname}: {name} ({s})"),
        None => format!("{lname}: {name}"),
    }
}

/// True if `rc` is the TPM's (or a resource manager's relay of the TPM's) code `base`,
/// ignoring the handle/session/parameter number.
pub fn is_tpm(rc: u32, base: u32) -> bool {
    from_tpm(rc) && tpm_base(rc) == base
}

/// True if the TPM itself produced `rc`: layer 0, or layer 12 (a TPM code relayed by a resource
/// manager). Codes from ESAPI, the SAPI, the marshalling layer or the TCTI are not the TPM's.
pub fn from_tpm(rc: u32) -> bool {
    matches!(layer(rc), 0 | 12)
}

/// True for a TPM warning: a format-zero code with the warning bit (TPM_RC_RETRY,
/// TPM_RC_OBJECT_MEMORY, TPM_RC_LOCKOUT, TPM_RC_TESTING, ...). A warning says the command could
/// not run now; it says nothing about the command's inputs.
pub fn is_tpm_warning(rc: u32) -> bool {
    let code = rc & 0xffff;
    from_tpm(rc) && code & RC_FMT1 == 0 && code & RC_VER1 != 0 && code & RC_WARN_BIT != 0
}

/// True for a TPM error that is not a warning and not success: the TPM ran the command and
/// refused it.
pub fn is_tpm_error(rc: u32) -> bool {
    from_tpm(rc) && rc & 0xffff != 0 && !is_tpm_warning(rc)
}

/// True for a format-one TPM error that names a command parameter (TPM_RC_P set), for example
/// TPM_RC_INTEGRITY (parameter 1) from TPM2_Load: the TPM refused that parameter's bytes.
/// Handle and session errors are not parameter errors.
pub fn is_tpm_parameter_error(rc: u32) -> bool {
    let code = rc & 0xffff;
    from_tpm(rc) && code & RC_FMT1 != 0 && code & RC_P != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_failures() {
        // TPM_RC_AUTH_FAIL + TPM_RC_S + TPM_RC_1: a wrong authValue in session 1 on a
        // DA-protected object.
        assert_eq!(TPM_RC_AUTH_FAIL + RC_S + 0x100, 0x98E);
        assert_eq!(describe(0x98E), "tpm: TPM_RC_AUTH_FAIL (session 1)");
        assert!(is_tpm(0x98E, TPM_RC_AUTH_FAIL));
        assert!(!is_tpm(0x98E, TPM_RC_BAD_AUTH));
        assert_eq!(describe(0x9A2), "tpm: TPM_RC_BAD_AUTH (session 1)");
        assert_eq!(describe(TPM_RC_LOCKOUT), "tpm: TPM_RC_LOCKOUT");
        assert!(is_tpm(TPM_RC_LOCKOUT, TPM_RC_LOCKOUT));
    }

    #[test]
    fn parameters_handles_and_layers() {
        // TPM_RC_ECC_POINT + TPM_RC_P + TPM_RC_1: the inPoint of TPM2_ECDH_ZGen.
        assert_eq!(describe(0x1E7), "tpm: TPM_RC_ECC_POINT (parameter 1)");
        assert!(is_tpm(0x1E7, TPM_RC_ECC_POINT));
        assert_eq!(describe(0x18B), "tpm: TPM_RC_HANDLE (handle 1)");
        assert_eq!(describe(0x1DF), "tpm: TPM_RC_INTEGRITY (parameter 1)");
        assert_eq!(describe(0x100), "tpm: TPM_RC_INITIALIZE");
        assert_eq!(describe(0x902), "tpm: TPM_RC_OBJECT_MEMORY");
        // A TPM code relayed by a resource manager (layer 12) is still recognized.
        assert!(is_tpm(0x000C_0921, TPM_RC_LOCKOUT));
        assert_eq!(describe(0x000C_0921), "resmgr-tpm: TPM_RC_LOCKOUT");
        // TCTI layer, TSS2_BASE_RC_IO_ERROR.
        assert_eq!(describe(0x000A_000A), "tcti: TSS2_BASE_RC_IO_ERROR");
        // ESAPI layer, TSS2_BASE_RC_RSP_AUTH_FAILED (response HMAC did not verify).
        assert_eq!(describe(0x0007_001B), "esapi: TSS2_BASE_RC_RSP_AUTH_FAILED");
        assert_eq!(
            describe(0x0063_0001),
            "unknown-layer: TSS2_BASE_RC_GENERAL_FAILURE"
        );
        assert_eq!(describe(0x0000_0C00), "tpm: unknown code");
    }

    #[test]
    fn refusal_classes() {
        // TPM_RC_INTEGRITY (parameter 1): TPM2_Load refusing inPrivate, the copy test's refusal.
        assert!(is_tpm_parameter_error(0x1DF));
        assert!(
            is_tpm_parameter_error(0x000C_01DF),
            "relayed by a resource manager"
        );
        assert!(is_tpm_error(0x1DF));
        // TPM_RC_ECC_POINT (parameter 1): the off-curve point refused by TPM2_ECDH_ZGen.
        assert!(is_tpm_parameter_error(0x1E7) && is_tpm_error(0x1E7));
        // Handle and session errors are TPM errors but not parameter errors.
        assert!(!is_tpm_parameter_error(0x18B) && is_tpm_error(0x18B));
        assert!(!is_tpm_parameter_error(0x98E) && is_tpm_error(0x98E));
        // Warnings: the TPM did not judge the input.
        for w in [0x902, 0x922, 0x921, 0x90A, 0x000C_0902] {
            assert!(is_tpm_warning(w), "{w:#x}");
            assert!(!is_tpm_error(w) && !is_tpm_parameter_error(w), "{w:#x}");
        }
        // A format-zero error (TPM_RC_FAILURE) is an error, not a warning, not a parameter error.
        assert!(is_tpm_error(0x101) && !is_tpm_warning(0x101) && !is_tpm_parameter_error(0x101));
        // Software layers never count as the TPM's answer, whatever the low bits say.
        for sw in [0x000A_000A, 0x0007_001B, 0x0008_01DF, 0x0009_01DF] {
            assert!(!from_tpm(sw) && !is_tpm_error(sw) && !is_tpm_parameter_error(sw));
        }
        assert!(!is_tpm_error(0), "success");
    }
}

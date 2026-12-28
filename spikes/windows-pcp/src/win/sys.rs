//! Thin wrappers over the Windows calls the probe makes. Every function returns the raw status
//! code on failure ([`WinErr`]) so the report can carry it.
//!
//! API signatures are those of the `windows` crate 0.62.2. Behaviour notes cite Microsoft Learn
//! pages read on 2026-11-28 (URLs in README.md, "Sources").

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::SystemTime;

use serde_json::{Value, json};
use windows::Win32::Foundation::{
    CRYPT_E_NOT_FOUND, CloseHandle, E_ACCESSDENIED, E_FAIL, E_INVALIDARG, E_NOTIMPL, E_UNEXPECTED,
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, FILETIME, HANDLE,
    NTE_BAD_ALGID, NTE_BAD_DATA, NTE_BAD_FLAGS, NTE_BAD_KEY, NTE_BAD_KEY_STATE, NTE_BAD_KEYSET,
    NTE_BAD_LEN, NTE_BAD_PROVIDER, NTE_BAD_SIGNATURE, NTE_BAD_TYPE, NTE_BUFFER_TOO_SMALL,
    NTE_DEVICE_NOT_FOUND, NTE_DEVICE_NOT_READY, NTE_ENCRYPTION_FAILURE, NTE_EXISTS, NTE_FAIL,
    NTE_INTERNAL_ERROR, NTE_INVALID_HANDLE, NTE_INVALID_PARAMETER, NTE_KEYSET_NOT_DEF,
    NTE_NO_MEMORY, NTE_NO_MORE_ITEMS, NTE_NOT_FOUND, NTE_NOT_SUPPORTED, NTE_PERM,
    NTE_PROV_TYPE_NOT_DEF, NTE_SILENT_CONTEXT, NTE_USER_CANCELLED, NTSTATUS,
    STATUS_AUTH_TAG_MISMATCH, STATUS_BUFFER_TOO_SMALL, STATUS_DECRYPTION_FAILED,
    STATUS_INVALID_BUFFER_SIZE, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_INVALID_SIGNATURE, STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED, TBS_E_ACCESS_DENIED,
    TBS_E_BAD_PARAMETER, TBS_E_BUFFER_TOO_LARGE, TBS_E_COMMAND_CANCELED, TBS_E_INSUFFICIENT_BUFFER,
    TBS_E_INTERNAL_ERROR, TBS_E_INVALID_CONTEXT, TBS_E_INVALID_CONTEXT_PARAM,
    TBS_E_INVALID_OUTPUT_POINTER, TBS_E_IOERROR, TBS_E_SERVICE_DISABLED, TBS_E_SERVICE_NOT_RUNNING,
    TBS_E_SERVICE_START_PENDING, TBS_E_TOO_MANY_RESOURCES, TBS_E_TOO_MANY_TBS_CONTEXTS,
    TBS_E_TPM_NOT_FOUND, TPM_20_E_ATTRIBUTES, TPM_20_E_AUTH_FAIL, TPM_20_E_BAD_AUTH,
    TPM_20_E_CANCELED, TPM_20_E_COMMAND_CODE, TPM_20_E_CURVE, TPM_20_E_DISABLED,
    TPM_20_E_ECC_POINT, TPM_20_E_FAILURE, TPM_20_E_HANDLE, TPM_20_E_HIERARCHY, TPM_20_E_INITIALIZE,
    TPM_20_E_INTEGRITY, TPM_20_E_KEY, TPM_20_E_LOCKOUT, TPM_20_E_NV_RATE, TPM_20_E_POLICY_FAIL,
    TPM_20_E_RETRY, TPM_20_E_SCHEME, TPM_20_E_TYPE, TPM_20_E_VALUE, TPM_20_E_YIELDED,
    TPM_E_COMMAND_BLOCKED, TPM_E_DEACTIVATED, TPM_E_DISABLED, TPM_E_INVALID_HANDLE,
    TPM_E_KEY_ALREADY_FINALIZED, TPM_E_KEY_NOT_AUTHENTICATED, TPM_E_KEY_NOT_FINALIZED,
    TPM_E_KEY_NOT_LOADED, TPM_E_KEY_NOT_SIGNING_KEY, TPM_E_KEY_USAGE_POLICY_INVALID,
    TPM_E_KEY_USAGE_POLICY_NOT_SUPPORTED, TPM_E_NEEDS_SELFTEST, TPM_E_NOTFIPS,
    TPM_E_PCP_AUTHENTICATION_FAILED, TPM_E_PCP_AUTHENTICATION_IGNORED, TPM_E_PCP_BUFFER_TOO_SMALL,
    TPM_E_PCP_DEVICE_NOT_READY, TPM_E_PCP_FLAG_NOT_SUPPORTED,
    TPM_E_PCP_IFX_RSA_KEY_CREATION_BLOCKED, TPM_E_PCP_INTERNAL_ERROR, TPM_E_PCP_INVALID_HANDLE,
    TPM_E_PCP_INVALID_PARAMETER, TPM_E_PCP_KEY_HANDLE_INVALIDATED, TPM_E_PCP_KEY_NOT_AIK,
    TPM_E_PCP_NOT_SUPPORTED, TPM_E_PCP_PLATFORM_CLAIM_MAY_BE_OUTDATED,
    TPM_E_PCP_PLATFORM_CLAIM_OUTDATED, TPM_E_PCP_PLATFORM_CLAIM_REBOOT, TPM_E_PCP_POLICY_NOT_FOUND,
    TPM_E_PCP_PROFILE_NOT_FOUND, TPM_E_PCP_RAW_POLICY_NOT_SUPPORTED, TPM_E_PCP_TICKET_MISSING,
    TPM_E_PCP_UNSUPPORTED_PSS_SALT, TPM_E_PCP_VALIDATION_FAILED, TPM_E_PCP_WRONG_PARENT,
    WIN32_ERROR,
};
use windows::Win32::Security::Cryptography::{
    BCRYPT_ALG_HANDLE, BCRYPT_KDF_RAW_SECRET, BCRYPT_KEY_HANDLE, BCRYPT_OAEP_PADDING_INFO,
    BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS, BCRYPT_PAD_OAEP, BCRYPT_PAD_PKCS1,
    BCRYPT_PKCS1_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_RSAPUBLIC_BLOB, BCRYPT_SHA1_ALG_HANDLE,
    BCRYPT_SHA256_ALGORITHM, BCRYPTBUFFER_VERSION, BCryptBuffer, BCryptBufferDesc,
    BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptEncrypt, BCryptHash, BCryptImportKeyPair,
    BCryptOpenAlgorithmProvider, BCryptVerifySignature, CERT_CONTEXT, CERT_X500_NAME_STR,
    CRYPT_INTEGER_BLOB, CertCloseStore, CertCreateCertificateContext, CertEnumCertificatesInStore,
    CertFreeCertificateContext, CertNameToStrW, CryptFormatObject, HCERTSTORE,
    MS_PRIMITIVE_PROVIDER, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE, NCRYPT_OPERATION,
    NCRYPT_PAD_OAEP_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SECRET_HANDLE, NCRYPT_SILENT_FLAG,
    NCRYPTBUFFER_PKCS_ALG_ID, NCRYPTBUFFER_PKCS_KEY_NAME, NCryptAlgorithmName, NCryptCreateClaim,
    NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey, NCryptDeriveKey,
    NCryptEnumAlgorithms, NCryptEnumKeys, NCryptExportKey, NCryptFinalizeKey, NCryptFreeBuffer,
    NCryptFreeObject, NCryptGetProperty, NCryptImportKey, NCryptIsAlgSupported, NCryptKeyName,
    NCryptOpenKey, NCryptOpenStorageProvider, NCryptSecretAgreement, NCryptSetProperty,
    NCryptSignHash, X509_ASN_ENCODING,
};
use windows::Win32::Security::{
    GetTokenInformation, OBJECT_SECURITY_INFORMATION, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::TpmBaseServices::{
    TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL, TBS_CONTEXT_PARAMS,
    TBS_CONTEXT_PARAMS2, TBS_SUCCESS, TPM_DEVICE_INFO, TPM_VERSION_20, Tbsi_Context_Create,
    Tbsi_GetDeviceInfo, Tbsip_Context_Close, Tbsip_Submit_Command,
};
use windows::core::{HRESULT, PCSTR, PCWSTR};
use zeroize::Zeroizing;

use crate::report::code_hex;

/// Which numbering a status code belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeKind {
    /// HRESULT or SECURITY_STATUS (NCrypt, crypt32, token APIs).
    Hresult,
    /// NTSTATUS (BCrypt).
    Ntstatus,
    /// WIN32_ERROR (registry).
    Win32,
    /// TBS_RESULT (TPM Base Services). Same numbers as the TBS_E_* HRESULTs.
    Tbs,
    /// TPM_RC: a non-zero response code inside a response that TBS delivered.
    TpmRc,
    /// Not a Windows code: the probe's own check failed.
    Probe,
}

impl CodeKind {
    fn as_str(self) -> &'static str {
        match self {
            CodeKind::Hresult => "HRESULT",
            CodeKind::Ntstatus => "NTSTATUS",
            CodeKind::Win32 => "WIN32_ERROR",
            CodeKind::Tbs => "TBS_RESULT",
            CodeKind::TpmRc => "TPM_RC",
            CodeKind::Probe => "probe",
        }
    }
}

/// A failed call: which API, the raw code, its symbolic name if known, and the system message.
#[derive(Clone, Debug)]
pub struct WinErr {
    /// The API (and, for properties, the property name).
    pub api: String,
    /// Numbering of `code`.
    pub kind: CodeKind,
    /// The raw 32-bit code.
    pub code: u32,
    /// The system's message text for the code, or the probe's description.
    pub message: String,
}

macro_rules! names {
    ($($n:ident),* $(,)?) => { &[$(($n.0 as u32, stringify!($n))),*] };
}

/// HRESULT names the report resolves. The values come from the `windows` crate, so a wrong name
/// fails to compile instead of mislabelling a code.
static HRESULT_NAMES: &[(u32, &str)] = names![
    NTE_BAD_KEYSET,
    NTE_NOT_SUPPORTED,
    NTE_INVALID_PARAMETER,
    NTE_BAD_FLAGS,
    NTE_PERM,
    NTE_EXISTS,
    NTE_BAD_TYPE,
    NTE_INVALID_HANDLE,
    NTE_BAD_KEY_STATE,
    NTE_NO_MEMORY,
    NTE_BUFFER_TOO_SMALL,
    NTE_BAD_DATA,
    NTE_BAD_SIGNATURE,
    NTE_DEVICE_NOT_READY,
    NTE_DEVICE_NOT_FOUND,
    NTE_NOT_FOUND,
    NTE_BAD_ALGID,
    NTE_USER_CANCELLED,
    NTE_SILENT_CONTEXT,
    NTE_FAIL,
    NTE_BAD_KEY,
    NTE_BAD_LEN,
    NTE_ENCRYPTION_FAILURE,
    NTE_INTERNAL_ERROR,
    NTE_NO_MORE_ITEMS,
    NTE_BAD_PROVIDER,
    NTE_PROV_TYPE_NOT_DEF,
    NTE_KEYSET_NOT_DEF,
    E_ACCESSDENIED,
    E_INVALIDARG,
    E_NOTIMPL,
    E_FAIL,
    E_UNEXPECTED,
    CRYPT_E_NOT_FOUND,
    TPM_20_E_LOCKOUT,
    TPM_20_E_INTEGRITY,
    TPM_20_E_AUTH_FAIL,
    TPM_20_E_BAD_AUTH,
    TPM_20_E_ECC_POINT,
    TPM_20_E_VALUE,
    TPM_20_E_HANDLE,
    TPM_20_E_ATTRIBUTES,
    TPM_20_E_POLICY_FAIL,
    TPM_20_E_RETRY,
    TPM_20_E_YIELDED,
    TPM_20_E_CANCELED,
    TPM_20_E_SCHEME,
    TPM_20_E_KEY,
    TPM_20_E_CURVE,
    TPM_20_E_COMMAND_CODE,
    TPM_20_E_DISABLED,
    TPM_20_E_INITIALIZE,
    TPM_20_E_FAILURE,
    TPM_20_E_NV_RATE,
    TPM_20_E_HIERARCHY,
    TPM_20_E_TYPE,
    TPM_E_DEACTIVATED,
    TPM_E_DISABLED,
    TPM_E_NOTFIPS,
    TPM_E_COMMAND_BLOCKED,
    TPM_E_INVALID_HANDLE,
    TPM_E_NEEDS_SELFTEST,
    TPM_E_KEY_ALREADY_FINALIZED,
    TPM_E_KEY_NOT_AUTHENTICATED,
    TPM_E_KEY_NOT_FINALIZED,
    TPM_E_KEY_NOT_LOADED,
    TPM_E_KEY_NOT_SIGNING_KEY,
    TPM_E_KEY_USAGE_POLICY_INVALID,
    TPM_E_KEY_USAGE_POLICY_NOT_SUPPORTED,
    TPM_E_PCP_AUTHENTICATION_FAILED,
    TPM_E_PCP_AUTHENTICATION_IGNORED,
    TPM_E_PCP_BUFFER_TOO_SMALL,
    TPM_E_PCP_DEVICE_NOT_READY,
    TPM_E_PCP_FLAG_NOT_SUPPORTED,
    TPM_E_PCP_IFX_RSA_KEY_CREATION_BLOCKED,
    TPM_E_PCP_INTERNAL_ERROR,
    TPM_E_PCP_INVALID_HANDLE,
    TPM_E_PCP_INVALID_PARAMETER,
    TPM_E_PCP_KEY_HANDLE_INVALIDATED,
    TPM_E_PCP_KEY_NOT_AIK,
    TPM_E_PCP_NOT_SUPPORTED,
    TPM_E_PCP_PLATFORM_CLAIM_MAY_BE_OUTDATED,
    TPM_E_PCP_PLATFORM_CLAIM_OUTDATED,
    TPM_E_PCP_PLATFORM_CLAIM_REBOOT,
    TPM_E_PCP_POLICY_NOT_FOUND,
    TPM_E_PCP_PROFILE_NOT_FOUND,
    TPM_E_PCP_RAW_POLICY_NOT_SUPPORTED,
    TPM_E_PCP_TICKET_MISSING,
    TPM_E_PCP_UNSUPPORTED_PSS_SALT,
    TPM_E_PCP_VALIDATION_FAILED,
    TPM_E_PCP_WRONG_PARENT,
    TBS_E_ACCESS_DENIED,
    TBS_E_BAD_PARAMETER,
    TBS_E_BUFFER_TOO_LARGE,
    TBS_E_COMMAND_CANCELED,
    TBS_E_INSUFFICIENT_BUFFER,
    TBS_E_INTERNAL_ERROR,
    TBS_E_INVALID_CONTEXT,
    TBS_E_INVALID_CONTEXT_PARAM,
    TBS_E_INVALID_OUTPUT_POINTER,
    TBS_E_IOERROR,
    TBS_E_SERVICE_DISABLED,
    TBS_E_SERVICE_NOT_RUNNING,
    TBS_E_SERVICE_START_PENDING,
    TBS_E_TOO_MANY_RESOURCES,
    TBS_E_TOO_MANY_TBS_CONTEXTS,
    TBS_E_TPM_NOT_FOUND,
];

/// NTSTATUS names the report resolves.
static NTSTATUS_NAMES: &[(u32, &str)] = names![
    STATUS_NOT_SUPPORTED,
    STATUS_INVALID_PARAMETER,
    STATUS_INVALID_SIGNATURE,
    STATUS_BUFFER_TOO_SMALL,
    STATUS_INVALID_HANDLE,
    STATUS_INVALID_BUFFER_SIZE,
    STATUS_AUTH_TAG_MISMATCH,
    STATUS_NOT_FOUND,
    STATUS_DECRYPTION_FAILED,
];

/// WIN32_ERROR names the report resolves.
static WIN32_NAMES: &[(u32, &str)] = &[
    (ERROR_MORE_DATA.0, "ERROR_MORE_DATA"),
    (ERROR_FILE_NOT_FOUND.0, "ERROR_FILE_NOT_FOUND"),
    (ERROR_ACCESS_DENIED.0, "ERROR_ACCESS_DENIED"),
];

fn lookup(table: &[(u32, &'static str)], code: u32) -> Option<&'static str> {
    table.iter().find(|(c, _)| *c == code).map(|(_, n)| *n)
}

impl WinErr {
    /// From a `windows::core::Error` (HRESULT).
    pub fn hr(api: impl Into<String>, e: &windows::core::Error) -> Self {
        WinErr {
            api: api.into(),
            kind: CodeKind::Hresult,
            code: e.code().0 as u32,
            message: e.message(),
        }
    }

    /// From an NTSTATUS.
    pub fn nt(api: impl Into<String>, s: NTSTATUS) -> Self {
        WinErr {
            api: api.into(),
            kind: CodeKind::Ntstatus,
            code: s.0 as u32,
            message: HRESULT::from_nt(s.0).message(),
        }
    }

    /// From a TBS_RESULT.
    pub fn tbs(api: impl Into<String>, rc: u32) -> Self {
        WinErr {
            api: api.into(),
            kind: CodeKind::Tbs,
            code: rc,
            message: HRESULT(rc as i32).message(),
        }
    }

    /// From a WIN32_ERROR.
    pub fn win32(api: impl Into<String>, e: WIN32_ERROR) -> Self {
        WinErr {
            api: api.into(),
            kind: CodeKind::Win32,
            code: e.0,
            message: HRESULT::from_win32(e.0).message(),
        }
    }

    /// A TPM response code from a response TBS delivered. Named through the `TPM_20_E_*`
    /// HRESULT of its base code (`0x80280000 | base`).
    pub fn tpm_rc(api: impl Into<String>, rc: u32) -> Self {
        let base = crate::tpm::tpm_rc_base(rc);
        WinErr {
            api: api.into(),
            kind: CodeKind::TpmRc,
            code: rc,
            message: format!(
                "TPM response code 0x{rc:08X} (base 0x{base:03X}; HRESULT form 0x{:08X})",
                0x8028_0000 | base
            ),
        }
    }

    /// A TPM response that did not parse: a TPM error code becomes [`WinErr::tpm_rc`], anything
    /// else the probe's own error.
    pub fn tpm_parse(api: impl Into<String>, e: &crate::tpm::ParseError) -> Self {
        match e {
            crate::tpm::ParseError::TpmError(rc) => WinErr::tpm_rc(api, *rc),
            other => WinErr::probe(api, other.to_string()),
        }
    }

    /// Whether this error comes from the TPM or its Windows stack: a TPM_RC, or an HRESULT or
    /// TBS code in the `0x8028xxxx` or `0x8029xxxx` range.
    pub fn is_tpm_class(&self) -> bool {
        match self.kind {
            CodeKind::TpmRc => true,
            CodeKind::Hresult | CodeKind::Tbs => crate::tpm::is_tpm_class_hresult(self.code),
            _ => false,
        }
    }

    /// Whether this is the TPM refusing a key it was given (an HRESULT for which
    /// [`crate::tpm::is_tpm_refusal_hresult`] holds), the evidence `import-blob` counts.
    pub fn is_tpm_refusal(&self) -> bool {
        self.kind == CodeKind::Hresult && crate::tpm::is_tpm_refusal_hresult(self.code)
    }

    /// The probe's own failed check (no Windows code).
    pub fn probe(api: impl Into<String>, message: impl Into<String>) -> Self {
        WinErr {
            api: api.into(),
            kind: CodeKind::Probe,
            code: 0,
            message: message.into(),
        }
    }

    /// True if this is the given HRESULT.
    pub fn is(&self, h: HRESULT) -> bool {
        self.kind == CodeKind::Hresult && self.code == h.0 as u32
    }

    /// Symbolic name of the code, if the probe knows it.
    pub fn name(&self) -> Option<&'static str> {
        match self.kind {
            CodeKind::Hresult | CodeKind::Tbs => lookup(HRESULT_NAMES, self.code),
            CodeKind::TpmRc => lookup(
                HRESULT_NAMES,
                0x8028_0000 | crate::tpm::tpm_rc_base(self.code),
            ),
            CodeKind::Ntstatus => lookup(NTSTATUS_NAMES, self.code),
            CodeKind::Win32 => lookup(WIN32_NAMES, self.code),
            CodeKind::Probe => None,
        }
    }

    /// The report form.
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "api": self.api,
            "ok": false,
            "kind": self.kind.as_str(),
            "message": self.message.trim(),
        });
        if self.kind != CodeKind::Probe {
            v["code"] = json!(code_hex(self.code));
        }
        if let Some(n) = self.name() {
            v["name"] = json!(n);
        }
        v
    }
}

/// Converts a Rust string to a NUL-terminated UTF-16 buffer.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads a constant PCWSTR for the report.
pub fn pcwstr_text(p: PCWSTR) -> String {
    // SAFETY: only called with the `windows` crate's NUL-terminated string constants.
    unsafe { p.to_string() }.unwrap_or_default()
}

/// The property value as UTF-16LE bytes with a terminating NUL, as CNG string properties are set.
pub fn wide_bytes(s: &str) -> Vec<u8> {
    wide(s).iter().flat_map(|u| u.to_le_bytes()).collect()
}

/// An open key storage provider.
pub struct Provider {
    h: NCRYPT_PROV_HANDLE,
}

impl Provider {
    /// NCryptOpenStorageProvider.
    pub fn open(name: PCWSTR) -> Result<Self, WinErr> {
        let mut h = NCRYPT_PROV_HANDLE::default();
        // SAFETY: `h` is a valid out pointer; `name` is a NUL-terminated constant.
        unsafe { NCryptOpenStorageProvider(&mut h, name, 0) }
            .map_err(|e| WinErr::hr("NCryptOpenStorageProvider", &e))?;
        Ok(Provider { h })
    }

    /// The handle as a generic NCrypt object, for properties.
    pub fn object(&self) -> NCRYPT_HANDLE {
        self.h.into()
    }

    /// NCryptIsAlgSupported.
    pub fn is_alg_supported(&self, alg: PCWSTR) -> Result<(), WinErr> {
        // SAFETY: valid provider handle and NUL-terminated algorithm name.
        unsafe { NCryptIsAlgSupported(self.h, alg, NCRYPT_SILENT_FLAG.0) }
            .map_err(|e| WinErr::hr(format!("NCryptIsAlgSupported({})", pcwstr_text(alg)), &e))
    }

    /// NCryptEnumAlgorithms for one operation class (0 = all).
    pub fn enum_algorithms(&self, operations: u32) -> Result<Vec<AlgInfo>, WinErr> {
        let mut count = 0u32;
        let mut list: *mut NCryptAlgorithmName = null_mut();
        // SAFETY: out pointers are valid; the provider allocates `list`, freed below.
        unsafe {
            NCryptEnumAlgorithms(
                self.h,
                NCRYPT_OPERATION(operations),
                &mut count,
                &mut list,
                NCRYPT_SILENT_FLAG.0,
            )
        }
        .map_err(|e| WinErr::hr("NCryptEnumAlgorithms", &e))?;
        let mut out = Vec::new();
        if !list.is_null() {
            // SAFETY: the provider returned `count` contiguous NCryptAlgorithmName entries.
            let entries = unsafe { std::slice::from_raw_parts(list, count as usize) };
            for a in entries {
                out.push(AlgInfo {
                    // SAFETY: pszName is a NUL-terminated string owned by `list`.
                    name: unsafe { a.pszName.to_string() }.unwrap_or_default(),
                    class: a.dwClass.0,
                    operations: a.dwAlgOperations.0,
                    flags: a.dwFlags,
                });
            }
            // SAFETY: `list` came from NCryptEnumAlgorithms.
            let _ = unsafe { NCryptFreeBuffer(list as *mut c_void) };
        }
        Ok(out)
    }

    /// NCryptEnumKeys over the user's keys: (name, algorithm).
    pub fn enum_keys(&self) -> Result<Vec<(String, String)>, WinErr> {
        let mut state: *mut c_void = null_mut();
        let mut out = Vec::new();
        let result = loop {
            let mut name: *mut NCryptKeyName = null_mut();
            // SAFETY: out pointers are valid; `name` and `state` are freed below.
            match unsafe {
                NCryptEnumKeys(
                    self.h,
                    PCWSTR::null(),
                    &mut name,
                    &mut state,
                    NCRYPT_SILENT_FLAG,
                )
            } {
                Ok(()) => {
                    if !name.is_null() {
                        // SAFETY: `name` points to one NCryptKeyName from the provider.
                        let k = unsafe { &*name };
                        // SAFETY: both strings are NUL-terminated and owned by `name`.
                        let n = unsafe { k.pszName.to_string() }.unwrap_or_default();
                        let a = unsafe { k.pszAlgid.to_string() }.unwrap_or_default();
                        out.push((n, a));
                        // SAFETY: `name` came from NCryptEnumKeys.
                        let _ = unsafe { NCryptFreeBuffer(name as *mut c_void) };
                    }
                }
                Err(e) if e.code() == NTE_NO_MORE_ITEMS => break Ok(()),
                Err(e) => break Err(WinErr::hr("NCryptEnumKeys", &e)),
            }
        };
        if !state.is_null() {
            // SAFETY: `state` came from NCryptEnumKeys.
            let _ = unsafe { NCryptFreeBuffer(state) };
        }
        result.map(|()| out)
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        // SAFETY: the handle came from NCryptOpenStorageProvider and is freed once.
        let _ = unsafe { NCryptFreeObject(self.h.into()) };
    }
}

/// One entry of NCryptEnumAlgorithms.
#[derive(Clone, Debug)]
pub struct AlgInfo {
    /// Algorithm name, for example "ECDH_P256".
    pub name: String,
    /// NCRYPT_*_INTERFACE class.
    pub class: u32,
    /// NCRYPT_*_OPERATION bits.
    pub operations: u32,
    /// dwFlags.
    pub flags: u32,
}

/// An NCrypt key handle. Dropping it frees the handle; it does not delete a persisted key.
pub struct Key {
    h: NCRYPT_KEY_HANDLE,
}

impl Key {
    /// NCryptCreatePersistedKey (user scope). The key exists only after [`Key::finalize`].
    pub fn create_persisted(prov: &Provider, alg: PCWSTR, name: &str) -> Result<Key, WinErr> {
        let n = wide(name);
        let mut h = NCRYPT_KEY_HANDLE::default();
        // SAFETY: `n` outlives the call; `h` is a valid out pointer.
        unsafe {
            NCryptCreatePersistedKey(
                prov.h,
                &mut h,
                alg,
                PCWSTR(n.as_ptr()),
                Default::default(),
                NCRYPT_FLAGS(0),
            )
        }
        .map_err(|e| {
            WinErr::hr(
                format!("NCryptCreatePersistedKey({})", pcwstr_text(alg)),
                &e,
            )
        })?;
        Ok(Key { h })
    }

    /// NCryptOpenKey (user scope).
    pub fn open(prov: &Provider, name: &str) -> Result<Key, WinErr> {
        let n = wide(name);
        let mut h = NCRYPT_KEY_HANDLE::default();
        // SAFETY: as above.
        unsafe {
            NCryptOpenKey(
                prov.h,
                &mut h,
                PCWSTR(n.as_ptr()),
                Default::default(),
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(|e| WinErr::hr("NCryptOpenKey", &e))?;
        Ok(Key { h })
    }

    /// NCryptImportKey of a public-key blob into `prov` (an ephemeral key, not persisted).
    pub fn import(prov: &Provider, blob_type: PCWSTR, data: &[u8]) -> Result<Key, WinErr> {
        let mut h = NCRYPT_KEY_HANDLE::default();
        // SAFETY: `data` outlives the call; `h` is a valid out pointer.
        unsafe {
            NCryptImportKey(
                prov.h,
                None,
                blob_type,
                None,
                &mut h,
                data,
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(|e| WinErr::hr(format!("NCryptImportKey({})", pcwstr_text(blob_type)), &e))?;
        Ok(Key { h })
    }

    /// NCryptImportKey into `prov` as a persisted user key named `name`, with the parameter list
    /// Microsoft's PCPTool passes when it imports an `OpaqueKeyBlob` (TSS.MSR
    /// `PCPTool.v11/exe/SDKSample.cpp`, `PcpToolImportPlatformKey`: `NCRYPTBUFFER_PKCS_KEY_NAME`
    /// and `NCRYPTBUFFER_PKCS_ALG_ID`; read on 2026-12-08). Without
    /// `NCRYPT_DO_NOT_FINALIZE_FLAG` the call finalizes the key. PCPTool also passes
    /// `NCRYPT_OVERWRITE_KEY_FLAG`; this does not, so an existing key is never replaced.
    pub fn import_named(
        prov: &Provider,
        blob_type: PCWSTR,
        data: &[u8],
        name: &str,
        algorithm: Option<&str>,
    ) -> Result<Key, WinErr> {
        let n = wide(name);
        let a = algorithm.map(wide);
        // cbBuffer counts the terminating NUL, as for every NCryptBuffer string.
        let mut bufs = vec![BCryptBuffer {
            cbBuffer: (n.len() * 2) as u32,
            BufferType: NCRYPTBUFFER_PKCS_KEY_NAME,
            pvBuffer: n.as_ptr() as *mut c_void,
        }];
        if let Some(a) = &a {
            bufs.push(BCryptBuffer {
                cbBuffer: (a.len() * 2) as u32,
                BufferType: NCRYPTBUFFER_PKCS_ALG_ID,
                pvBuffer: a.as_ptr() as *mut c_void,
            });
        }
        let desc = BCryptBufferDesc {
            ulVersion: BCRYPTBUFFER_VERSION,
            cBuffers: bufs.len() as u32,
            pBuffers: bufs.as_mut_ptr(),
        };
        let mut h = NCRYPT_KEY_HANDLE::default();
        // SAFETY: `n`, `a`, `bufs`, `desc` and `data` outlive the call; `h` is a valid out
        // pointer. The API only reads the buffers.
        unsafe {
            NCryptImportKey(
                prov.h,
                None,
                blob_type,
                Some(&desc as *const BCryptBufferDesc),
                &mut h,
                data,
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(|e| {
            WinErr::hr(
                format!("NCryptImportKey({}, named {name})", pcwstr_text(blob_type)),
                &e,
            )
        })?;
        Ok(Key { h })
    }

    /// The handle as a generic NCrypt object, for properties.
    pub fn object(&self) -> NCRYPT_HANDLE {
        self.h.into()
    }

    /// NCryptFinalizeKey with NCRYPT_SILENT_FLAG: the TPM generates the key here.
    pub fn finalize(&self) -> Result<(), WinErr> {
        // SAFETY: valid key handle.
        unsafe { NCryptFinalizeKey(self.h, NCRYPT_SILENT_FLAG) }
            .map_err(|e| WinErr::hr("NCryptFinalizeKey", &e))
    }

    /// NCryptDeleteKey. "The NCryptDeleteKey function deletes the key and frees the handle.
    /// Applications may use NCryptFreeObject function to free the handle if NCryptDeleteKey
    /// fails" (Microsoft Learn, NCryptDeleteKey). On failure `Drop` frees the handle.
    pub fn delete(mut self) -> Result<(), WinErr> {
        // SAFETY: valid key handle; on success it is freed by the call and cleared here.
        let r = unsafe { NCryptDeleteKey(self.h, NCRYPT_SILENT_FLAG.0) };
        if r.is_ok() {
            self.h = NCRYPT_KEY_HANDLE(0);
        }
        r.map_err(|e| WinErr::hr("NCryptDeleteKey", &e))
    }

    /// NCryptExportKey. The result is wiped on drop in case it ever holds private material.
    pub fn export(&self, blob_type: PCWSTR) -> Result<Zeroizing<Vec<u8>>, WinErr> {
        let api = || format!("NCryptExportKey({})", pcwstr_text(blob_type));
        let mut size = 0u32;
        // SAFETY: size query with a null output buffer.
        unsafe {
            NCryptExportKey(
                self.h,
                None,
                blob_type,
                None,
                None,
                &mut size,
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(|e| WinErr::hr(api(), &e))?;
        let mut buf = Zeroizing::new(vec![0u8; size as usize]);
        // SAFETY: `buf` has `size` bytes.
        unsafe {
            NCryptExportKey(
                self.h,
                None,
                blob_type,
                None,
                Some(&mut buf[..]),
                &mut size,
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(|e| WinErr::hr(api(), &e))?;
        buf.truncate(size as usize);
        Ok(buf)
    }

    /// NCryptSignHash without padding information (ECDSA). Returns the provider's output.
    pub fn sign_hash(&self, digest: &[u8]) -> Result<Vec<u8>, WinErr> {
        let mut size = 0u32;
        // SAFETY: size query.
        unsafe { NCryptSignHash(self.h, None, digest, None, &mut size, NCRYPT_SILENT_FLAG) }
            .map_err(|e| WinErr::hr("NCryptSignHash", &e))?;
        let mut sig = vec![0u8; size as usize];
        // SAFETY: `sig` has `size` bytes.
        unsafe {
            NCryptSignHash(
                self.h,
                None,
                digest,
                Some(&mut sig),
                &mut size,
                NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(|e| WinErr::hr("NCryptSignHash", &e))?;
        sig.truncate(size as usize);
        Ok(sig)
    }

    /// NCryptDecrypt with RSA-OAEP, SHA-256, and the given label (may be empty).
    pub fn decrypt_oaep_sha256(
        &self,
        ciphertext: &[u8],
        label: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, WinErr> {
        let info = oaep_info(label);
        let pinfo = &info as *const BCRYPT_OAEP_PADDING_INFO as *const c_void;
        let flags = NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG;
        let mut size = 0u32;
        // SAFETY: `info` and `label` outlive both calls; size query first.
        unsafe {
            NCryptDecrypt(
                self.h,
                Some(ciphertext),
                Some(pinfo),
                None,
                &mut size,
                flags,
            )
        }
        .map_err(|e| WinErr::hr("NCryptDecrypt", &e))?;
        let mut out = Zeroizing::new(vec![0u8; size as usize]);
        // SAFETY: `out` has `size` bytes.
        unsafe {
            NCryptDecrypt(
                self.h,
                Some(ciphertext),
                Some(pinfo),
                Some(&mut out[..]),
                &mut size,
                flags,
            )
        }
        .map_err(|e| WinErr::hr("NCryptDecrypt", &e))?;
        out.truncate(size as usize);
        Ok(out)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        if self.h.0 != 0 {
            // SAFETY: the handle is valid and not yet freed.
            let _ = unsafe { NCryptFreeObject(self.h.into()) };
        }
    }
}

fn oaep_info(label: &[u8]) -> BCRYPT_OAEP_PADDING_INFO {
    BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        // The API takes a mutable pointer but only reads the label.
        pbLabel: if label.is_empty() {
            null_mut()
        } else {
            label.as_ptr() as *mut u8
        },
        cbLabel: label.len() as u32,
    }
}

/// An agreed-secret handle from NCryptSecretAgreement.
pub struct Secret {
    h: NCRYPT_SECRET_HANDLE,
}

impl Drop for Secret {
    fn drop(&mut self) {
        // SAFETY: the handle came from NCryptSecretAgreement; the docs say to free it with
        // NCryptFreeObject.
        let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(self.h.0)) };
    }
}

/// NCryptSecretAgreement. Both keys must come from the same provider (Microsoft Learn).
pub fn secret_agreement(private: &Key, public: &Key) -> Result<Secret, WinErr> {
    let mut h = NCRYPT_SECRET_HANDLE::default();
    // SAFETY: valid key handles and out pointer.
    unsafe { NCryptSecretAgreement(private.h, public.h, &mut h, NCRYPT_SILENT_FLAG) }
        .map_err(|e| WinErr::hr("NCryptSecretAgreement", &e))?;
    Ok(Secret { h })
}

/// NCryptDeriveKey with BCRYPT_KDF_RAW_SECRET ("TRUNCATE"): the raw shared secret.
pub fn derive_raw_secret(secret: &Secret) -> Result<Zeroizing<Vec<u8>>, WinErr> {
    derive_kdf(secret, BCRYPT_KDF_RAW_SECRET, &[])
}

/// NCryptDeriveKey with the given KDF and parameter list (NCryptBuffer entries: type, bytes),
/// with a size query first. The API label is `NCryptDeriveKey(<kdf name>)`.
pub fn derive_kdf(
    secret: &Secret,
    kdf: PCWSTR,
    params: &[(u32, &[u8])],
) -> Result<Zeroizing<Vec<u8>>, WinErr> {
    let api = format!("NCryptDeriveKey({})", pcwstr_text(kdf));
    let mut bufs: Vec<BCryptBuffer> = params
        .iter()
        .map(|(t, d)| BCryptBuffer {
            cbBuffer: d.len() as u32,
            BufferType: *t,
            pvBuffer: d.as_ptr() as *mut c_void,
        })
        .collect();
    let desc = BCryptBufferDesc {
        ulVersion: BCRYPTBUFFER_VERSION,
        cBuffers: bufs.len() as u32,
        pBuffers: bufs.as_mut_ptr(),
    };
    let pdesc = if params.is_empty() {
        None
    } else {
        Some(&desc as *const BCryptBufferDesc)
    };
    let mut size = 0u32;
    // SAFETY: size query; `bufs`, `desc` and the parameter bytes outlive both calls.
    unsafe { NCryptDeriveKey(secret.h, kdf, pdesc, None, &mut size, 0) }
        .map_err(|e| WinErr::hr(api.clone(), &e))?;
    let mut out = Zeroizing::new(vec![0u8; size as usize]);
    // SAFETY: `out` has `size` bytes.
    unsafe { NCryptDeriveKey(secret.h, kdf, pdesc, Some(&mut out[..]), &mut size, 0) }
        .map_err(|e| WinErr::hr(api.clone(), &e))?;
    out.truncate(size as usize);
    Ok(out)
}

/// SHA-1 in software (Windows' primitive provider, through the `BCRYPT_SHA1_ALG_HANDLE`
/// pseudo-handle, Windows 10 and later). Only to recognize AIK signatures made over SHA-1.
pub fn sha1(data: &[u8]) -> Result<[u8; 20], WinErr> {
    let mut out = [0u8; 20];
    // SAFETY: pseudo-handle; `data` and `out` outlive the call.
    let st = unsafe { BCryptHash(BCRYPT_SHA1_ALG_HANDLE, None, data, &mut out) };
    if st.is_err() {
        return Err(WinErr::nt("BCryptHash(SHA1)", st));
    }
    Ok(out)
}

/// NCryptGetProperty with the two-call pattern.
pub fn get_property(obj: NCRYPT_HANDLE, name: PCWSTR) -> Result<Vec<u8>, WinErr> {
    let api = || format!("NCryptGetProperty({})", pcwstr_text(name));
    let mut size = 0u32;
    // SAFETY: size query.
    unsafe { NCryptGetProperty(obj, name, None, &mut size, OBJECT_SECURITY_INFORMATION(0)) }
        .map_err(|e| WinErr::hr(api(), &e))?;
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` has `size` bytes.
    unsafe {
        NCryptGetProperty(
            obj,
            name,
            Some(&mut buf),
            &mut size,
            OBJECT_SECURITY_INFORMATION(0),
        )
    }
    .map_err(|e| WinErr::hr(api(), &e))?;
    buf.truncate(size as usize);
    Ok(buf)
}

/// NCryptSetProperty.
pub fn set_property(obj: NCRYPT_HANDLE, name: PCWSTR, value: &[u8]) -> Result<(), WinErr> {
    set_property_flags(obj, name, value, NCRYPT_SILENT_FLAG)
}

/// NCryptSetProperty with explicit flags (`NCRYPT_FLAGS(0)` for `PCP_TPM12_IDACTIVATION`, as
/// google/go-attestation calls it).
pub fn set_property_flags(
    obj: NCRYPT_HANDLE,
    name: PCWSTR,
    value: &[u8],
    flags: NCRYPT_FLAGS,
) -> Result<(), WinErr> {
    // SAFETY: `value` outlives the call.
    unsafe { NCryptSetProperty(obj, name, value, flags) }
        .map_err(|e| WinErr::hr(format!("NCryptSetProperty({})", pcwstr_text(name)), &e))
}

/// NCryptCreateClaim. `params` become NCryptBuffer entries (type, bytes). The first attempt
/// uses an `initial`-byte buffer, because a size query would run the TPM operation twice
/// (Chromium does the same); if that is too small the size is queried and the call repeated.
pub fn create_claim(
    subject: Option<&Key>,
    authority: Option<&Key>,
    claim_type: u32,
    params: &[(u32, &[u8])],
    initial: usize,
) -> Result<Vec<u8>, WinErr> {
    let mut bufs: Vec<BCryptBuffer> = params
        .iter()
        .map(|(t, d)| BCryptBuffer {
            cbBuffer: d.len() as u32,
            BufferType: *t,
            pvBuffer: d.as_ptr() as *mut c_void,
        })
        .collect();
    let desc = BCryptBufferDesc {
        ulVersion: BCRYPTBUFFER_VERSION,
        cBuffers: bufs.len() as u32,
        pBuffers: bufs.as_mut_ptr(),
    };
    let pdesc = if params.is_empty() {
        None
    } else {
        Some(&desc as *const BCryptBufferDesc)
    };
    let api = format!("NCryptCreateClaim(type=0x{claim_type:X})");
    let (s, a) = (subject.map(|k| k.h), authority.map(|k| k.h));
    let mut out = vec![0u8; initial];
    let mut size = 0u32;
    // SAFETY: `bufs`, `desc` and the parameter bytes outlive the call; `out` has `initial` bytes.
    let first = unsafe { NCryptCreateClaim(s, a, claim_type, pdesc, Some(&mut out), &mut size, 0) };
    match first {
        Ok(()) => {
            out.truncate(size as usize);
            Ok(out)
        }
        Err(e)
            if e.code() == NTE_BUFFER_TOO_SMALL
                || e.code() == HRESULT::from_win32(ERROR_MORE_DATA.0) =>
        {
            // SAFETY: size query, then a call with a buffer of that size.
            unsafe { NCryptCreateClaim(s, a, claim_type, pdesc, None, &mut size, 0) }
                .map_err(|e| WinErr::hr(api.clone(), &e))?;
            let mut out = vec![0u8; size as usize];
            unsafe { NCryptCreateClaim(s, a, claim_type, pdesc, Some(&mut out), &mut size, 0) }
                .map_err(|e| WinErr::hr(api.clone(), &e))?;
            out.truncate(size as usize);
            Ok(out)
        }
        Err(e) => Err(WinErr::hr(api, &e)),
    }
}

/// Encrypts with RSA-OAEP-SHA256 in software: Windows' primitive provider (bcrypt.dll), not the
/// TPM. Input is a BCRYPT_RSAPUBLIC_BLOB.
pub fn software_rsa_oaep_encrypt(
    rsa_public_blob: &[u8],
    plaintext: &[u8],
    label: &[u8],
) -> Result<Vec<u8>, WinErr> {
    let alg = BCryptAlg::open_rsa()?;
    let key = alg.import_public(rsa_public_blob)?;
    let info = oaep_info(label);
    let pinfo = &info as *const BCRYPT_OAEP_PADDING_INFO as *const c_void;
    let mut size = 0u32;
    // SAFETY: size query; `info` and `label` outlive both calls.
    let st = unsafe {
        BCryptEncrypt(
            key.0,
            Some(plaintext),
            Some(pinfo),
            None,
            None,
            &mut size,
            BCRYPT_PAD_OAEP,
        )
    };
    if st.is_err() {
        return Err(WinErr::nt("BCryptEncrypt", st));
    }
    let mut out = vec![0u8; size as usize];
    // SAFETY: `out` has `size` bytes.
    let st = unsafe {
        BCryptEncrypt(
            key.0,
            Some(plaintext),
            Some(pinfo),
            None,
            Some(&mut out),
            &mut size,
            BCRYPT_PAD_OAEP,
        )
    };
    if st.is_err() {
        return Err(WinErr::nt("BCryptEncrypt", st));
    }
    out.truncate(size as usize);
    Ok(out)
}

/// Verifies an RSASSA-PKCS1-v1_5 signature over a digest in software (primitive provider).
/// `hash_alg` names the digest's hash (`BCRYPT_SHA256_ALGORITHM` or `BCRYPT_SHA1_ALGORITHM`).
/// Input is a BCRYPT_RSAPUBLIC_BLOB.
pub fn software_rsa_pkcs1_verify(
    rsa_public_blob: &[u8],
    hash_alg: PCWSTR,
    digest: &[u8],
    signature: &[u8],
) -> Result<(), WinErr> {
    let alg = BCryptAlg::open_rsa()?;
    let key = alg.import_public(rsa_public_blob)?;
    let info = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: hash_alg };
    // SAFETY: `info`, `digest` and `signature` outlive the call.
    let st = unsafe {
        BCryptVerifySignature(
            key.0,
            Some(&info as *const BCRYPT_PKCS1_PADDING_INFO as *const c_void),
            digest,
            signature,
            BCRYPT_PAD_PKCS1,
        )
    };
    if st.is_err() {
        return Err(WinErr::nt("BCryptVerifySignature", st));
    }
    Ok(())
}

struct BCryptAlg(BCRYPT_ALG_HANDLE);
struct BCryptKey(BCRYPT_KEY_HANDLE);

impl BCryptAlg {
    fn open_rsa() -> Result<Self, WinErr> {
        let mut h = BCRYPT_ALG_HANDLE(null_mut());
        // SAFETY: valid out pointer and constant names.
        let st = unsafe {
            BCryptOpenAlgorithmProvider(
                &mut h,
                BCRYPT_RSA_ALGORITHM,
                MS_PRIMITIVE_PROVIDER,
                BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
            )
        };
        if st.is_err() {
            return Err(WinErr::nt("BCryptOpenAlgorithmProvider(RSA)", st));
        }
        Ok(BCryptAlg(h))
    }

    fn import_public(&self, blob: &[u8]) -> Result<BCryptKey, WinErr> {
        let mut k = BCRYPT_KEY_HANDLE(null_mut());
        // SAFETY: valid algorithm handle; `blob` outlives the call.
        let st =
            unsafe { BCryptImportKeyPair(self.0, None, BCRYPT_RSAPUBLIC_BLOB, &mut k, blob, 0) };
        if st.is_err() {
            return Err(WinErr::nt("BCryptImportKeyPair(RSAPUBLICBLOB)", st));
        }
        Ok(BCryptKey(k))
    }
}

impl Drop for BCryptAlg {
    fn drop(&mut self) {
        // SAFETY: opened by BCryptOpenAlgorithmProvider, closed once.
        let _ = unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
    }
}

impl Drop for BCryptKey {
    fn drop(&mut self) {
        // SAFETY: created by BCryptImportKeyPair, destroyed once.
        let _ = unsafe { BCryptDestroyKey(self.0) };
    }
}

/// What the report records about one certificate.
#[derive(Clone, Debug, Default)]
pub struct CertInfo {
    /// Issuer distinguished name (X.500 string form).
    pub issuer: String,
    /// Subject distinguished name (often empty for EK certificates).
    pub subject: String,
    /// notBefore, Unix seconds.
    pub not_before: i64,
    /// notAfter, Unix seconds.
    pub not_after: i64,
    /// Signature algorithm OID.
    pub signature_algorithm: String,
    /// Subject public key algorithm OID.
    pub public_key_algorithm: String,
    /// OIDs of all extensions.
    pub extension_oids: Vec<String>,
    /// Authority Information Access, formatted by Windows (where to fetch the issuer).
    pub authority_info_access: Option<String>,
    /// Subject Alternative Name, formatted by Windows (TPM manufacturer, model, version).
    pub subject_alt_name: Option<String>,
    /// The DER encoding.
    pub der: Vec<u8>,
}

fn filetime_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn name_to_string(name: &CRYPT_INTEGER_BLOB) -> String {
    // SAFETY: `name` points into a live CERT_INFO; first call sizes, second fills.
    unsafe {
        let n = CertNameToStrW(X509_ASN_ENCODING, name, CERT_X500_NAME_STR, None);
        if n <= 1 {
            return String::new();
        }
        let mut buf = vec![0u16; n as usize];
        let n = CertNameToStrW(X509_ASN_ENCODING, name, CERT_X500_NAME_STR, Some(&mut buf));
        String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1)])
    }
}

fn format_extension(oid: PCSTR, value: &[u8]) -> Option<String> {
    let mut size = 0u32;
    // SAFETY: size query, then a buffer of that many bytes (UTF-16 output).
    unsafe {
        CryptFormatObject(X509_ASN_ENCODING, 0, 0, None, oid, value, None, &mut size).ok()?;
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        CryptFormatObject(
            X509_ASN_ENCODING,
            0,
            0,
            None,
            oid,
            value,
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
        )
        .ok()?;
        let units = (size as usize / 2).min(buf.len());
        Some(
            String::from_utf16_lossy(&buf[..units])
                .trim_end_matches('\0')
                .to_string(),
        )
    }
}

/// Describes a certificate context.
///
/// # Safety
/// `ctx` must point to a valid CERT_CONTEXT for the duration of the call.
unsafe fn describe_cert(ctx: *const CERT_CONTEXT) -> CertInfo {
    // SAFETY: the caller guarantees `ctx`; crypt32 keeps pCertInfo and its arrays alive with it.
    unsafe {
        let c = &*ctx;
        let der = std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec();
        let info = &*c.pCertInfo;
        let mut out = CertInfo {
            issuer: name_to_string(&info.Issuer),
            subject: name_to_string(&info.Subject),
            not_before: crate::report::filetime_to_unix(filetime_u64(info.NotBefore)),
            not_after: crate::report::filetime_to_unix(filetime_u64(info.NotAfter)),
            signature_algorithm: info
                .SignatureAlgorithm
                .pszObjId
                .to_string()
                .unwrap_or_default(),
            public_key_algorithm: info
                .SubjectPublicKeyInfo
                .Algorithm
                .pszObjId
                .to_string()
                .unwrap_or_default(),
            der,
            ..Default::default()
        };
        if !info.rgExtension.is_null() {
            let exts = std::slice::from_raw_parts(info.rgExtension, info.cExtension as usize);
            for e in exts {
                let oid = e.pszObjId.to_string().unwrap_or_default();
                let value = std::slice::from_raw_parts(e.Value.pbData, e.Value.cbData as usize);
                let oid_c = PCSTR(e.pszObjId.0);
                match oid.as_str() {
                    "1.3.6.1.5.5.7.1.1" => {
                        out.authority_info_access = format_extension(oid_c, value)
                    }
                    "2.5.29.17" => out.subject_alt_name = format_extension(oid_c, value),
                    _ => {}
                }
                out.extension_oids.push(oid);
            }
        }
        out
    }
}

/// Parses one DER certificate with crypt32.
pub fn cert_from_der(der: &[u8]) -> Option<CertInfo> {
    // SAFETY: `der` outlives the call; the context is freed below.
    unsafe {
        let ctx = CertCreateCertificateContext(X509_ASN_ENCODING, der);
        if ctx.is_null() {
            return None;
        }
        let info = describe_cert(ctx);
        let _ = CertFreeCertificateContext(Some(ctx));
        Some(info)
    }
}

/// Enumerates and closes a certificate store handle returned in a PCP property, as
/// go-attestation `getPCPCerts` does for `PCP_RSA_EKNVCERT` and friends.
///
/// # Safety
/// `store` must be a valid HCERTSTORE that the caller owns.
pub unsafe fn certs_from_store(store: HCERTSTORE) -> Vec<CertInfo> {
    let mut out = Vec::new();
    // SAFETY: the caller owns `store`; CertEnumCertificatesInStore frees the previous context
    // on each call, and the last (null) return needs no free.
    unsafe {
        let mut prev: *mut CERT_CONTEXT = null_mut();
        loop {
            let prev_arg = if prev.is_null() {
                None
            } else {
                Some(prev as *const CERT_CONTEXT)
            };
            let cur = CertEnumCertificatesInStore(store, prev_arg);
            if cur.is_null() {
                break;
            }
            out.push(describe_cert(cur));
            prev = cur;
        }
        let _ = CertCloseStore(Some(store), 0);
    }
    out
}

/// A TPM Base Services context.
pub struct Tbs {
    ctx: *mut c_void,
}

impl Tbs {
    /// Tbsi_Context_Create with TBS_CONTEXT_PARAMS2, version TPM_VERSION_20, includeTpm20.
    pub fn open() -> Result<Tbs, WinErr> {
        let mut params = TBS_CONTEXT_PARAMS2 {
            version: TPM_VERSION_20,
            ..Default::default()
        };
        // Bit 2 is includeTpm20 (tbs.h bitfield order: requestRaw, includeTpm12, includeTpm20;
        // go-tpm `tbs.IncludeTPM20` = 1 << 2).
        params.Anonymous.asUINT32 = 1 << 2;
        let mut ctx: *mut c_void = null_mut();
        // SAFETY: TBS_CONTEXT_PARAMS2 begins with the `version` field TBS reads to pick the
        // structure; `ctx` is a valid out pointer.
        let rc = unsafe {
            Tbsi_Context_Create(
                &params as *const TBS_CONTEXT_PARAMS2 as *const TBS_CONTEXT_PARAMS,
                &mut ctx,
            )
        };
        if rc != TBS_SUCCESS {
            return Err(WinErr::tbs("Tbsi_Context_Create", rc));
        }
        Ok(Tbs { ctx })
    }

    /// Tbsip_Submit_Command at locality 0, normal priority. Returns the raw response.
    pub fn submit(&self, command: &[u8]) -> Result<Vec<u8>, WinErr> {
        let mut buf = vec![0u8; 8192];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` has `len` bytes; `command` outlives the call.
        let rc = unsafe {
            Tbsip_Submit_Command(
                self.ctx,
                TBS_COMMAND_LOCALITY_ZERO,
                TBS_COMMAND_PRIORITY_NORMAL,
                command,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if rc != TBS_SUCCESS {
            return Err(WinErr::tbs("Tbsip_Submit_Command", rc));
        }
        buf.truncate(len as usize);
        Ok(buf)
    }
}

impl Drop for Tbs {
    fn drop(&mut self) {
        // SAFETY: the context came from Tbsi_Context_Create and is closed once.
        let _ = unsafe { Tbsip_Context_Close(self.ctx) };
    }
}

/// Tbsi_GetDeviceInfo.
pub fn tbs_device_info() -> Result<TPM_DEVICE_INFO, WinErr> {
    let mut info = TPM_DEVICE_INFO::default();
    // SAFETY: `info` has the size passed.
    let rc = unsafe {
        Tbsi_GetDeviceInfo(
            std::mem::size_of::<TPM_DEVICE_INFO>() as u32,
            &mut info as *mut TPM_DEVICE_INFO as *mut c_void,
        )
    };
    if rc != TBS_SUCCESS {
        return Err(WinErr::tbs("Tbsi_GetDeviceInfo", rc));
    }
    Ok(info)
}

const CURRENT_VERSION_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// Reads a REG_SZ value under HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion.
pub fn os_version_string(value: &str) -> Result<String, WinErr> {
    let (k, v) = (wide(CURRENT_VERSION_KEY), wide(value));
    let mut size = 0u32;
    // SAFETY: size query; strings outlive the call.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(k.as_ptr()),
            PCWSTR(v.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut size),
        )
    };
    if r != ERROR_SUCCESS {
        return Err(WinErr::win32(format!("RegGetValueW({value})"), r));
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2)];
    // SAFETY: `buf` has at least `size` bytes.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(k.as_ptr()),
            PCWSTR(v.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut c_void),
            Some(&mut size),
        )
    };
    if r != ERROR_SUCCESS {
        return Err(WinErr::win32(format!("RegGetValueW({value})"), r));
    }
    let units = (size as usize / 2).min(buf.len());
    Ok(String::from_utf16_lossy(&buf[..units])
        .trim_end_matches('\0')
        .to_string())
}

/// Reads a REG_DWORD value under HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion.
pub fn os_version_dword(value: &str) -> Result<u32, WinErr> {
    let (k, v) = (wide(CURRENT_VERSION_KEY), wide(value));
    let mut data = 0u32;
    let mut size = 4u32;
    // SAFETY: `data` has 4 bytes.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(k.as_ptr()),
            PCWSTR(v.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut data as *mut u32 as *mut c_void),
            Some(&mut size),
        )
    };
    if r != ERROR_SUCCESS {
        return Err(WinErr::win32(format!("RegGetValueW({value})"), r));
    }
    Ok(data)
}

/// Whether this process runs with an elevated (administrator) token.
pub fn is_elevated() -> Result<bool, WinErr> {
    let mut token = HANDLE::default();
    // SAFETY: pseudo-handle of the current process; valid out pointer.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|e| WinErr::hr("OpenProcessToken", &e))?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0u32;
    // SAFETY: `elevation` has the size passed.
    let r = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    };
    // SAFETY: `token` came from OpenProcessToken.
    let _ = unsafe { CloseHandle(token) };
    r.map_err(|e| WinErr::hr("GetTokenInformation(TokenElevation)", &e))?;
    Ok(elevation.TokenIsElevated != 0)
}

/// Path to (size, modification time) for every file seen.
pub type FileSnapshot = BTreeMap<PathBuf, (u64, Option<SystemTime>)>;

/// Size and modification time of every file under `roots`, at most `max_depth` levels deep
/// and `max_files` files in total. Unreadable directories are listed in the second value.
pub fn snapshot_files(
    roots: &[PathBuf],
    max_depth: usize,
    max_files: usize,
) -> (FileSnapshot, Vec<String>) {
    fn walk(
        dir: &Path,
        depth: usize,
        max_depth: usize,
        max_files: usize,
        out: &mut FileSnapshot,
        errors: &mut Vec<String>,
    ) {
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    errors.push(format!("{}: {e}", dir.display()));
                }
                return;
            }
        };
        for entry in rd.flatten() {
            if out.len() >= max_files {
                return;
            }
            let path = entry.path();
            match entry.metadata() {
                Ok(m) if m.is_dir() => {
                    if depth < max_depth {
                        walk(&path, depth + 1, max_depth, max_files, out, errors);
                    }
                }
                Ok(m) => {
                    out.insert(path, (m.len(), m.modified().ok()));
                }
                Err(e) => errors.push(format!("{}: {e}", path.display())),
            }
        }
    }
    let mut out = BTreeMap::new();
    let mut errors = Vec::new();
    for r in roots {
        walk(r, 0, max_depth, max_files, &mut out, &mut errors);
    }
    (out, errors)
}

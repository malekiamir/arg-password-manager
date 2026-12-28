//! M0 spike: a one-shot probe of the Windows TPM 2.0 through CNG's Microsoft Platform Crypto
//! Provider (PCP) and TPM Base Services (TBS). Throwaway code (docs/DECISIONS.md E-04).
//!
//! A person runs the `arg-windows-pcp-probe` binary once on a real Windows 10 or 11 machine with a
//! TPM 2.0. It writes a JSON report that answers the open Windows questions in docs/PLAN.md
//! ("Requirement 4", Windows row; section 11, "Claims in this plan that still need checking").
//!
//! | Module | What it holds | Runs on |
//! |---|---|---|
//! | [`tpm`] | TPM 2.0 wire format: TPM2_GetCapability command and response, TPMT_PUBLIC, TPMS_ATTEST, TPMT_SIGNATURE, object names | Every host (unit-tested) |
//! | [`blobs`] | CNG and PCP byte formats: BCRYPT_ECCPUBLIC_BLOB, BCRYPT_RSAPUBLIC_BLOB, PCP key blob header, WebAuthn attestation statement | Every host (unit-tested) |
//! | [`zorder`] | Which byte order `NCryptDeriveKey(TRUNCATE)` returns, by comparison with software ECDH | Every host (unit-tested) |
//! | [`kdf`] | What CNG's `BCRYPT_KDF_HASH` and `BCRYPT_KDF_HMAC` should return for a given Z (RFC 9180 `eae_prk`) | Every host (unit-tested) |
//! | [`report`] | JSON helpers, timestamps, property-byte descriptions, path redaction, command-line options | Every host (unit-tested) |
//! | [`xos_cli`] | The `seal` command: an hpke-core cross-OS sealed-message file to a given public key | Every host (unit-tested) |
//! | [`blob_file`] | The file `export-blob` writes and `import-blob` reads: one key's `OpaqueKeyBlob` and public key | Every host (unit-tested) |
//! | `win` | Every Windows call, the eight probe steps and the `reopen`, `export-blob` and `import-blob` commands | Windows only |
//!
//! No cryptography is implemented here. ECDH, ECDSA and RSA run in the TPM (through the PCP) or
//! in vetted software (`arg-spike-hpke-core`, which uses RustCrypto `p256` and `hpke`; Windows'
//! own primitive provider for RSA encryption and verification). The one composition is
//! hpke-core's external-Z HPKE open, which this probe feeds with the TPM's ECDH output.

#![deny(unsafe_code)]

pub mod blob_file;
pub mod blobs;
pub mod kdf;
pub mod report;
pub mod tpm;
pub mod xos_cli;
pub mod zorder;

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod win;

/// Prefix of every key name the probe creates, so leftovers can be found and deleted.
pub const KEY_NAME_PREFIX: &str = "arg-spike-pcp-";

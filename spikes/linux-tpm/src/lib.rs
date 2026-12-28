//! M0 spike: a one-shot probe of a Linux TPM 2.0 (or the swtpm simulator) through the tpm2-tss
//! Enhanced System API (ESAPI), via the `tss-esapi` crate. Throwaway code (docs/DECISIONS.md
//! E-04).
//!
//! A person runs the `arg-linux-tpm-probe` binary on a Linux machine with a TPM 2.0, or
//! `run-with-swtpm.sh` anywhere swtpm is installed. It writes a JSON report in the same shape as
//! `arg-windows-pcp-probe`, answering the Linux questions of docs/PLAN.md ("Requirement 4",
//! Linux row; section 3.2, local unlock and its limits; section 3.5, attestation evidence).
//!
//! | Module | What it holds | Runs on |
//! |---|---|---|
//! | [`report`] | JSON helpers, timestamps, TCTI choice, command-line options | Every host (unit-tested) |
//! | [`da`] | Dictionary-attack settings: guess arithmetic and the weak-setting rules | Every host (unit-tested) |
//! | [`local_unlock`] | The spec 02 section 2.7 local-unlock record (Argon2id, Derive, AeadSeal) | Every host (unit-tested) |
//! | [`rc`] | TSS2_RC response-code names | Every host (unit-tested) |
//! | [`tpm_wire`] | TPM byte formats a verifier parses: TPMT_PUBLIC, names, TPMS_ATTEST, the AK and Certify checks | Every host (unit-tested) |
//! | [`xos_cli`] | The `seal` command: hpke-core cross-OS sealed-message files (software only) | Every host (unit-tested) |
//! | `linux` | Every TPM call, the probe steps, `reload` (including opening cross-OS messages in the TPM) | Linux only |
//!
//! No cryptography is implemented here. ECDH, ECDSA, sealing and certification run in the TPM;
//! the software side uses vetted crates (`arg-spike-hpke-core`, which wraps RustCrypto `p256`
//! and `hpke`; `argon2`; `hkdf`; `chacha20poly1305`). The compositions are hpke-core's
//! external-Z HPKE open (fed with the TPM's ECDH output) and spec 02's local-unlock record
//! ([`local_unlock`]).

#![deny(unsafe_code)]

pub mod da;
pub mod local_unlock;
pub mod rc;
pub mod report;
pub mod tpm_wire;
pub mod xos_cli;

#[cfg(target_os = "linux")]
pub mod linux;

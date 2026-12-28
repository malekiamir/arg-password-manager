//! M0 spike: macOS Secure Enclave device keys through CryptoKit. Throwaway code
//! (docs/DECISIONS.md E-04).
//!
//! | Module | What it does | Whose code does the cryptography |
//! |---|---|---|
//! | [`se`] (macOS only) | Safe Rust wrappers over the Swift shim `swift/ArgSE.swift`: create Secure Enclave keys as `dataRepresentation` blobs, export public keys, sign, raw ECDH Z, HPKE open with CryptoKit's `HPKE.Recipient` | CryptoKit and the Secure Enclave |
//! | [`local_unlock`] | The local-unlock composition of plan section 3.2: a record that needs both the master password (Argon2id) and a Secure Enclave key | **Our composition** of Argon2id, HKDF-SHA256, XChaCha20-Poly1305 and HPKE; needs external review |
//! | [`state`] (macOS only) | The on-disk state used by the fresh-process test and the manual tests (written user-only), and the macOS side of the cross-OS seal-and-open matrix (`arg-spike-hpke-core`'s `xos` files) | None (file handling; sealing and opening go through `se` and `arg-spike-hpke-core`) |
//!
//! Terms:
//! - **SE**: the Secure Enclave, Apple's on-chip key store. Its private keys never leave it.
//! - **blob**: CryptoKit's `dataRepresentation` of an SE key: the private key encrypted by the SE
//!   under a key that only this SE holds. It is useless without that SE.
//! - **Z**: the raw ECDH shared secret, the 32-byte big-endian x-coordinate of `sk · P`.
//! - **enc**: the HPKE sender's 65-byte uncompressed ephemeral public key.

#[cfg(target_os = "macos")]
pub mod se;

#[cfg(target_os = "macos")]
pub mod state;

pub mod local_unlock;

/// Lowercase hex, for printing test evidence.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

//! Cipher suite ARG-S1 for Arg (docs/spec/00-overview.md sections 2 and 3; docs/DECISIONS.md
//! E-03, E-07, E-08).
//!
//! This crate composes audited or widely used RustCrypto primitives and `opaque-ke`; it defines no
//! primitive of its own. Its own compositions are the labelled functions of spec 00 section 2.2,
//! the external-Z HPKE open of spec 07 section 3.2.3 ([`hpke`]) and the low-S rule
//! ([`ecdsa`]). Everything takes and returns bytes; the Arg encoding lives in `arg-proto`.
//!
//! Secrets are returned in [`Secret`] or [`zeroize::Zeroizing`] containers that wipe on drop and
//! have no `Debug` output.

pub mod aead;
pub mod argon;
pub mod ecdsa;
pub mod hash;
pub mod hpke;
pub mod kdf;
pub mod keys;
pub mod label;
pub mod mac;
pub mod opaque;
pub mod random;
mod secret;

#[cfg(test)]
mod kat;

pub use label::reg;
pub use secret::Secret;

/// Suite code of ARG-S1 (spec 00 section 3.2).
pub const SUITE_S1: u16 = 0x0001;
/// Length of an uncompressed P-256 public key (spec 00 section 3.3).
pub const PUBLIC_KEY_LEN: usize = 65;
/// Length of a P-256 private scalar.
pub const PRIVATE_KEY_LEN: usize = 32;
/// Length of a fixed `r || s` ECDSA signature (spec 00 section 3.5).
pub const SIGNATURE_LEN: usize = 64;
/// SHA-256 output length.
pub const HASH_LEN: usize = 32;

/// Errors. Names follow spec 00 section 10.2 where one applies. Messages never contain secret
/// values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An encoding is invalid: a public key that is not 65-byte uncompressed SEC1 on P-256, a
    /// private scalar that is not exactly 32 bytes in `[1, n-1]`, or a wrong length (`Malformed`).
    Malformed,
    /// A signature is out of range, high-S, or does not verify (`BadSignature`).
    BadSignature,
    /// AEAD or HPKE opening failed (`DecryptFailed`).
    DecryptFailed,
    /// The operating system's random generator failed.
    RandomUnavailable,
    /// A key derivation could not run (for example Argon2id parameters were refused).
    KdfFailed,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Malformed => "malformed input",
            Error::BadSignature => "bad signature",
            Error::DecryptFailed => "decryption failed",
            Error::RandomUnavailable => "random generator unavailable",
            Error::KdfFailed => "key derivation failed",
        })
    }
}

impl std::error::Error for Error {}

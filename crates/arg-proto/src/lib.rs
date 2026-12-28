//! Arg encoding and protocol structures, shared by client and server.
//!
//! - [`codec`]: the canonical encoding (spec 00 sections 4.2 and 4.3).
//! - [`types`]: identifiers and shared types (sections 4.4 and 5).
//! - [`registry`]: suite, statement types, log kinds and key usages (sections 3.6, 7.2 and 8.2).
//! - [`keys`], [`auth`], [`logs`], [`vault`], [`lifecycle`], [`platform`]: structures of specs
//!   01, 02, 03, 05, 06 and 07 that M1 uses.
//! - [`transport`]: the M1 transport's bodies, headers and error codes (DESIGN section 6).
//! - [`envelope`]: signed statements, hash chains and verification steps 1 to 8 (sections 7
//!   and 8). Steps 9 to 11 belong to the owning sections and to the client's storage.
//! - [`extension`]: the browser extension channel's frames and messages (08).
//!
//! Without the default feature `suite` only [`codec`], [`base32`], the types that need no
//! cryptography and [`extension`] are left. The extension's WebAssembly module is built that way.
//!
//! No I/O. Decoders never panic (section 4.3, rule 3).

#[macro_use]
mod macros;
#[cfg(feature = "suite")]
pub mod auth;
pub mod base32;
pub mod codec;
#[cfg(feature = "suite")]
pub mod envelope;
pub mod extension;
#[cfg(feature = "suite")]
pub mod keys;
#[cfg(feature = "suite")]
pub mod lifecycle;
#[cfg(feature = "suite")]
pub mod logs;
#[cfg(feature = "suite")]
pub mod platform;
#[cfg(feature = "suite")]
pub mod registry;
#[cfg(feature = "suite")]
pub mod transport;
pub mod types;
#[cfg(feature = "suite")]
pub mod unlock;
#[cfg(feature = "suite")]
pub mod vault;
#[cfg(feature = "suite")]
pub mod vaultlog;

pub use codec::{Decode, Encode, Reader};
#[cfg(feature = "suite")]
pub use types::{AeadBox, HpkeBox, PublicKey};
pub use types::{Bytes, Hash, Id, List, SecretText, Set, Signature, Text};

/// Error codes of spec 00 section 10.2. Sections add their own codes elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// Decoding failed, a size limit was exceeded, or a code field holds an unlisted value.
    Malformed,
    /// The suite is not supported by this client.
    UnknownSuite,
    /// The suite differs from the context's pinned suite.
    SuiteMismatch,
    /// Unregistered statement type, log kind, wrap kind or label.
    UnknownType,
    /// The signer is not in verified state, or its key hash does not match.
    UnknownSigner,
    /// The signature is invalid, out of range or high-S.
    BadSignature,
    /// Same key, same counter, different statement.
    Equivocation,
    /// Wrong log, `seq` or `prev`.
    ChainMismatch,
    /// The served state is older than the pinned state.
    RolledBack,
    /// Conflicting entries, or an inconsistent observed head.
    Fork,
    /// The signer is inactive or lacks the role in the authorization state.
    Unauthorized,
    /// The statement depends on data not yet verified. It is not accepted.
    Pending,
    /// An id was reused within its scope.
    Duplicate,
    /// A ciphertext does not match its committed hash.
    HashMismatch,
    /// AEAD or HPKE opening failed.
    DecryptFailed,
    /// Past expiry.
    Expired,
    /// A freshness requirement was not met.
    Stale,
    // Codes that sections add (spec 00 section 10.2, last paragraph).
    /// 01: a wrap's context names another key, owner or generation than the opener expects.
    WrongRecipient,
    /// 01: a public key derived from a secret differs from the one in verified state.
    KeyMismatch,
    /// 01: a generation record is not exactly one above the previous one.
    GenerationOutOfOrder,
    /// 03: a possession signature does not verify under the record's own key.
    BadPossession,
    /// 03: a log entry's preconditions on the state fail.
    InvalidTransition,
    /// 03: a `remove_device` would leave no active device.
    LastDevice,
    /// 06: a Recovery Kit's checksum does not match.
    KitChecksumFailed,
    /// 06: an enrollment request, offer, re-offer or handover is inconsistent with the run.
    EnrollmentMismatch,
    /// 06: a SAS commitment or code does not match.
    SasMismatch,
    /// 06: a recovery request's end time has not been reached.
    WaitingPeriod,
    /// 06: a recovery request is cancelled, refused, withdrawn or used.
    RequestClosed,
    /// 02: the offline window has passed.
    WindowExpired,
    /// 02: the local clock is behind the record's high-water mark.
    ClockRollback,
    /// 02: the local-unlock record fails decoding, binding or AEAD checks.
    LocalRecordInvalid,
    /// 02: wrong password, or a refused user-presence check, in local unlock.
    LocalUnlockFailed,
    /// 02: TPM dictionary-attack lockout, 07 section 3.5's guard, or an OS throttle.
    ChipLockedOut,
    /// 02: no quick-unlock box, or it expired.
    QuickUnlockUnavailable,
    /// 05: unexpected item, VK or metadata version or IK serial, or `base_version` out of range.
    VersionMismatch,
    /// 05: update or delete of a deleted item, or restore of a live one.
    ItemStateInvalid,
    /// 05: a content write while `needs_rotation` is set.
    RotationPending,
    /// 05: an `IK` kept where a fresh one is required.
    RekeyRequired,
    /// 05: a vault key fails its commitment.
    VaultKeyMismatch,
    /// 05: an item key fails its commitment.
    ItemKeyMismatch,
    /// 05: bad bucket, length prefix or padding.
    BadPadding,
    /// 05: unknown plaintext `schema`.
    UnsupportedSchema,
    /// 05: the current version's blob is unavailable.
    BlobMissing,
    /// 05: an older blob is outside retention; not an integrity failure.
    HistoryPurged,
    /// 05: a record over 65,532 bytes (local).
    ItemTooLarge,
    /// 08: a pairing code was typed or copied wrongly.
    CodeChecksumFailed,
    /// 08: a frame, `HostHello` or `ChannelContext` of another version.
    UnsupportedVersion,
    /// 08: a handshake message does not verify.
    HandshakeFailed,
    /// 08: a frame that the state of the connection does not allow.
    UnexpectedFrame,
    /// 08: not an `https` origin in the exact form of 08 section 3.6.1.
    AddressRejected,
    /// 08: a login's rules do not match the address.
    AddressMismatch,
    /// 08: a limit of 08 section 3.8.
    LimitReached,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for Error {}

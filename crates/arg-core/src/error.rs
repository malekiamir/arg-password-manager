//! The core's errors. None carries secret data, so all may reach the UI.

use arg_proto::transport::ErrorCode;

/// Why a command failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Wrong password, unknown account, or a login the server refused. Spec 02 section 2.2
    /// gives these one message.
    AuthFailed,
    /// The server's OPAQUE key is not a pinned one (02 sections 2.4 and 3.2, C7): an integrity
    /// warning.
    ServerKeyMismatch,
    /// The confirmation login opened a different record than the one registered (02 section
    /// 3.1, client step 7): an integrity warning.
    StagedRecordMismatch,
    /// The server answered with an error code.
    Server(ErrorCode),
    /// The server could not be reached, or its answer was not a valid response.
    Unreachable,
    /// Data from the server, or from local storage, failed a protocol check.
    Protocol(arg_proto::Error),
    /// The chip or keystore failed (07 section 3.18).
    Platform(arg_platform::Error),
    /// Local storage failed.
    Storage,
    /// The command is not allowed in the current state.
    WrongState,
    /// The master password breaks the policy: fewer than 12 characters, more than 1,024 bytes
    /// once normalized, or U+0000 (02 section 2.3; plan section 3.2).
    PasswordPolicy,
    /// An input such as an email address or a sign-up code is not well formed.
    InvalidInput,
    /// Sign-up cannot finish before the Recovery Kit is confirmed (06 section 3.1, step 5).
    KitNotConfirmed,
    /// This device has no openable path to the current account-key generation (01 section
    /// 6.2).
    NoKeyPath,
    /// This device holds only an older generation's wrap (01 section 3.2, step 12). A wrap
    /// request went to the user's other devices (06 section 3.4.7); unlock again once one of
    /// them is online and unlocked.
    AwaitingWrap,
    /// The served state needs a feature that comes after M1, such as a second device.
    Unsupported,
    /// No item, version or field with that identifier.
    NotFound,
    /// A write waits for the user to resolve a conflict (05 section 3.7).
    Conflict,
    /// The account must be unlocked for this.
    Locked,
    /// The item is shared as fill-only: its secrets go nowhere but into the page they belong to
    /// (04 section 3.7).
    NotPermitted,
    /// The recovery whose last answer was lost had not gone through: type the Recovery Kit again
    /// to continue it.
    NotRecovered,
    /// The breach-check service could not be reached or answered badly.
    BreachCheckUnavailable,
    /// An import file is not in the chosen format, or exceeds its limits.
    ImportFormat,
    /// The vault is closed: its data failed a check, or the server did not hand it out
    /// ([`crate::Core::vaults`] says why).
    VaultClosed,
    /// A removed device created the vault, and no device that knew it before vouches for it (05
    /// section 3.16): nothing is written to it or filled from it until the user confirms it.
    VaultUnconfirmed,
    /// A removal is recorded, but a new account-key generation cannot cover it until the
    /// Recovery Kit is replaced (01 section 3.5, rule 5): the kit was introduced by the removed
    /// device or by a device it added. Kit replacement comes in a later version.
    KitReplacementRequired,
    /// This device found itself removed in its own verified device list and wiped itself
    /// (06 section 3.14).
    DeviceRemoved,
    /// A cryptographic operation failed where it cannot fail on valid input.
    Internal,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for Error {}

impl From<arg_proto::Error> for Error {
    fn from(e: arg_proto::Error) -> Self {
        Self::Protocol(e)
    }
}

impl From<arg_platform::Error> for Error {
    fn from(e: arg_platform::Error) -> Self {
        Self::Platform(e)
    }
}

impl From<arg_crypto::Error> for Error {
    fn from(e: arg_crypto::Error) -> Self {
        match e {
            arg_crypto::Error::DecryptFailed => Self::Protocol(arg_proto::Error::DecryptFailed),
            arg_crypto::Error::Malformed => Self::Protocol(arg_proto::Error::Malformed),
            arg_crypto::Error::BadSignature => Self::Protocol(arg_proto::Error::BadSignature),
            _ => Self::Internal,
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Storage
    }
}

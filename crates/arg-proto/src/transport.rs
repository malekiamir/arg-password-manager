//! The M1 transport (docs/m1/DESIGN.md section 6). The specification leaves transport out of
//! scope (spec 00 section 1.2); these bodies, headers and codes are M1's own and may change
//! before formats freeze. Bodies are Arg-encoded with media type [`MEDIA_TYPE`].

use crate::Error;
use crate::auth::{SessionClass, SignedRequestTbs};
use crate::codec::Encode;
use crate::keys::AccountKeyWraps;
use crate::logs::Detached;
use crate::types::{Bytes, Hash, Id, List, Signature, Text};

/// The media type of every request and response body.
pub const MEDIA_TYPE: &str = "application/vnd.arg.v1";
/// The largest request body the server accepts.
pub const MAX_BODY: usize = 8 * 1024 * 1024;
/// The largest single statement (spec 00 section 4.3, rule 8).
pub const STATEMENT_MAX: u32 = 65_536;
/// The largest blob: the largest padding bucket and its tag fit well below this.
pub const BLOB_MAX: u32 = 1_048_576;

/// Header carrying the session id, 32 lowercase hex digits.
pub const HEADER_SESSION: &str = "arg-session";
/// Header carrying the epoch, decimal.
pub const HEADER_EPOCH: &str = "arg-epoch";
/// Header carrying the request sequence number, decimal.
pub const HEADER_SEQ: &str = "arg-seq";
/// Header carrying the request tag, 64 lowercase hex digits.
pub const HEADER_TAG: &str = "arg-tag";
/// Header carrying a step-up request (spec 02 section 3.5): lowercase hex of `Encode(StepUp)`.
pub const HEADER_STEP_UP: &str = "arg-step-up";

arg_struct! {
    /// What `request_digest` (spec 02 section 2.5.4) covers: the method, the request target
    /// (path and query, as sent) and `SHA-256(body)`.
    pub struct RequestDigestInput {
        /// `GET` or `POST`.
        pub method: Text<8>,
        /// Path and query.
        pub target: Text<2048>,
        /// `SHA-256(body)`; of the empty string for a request without a body.
        pub body_hash: Hash,
    }
}

/// `request_digest = SHA-256(Encode(RequestDigestInput))`.
pub fn request_digest(method: &str, target: &str, body: &[u8]) -> Result<[u8; 32], Error> {
    let input = RequestDigestInput {
        method: Text::new(method.to_string())?,
        target: Text::new(target.to_string())?,
        body_hash: Hash(arg_crypto::hash::h(body)),
    };
    Ok(arg_crypto::hash::h(&input.to_bytes()))
}

code_enum! {
    /// Error codes the server returns: spec 00 section 10.2, spec 02 section 2.11, and the
    /// compare-and-swap conflict of 03 and 05 section 4.2. No free text (DESIGN section 6).
    pub enum ErrorCode, unlisted = Malformed {
        /// 00: decoding failed or a limit was exceeded.
        Malformed = 0x0001,
        /// 00: unknown suite.
        UnknownSuite = 0x0002,
        /// 00: suite differs from the pinned one.
        SuiteMismatch = 0x0003,
        /// 00: unregistered statement type, log kind or wrap kind.
        UnknownType = 0x0004,
        /// 00: signer not in verified state.
        UnknownSigner = 0x0005,
        /// 00: invalid signature.
        BadSignature = 0x0006,
        /// 00: same key, same counter, different statement.
        Equivocation = 0x0007,
        /// 00: wrong log, `seq` or `prev`.
        ChainMismatch = 0x0008,
        /// 00: older than the pinned state.
        RolledBack = 0x0009,
        /// 00: conflicting entries.
        Fork = 0x000A,
        /// 00: the signer may not do this.
        Unauthorized = 0x000B,
        /// 00: depends on data not yet verified.
        Pending = 0x000C,
        /// 00: an id was reused.
        Duplicate = 0x000D,
        /// 00: a ciphertext does not match its hash.
        HashMismatch = 0x000E,
        /// 00: past expiry.
        Expired = 0x000F,
        /// 00 section 10.3 class: rejected for integrity.
        Integrity = 0x0100,
        /// 02: OPAQUE failed.
        AuthFailed = 0x0201,
        /// 02: refused by a rate limit.
        RateLimited = 0x0202,
        /// 02: no `full` session for this device.
        DeviceNotActive = 0x0203,
        /// 02: session or epoch expired, or the request is not authenticated.
        SessionExpired = 0x0204,
        /// 02: needs a step-up or a fresher login.
        StepUpRequired = 0x0205,
        /// 02: the confirmation login does not match the staged record.
        StagedRecordMismatch = 0x0206,
        /// 03 and 05 section 4.2: the entry does not extend the head; the body is a
        /// [`LogEntries`] with the newer entries.
        Conflict = 0x0301,
        /// Nothing at this address for this session.
        NotFound = 0x0302,
        /// A server-side failure; retry later.
        Unavailable = 0x0303,
        /// 06: the recovery request's end time has not been reached.
        WaitingPeriod = 0x0304,
        /// 06: the recovery request is cancelled, refused, withdrawn or used.
        RequestClosed = 0x0305,
    }
}

impl From<Error> for ErrorCode {
    fn from(e: Error) -> Self {
        match e {
            Error::Malformed => Self::Malformed,
            Error::UnknownSuite => Self::UnknownSuite,
            Error::SuiteMismatch => Self::SuiteMismatch,
            Error::UnknownType => Self::UnknownType,
            Error::UnknownSigner => Self::UnknownSigner,
            Error::BadSignature => Self::BadSignature,
            Error::Equivocation => Self::Equivocation,
            Error::ChainMismatch => Self::ChainMismatch,
            Error::RolledBack => Self::RolledBack,
            Error::Fork => Self::Fork,
            Error::Unauthorized => Self::Unauthorized,
            Error::Pending => Self::Pending,
            Error::Duplicate => Self::Duplicate,
            Error::HashMismatch => Self::HashMismatch,
            Error::DecryptFailed => Self::Integrity,
            Error::Expired | Error::Stale => Self::Expired,
            Error::WaitingPeriod => Self::WaitingPeriod,
            Error::RequestClosed => Self::RequestClosed,
            Error::WrongRecipient
            | Error::KeyMismatch
            | Error::GenerationOutOfOrder
            | Error::BadPossession
            | Error::InvalidTransition
            | Error::LastDevice
            | Error::KitChecksumFailed
            | Error::EnrollmentMismatch
            | Error::SasMismatch
            | Error::VersionMismatch
            | Error::ItemStateInvalid
            | Error::RotationPending
            | Error::RekeyRequired
            | Error::VaultKeyMismatch
            | Error::ItemKeyMismatch
            | Error::BadPadding
            | Error::UnsupportedSchema
            | Error::BlobMissing
            // Client-only: never sent.
            | Error::WindowExpired
            | Error::ClockRollback
            | Error::LocalRecordInvalid
            | Error::LocalUnlockFailed
            | Error::ChipLockedOut
            | Error::QuickUnlockUnavailable
            | Error::HistoryPurged
            | Error::ItemTooLarge
            // The extension channel (08): the server takes no part in it.
            | Error::CodeChecksumFailed
            | Error::UnsupportedVersion
            | Error::HandshakeFailed
            | Error::UnexpectedFrame
            | Error::AddressRejected
            | Error::AddressMismatch
            | Error::LimitReached => Self::Integrity,
        }
    }
}

arg_struct! {
    /// The body of every error response.
    pub struct ErrorResponse {
        /// What failed.
        pub code: ErrorCode,
    }
}

arg_struct! {
    /// `POST /v1/signup/code`.
    pub struct SignupCodeRequest {
        /// The address to mail the sign-up code to.
        pub email: Text<320>,
    }
}

arg_struct! {
    /// `POST /v1/register/start` at sign-up (spec 02 section 3.1, client step 2).
    pub struct RegisterStart {
        /// The suite.
        pub suite: u16,
        /// The sign-up code (06 section 3.1, step 2).
        pub signup_token: [u8; 16],
        /// The address the code was sent to.
        pub email: Text<320>,
        /// The new account, chosen by the client (00 section 5).
        pub user_id: Id,
        /// Chosen by the client (02 section 2.3).
        pub registration_id: Id,
        /// RFC 9807 RegistrationRequest.
        pub request: Bytes<128>,
    }
}

arg_struct! {
    /// Response to [`RegisterStart`].
    pub struct RegisterStartResponse {
        /// RFC 9807 RegistrationResponse.
        pub response: Bytes<256>,
    }
}

arg_struct! {
    /// `POST /v1/register/finish`: the upload, staged for 10 minutes (02 section 3.1).
    pub struct RegisterFinish {
        /// The account.
        pub user_id: Id,
        /// As in [`RegisterStart`].
        pub registration_id: Id,
        /// RFC 9807 RegistrationUpload, 129 bytes in ARG-S1.
        pub upload: Bytes<256>,
    }
}

arg_struct! {
    /// Response to `POST /v1/login/start` (a `LoginHello`).
    pub struct LoginStartResponse {
        /// RFC 9807 KE2, 259 bytes in ARG-S1.
        pub ke2: Bytes<512>,
    }
}

arg_struct! {
    /// `POST /v1/login/finish`.
    pub struct LoginFinish {
        /// From the `LoginChallenge`.
        pub login_nonce: [u8; 32],
        /// RFC 9807 KE3, 32 bytes in ARG-S1.
        pub ke3: Bytes<64>,
    }
}

arg_struct! {
    /// Response to [`LoginFinish`]: the session exists. Both sides derived its keys.
    pub struct SessionInfo {
        /// The class granted.
        pub session_class: SessionClass,
        /// When epoch 0 expires, in milliseconds since the Unix epoch (server clock, advisory).
        pub expires_at: u64,
    }
}

arg_struct! {
    /// `POST /v1/signup/commit` in the `staged_confirmation` session (06 section 3.1, step 10):
    /// the device-list genesis, the device-wrap statement and the personal vault genesis, as
    /// encoded `SignedStatement`s, in that order.
    pub struct SignupCommit {
        /// Exact statement bytes.
        pub statements: List<Bytes<STATEMENT_MAX>, 8>,
        /// What the device-list genesis names by hash (03 section 2.2).
        pub detached: Detached,
    }
}

arg_struct! {
    /// `POST /v1/register/stage` in a `full` session (spec 02 sections 3.6, 3.7; 3.1 server
    /// step 1): starts a re-registration. The answer is a [`RegisterStartResponse`]; the upload
    /// goes to `/v1/register/finish` as at sign-up.
    pub struct RegisterStage {
        /// Never used before by this account (02 section 2.3).
        pub registration_id: Id,
        /// RFC 9807 RegistrationRequest, as in [`RegisterStart`].
        pub request: Bytes<128>,
    }
}

arg_struct! {
    /// `POST /v1/register/commit` in the `staged_confirmation` session, step-up `0x0001` or
    /// `0x0002` (02 sections 3.6, 3.7): the `account_key_generation` entry that the staged
    /// record's `KEK_mp` wraps, and one kind `0x0001` wrap statement per active device.
    pub struct RegisterCommit {
        /// The device-list entry, exact bytes.
        pub entry: Bytes<STATEMENT_MAX>,
        /// What the entry names by hash (03 section 2.2).
        pub detached: Detached,
        /// Key-wrap statements, exact bytes.
        pub wraps: List<Bytes<STATEMENT_MAX>, 64>,
    }
}

arg_struct! {
    /// `POST /v1/wraps/request` (06 section 3.4.7): the session's device lacks a wrap of
    /// `generation`. A transport message with no authority, forwarded to the user's devices as
    /// a [`PushKind::Wraps`] message (subject: the device; `seq`: the generation).
    pub struct WrapRequest {
        /// The generation wanted.
        pub generation: u32,
    }
}

arg_struct! {
    /// `POST /v1/wraps`: kind `0x0001` wrap statements answering wrap requests (06 section
    /// 3.4.7), each to an active device of the session's user.
    pub struct WrapUpload {
        /// Key-wrap statements, exact bytes.
        pub wraps: List<Bytes<STATEMENT_MAX>, 64>,
    }
}

arg_struct! {
    /// `GET /v1/account/wraps?after=<generation>` in a `full` session: the wraps of the user's
    /// own generations above `after`, in order, at most 1,024 (03 section 4.3). The caller
    /// checks each against its record ([`AccountKeyWraps::check`]). `GET /v1/recovery/wraps` in
    /// a recovery session answers with the newest generation's [`AccountKeyWraps`] alone.
    pub struct AccountKeyWrapsList {
        /// By rising generation.
        pub wraps: List<AccountKeyWraps, 1024>,
    }
}

arg_struct! {
    /// Log entries in `seq` order, or key-wrap statements, as exact bytes.
    pub struct LogEntries {
        /// Exact statement bytes.
        pub entries: List<Bytes<STATEMENT_MAX>, 1024>,
    }
}

arg_struct! {
    /// `GET /v1/vaults/{vault}/log` response: entries after the requested `seq`, and the blobs
    /// their item versions name.
    pub struct VaultLog {
        /// Exact statement bytes, in `seq` order.
        pub entries: List<Bytes<STATEMENT_MAX>, 1024>,
        /// Blob bytes.
        pub blobs: List<Bytes<BLOB_MAX>, 4096>,
    }
}

arg_struct! {
    /// `POST /v1/vaults/{vault}/log`: a compare-and-swap append of one or more entries and the
    /// blobs they name; atomic (05 section 4.2).
    pub struct VaultAppend {
        /// Exact statement bytes, in `seq` order.
        pub entries: List<Bytes<STATEMENT_MAX>, 64>,
        /// Blob bytes.
        pub blobs: List<Bytes<BLOB_MAX>, 64>,
    }
}

arg_struct! {
    /// Path parameter forms are hex; this names the vault of a request in tests and clients.
    pub struct VaultRef {
        /// The vault.
        pub vault_id: Id,
    }
}

// M2 (docs/m2/DESIGN.md section 6): step-up, refresh, push and alerts.

arg_struct! {
    /// A signed step-up request (spec 02 section 3.5), sent in [`HEADER_STEP_UP`] beside the
    /// request MAC. `tbs.request_digest` is the MAC's `request_digest`.
    pub struct StepUp {
        /// What the device signed.
        pub tbs: SignedRequestTbs,
        /// `Sign(DK_sig, "arg/S1/sig/request", Encode(tbs))`.
        pub signature: Signature,
    }
}

arg_struct! {
    /// Answer to `POST /v1/stepup/nonce`: a single-use `request_nonce`.
    pub struct RequestNonce {
        /// Random, single use.
        pub nonce: [u8; 32],
        /// When it expires (server clock, ms; advisory).
        pub expires_at: u64,
    }
}

arg_struct! {
    /// Answer to `POST /v1/session/refresh`: the new epoch (spec 02 section 3.4, item 3). Both
    /// sides derive its keys from the previous epoch's `chain_key` and the step-up's
    /// `request_nonce`.
    pub struct RefreshInfo {
        /// The new epoch.
        pub epoch: u32,
        /// When it expires (server clock, ms; advisory).
        pub expires_at: u64,
    }
}

code_enum! {
    /// What a push message says changed. A push only prompts a refresh; the client trusts
    /// nothing in it (spec 00 section 11, rule 1; DESIGN section 4.7).
    pub enum PushKind, unlisted = Malformed {
        /// The user's device list.
        DeviceList = 0x0001,
        /// Key wraps for this device.
        Wraps = 0x0002,
        /// A vault log; `subject` is the vault and `seq` its new head.
        Vault = 0x0003,
        /// An enrollment request or message; `subject` is the request.
        Enrollment = 0x0004,
        /// A recovery request; `subject` is the request.
        Recovery = 0x0005,
        /// A new-device login succeeded (spec 02 section 4.5); server-reported.
        NewDeviceLogin = 0x0006,
        /// Failed logins passed the alert threshold (spec 02 section 4.3, B3 and B4);
        /// server-reported.
        LoginFailures = 0x0007,
    }
}

arg_struct! {
    /// What the server reports about a login it observed (spec 02 section 4.5). Nothing here
    /// is verified; the app labels it server-reported.
    pub struct Alert {
        /// Server time, ms.
        pub at: u64,
        /// The network it came from, as a prefix such as `203.0.113.0/24`: an approximate
        /// location.
        pub network: Text<64>,
        /// The device the login named.
        pub device_id: Id,
        /// `KeyHash(0x0001, candidate_key)` for a new-device login.
        pub key_hash: Option<Hash>,
        /// Failed attempts counted in the last 24 hours.
        pub failures: u32,
    }
}

arg_struct! {
    /// One push message: an `id: <n>` and `data: <hex of Encode(PushMessage)>` event on the
    /// `GET /v1/push` event stream.
    pub struct PushMessage {
        /// Increasing per server; a client may skip ids it has seen.
        pub id: u64,
        /// What changed.
        pub kind: PushKind,
        /// The object, where the kind names one.
        pub subject: Option<Id>,
        /// The new head, for [`PushKind::Vault`].
        pub seq: u64,
        /// Details, for the two alert kinds.
        pub alert: Option<Alert>,
    }
}

arg_struct! {
    /// Answer to `GET /v1/alerts`: alerts of the last 30 days, newest first.
    pub struct Alerts {
        /// The alerts, as their push messages.
        pub alerts: List<PushMessage, 256>,
    }
}

// Enrollment relay (06 sections 3.4 and 4.2; DESIGN section 6). The server relays these only
// between the request's `pending_device` session and the user's `full` sessions; their
// authenticity rests on the SAS or QR run and on the signed statements, never on the relay.

arg_struct! {
    /// `POST /v1/enroll/request` in a `pending_device` session (06 section 3.4.1, step 3): the
    /// request, and in SAS mode N's commitment (S1).
    pub struct EnrollmentSubmit {
        /// The request; the server binds it to the session (02 section 3.3, item 3).
        pub request: crate::lifecycle::EnrollmentRequest,
        /// SAS mode: `commit` (06 section 2.4). Absent otherwise.
        pub commit: Option<Hash>,
    }
}

arg_struct! {
    /// `POST /v1/enroll/{request}/offer` in a `full` session: the approver's offer (S2) or a
    /// re-offer after `conflict` (06 section 3.4.4, step 2).
    pub struct OfferMessage {
        /// The offer.
        pub offer: crate::lifecycle::ApprovalOffer,
        /// SAS mode, first offer only: `nonce_e`.
        pub nonce_e: Option<[u8; 32]>,
        /// QR mode: `offer_tag`.
        pub offer_tag: Option<[u8; 32]>,
        /// 07's `ActivationChallenge` (M6), never with a re-offer.
        pub activation: Option<Bytes<4096>>,
    }
}

arg_struct! {
    /// `POST /v1/enroll/{request}/reveal` from N: `nonce_n` (S3), once, after an offer.
    pub struct SasReveal {
        /// N's nonce.
        pub nonce_n: [u8; 32],
    }
}

arg_struct! {
    /// `POST /v1/enroll/{request}/possession` from N (06 section 3.4.4, step 1).
    pub struct PossessionMessage {
        /// The `prev` N signed: `subject_head.entry_hash` of the offer it answers.
        pub prev: Hash,
        /// Over `KeyPossessionTBS`, purpose `0x0001`.
        pub possession: Signature,
        /// 07's `ActivationResponse` (M6).
        pub activation_response: Option<Bytes<4096>>,
    }
}

arg_struct! {
    /// `GET /v1/enroll/{request}`: the run as the server relays it. `created_at` and `network`
    /// are server-reported; the app labels them so.
    pub struct EnrollmentView {
        /// The request.
        pub request: crate::lifecycle::EnrollmentRequest,
        /// SAS mode: N's commitment.
        pub commit: Option<Hash>,
        /// Server time of the request, ms.
        pub created_at: u64,
        /// The network it came from (an approximate location).
        pub network: Text<64>,
        /// The latest offer or re-offer.
        pub offer: Option<OfferMessage>,
        /// Offers so far: 1 after S2, more after re-offers.
        pub offers: u32,
        /// S3.
        pub nonce_n: Option<[u8; 32]>,
        /// N's latest possession signature.
        pub possession: Option<PossessionMessage>,
        /// The handover statement, once `add_device` is stored.
        pub handover: Option<Bytes<STATEMENT_MAX>>,
    }
}

arg_struct! {
    /// `GET /v1/enroll` in a `full` session: the user's open requests, oldest first.
    pub struct EnrollmentList {
        /// At most one per pending session (02 B6: three).
        pub requests: List<EnrollmentView, 8>,
    }
}

arg_struct! {
    /// `POST /v1/devices/{user}/append` (03 section 4.2): one device-list entry as a
    /// compare-and-swap on the head, with the wraps and handover that name the new head. For
    /// `add_device`: step-up `0x0009`, one kind `0x0001` wrap to the new device and the
    /// enrollment handover (06 section 3.4.4, steps 2 to 4). `conflict` returns the newer
    /// entries.
    pub struct ListAppend {
        /// The entry, exact bytes.
        pub entry: Bytes<STATEMENT_MAX>,
        /// What the entry names by hash (03 section 2.2).
        pub detached: Detached,
        /// Key-wrap statements, exact bytes.
        pub wraps: List<Bytes<STATEMENT_MAX>, 64>,
        /// The enrollment handover (type `0x0009`), exact bytes.
        pub handover: Option<Bytes<STATEMENT_MAX>>,
    }
}

// M2 WP7: Recovery Kit recovery (02 section 3.13; 06 sections 3.8 and 3.10).

arg_struct! {
    /// Response to `POST /v1/recovery/hello`: the recovery session is
    /// `login_nonce[0..16]` (02 section 3.13).
    pub struct RecoverySessionInfo {
        /// When the session ends (server clock, ms); not renewable.
        pub expires_at: u64,
    }
}

arg_struct! {
    /// `POST /v1/recovery/open` (06 section 3.8, step 6): N's request and the kit's open.
    pub struct RecoveryOpenSubmit {
        /// Purpose recovery, mode none, `sig_pk = candidate_key`.
        pub request: crate::lifecycle::EnrollmentRequest,
        /// The `RecoveryOpen` statement (type `0x000A`), exact bytes.
        pub open: Bytes<STATEMENT_MAX>,
    }
}

arg_struct! {
    /// `POST /v1/recovery/cancel` (kit, recovery session) and `POST /v1/recovery/requests/cancel`
    /// (device, `full` session): a `RecoveryCancel` statement.
    pub struct RecoveryCancelSubmit {
        /// The statement (type `0x000A`), exact bytes.
        pub cancel: Bytes<STATEMENT_MAX>,
    }
}

arg_struct! {
    /// One recovery request of the user, as the server holds it.
    pub struct RecoveryRequestView {
        /// The server's view: end time and status.
        pub state: crate::lifecycle::RecoveryRequestState,
        /// The `RecoveryOpen` statement, exact bytes.
        pub open: Bytes<STATEMENT_MAX>,
        /// The `RecoveryCancel` statement that closed it, if any.
        pub cancel: Option<Bytes<STATEMENT_MAX>>,
        /// The recovering device's request.
        pub request: crate::lifecycle::EnrollmentRequest,
    }
}

arg_struct! {
    /// `GET /v1/recovery` (recovery session) and `GET /v1/recovery/requests` (`full`
    /// session): the user's recovery requests, newest first.
    pub struct RecoveryRequests {
        /// At most 64.
        pub requests: List<RecoveryRequestView, 64>,
    }
}

arg_struct! {
    /// `POST /v1/recovery/commit` (06 section 3.10, step 7) as step-up `0x0008` in the
    /// `staged_confirmation` session: the reset and N's kind `0x0001` wrap.
    pub struct RecoveryCommit {
        /// The `recovery_reset` entry, exact bytes.
        pub reset: Bytes<STATEMENT_MAX>,
        /// What the reset names by hash (03 section 2.2).
        pub detached: Detached,
        /// N's wrap of generation `n+1`, exact bytes.
        pub wrap: Bytes<STATEMENT_MAX>,
    }
}

arg_struct! {
    /// Response to `GET /v1/account` in a `full` session: what a recovered device needs if the
    /// answer to its commit was lost (06 section 3.10).
    pub struct AccountInfo {
        /// The account's address, for the profile.
        pub email: Text<320>,
        /// The user's personal vaults (05 section 3.16, cases 2 to 4).
        pub vaults: List<Id, { crate::vault::VAULTS_MAX }>,
    }
}

arg_struct! {
    /// Response to [`RecoveryCommit`]: the session is now `full`.
    pub struct RecoveryCommitted {
        /// The account's address, for the profile.
        pub email: Text<320>,
        /// The user's personal vaults (05 section 3.16, case 4).
        pub vaults: List<Id, { crate::vault::VAULTS_MAX }>,
        /// When the session's epoch ends (server clock, ms).
        pub expires_at: u64,
    }
}

//! The fuzz targets' bodies (docs/m1/DESIGN.md section 8.4), one per decoder family. fuzz/
//! wraps each in a libFuzzer target (nightly, CI each night); tests/corpora.rs replays the
//! committed corpora through the same functions on stable with every `cargo test`.
//!
//! A target fails by panicking. Besides "never panic", the targets check strict decoding (spec
//! 00 section 4.3): a value decoded from some bytes must encode back to exactly those bytes, so
//! no two encodings decode to the same value.

mod channel;

use arg_proto::{Decode, Encode, Reader};

/// Decodes `data` as `T`; if that succeeds, the encoding must give `data` back.
fn round_trip<T: Decode + Encode>(data: &[u8]) {
    if let Ok(v) = T::from_bytes(data) {
        assert!(
            v.to_bytes() == data,
            "{} decoded from bytes it does not encode back to",
            std::any::type_name::<T>()
        );
    }
}

/// Top-level Arg structures: every type stored, signed or wrapped (spec 00 to 06).
pub fn proto(data: &[u8]) {
    use arg_proto::envelope::{SignedStatement, StatementTbs};
    use arg_proto::keys::{AccountKeyGeneration, AccountKeyWraps, KeyWrapBody, KeyWrapPayload};
    use arg_proto::logs::{
        Detached, DeviceListPayload, DeviceRecord, DirectoryEntry, FingerprintInput, ForkEvidence,
        KeyPossessionTBS, RecoveryKitRecord,
    };
    use arg_proto::platform::ActivationRecord;
    use arg_proto::vault::{CacheKeyFile, ItemRecordV1, ItemVersion, TotpParams, VaultMetadataV1};
    round_trip::<SignedStatement>(data);
    round_trip::<StatementTbs>(data);
    round_trip::<KeyWrapBody>(data);
    round_trip::<KeyWrapPayload>(data);
    round_trip::<AccountKeyGeneration>(data);
    round_trip::<AccountKeyWraps>(data);
    round_trip::<DeviceRecord>(data);
    round_trip::<RecoveryKitRecord>(data);
    round_trip::<KeyPossessionTBS>(data);
    round_trip::<DeviceListPayload>(data);
    round_trip::<Detached>(data);
    round_trip::<DirectoryEntry>(data);
    round_trip::<FingerprintInput>(data);
    round_trip::<ForkEvidence>(data);
    round_trip::<ActivationRecord>(data);
    round_trip::<ItemRecordV1>(data);
    round_trip::<VaultMetadataV1>(data);
    round_trip::<ItemVersion>(data);
    round_trip::<CacheKeyFile>(data);
    round_trip::<TotpParams>(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = arg_proto::lifecycle::RecoveryKit::parse(text);
    }
}

/// Vault-log verification: a sequence of signed statements replayed as the server and the
/// client replay a personal vault's log (spec 05 section 3.4). Signatures are checked before
/// this step in the product, so the replay rules themselves are what is fuzzed.
pub fn vault_log(data: &[u8]) {
    use arg_proto::envelope::{Checked, SignedStatement};
    use arg_proto::registry::StatementType;
    use arg_proto::vaultlog::{StaticOwnerLog, VaultState};
    let owner = StaticOwnerLog {
        head_seq: 1 << 20,
        generation: 1,
    };
    let mut r = Reader::new(data);
    let mut state: Option<VaultState> = None;
    while !r.is_empty() {
        let Ok(statement) = SignedStatement::decode(&mut r) else {
            return;
        };
        let c = Checked {
            statement_hash: statement.tbs.statement_hash(),
            statement,
            statement_type: StatementType::VaultWrite,
        };
        let ok = match &mut state {
            None => VaultState::genesis(&c, &owner)
                .map(|s| state = Some(s))
                .is_ok(),
            Some(s) => s.apply(&c, &owner).is_ok(),
        };
        if !ok {
            return;
        }
    }
}

/// The importers: the same bytes as each of the five formats (DESIGN section 4.9).
pub fn import(data: &[u8]) {
    use arg_core::ImportFormat::{
        BitwardenCsv, BitwardenJson, GenericCsv, OnePassword1pux, OnePasswordCsv,
    };
    for format in [
        GenericCsv,
        BitwardenCsv,
        BitwardenJson,
        OnePassword1pux,
        OnePasswordCsv,
    ] {
        let _ = arg_core::fuzzing::import(data, format);
    }
}

/// `otpauth://` URIs and bare Base32 secrets (spec 05 section 2.2).
pub fn otpauth(data: &[u8]) {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = arg_core::fuzzing::otpauth(s);
    }
}

/// What the server decodes from request bodies (spec 02 and the M1 transport).
pub fn server_request(data: &[u8]) {
    use arg_proto::auth::{LoginHello, LoginInit, SignedRequestTbs};
    use arg_proto::transport::{
        LoginFinish, RegisterFinish, RegisterStart, SignupCodeRequest, SignupCommit, VaultAppend,
        VaultRef,
    };
    round_trip::<SignupCodeRequest>(data);
    round_trip::<RegisterStart>(data);
    round_trip::<RegisterFinish>(data);
    round_trip::<LoginInit>(data);
    round_trip::<LoginHello>(data);
    round_trip::<LoginFinish>(data);
    round_trip::<SignedRequestTbs>(data);
    round_trip::<SignupCommit>(data);
    round_trip::<VaultAppend>(data);
    round_trip::<VaultRef>(data);
}

/// Enrollment and recovery messages (spec 06; M2 DESIGN section 8.4): what N, E and the
/// server decode from each other, the QR text, and the recovery statements.
pub fn lifecycle(data: &[u8]) {
    use arg_proto::lifecycle::{
        ApprovalOffer, EnrollmentHandover, EnrollmentQr, EnrollmentRequest, RecoveryCancel,
        RecoveryHello, RecoveryHelloTbs, RecoveryOpen, RecoveryPayload, RecoveryRelease,
        RecoveryRequestState,
    };
    use arg_proto::transport::{
        AccountInfo, AccountKeyWrapsList, EnrollmentList, EnrollmentSubmit, EnrollmentView,
        ListAppend, OfferMessage, PossessionMessage, RecoveryCancelSubmit, RecoveryCommit,
        RecoveryCommitted, RecoveryOpenSubmit, RecoveryRequestView, RecoveryRequests,
        RecoverySessionInfo, SasReveal,
    };
    round_trip::<EnrollmentRequest>(data);
    round_trip::<EnrollmentQr>(data);
    round_trip::<ApprovalOffer>(data);
    round_trip::<EnrollmentHandover>(data);
    round_trip::<RecoveryHelloTbs>(data);
    round_trip::<RecoveryHello>(data);
    round_trip::<RecoveryOpen>(data);
    round_trip::<RecoveryCancel>(data);
    round_trip::<RecoveryRelease>(data);
    round_trip::<RecoveryPayload>(data);
    round_trip::<RecoveryRequestState>(data);
    round_trip::<EnrollmentSubmit>(data);
    round_trip::<OfferMessage>(data);
    round_trip::<SasReveal>(data);
    round_trip::<PossessionMessage>(data);
    round_trip::<EnrollmentView>(data);
    round_trip::<EnrollmentList>(data);
    round_trip::<ListAppend>(data);
    round_trip::<RecoverySessionInfo>(data);
    round_trip::<RecoveryOpenSubmit>(data);
    round_trip::<RecoveryCancelSubmit>(data);
    round_trip::<RecoveryRequestView>(data);
    round_trip::<RecoveryRequests>(data);
    round_trip::<RecoveryCommit>(data);
    round_trip::<RecoveryCommitted>(data);
    round_trip::<AccountInfo>(data);
    round_trip::<AccountKeyWrapsList>(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = EnrollmentQr::parse(text);
    }
}

/// The local-unlock record and its parts (spec 02 section 3.9), as read from the device's
/// file.
pub fn local_unlock(data: &[u8]) {
    use arg_proto::unlock::{
        LocalUnlockAuthContext, LocalUnlockHeader, LocalUnlockRecord, Protector, ProtectorContext,
        QuickUnlockContext,
    };
    round_trip::<LocalUnlockRecord>(data);
    round_trip::<LocalUnlockHeader>(data);
    round_trip::<Protector>(data);
    round_trip::<ProtectorContext>(data);
    round_trip::<LocalUnlockAuthContext>(data);
    round_trip::<QuickUnlockContext>(data);
}

/// Push messages (DESIGN section 4.7): the binary form, and an event's hex `data` as the
/// core reads it.
pub fn push(data: &[u8]) {
    use arg_proto::transport::{Alert, Alerts, PushMessage};
    round_trip::<PushMessage>(data);
    round_trip::<Alert>(data);
    round_trip::<Alerts>(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = arg_core::fuzzing::push(text);
    }
}

/// The channel to the browser (spec 08; M3 DESIGN section 9.4): what the helper, the app and the
/// extension decode, frames from someone without a key at every point of a connection, and genuine
/// messages that change on their way.
pub fn channel(data: &[u8]) {
    use arg_proto::extension::{Answer, Frame, HostHello, Request};
    round_trip::<HostHello>(data);
    round_trip::<Frame>(data);
    round_trip::<Request>(data);
    round_trip::<Answer>(data);
    if let Ok(frame) = arg_host::native::decode(data) {
        let again = arg_host::native::decode(&arg_host::native::encode(&frame));
        assert!(
            again.is_ok_and(|f| f == frame),
            "the helper changes a frame"
        );
    }
    // Handshakes take time, so most inputs go without: no structure above starts like these.
    match data {
        [0xFF, rest @ ..] => channel::stranger(rest),
        [0xFE, rest @ ..] => channel::changed(rest),
        _ => {}
    }
}

/// Addresses (spec 08 section 3.6): the first line is a page's address, and each further one an
/// address saved with a login, after a letter for how it matches.
pub fn address(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        arg_core::fuzzing::address(text);
    }
}

/// A fuzz target's body.
pub type Target = fn(&[u8]);

/// Every target by name, for the corpus replay and fuzz/.
pub const TARGETS: &[(&str, Target)] = &[
    ("proto", proto),
    ("vault_log", vault_log),
    ("import", import),
    ("otpauth", otpauth),
    ("server_request", server_request),
    ("lifecycle", lifecycle),
    ("local_unlock", local_unlock),
    ("push", push),
    ("channel", channel),
    ("address", address),
];

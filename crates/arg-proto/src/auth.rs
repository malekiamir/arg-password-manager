//! Structures of docs/spec/02-auth-unlock.md section 2: OPAQUE inputs (2.3), login messages
//! (2.5.2), session keys (2.5.3) and request authentication (2.5.4).

use arg_crypto::Secret;
use arg_crypto::label::reg;
use zeroize::Zeroizing;

use crate::Error;
use crate::codec::{Decode, Encode, Reader};
use crate::types::{Bytes, Hash, Id, PublicKey, Signature, Text};

code_enum! {
    /// Session classes (2.5.1).
    pub enum SessionClass, unlisted = Malformed {
        /// All calls the user's role allows.
        Full = 0x0001,
        /// A new device waiting for enrollment.
        PendingDevice = 0x0002,
        /// Commits one staged registration.
        StagedConfirmation = 0x0003,
        /// Opened by 06's `RecoveryHello`.
        Recovery = 0x0004,
    }
}

code_enum! {
    /// Login handle kinds (2.5.1).
    pub enum HandleKind, unlisted = Malformed {
        /// A `user_id`.
        UserId = 0x0001,
        /// An email address.
        Email = 0x0002,
    }
}

code_enum! {
    /// Step-up operations (2.5.1).
    pub enum StepUpOperation, unlisted = Malformed {
        /// Commit re-registration, new password.
        ReRegisterNewPassword = 0x0001,
        /// Commit re-registration, same password.
        ReRegisterSamePassword = 0x0002,
        /// Refresh session.
        RefreshSession = 0x0003,
        /// End other sessions.
        EndOtherSessions = 0x0004,
        /// Change login email.
        ChangeEmail = 0x0005,
        /// Delete account.
        DeleteAccount = 0x0006,
        /// Every request of a `recovery` session.
        RecoveryCall = 0x0007,
        /// Commit recovery.
        CommitRecovery = 0x0008,
        /// Approve an enrollment.
        ApproveEnrollment = 0x0009,
        /// Replace the Recovery Kit.
        ReplaceRecoveryKit = 0x000A,
        /// Designee opens a recovery.
        DesigneeOpensRecovery = 0x000B,
    }
}

/// `Encode(OpaquePasswordInput)` (2.3): the `password` argument of every OPAQUE client call.
/// Built straight into a zeroizing buffer; no structure holding the password exists, so none
/// can be printed. The caller has normalized `password` to NFKD (2.3, rule 1).
pub fn opaque_password_input(
    user_id: &Id,
    server_identity: &str,
    password: &str,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if server_identity.len() > 64
        || server_identity.contains('\0')
        || password.len() > 1024
        || password.contains('\0')
    {
        return Err(Error::Malformed);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(
        16 + 8 + server_identity.len() + password.len(),
    ));
    user_id.encode(&mut out);
    out.extend_from_slice(&(server_identity.len() as u32).to_be_bytes());
    out.extend_from_slice(server_identity.as_bytes());
    out.extend_from_slice(&(password.len() as u32).to_be_bytes());
    out.extend_from_slice(password.as_bytes());
    Ok(out)
}

arg_struct! {
    /// The OPAQUE `credential_identifier` (2.3).
    pub struct CredentialIdentifier {
        /// The account.
        pub user_id: Id,
        /// `Random(16)`, chosen by the registering client.
        pub registration_id: Id,
    }
}

/// The handle of a [`LoginInit`]: `select (handle_kind)` (2.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginHandle {
    /// `0x0001`.
    UserId(Id),
    /// `0x0002`.
    Email(Text<320>),
}

/// `LoginInit` (2.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginInit {
    /// The suite.
    pub suite: u16,
    /// The handle, with its kind encoded once.
    pub handle: LoginHandle,
}

impl Encode for LoginInit {
    fn encode(&self, out: &mut Vec<u8>) {
        self.suite.encode(out);
        match &self.handle {
            LoginHandle::UserId(id) => {
                HandleKind::UserId.encode(out);
                id.encode(out);
            }
            LoginHandle::Email(e) => {
                HandleKind::Email.encode(out);
                e.encode(out);
            }
        }
    }
}

impl Decode for LoginInit {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let suite = u16::decode(r)?;
        let handle = match HandleKind::decode(r)? {
            HandleKind::UserId => LoginHandle::UserId(Id::decode(r)?),
            HandleKind::Email => LoginHandle::Email(Text::decode(r)?),
        };
        Ok(Self { suite, handle })
    }
}

arg_struct! {
    /// `LoginChallenge` (2.5.2).
    pub struct LoginChallenge {
        /// `Random(32)`, single use, valid 120 s.
        pub login_nonce: [u8; 32],
        /// Real, or fake for an unknown email (4.4).
        pub user_id: Id,
    }
}

arg_struct! {
    /// `LoginHelloTBS` (2.5.2).
    pub struct LoginHelloTbs {
        /// The suite.
        pub suite: u16,
        /// The session class asked for.
        pub session_class: SessionClass,
        /// `DEPLOYMENT_ID`.
        pub server_identity: Text<64>,
        /// The account.
        pub user_id: Id,
        /// Enrolled device, or the new device.
        pub device_id: Id,
        /// `KeyHash(0x0001, signing public key)`.
        pub device_key_hash: Hash,
        /// Present iff the signing key is in no device list.
        pub candidate_key: Option<PublicKey>,
        /// From the `LoginChallenge`.
        pub login_nonce: [u8; 32],
        /// RFC 9807 KE1, 98 bytes in ARG-S1.
        pub ke1: Bytes<256>,
        /// Advisory.
        pub created_at: u64,
    }
}

arg_struct! {
    /// `LoginHello` (2.5.2): signed under `arg/S1/sig/session-auth`.
    pub struct LoginHello {
        /// The signed part.
        pub tbs: LoginHelloTbs,
        /// `Sign(key, "arg/S1/sig/session-auth", Encode(tbs))`.
        pub signature: Signature,
    }
}

impl LoginHello {
    /// S2's checks of the message itself and S3 (02 section 3.12), given the server's lookups:
    /// `listed` is the active `DK_sig` of `device_id`, looked up when `candidate_key` is absent;
    /// `candidate_listed` says the candidate key is in some device list; `may_stage` says a
    /// candidate may open `staged_confirmation` (the user has no device list yet, or a recovery
    /// commit). Returns the key that signed. Fails with `DeviceNotActive` when the device is not
    /// active, else with `Integrity`.
    pub fn check(
        &self,
        server_identity: &str,
        listed: Option<&PublicKey>,
        candidate_listed: bool,
        may_stage: bool,
    ) -> Result<PublicKey, crate::transport::ErrorCode> {
        use crate::registry::KeyUsage;
        use crate::transport::ErrorCode;
        let t = &self.tbs;
        if t.suite != crate::registry::SUITE_S1 || t.server_identity.as_str() != server_identity {
            return Err(ErrorCode::Integrity);
        }
        let signer = match &t.candidate_key {
            None => {
                let pk = listed.ok_or(ErrorCode::DeviceNotActive)?;
                let class_ok = matches!(
                    t.session_class,
                    SessionClass::Full | SessionClass::StagedConfirmation
                );
                if pk.key_hash(KeyUsage::DeviceSigning) != t.device_key_hash || !class_ok {
                    return Err(ErrorCode::Integrity);
                }
                *pk
            }
            Some(ck) => {
                let class_ok = match t.session_class {
                    SessionClass::PendingDevice => true,
                    SessionClass::StagedConfirmation => may_stage,
                    _ => false,
                };
                if ck.key_hash(KeyUsage::DeviceSigning) != t.device_key_hash
                    || candidate_listed
                    || !class_ok
                {
                    return Err(ErrorCode::Integrity);
                }
                *ck
            }
        };
        arg_crypto::ecdsa::verify(
            signer.as_bytes(),
            reg::SIG_SESSION_AUTH,
            &t.to_bytes(),
            &self.signature.0,
        )
        .map_err(|_| ErrorCode::Integrity)?;
        Ok(signer)
    }
}

arg_struct! {
    /// `SessionKdfContext` (2.5.3).
    pub struct SessionKdfContext {
        /// The account.
        pub user_id: Id,
        /// The device.
        pub device_id: Id,
        /// The session class.
        pub session_class: SessionClass,
        /// 0 at login.
        pub epoch: u32,
        /// `login_nonce` at epoch 0, then the refresh `request_nonce`.
        pub nonce: [u8; 32],
    }
}

/// The keys of one session epoch (2.5.3).
pub struct SessionKeys {
    /// Authenticates requests.
    pub request_key: Secret<32>,
    /// Names the session.
    pub session_id: [u8; 16],
    /// Only the next epoch's `ikm`.
    pub chain_key: Secret<32>,
}

impl core::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionKeys").finish_non_exhaustive()
    }
}

impl SessionKeys {
    /// `okm = Derive("arg/S1/kdf/session", ikm, "", Encode(ctx), 80)`, where `ikm` is
    /// `session_key` at epoch 0 and the previous epoch's `chain_key` after that.
    pub fn derive(ikm: &[u8], ctx: &SessionKdfContext) -> Result<Self, Error> {
        let okm = arg_crypto::kdf::derive(reg::KDF_SESSION, ikm, b"", &ctx.to_bytes(), 80)
            .map_err(|_| Error::Malformed)?;
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&okm[32..48]);
        Ok(Self {
            request_key: Secret::from_slice(&okm[..32]).map_err(|_| Error::Malformed)?,
            session_id,
            chain_key: Secret::from_slice(&okm[48..80]).map_err(|_| Error::Malformed)?,
        })
    }

    /// `tag = Mac("arg/S1/mac/request", request_key, Encode(input))` (2.5.4).
    pub fn tag(&self, input: &RequestAuthInput) -> [u8; 32] {
        // A 32-byte key never fails HMAC.
        arg_crypto::mac::mac(
            reg::MAC_REQUEST,
            self.request_key.expose(),
            &input.to_bytes(),
        )
        .unwrap_or([0; 32])
    }

    /// Checks a request tag in constant time.
    pub fn verify_tag(&self, input: &RequestAuthInput, tag: &[u8]) -> bool {
        arg_crypto::mac::verify(
            reg::MAC_REQUEST,
            self.request_key.expose(),
            &input.to_bytes(),
            tag,
        )
        .is_ok()
    }
}

arg_struct! {
    /// `RequestAuthInput` (2.5.4).
    pub struct RequestAuthInput {
        /// From the session keys.
        pub session_id: [u8; 16],
        /// The epoch.
        pub epoch: u32,
        /// From 1, strictly increasing within an epoch.
        pub seq: u64,
        /// Defined by the transport (`crate::transport::request_digest`).
        pub request_digest: [u8; 32],
    }
}

arg_struct! {
    /// `SignedRequestTBS` (2.5.4): signed under `arg/S1/sig/request` for step-up operations.
    pub struct SignedRequestTbs {
        /// The suite.
        pub suite: u16,
        /// `DEPLOYMENT_ID`.
        pub server_identity: Text<64>,
        /// The account.
        pub user_id: Id,
        /// The device.
        pub device_id: Id,
        /// `KeyHash(0x0001, DK_sig)`.
        pub device_key_hash: Hash,
        /// The session.
        pub session_id: [u8; 16],
        /// Fresh, single use, from the server.
        pub request_nonce: [u8; 32],
        /// The step-up operation.
        pub operation: StepUpOperation,
        /// As in [`RequestAuthInput`].
        pub request_digest: [u8; 32],
        /// Advisory.
        pub created_at: u64,
    }
}

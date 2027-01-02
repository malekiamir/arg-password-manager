//! Recovery with the Recovery Kit on a new device N (02 section 3.13; 06 sections 3.8 and
//! 3.10; DESIGN section 4.5).
//!
//! The core never stores `RKS`. While the app runs it holds the kit's keys in memory; if it
//! quits, the user types the kit again. N's chip key references and request id are kept in
//! `recovering.arg` (nothing secret, as in the profile), so a later run continues the same
//! request (02 section 3.13, H4) instead of opening another. The file also says whether the
//! commit was sent and never answered: then N logs in with the new password to learn whether
//! the account is recovered ([`Unanswered`]), and the kit is not needed for that.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use arg_crypto::keys::SoftwareKeyPair;
use arg_crypto::reg;
use arg_platform::{KeyRole, Platform};
use arg_proto::auth::{LoginHandle, SessionClass, SignedRequestTbs, StepUpOperation};
use arg_proto::codec::{Decode, Encode, Reader};
use arg_proto::envelope::{
    ChainLink, Checked, Expectation, MemoryState, SignedStatement, StatementTbs,
};
use arg_proto::keys::{
    AccountKeyRef, AccountKeyWraps, DeviceKeyRef, KeyWrapPayload, RotationReason,
};
use arg_proto::lifecycle::{
    ENROLLMENT_VERSION, EnrollmentMode, EnrollmentPurpose, EnrollmentRequest, RecoveryCancel,
    RecoveryCancelReason, RecoveryHello, RecoveryHelloPath, RecoveryHelloTbs, RecoveryKit,
    RecoveryOpen, RecoveryPath, RecoveryPayload, RecoveryRequestState, kit_counter,
    recovery_session_id,
};
use arg_proto::logs::PossessionPurpose;
use arg_proto::logs::{Detached, DeviceList, DeviceListPayload, DeviceRecord, KeyPossessionTBS};
use arg_proto::registry::{KeyUsage, LogKind, SUITE_S1, StatementType};
use arg_proto::transport::{
    self, AccountInfo, ErrorCode, LogEntries, RecoveryCancelSubmit, RecoveryCommit,
    RecoveryCommitted, RecoveryOpenSubmit, RecoveryRequests, RecoverySessionInfo, RequestNonce,
    StepUp,
};
use arg_proto::types::{Bytes, Hash, Id, List, PublicKey, Set, Signature, Text};

use crate::generation::{next_record, verify_new};
use crate::keys::{
    AccountKey, Device, kek_mp, kit_keys, open_device_wrap, open_recovery_wrap, same_account_key,
    seal_inner, seal_to_device,
};
use crate::kit::NewKit;
use crate::profile::{Profile, write_atomic};
use crate::session::{self, Session, now_ms};
use crate::transport::{Api, Request, decode, hex};
use crate::{Config, Error, Unlocked, devlist, password};

const FILE: &str = "recovering.arg";
/// `0x0001` ended with the request's id.
const FORMAT: u16 = 0x0002;
/// Request status codes (06 section 6.3).
const OPEN: u16 = 1;
const COMMITTED: u16 = 4;

fn proto(e: arg_proto::Error) -> Error {
    Error::Protocol(e)
}

/// A `recovery` session (02 section 3.13): `login_nonce[0..16]`, no keys.
pub(crate) struct RecoverySession {
    id: [u8; 16],
    user: Id,
    expires_at: u64,
}

impl RecoverySession {
    /// Client steps 1 and 2: `LoginInit` for the kit's `user_id`, then `RecoveryHello` signed
    /// by `DK_sig` and `RK_sig`.
    fn open(
        cfg: &Config,
        api: &Api<'_>,
        device: &Device,
        user: &Id,
        kit_sig: &SoftwareKeyPair,
    ) -> Result<Self, Error> {
        let ch = session::challenge(api, LoginHandle::UserId(*user))?;
        if ch.user_id != *user {
            return Err(Error::AuthFailed);
        }
        let tbs = RecoveryHelloTbs {
            suite: SUITE_S1,
            path: RecoveryHelloPath::Kit,
            server_identity: Text::new(cfg.deployment_id.clone())?,
            user_id: *user,
            device_id: device.device_id,
            candidate_key: *device.sig.public_key(),
            kit_key_hash: Some(PublicKey::new(kit_sig.public())?.key_hash(KeyUsage::KitSigning)),
            login_nonce: ch.login_nonce,
            created_at: now_ms(),
        };
        let mut chip = None;
        let hello = RecoveryHello::sign(
            tbs,
            |label, m| {
                device.sign(label, m).map_err(|e| {
                    chip = Some(e);
                    arg_crypto::Error::BadSignature
                })
            },
            Some(kit_sig),
        )
        .map_err(|e| chip.take().unwrap_or(proto(e)))?;
        let info: RecoverySessionInfo = decode(&api.post("/v1/recovery/hello", &hello)?)?;
        Ok(Self {
            id: recovery_session_id(&ch.login_nonce),
            user: *user,
            expires_at: info.expires_at,
        })
    }

    fn live(&self) -> bool {
        now_ms().saturating_add(60_000) < self.expires_at
    }

    /// Client step 3: a fresh nonce, then the request with a `SignedRequestTBS` of operation
    /// `0x0007` signed by `DK_sig`.
    pub fn call(
        &mut self,
        api: &Api<'_>,
        cfg: &Config,
        device: &Device,
        method: &'static str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        let sid = (transport::HEADER_SESSION, hex(&self.id));
        let n: RequestNonce = decode(&api.call(Request {
            method: "POST",
            path: "/v1/recovery/nonce".into(),
            headers: vec![sid.clone()],
            body: Vec::new(),
        })?)?;
        let tbs = SignedRequestTbs {
            suite: SUITE_S1,
            server_identity: Text::new(cfg.deployment_id.clone())?,
            user_id: self.user,
            device_id: device.device_id,
            device_key_hash: device.sig_hash(),
            session_id: self.id,
            request_nonce: n.nonce,
            operation: StepUpOperation::RecoveryCall,
            request_digest: transport::request_digest(method, path, &body)?,
            created_at: now_ms(),
        };
        let signature = Signature(device.sign(reg::SIG_REQUEST, &tbs.to_bytes())?);
        let mut headers = vec![
            sid,
            (
                transport::HEADER_STEP_UP,
                hex(&StepUp { tbs, signature }.to_bytes()),
            ),
        ];
        if method == "POST" {
            headers.push(("content-type", transport::MEDIA_TYPE.into()));
        }
        api.call(Request {
            method,
            path: path.into(),
            headers,
            body,
        })
    }
}

/// Where a recovery stands, as the server reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverState {
    /// The waiting period runs until `end_time`; the user's devices may cancel.
    Waiting,
    /// The end time has passed: confirm a new kit and finish with a password.
    Ready,
    /// Cancelled by a device or the kit, or used.
    Closed,
    /// The last step was sent, and no answer came: finish again with the password chosen then,
    /// to learn whether it went through. No kit is needed.
    Unanswered,
}

/// `recover_status`'s answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoverProgress {
    /// Where the request stands.
    pub state: RecoverState,
    /// The server's end time, ms.
    pub end_time: u64,
}

impl RecoverProgress {
    pub(crate) const UNANSWERED: Self = Self {
        state: RecoverState::Unanswered,
        end_time: 0,
    };
}

/// What `recovering.arg` holds: N's keys (references and public keys only) and its request.
struct Saved {
    user: Id,
    device_id: Id,
    key_storage: arg_proto::registry::KeyStorage,
    sig_ref: Bytes<8192>,
    sig_pk: PublicKey,
    enc_ref: Bytes<8192>,
    enc_pk: PublicKey,
    request_id: Id,
    /// The list's genesis, as pinned when the request was opened.
    anchor: Hash,
    /// The commit was sent and not answered.
    unanswered: bool,
}

impl Encode for Saved {
    fn encode(&self, out: &mut Vec<u8>) {
        FORMAT.encode(out);
        self.user.encode(out);
        self.device_id.encode(out);
        self.key_storage.encode(out);
        self.sig_ref.encode(out);
        self.sig_pk.encode(out);
        self.enc_ref.encode(out);
        self.enc_pk.encode(out);
        self.request_id.encode(out);
        self.anchor.encode(out);
        self.unanswered.encode(out);
    }
}

impl Decode for Saved {
    fn decode(r: &mut Reader<'_>) -> Result<Self, arg_proto::Error> {
        let old = match u16::decode(r)? {
            0x0001 => true,
            FORMAT => false,
            _ => return Err(arg_proto::Error::Malformed),
        };
        Ok(Self {
            user: Decode::decode(r)?,
            device_id: Decode::decode(r)?,
            key_storage: Decode::decode(r)?,
            sig_ref: Decode::decode(r)?,
            sig_pk: Decode::decode(r)?,
            enc_ref: Decode::decode(r)?,
            enc_pk: Decode::decode(r)?,
            request_id: Decode::decode(r)?,
            anchor: if old { Hash::ZERO } else { Decode::decode(r)? },
            unanswered: !old && bool::decode(r)?,
        })
    }
}

impl Saved {
    fn save(&self, dir: &Path) -> Result<(), Error> {
        write_atomic(&file(dir), &self.to_bytes())
    }

    /// N's keys.
    fn device(&self, platform: Arc<Platform>) -> Device {
        let key = |role, reference: &Bytes<8192>, pk| {
            arg_platform::DeviceKey::from_parts(self.key_storage, role, reference.to_vec(), pk)
        };
        Device {
            platform,
            device_id: self.device_id,
            sig: key(KeyRole::Signing, &self.sig_ref, self.sig_pk),
            enc: key(KeyRole::Encryption, &self.enc_ref, self.enc_pk),
        }
    }

    /// Step 7's end and step 8: the account is recovered, and N its only device, with a `full`
    /// session. N keeps its profile, unlocks, adopts the personal vaults (05 section 3.16, case
    /// 4), fences them and rotates their keys.
    #[allow(
        clippy::too_many_arguments,
        reason = "the commit's results and the device's own state"
    )]
    fn enter(
        &self,
        cfg: &Config,
        api: &Api<'_>,
        dir: &Path,
        platform: Arc<Platform>,
        mut session: Session,
        kek: arg_crypto::Secret<32>,
        info: AccountInfo,
    ) -> Result<Unlocked, Error> {
        let profile = Profile {
            deployment_id: Text::new(cfg.deployment_id.clone())?,
            email: info.email,
            user_id: self.user,
            device_id: self.device_id,
            key_storage: self.key_storage,
            sig_ref: self.sig_ref.clone(),
            sig_pk: self.sig_pk,
            enc_ref: self.enc_ref.clone(),
            enc_pk: self.enc_pk,
            anchor: self.anchor,
            first_vault: *info.vaults.first().ok_or(Error::NotFound)?,
            // Set when the vaults are adopted, below.
            vaults: List::default(),
        };
        profile.save(dir)?;
        discard(dir, None);
        let entries = devlist::fetch(&mut session, api, &self.user)?;
        let device = self.device(platform);
        let mut u = crate::unlock::finish(api, dir, profile, device, session, kek, &entries, true)?;
        u.listed = info.vaults.into_vec();
        let mut u = u.enter(api)?;
        // The account is this device's. What is wrong with one vault does not change that.
        u.catch_up(api)?;
        Ok(u)
    }
}

fn file(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn load(dir: &Path) -> Option<Saved> {
    Saved::from_bytes(&std::fs::read(file(dir)).ok()?).ok()
}

/// Forgets an unfinished recovery: its file, and its chip keys if `platform` is given.
pub(crate) fn discard(dir: &Path, platform: Option<&Arc<Platform>>) {
    if let (Some(s), Some(p)) = (load(dir), platform) {
        s.device(p.clone()).delete();
    }
    let _ = std::fs::remove_file(file(dir));
}

/// A recovery whose commit was sent and never answered (06 section 3.10, step 7): the account is
/// recovered, and this device its only one, or nothing has changed.
pub(crate) struct Unanswered(Saved);

impl Unanswered {
    /// `None` if there is no such recovery here.
    pub fn load(dir: &Path) -> Option<Self> {
        load(dir).filter(|s| s.unanswered).map(Self)
    }

    pub fn key_storage(&self) -> arg_proto::registry::KeyStorage {
        self.0.key_storage
    }

    /// Asks with a login under the password that was to be the new one, signed by N's key. The
    /// server refuses it as `DeviceNotActive`, before it looks at the password, if N is in no
    /// list: `None`, and nothing has changed. What it says otherwise is checked as at a normal
    /// end.
    pub fn finish(
        &self,
        cfg: &Config,
        api: &Api<'_>,
        dir: &Path,
        platform: Arc<Platform>,
        pw: &str,
    ) -> Result<Option<Unlocked>, Error> {
        let user = self.0.user;
        let device = self.0.device(platform);
        let input = password::input(&user, cfg, pw)?;
        let login = session::login(api, cfg, &user, &device, SessionClass::Full, false, &input);
        drop(input);
        let (mut session, export) = match login {
            Err(Error::Server(ErrorCode::DeviceNotActive)) => return Ok(None),
            r => r?,
        };
        let kek = kek_mp(&export, &user)?;
        drop(export);
        let info = session.call(api, "GET", "/v1/account", Vec::new());
        let info: AccountInfo = match info.and_then(|b| decode(&b)) {
            Ok(i) => i,
            Err(e) => {
                session.end(api);
                return Err(e);
            }
        };
        let u = self
            .0
            .enter(cfg, api, dir, device.platform, session, kek, info)?;
        Ok(Some(u))
    }

    /// It had not gone through: the kit continues the request.
    pub fn forget(mut self, dir: &Path) -> Result<(), Error> {
        self.0.unanswered = false;
        self.0.save(dir)
    }
}

/// A recovery in progress on N (DESIGN section 4.1, `Recovering`).
pub(crate) struct Recovering {
    user: Id,
    device: Device,
    kit_sig: SoftwareKeyPair,
    kit_enc: SoftwareKeyPair,
    anchor: Hash,
    request: EnrollmentRequest,
    open: Hash,
    end_time: u64,
    status: u16,
    session: Option<RecoverySession>,
    new_kit: Option<NewKit>,
    /// The active kit's slot (not in the kit text), from the last list read.
    kit_slot: Option<Id>,
    /// The commit was sent and not answered.
    unanswered: bool,
}

/// U's list as served in the recovery session, replayed from its genesis, with the kit checked
/// as the active kit (06 section 3.8, step 5).
struct Served {
    list: DeviceList,
    state: MemoryState,
    entries: Vec<Vec<u8>>,
    anchor: Hash,
}

fn kit_hash(kit_sig: &SoftwareKeyPair) -> Result<Hash, Error> {
    Ok(PublicKey::new(kit_sig.public())?.key_hash(KeyUsage::KitSigning))
}

/// The highest counter of `key` among `statements`.
fn max_counter<'a>(key: &Hash, statements: impl Iterator<Item = &'a [u8]>) -> Option<u64> {
    statements
        .filter_map(|b| SignedStatement::from_bytes(b).ok())
        .filter(|s| s.tbs.signer_key_hash == *key)
        .map(|s| s.tbs.signer_counter)
        .max()
}

impl Recovering {
    /// The kit's private keys, for the lock scan's hook only.
    #[cfg(feature = "lock-scan")]
    pub fn scan_keys(&self) -> [(&'static str, &[u8; 32]); 2] {
        [
            ("kit signing key", self.kit_sig.private().expose()),
            ("kit encryption key", self.kit_enc.private().expose()),
        ]
    }

    /// `recover_begin` (06 section 3.8, steps 1 to 7).
    pub fn begin(
        cfg: &Config,
        api: &Api<'_>,
        dir: &Path,
        platform: Arc<Platform>,
        kit_text: &str,
        pw: Option<&str>,
    ) -> Result<Self, Error> {
        // Step 1.
        let kit = RecoveryKit::parse(kit_text).map_err(proto)?;
        let user = kit.user_id;
        let (kit_sig, kit_enc) = kit_keys(&kit.rks, &user)?;
        drop(kit);
        // Step 2: N's chip keys, or those of an earlier run for this account (H4).
        let saved = load(dir).filter(|s| s.user == user);
        let (device, request_id, fresh) = match &saved {
            Some(s) => (s.device(platform.clone()), s.request_id, false),
            None => {
                discard(dir, Some(&platform));
                let device_id = crate::rng::id()?;
                let sig = platform.create(&device_id, KeyRole::Signing)?;
                let enc = match platform.create(&device_id, KeyRole::Encryption) {
                    Ok(k) => k,
                    Err(e) => {
                        let _ = platform.delete(&sig);
                        return Err(e.into());
                    }
                };
                (
                    Device {
                        platform: platform.clone(),
                        device_id,
                        sig,
                        enc,
                    },
                    crate::rng::id()?,
                    true,
                )
            }
        };
        let mut r = Self {
            user,
            request: EnrollmentRequest {
                version: ENROLLMENT_VERSION,
                purpose: EnrollmentPurpose::Recovery,
                mode: EnrollmentMode::None,
                user_id: user,
                request_id,
                device_id: device.device_id,
                sig_pk: *device.sig.public_key(),
                enc_pk: *device.enc.public_key(),
                key_storage: device.sig.storage(),
                attestation: Bytes::new(Vec::new())?,
            },
            device,
            kit_sig,
            kit_enc,
            anchor: Hash::ZERO,
            open: Hash::ZERO,
            end_time: 0,
            status: 0,
            session: None,
            new_kit: None,
            kit_slot: None,
            unanswered: false,
        };
        match r.start(cfg, api, dir, pw) {
            Ok(()) => Ok(r),
            // The saved run is over: its request was cancelled, or it was committed and the
            // answer lost, so its keys are listed. No id or key is used twice (03 section 3.2):
            // a new recovery takes new ones.
            Err(Error::Server(ErrorCode::Integrity | ErrorCode::Duplicate)) if !fresh => {
                discard(dir, Some(&platform));
                Self::begin(cfg, api, dir, platform, kit_text, pw)
            }
            Err(e) => {
                if fresh {
                    r.device.delete();
                }
                Err(e)
            }
        }
    }

    fn start(
        &mut self,
        cfg: &Config,
        api: &Api<'_>,
        dir: &Path,
        pw: Option<&str>,
    ) -> Result<(), Error> {
        let user = self.user;
        // Step 3: the optional password proof, a new-device login with N's key.
        if let Some(pw) = pw {
            let input = password::input(&user, cfg, pw)?;
            let (s, _export) = session::login(
                api,
                cfg,
                &user,
                &self.device,
                SessionClass::PendingDevice,
                true,
                &input,
            )?;
            s.end(api);
        }
        // Steps 4 and 5.
        let served = self.read_list(cfg, api, None)?;
        self.anchor = served.anchor;
        self.current_key(cfg, api, &served.list)?;
        // Step 6. This device's request continues (H4); another open request, which this
        // user did not start here, is cancelled with the kit first (2.9).
        let reqs = self.requests(cfg, api)?;
        let mut next = self.next_counter(&served, &reqs)?;
        let mut mine = None;
        for v in reqs.requests.iter().filter(|v| v.state.status == OPEN) {
            if v.request == self.request {
                mine = Some(v.state.clone());
                continue;
            }
            let cancel = self.kit_statement(
                next,
                None,
                StatementType::RecoveryStatement,
                RecoveryPayload::Cancel(RecoveryCancel {
                    open: v.state.open,
                    reason: RecoveryCancelReason::Other,
                })
                .to_bytes(),
            )?;
            next += 1;
            self.call(
                cfg,
                api,
                "POST",
                "/v1/recovery/cancel",
                RecoveryCancelSubmit {
                    cancel: Bytes::new(cancel.to_bytes())?,
                }
                .to_bytes(),
            )?;
        }
        let state = match mine {
            Some(s) => s,
            None => {
                let open = self.kit_statement(
                    next,
                    None,
                    StatementType::RecoveryStatement,
                    RecoveryPayload::Open(RecoveryOpen {
                        request_id: self.request.request_id,
                        subject_user_id: user,
                        subject_anchor: self.anchor,
                        path: RecoveryPath::Kit,
                        device_request_hash: Some(self.request.request_hash()),
                        org: None,
                    })
                    .to_bytes(),
                )?;
                decode::<RecoveryRequestState>(
                    &self.call(
                        cfg,
                        api,
                        "POST",
                        "/v1/recovery/open",
                        RecoveryOpenSubmit {
                            request: self.request.clone(),
                            open: Bytes::new(open.to_bytes())?,
                        }
                        .to_bytes(),
                    )?,
                )?
            }
        };
        self.open = state.open;
        self.end_time = state.end_time;
        self.status = state.status;
        self.saved()?.save(dir)
    }

    fn saved(&self) -> Result<Saved, Error> {
        let d = &self.device;
        Ok(Saved {
            user: self.user,
            device_id: d.device_id,
            key_storage: d.sig.storage(),
            sig_ref: Bytes::new(d.sig.reference().to_vec())?,
            sig_pk: *d.sig.public_key(),
            enc_ref: Bytes::new(d.enc.reference().to_vec())?,
            enc_pk: *d.enc.public_key(),
            request_id: self.request.request_id,
            anchor: self.anchor,
            unanswered: self.unanswered,
        })
    }

    pub fn is_unanswered(&self) -> bool {
        self.unanswered
    }

    /// Notes, also for a later run, whether an answer to the commit is missing.
    fn note_answer(&mut self, dir: &Path, unanswered: bool) -> Result<(), Error> {
        self.unanswered = unanswered;
        self.saved()?.save(dir)
    }

    /// A live recovery session, from a new `RecoveryHello` if the last one ended.
    fn session(&mut self, cfg: &Config, api: &Api<'_>) -> Result<&mut RecoverySession, Error> {
        if !self.session.as_ref().is_some_and(RecoverySession::live) {
            self.session = Some(RecoverySession::open(
                cfg,
                api,
                &self.device,
                &self.user,
                &self.kit_sig,
            )?);
        }
        self.session.as_mut().ok_or(Error::Internal)
    }

    fn call(
        &mut self,
        cfg: &Config,
        api: &Api<'_>,
        method: &'static str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        self.session(cfg, api)?;
        let Self {
            session, device, ..
        } = self;
        session
            .as_mut()
            .ok_or(Error::Internal)?
            .call(api, cfg, device, method, path, body)
    }

    fn requests(&mut self, cfg: &Config, api: &Api<'_>) -> Result<RecoveryRequests, Error> {
        decode(&self.call(cfg, api, "GET", "/v1/recovery", Vec::new())?)
    }

    /// 06 section 3.8, step 5 (03 section 3.10, steps 1 to 3): replay from the genesis; the
    /// kit must be the list's active kit (`KeyMismatch`). The anchor is the genesis served at
    /// begin; later reads must keep it.
    fn read_list(
        &mut self,
        cfg: &Config,
        api: &Api<'_>,
        anchor: Option<&Hash>,
    ) -> Result<Served, Error> {
        let l: LogEntries =
            decode(&self.call(cfg, api, "GET", "/v1/recovery/list", Vec::new())?)?;
        let entries: Vec<Vec<u8>> = l.entries.iter().map(|b| b.to_vec()).collect();
        let first = entries.first().ok_or(Error::NotFound)?;
        let anchor = match anchor {
            Some(a) => *a,
            None => SignedStatement::from_bytes(first)?.tbs.statement_hash(),
        };
        let mut state = MemoryState::default();
        let (list, _) = devlist::replay_from(&anchor, &self.user, &entries, &mut state)?;
        let k = &list.active_kit().record;
        if k.sig_pk.as_bytes()[..] != *self.kit_sig.public()
            || k.enc_pk.as_bytes()[..] != *self.kit_enc.public()
        {
            return Err(proto(arg_proto::Error::KeyMismatch));
        }
        self.kit_slot = Some(k.slot_id);
        Ok(Served {
            list,
            state,
            entries,
            anchor,
        })
    }

    /// 01 section 3.7, steps 3 to 6: `AK_n` of the current generation from its recovery wrap,
    /// which must be the one the list names, confirmed against `UEK_n`.
    fn current_key(
        &mut self,
        cfg: &Config,
        api: &Api<'_>,
        list: &DeviceList,
    ) -> Result<AccountKey, Error> {
        let rec = list.current();
        let wraps: AccountKeyWraps =
            decode(&self.call(cfg, api, "GET", "/v1/recovery/wraps", Vec::new())?)?;
        wraps.check(rec)?;
        let ak = open_recovery_wrap(
            &AccountKeyRef {
                user_id: self.user,
                generation: rec.generation,
            },
            &list.active_kit().record.slot_id,
            &self.kit_enc,
            &wraps.recovery_wrap,
        )?;
        if ak.uek_public()? != rec.uek_public_key {
            return Err(proto(arg_proto::Error::KeyMismatch));
        }
        Ok(ak)
    }

    /// The kit counter (06 section 2.7) from the list and the listed recovery statements.
    fn next_counter(&self, served: &Served, reqs: &RecoveryRequests) -> Result<u64, Error> {
        let kh = kit_hash(&self.kit_sig)?;
        let c_list = max_counter(&kh, served.entries.iter().map(Vec::as_slice));
        let c_seen = max_counter(
            &kh,
            reqs.requests.iter().flat_map(|v| {
                std::iter::once(&v.open[..]).chain(v.cancel.as_ref().map(|c| &c[..]))
            }),
        );
        Ok(kit_counter(c_list, c_seen, now_ms()))
    }

    /// A statement signed by `RK_sig` under the active kit's slot.
    fn kit_statement(
        &self,
        counter: u64,
        chain: Option<ChainLink>,
        ty: StatementType,
        payload: Vec<u8>,
    ) -> Result<SignedStatement, Error> {
        let slot = self.slot()?;
        let tbs = StatementTbs {
            suite: SUITE_S1,
            statement_type: ty.code(),
            signer_user_id: self.user,
            signer_device_id: slot,
            signer_key_hash: kit_hash(&self.kit_sig)?,
            signer_counter: counter,
            created_at: now_ms(),
            chain,
            observed_heads: Set::new(Vec::new())?,
            payload: Bytes::new(payload)?,
        };
        Ok(SignedStatement::sign(tbs, |label, m| {
            arg_crypto::ecdsa::sign(&self.kit_sig, label, m)
        })?)
    }

    fn slot(&self) -> Result<Id, Error> {
        self.kit_slot.ok_or(Error::Internal)
    }

    pub fn key_storage(&self) -> arg_proto::registry::KeyStorage {
        self.device.sig.storage()
    }

    /// `recover_status`: the request as the server holds it.
    pub fn status(&mut self, cfg: &Config, api: &Api<'_>) -> Result<RecoverProgress, Error> {
        if self.unanswered {
            // If it went through, the server no longer knows this kit.
            return Ok(RecoverProgress::UNANSWERED);
        }
        let reqs = self.requests(cfg, api)?;
        let v = reqs
            .requests
            .iter()
            .find(|v| v.request.request_id == self.request.request_id);
        let (status, end_time) = match v {
            Some(v) => (v.state.status, v.state.end_time),
            None => (0, self.end_time),
        };
        self.status = status;
        self.end_time = end_time;
        let state = match status {
            OPEN if end_time <= now_ms() => RecoverState::Ready,
            OPEN => RecoverState::Waiting,
            _ => RecoverState::Closed,
        };
        Ok(RecoverProgress { state, end_time })
    }

    /// The new kit (06 section 3.10, step 2), drawn at the first call.
    pub fn new_kit(&mut self) -> Result<&mut NewKit, Error> {
        if self.new_kit.is_none() {
            self.new_kit = Some(NewKit::new(self.user, &[self.device.device_id])?);
        }
        self.new_kit.as_mut().ok_or(Error::Internal)
    }

    /// `recover_cancel` on N: the kit cancels this device's request (2.9), and N forgets it.
    pub fn cancel(mut self, cfg: &Config, api: &Api<'_>, dir: &Path) -> Result<(), Error> {
        if self.status == OPEN {
            let served = self.read_list(cfg, api, Some(&self.anchor.clone()))?;
            let reqs = self.requests(cfg, api)?;
            let next = self.next_counter(&served, &reqs)?;
            let cancel = self.kit_statement(
                next,
                None,
                StatementType::RecoveryStatement,
                RecoveryPayload::Cancel(RecoveryCancel {
                    open: self.open,
                    reason: RecoveryCancelReason::Resolved,
                })
                .to_bytes(),
            )?;
            self.call(
                cfg,
                api,
                "POST",
                "/v1/recovery/cancel",
                RecoveryCancelSubmit {
                    cancel: Bytes::new(cancel.to_bytes())?,
                }
                .to_bytes(),
            )?;
        }
        self.device.delete();
        discard(dir, None);
        Ok(())
    }

    /// `recover_finish` (06 section 3.10, steps 1 to 8): stage and confirm the password,
    /// build generation `n+1` with the new kit, sign the reset with the old kit, commit, then
    /// unlock, adopt the personal vault (05 section 3.16, case 4), fence it and rotate its key.
    pub fn finish(
        &mut self,
        cfg: &Config,
        api: &Api<'_>,
        dir: &Path,
        pw: &str,
    ) -> Result<Unlocked, Error> {
        if !self.new_kit.as_ref().is_some_and(NewKit::is_confirmed) {
            return Err(Error::WrongState);
        }
        if self.unanswered {
            let last = Unanswered(self.saved()?);
            let platform = self.device.platform.clone();
            if let Some(u) = last.finish(cfg, api, dir, platform, pw)? {
                self.status = COMMITTED;
                return Ok(u);
            }
            // It had not gone through, so everything is as before.
            self.note_answer(dir, false)?;
        }
        let user = self.user;
        let anchor = self.anchor;
        let served = self.read_list(cfg, api, Some(&anchor))?;
        let ak = self.current_key(cfg, api, &served.list)?;
        let reqs = self.requests(cfg, api)?;
        let counter = self.next_counter(&served, &reqs)?;

        // Step 1: stage in the recovery session; confirm in a `staged_confirmation` login.
        let input = password::input(&user, cfg, pw)?;
        self.session(cfg, api)?;
        let export_reg = {
            let Self {
                session, device, ..
            } = self;
            let rs = session.as_mut().ok_or(Error::Internal)?;
            session::register(
                api,
                cfg,
                session::Start::Recovery(rs, device),
                &user,
                &input,
            )?
        };
        let (mut staged, export) = session::login(
            api,
            cfg,
            &user,
            &self.device,
            SessionClass::StagedConfirmation,
            true,
            &input,
        )?;
        drop(input);
        let result = (|| {
            session::same_export_key(&export_reg, &export)?;
            let kek = kek_mp(&export, &user)?;
            let (reset, detached, wrap) = self.build(&served, &ak, &kek, counter)?;
            // Step 7. From here on the server may have it, whatever becomes of its answer.
            self.note_answer(dir, true)?;
            let committed: RecoveryCommitted = decode(
                &staged.step_up(
                    api,
                    cfg,
                    &self.device,
                    &user,
                    StepUpOperation::CommitRecovery,
                    "/v1/recovery/commit",
                    RecoveryCommit {
                        reset: Bytes::new(reset)?,
                        detached,
                        wrap: Bytes::new(wrap)?,
                    }
                    .to_bytes(),
                )?,
            )?;
            Ok((committed, kek))
        })();
        drop((export_reg, export));
        let (committed, kek) = match result {
            Ok(v) => v,
            Err(e) => {
                staged.end(api);
                let silent = matches!(
                    e,
                    Error::Unreachable | Error::Server(ErrorCode::Unavailable)
                );
                if self.unanswered && !silent {
                    // An answer after all: the server refused it.
                    self.note_answer(dir, false)?;
                }
                return Err(e);
            }
        };

        // Committed: N is U's only device and the session is `full`.
        self.status = COMMITTED;
        let info = AccountInfo {
            email: committed.email,
            vaults: committed.vaults,
        };
        let platform = self.device.platform.clone();
        self.saved()?
            .enter(cfg, api, dir, platform, staged, kek, info)
    }

    /// 06 section 3.10, steps 3 to 6, verified locally (00 section 7.3, step 5): the reset
    /// signed by the old kit and N's wrap of `n+1`. Returns their bytes, and between them what
    /// the reset names by hash.
    fn build(
        &self,
        served: &Served,
        ak: &AccountKey,
        kek: &arg_crypto::Secret<32>,
        counter: u64,
    ) -> Result<(Vec<u8>, Detached, Vec<u8>), Error> {
        let user = self.user;
        let list = &served.list;
        let head = list.head.clone();
        let old_kit = kit_hash(&self.kit_sig)?;
        let new_kit = self.new_kit.as_ref().ok_or(Error::WrongState)?;
        // Step 3.
        let next = ak.generate_next()?;
        let kit_record = new_kit.record(old_kit, head.entry_hash)?;
        let (record, wraps) = next_record(&next, ak, RotationReason::Recovered, &kit_record)?;
        // Step 4.
        let d = &self.device;
        let (sig_pk, enc_pk) = (*d.sig.public_key(), *d.enc.public_key());
        let possession = KeyPossessionTBS {
            suite: SUITE_S1,
            purpose: PossessionPurpose::Device,
            user_id: user,
            slot_id: d.device_id,
            sig_pk,
            enc_pk,
            introducer: old_kit,
            prev: head.entry_hash,
        };
        let device = DeviceRecord {
            device_id: d.device_id,
            sig_pk,
            enc_pk,
            key_storage: d.sig.storage(),
            attestation_hash: None,
            possession: Signature(d.sign(reg::SIG_KEY_POSSESSION, &possession.to_bytes())?),
        };
        // Step 5.
        let reset = self.kit_statement(
            counter,
            Some(ChainLink {
                log_kind: LogKind::DeviceList,
                log_id: user,
                seq: head.seq + 1,
                prev: head.entry_hash,
            }),
            StatementType::DeviceListEntry,
            DeviceListPayload::RecoveryReset {
                device,
                record,
                recovery_kit: kit_record,
                recovery_request: self.open,
            }
            .to_bytes(),
        )?;
        let reset_bytes = reset.to_bytes();
        let mut state = served.state.clone();
        let reset_c = verify_new(
            &reset_bytes,
            &Expectation {
                suite: SUITE_S1,
                types: &[StatementType::DeviceListEntry],
                log: Some((LogKind::DeviceList, user)),
                genesis_key: None,
            },
            &state,
        )?;
        let mut next_list = list.clone();
        next_list.apply(&reset_c)?;
        state.accept(&reset_c);
        next_list.register_signers(&mut state);

        // Step 6: N's first statement, counter 1; the cache's floor follows it at unlock.
        let inner = seal_inner(&next, kek)?;
        let dref = DeviceKeyRef {
            user_id: user,
            device_id: d.device_id,
            key_hash: enc_pk.key_hash(KeyUsage::DeviceEncryption),
        };
        let body = seal_to_device(&next.reference(), &inner, dref, &enc_pk)?;
        let tbs = StatementTbs {
            suite: SUITE_S1,
            statement_type: StatementType::KeyWrap.code(),
            signer_user_id: user,
            signer_device_id: d.device_id,
            signer_key_hash: d.sig_hash(),
            signer_counter: 1,
            created_at: now_ms(),
            chain: None,
            observed_heads: Set::new(vec![next_list.head.clone()])?,
            payload: Bytes::new(
                KeyWrapPayload {
                    body: body.clone(),
                    grant_id: None,
                }
                .to_bytes(),
            )?,
        };
        let mut chip = None;
        let wrap = SignedStatement::sign(tbs, |label, m| {
            d.sign(label, m).map_err(|e| {
                chip = Some(e);
                arg_crypto::Error::BadSignature
            })
        })
        .map_err(|e| chip.take().unwrap_or(proto(e)))?;
        let wrap_bytes = wrap.to_bytes();
        let wrap_c: Checked = verify_new(
            &wrap_bytes,
            &Expectation {
                suite: SUITE_S1,
                types: &[StatementType::KeyWrap],
                log: None,
                genesis_key: None,
            },
            &state,
        )?;
        next_list.check_ak_wrap(&wrap_c.statement.tbs, &body)?;
        // 01 section 3.4, step 9: N's wrap opens to AK_(n+1), the chain to AK_n, the new kit
        // to AK_(n+1).
        let via_device = open_device_wrap(d, &user, next_list.current(), &body, kek)?;
        let via_chain = next.open_link(next_list.current(), &wraps, list.current())?;
        let (_, kit_enc) = new_kit.keys()?;
        let via_kit = open_recovery_wrap(
            &next.reference(),
            &new_kit.slot_id,
            &kit_enc,
            &wraps.recovery_wrap,
        )?;
        if !same_account_key(&next, &via_device)
            || !same_account_key(ak, &via_chain)
            || !same_account_key(&next, &via_kit)
        {
            return Err(Error::Internal);
        }
        Ok((reset_bytes, Detached::wraps(wraps), wrap_bytes))
    }
}

// On an unlocked device of U: the requests and their cancels (06 sections 2.9 and 3.15).

/// A recovery request of this account, as an unlocked device lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRequestInfo {
    /// The request, as hex.
    pub id: String,
    /// The recovering device, as hex.
    pub device_id: String,
    /// Where its keys live.
    pub key_storage: arg_proto::registry::KeyStorage,
    /// The server's end time, ms.
    pub end_time: u64,
    /// Where it stands.
    pub state: RecoverState,
    /// Cancelled by the Recovery Kit: whoever opened it holds the kit, so replace the kit
    /// (06 section 2.9).
    pub cancelled_by_kit: bool,
}

/// The account's recovery requests whose open verifies against the pinned list: signed by
/// the active kit or one this list had (`Unauthorized` otherwise).
pub(crate) fn requests(api: &Api<'_>, u: &mut Unlocked) -> Result<Vec<RecoveryRequestInfo>, Error> {
    let reqs: RecoveryRequests =
        decode(
            &u.session
                .call(api, "GET", "/v1/recovery/requests", Vec::new())?,
        )?;
    let expect = Expectation {
        suite: SUITE_S1,
        types: &[StatementType::RecoveryStatement],
        log: None,
        genesis_key: None,
    };
    let kits: Vec<Hash> = u
        .list
        .kits
        .iter()
        .map(|k| k.record.sig_pk.key_hash(KeyUsage::KitSigning))
        .collect();
    let mut out = Vec::new();
    for v in reqs.requests.iter() {
        // The open names this account and is signed by one of its kits.
        let Ok(arg_proto::envelope::Verdict::New(c)) =
            arg_proto::envelope::verify(&v.open, &expect, &u.state)
        else {
            continue;
        };
        let t = &c.statement.tbs;
        let ok = matches!(
            RecoveryPayload::from_bytes(&t.payload),
            Ok(RecoveryPayload::Open(o)) if o.request_id == v.state.request_id
                && o.subject_user_id == u.profile.user_id
                && o.device_request_hash == Some(v.request.request_hash())
        );
        if !ok || !kits.contains(&t.signer_key_hash) {
            continue;
        }
        let cancelled_by_kit = v.cancel.as_ref().is_some_and(|b| {
            SignedStatement::from_bytes(b).is_ok_and(|s| kits.contains(&s.tbs.signer_key_hash))
        });
        let state = match v.state.status {
            OPEN if v.state.end_time <= now_ms() => RecoverState::Ready,
            OPEN => RecoverState::Waiting,
            _ => RecoverState::Closed,
        };
        out.push(RecoveryRequestInfo {
            id: v.state.request_id.to_string(),
            device_id: v.request.device_id.to_string(),
            key_storage: v.request.key_storage,
            end_time: v.state.end_time,
            state,
            cancelled_by_kit,
        });
    }
    Ok(out)
}

/// Cancels an open request from this device after a fresh password (06 section 2.9), in a
/// `full` session of this device. Then replace the kit: whoever opened it holds it.
pub(crate) fn cancel_request(
    cfg: &Config,
    api: &Api<'_>,
    u: &mut Unlocked,
    id: &Id,
    pw: &str,
) -> Result<(), Error> {
    let (mut full, _input) = crate::generation::fresh_login(cfg, api, u, pw)?;
    let result = (|| {
        let reqs: RecoveryRequests =
            decode(&full.call(api, "GET", "/v1/recovery/requests", Vec::new())?)?;
        let v = reqs
            .requests
            .iter()
            .find(|v| v.state.request_id == *id && v.state.status == OPEN)
            .ok_or(Error::NotFound)?;
        let cancel = crate::account::sign(
            &mut u.cache,
            &u.device,
            &u.profile.user_id,
            StatementType::RecoveryStatement,
            None,
            vec![u.list.head.clone()],
            RecoveryPayload::Cancel(RecoveryCancel {
                open: v.state.open,
                reason: RecoveryCancelReason::NotTheSubject,
            })
            .to_bytes(),
        )?;
        full.call(
            api,
            "POST",
            "/v1/recovery/requests/cancel",
            RecoveryCancelSubmit {
                cancel: Bytes::new(cancel.to_bytes())?,
            }
            .to_bytes(),
        )?;
        Ok(())
    })();
    full.end(api);
    result
}

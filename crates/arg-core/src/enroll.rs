//! Device enrollment in SAS mode (06 sections 3.4.1 and 3.4.3 to 3.4.5; DESIGN section 4.2):
//! the new device N ([`Pending`]) and the approver E ([`Approval`], held while unlocked).
//!
//! Every step returns at once with the run's progress, so the app polls (or acts on an
//! `Enrollment` push) and a test drives both devices in turn. An aborted run never resumes
//! (06 section 3.4.3, step 6): N starts again with new keys and a new request.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arg_crypto::{Secret, reg};
use arg_platform::{KeyRole, Platform};
use arg_proto::Encode;
use arg_proto::auth::{SessionClass, StepUpOperation};
use arg_proto::envelope::{ChainLink, Checked, Expectation, HeadRef, MemoryState, Verdict, verify};
use arg_proto::keys::{DeviceKeyRef, KeyWrapPayload};
use arg_proto::lifecycle::{
    ApprovalOffer, ENROLLMENT_VERSION, EnrollmentHandover, EnrollmentMode, EnrollmentPurpose,
    EnrollmentRequest, Sas, SasContext, check_reveal, sas_commit,
};
use arg_proto::logs::{
    Detached, DeviceListPayload, DeviceRecord, KeyPossessionTBS, PossessionPurpose, evidence_hash,
};
use arg_proto::registry::{KeyStorage, KeyUsage, LogKind, SUITE_S1, StatementType};
use arg_proto::transport::{
    EnrollmentList, EnrollmentSubmit, EnrollmentView, ErrorCode, ListAppend, OfferMessage,
    PossessionMessage, SasReveal,
};
use arg_proto::types::{Bytes, Hash, Id, List, Set, Signature, Text};

use crate::account;
use crate::devlist;
use crate::generation::{own_inner_box, verify_new};
use crate::keys::{Device, kek_mp, seal_to_device};
use crate::profile::Profile;
use crate::session::{self, Session};
use crate::transport::{Api, Request, decode};
use crate::{Config, Error, Unlocked};

/// The pending session's lifetime: `KEK_mp` is held no longer (02 section 3.3, item 3).
const PENDING: Duration = Duration::from_secs(30 * 60);

fn proto(e: arg_proto::Error) -> Error {
    Error::Protocol(e)
}

/// A device's assurance tier (07 section 2.2) as M2 derives it: from where its keys live. Tier
/// A needs attestation and credential activation, which come with M6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// Hardware and attested (M6).
    A,
    /// Hardware, unattested: TPM or Secure Enclave.
    B,
    /// Software: an OS keystore.
    C,
}

/// The tier of a device whose keys live in `storage`, without attestation.
pub fn tier_of(storage: KeyStorage) -> Tier {
    match storage {
        KeyStorage::Pcp | KeyStorage::Tbs | KeyStorage::Esapi | KeyStorage::SecureEnclave => {
            Tier::B
        }
        _ => Tier::C,
    }
}

/// The new device's progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollProgress {
    /// "Approve on your other device".
    WaitingForApprover,
    /// The other device shows six digits: type them here.
    EnterCode,
    /// "Code accepted": waiting for the other device to add this one.
    WaitingForApproval,
    /// Enrolled and unlocked.
    Done,
}

/// The approver's progress with one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApproveProgress {
    /// Waiting for the new device's reveal (S3).
    WaitingForCode,
    /// Show these six digits. The user types them on the new device, then confirms here that
    /// it shows "Code accepted".
    ShowCode(String),
    /// Waiting for the new device's possession signature.
    WaitingForDevice,
    /// The device is added.
    Done,
}

/// An enrollment request as the approver lists it. `requested_at` and `network` are
/// server-reported (06 section 3.4.2, step 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentRequestInfo {
    /// The request, as hex.
    pub id: String,
    /// The new device, as hex.
    pub device_id: String,
    /// Where its keys live.
    pub key_storage: KeyStorage,
    /// Its tier, derived from `key_storage`.
    pub tier: Tier,
    /// Server time of the request, ms.
    pub requested_at: u64,
    /// The network it came from (an approximate location).
    pub network: String,
}

fn info(v: &EnrollmentView) -> EnrollmentRequestInfo {
    let r = &v.request;
    EnrollmentRequestInfo {
        id: r.request_id.to_string(),
        device_id: r.device_id.to_string(),
        key_storage: r.key_storage,
        tier: tier_of(r.key_storage),
        requested_at: v.created_at,
        network: v.network.as_str().to_string(),
    }
}

fn path(id: &Id, what: &str) -> String {
    format!("/v1/enroll/{id}{what}")
}

// The new device N.

/// N between its request and its handover: holds `KEK_mp` for at most the pending session.
pub(crate) struct Pending {
    email: Text<320>,
    user: Id,
    device: Device,
    kek: Secret<32>,
    session: Session,
    request: EnrollmentRequest,
    request_hash: Hash,
    nonce_n: [u8; 32],
    commit: Hash,
    /// The offer N authenticated (S2) and the run's code.
    offer: Option<(ApprovalOffer, Sas)>,
    /// The user typed the right code.
    accepted: bool,
    /// The head N's latest possession signature names.
    signed_for: Option<HeadRef>,
    started: Instant,
}

/// What a poll found.
pub(crate) enum Polled {
    Progress(EnrollProgress),
    /// The handover statement: E has added this device.
    Handover(Vec<u8>),
}

/// A verified handover (06 section 3.4.5, steps 2 to 4), ready to unlock.
pub(crate) struct Verified {
    pub profile: Profile,
    entries: Vec<Vec<u8>>,
    handover: Checked,
}

/// 06 section 3.4.1: chip keys, the new-device login, the request with its commitment (S1).
pub(crate) fn begin(
    cfg: &Config,
    api: &Api<'_>,
    platform: Arc<Platform>,
    email: Text<320>,
    pw: &str,
) -> Result<Pending, Error> {
    let device_id = crate::rng::id()?;
    let sig = platform.create(&device_id, KeyRole::Signing)?;
    let enc = match platform.create(&device_id, KeyRole::Encryption) {
        Ok(k) => k,
        Err(e) => {
            let _ = platform.delete(&sig);
            return Err(e.into());
        }
    };
    let device = Device {
        platform,
        device_id,
        sig,
        enc,
    };
    match start(cfg, api, &device, &email, pw) {
        Ok((session, kek, request, nonce_n)) => Ok(Pending {
            email,
            user: request.user_id,
            device,
            kek,
            session,
            request_hash: request.request_hash(),
            commit: sas_commit(&request.request_hash(), &nonce_n),
            request,
            nonce_n,
            offer: None,
            accepted: false,
            signed_for: None,
            started: Instant::now(),
        }),
        Err(e) => {
            device.delete();
            Err(e)
        }
    }
}

fn start(
    cfg: &Config,
    api: &Api<'_>,
    device: &Device,
    email: &Text<320>,
    pw: &str,
) -> Result<(Session, Secret<32>, EnrollmentRequest, [u8; 32]), Error> {
    // Step 2.
    let (mut session, export, user) = session::login_new_device(api, cfg, email, device, pw)?;
    let kek = kek_mp(&export, &user)?;
    drop(export);
    // Step 3.
    let request = EnrollmentRequest {
        version: ENROLLMENT_VERSION,
        purpose: EnrollmentPurpose::Enrollment,
        mode: EnrollmentMode::Sas,
        user_id: user,
        request_id: crate::rng::id()?,
        device_id: device.device_id,
        sig_pk: *device.sig.public_key(),
        enc_pk: *device.enc.public_key(),
        key_storage: device.sig.storage(),
        attestation: Bytes::new(Vec::new())?,
    };
    let nonce_n: [u8; 32] = crate::rng::array()?;
    let submit = EnrollmentSubmit {
        commit: Some(sas_commit(&request.request_hash(), &nonce_n)),
        request: request.clone(),
    };
    if let Err(e) = session.call(api, "POST", "/v1/enroll/request", submit.to_bytes()) {
        session.end(api);
        return Err(e);
    }
    Ok((session, kek, request, nonce_n))
}

impl Pending {
    pub fn email(&self) -> &str {
        self.email.as_str()
    }

    pub fn key_storage(&self) -> KeyStorage {
        self.device.sig.storage()
    }

    fn fetch(&mut self, api: &Api<'_>) -> Result<EnrollmentView, Error> {
        if self.started.elapsed() > PENDING {
            return Err(proto(arg_proto::Error::Expired));
        }
        let p = path(&self.request.request_id, "");
        let v: EnrollmentView = decode(&self.session.call(api, "GET", &p, Vec::new())?)?;
        if v.request != self.request {
            return Err(proto(arg_proto::Error::EnrollmentMismatch));
        }
        Ok(v)
    }

    /// N's side of 06 section 3.4.3, step 2 (check the offer, reveal), and of 3.4.4, steps 1
    /// and 2 (possession, and again for a re-offer). Returns the handover once E has stored it.
    pub fn poll(&mut self, api: &Api<'_>) -> Result<Polled, Error> {
        let v = self.fetch(api)?;
        if let Some(h) = v.handover {
            return Ok(Polled::Handover(h.into_vec()));
        }
        let Some(m) = v.offer else {
            return Ok(Polled::Progress(EnrollProgress::WaitingForApprover));
        };
        let Some((first, _)) = self.offer.clone() else {
            // S2, then S3.
            m.offer.check_for(&self.request)?;
            if v.offers != 1 || m.offer_tag.is_some() {
                return Err(proto(arg_proto::Error::EnrollmentMismatch));
            }
            let nonce_e = m.nonce_e.ok_or(proto(arg_proto::Error::Malformed))?;
            let ctx = SasContext {
                request_hash: self.request_hash,
                commit: self.commit,
                offer: m.offer.clone(),
            };
            let sas = Sas::derive(&self.nonce_n, &nonce_e, &ctx)?;
            let p = path(&self.request.request_id, "/reveal");
            let reveal = SasReveal {
                nonce_n: self.nonce_n,
            };
            self.session.call(api, "POST", &p, reveal.to_bytes())?;
            self.offer = Some((m.offer, sas));
            return Ok(Polled::Progress(EnrollProgress::EnterCode));
        };
        if !self.accepted {
            return Ok(Polled::Progress(EnrollProgress::EnterCode));
        }
        if self.signed_for.as_ref() != Some(&m.offer.subject_head) {
            if m.offer != first {
                m.offer.check_reoffer(&first, m.activation.is_some())?;
            }
            self.possess(api, &m.offer)?;
        }
        Ok(Polled::Progress(EnrollProgress::WaitingForApproval))
    }

    /// 06 section 3.4.3, step 4: the digits typed on N, compared in constant time. A mismatch
    /// is `SasMismatch` and ends the run. A match signs possession (3.4.4, step 1).
    pub fn enter_code(&mut self, api: &Api<'_>, typed: &str) -> Result<EnrollProgress, Error> {
        let Some((offer, sas)) = self.offer.clone() else {
            return Err(Error::WrongState);
        };
        if !self.accepted {
            if !sas.matches(typed) {
                return Err(proto(arg_proto::Error::SasMismatch));
            }
            self.accepted = true;
        }
        if self.signed_for.is_none() {
            self.possess(api, &offer)?;
        }
        Ok(EnrollProgress::WaitingForApproval)
    }

    /// 06 section 3.4.4, step 1: U's list from the offer's anchor to its head, the approver
    /// active there with the offered key, then the possession signature over that head.
    fn possess(&mut self, api: &Api<'_>, offer: &ApprovalOffer) -> Result<(), Error> {
        let user = self.user;
        let entries = devlist::fetch(&mut self.session, api, &user)?;
        let head = &offer.subject_head;
        let upto = usize::try_from(head.seq)
            .ok()
            .and_then(|s| entries.get(..=s))
            .ok_or(proto(arg_proto::Error::RolledBack))?;
        let mut state = MemoryState::default();
        let (list, _) = devlist::replay_from(&offer.subject_anchor, &user, upto, &mut state)?;
        if list.head != *head {
            return Err(proto(arg_proto::Error::Fork));
        }
        list.active_device(&offer.approver_device_id)
            .filter(|d| {
                d.record.sig_pk.key_hash(KeyUsage::DeviceSigning) == offer.approver_key_hash
            })
            .ok_or(proto(arg_proto::Error::EnrollmentMismatch))?;
        let tbs = KeyPossessionTBS {
            suite: SUITE_S1,
            purpose: PossessionPurpose::Device,
            user_id: user,
            slot_id: self.device.device_id,
            sig_pk: self.request.sig_pk,
            enc_pk: self.request.enc_pk,
            introducer: offer.approver_key_hash,
            prev: head.entry_hash,
        };
        let possession = Signature(self.device.sign(reg::SIG_KEY_POSSESSION, &tbs.to_bytes())?);
        let m = PossessionMessage {
            prev: head.entry_hash,
            possession,
            activation_response: None,
        };
        let p = path(&self.request.request_id, "/possession");
        self.session.call(api, "POST", &p, m.to_bytes())?;
        self.signed_for = Some(head.clone());
        Ok(())
    }

    /// 06 section 3.4.5, steps 2 to 4, in the session the server upgraded to `full`: U's list
    /// from the authenticated anchor, the handover by 00 section 7.4 and 06's checks, and the
    /// profile that pins the anchor. A failure leaves N pending.
    pub fn verify_handover(
        &mut self,
        cfg: &Config,
        api: &Api<'_>,
        bytes: &[u8],
    ) -> Result<Verified, Error> {
        let user = self.user;
        let (offer, _) = self.offer.clone().ok_or(Error::WrongState)?;
        let entries = devlist::fetch(&mut self.session, api, &user)?;
        let mut state = MemoryState::default();
        let (list, _) = devlist::replay_from(&offer.subject_anchor, &user, &entries, &mut state)?;
        let expect = Expectation {
            suite: SUITE_S1,
            types: &[StatementType::EnrollmentHandover],
            log: None,
            genesis_key: None,
        };
        let Verdict::New(hc) = verify(bytes, &expect, &state)? else {
            return Err(proto(arg_proto::Error::Duplicate));
        };
        let (h, _head) = EnrollmentHandover::check(
            &hc.statement.tbs,
            &self.request,
            &offer.approver_device_id,
            &list,
            &state,
        )?;
        // Step 3: no organizations in M2, so no roster pins. Admin approval (3.4.6) is M6's.
        if h.ak_wrap_deferred {
            return Err(Error::Unsupported);
        }
        let vault_head = h
            .vault_heads
            .iter()
            .find(|v| v.log_kind == LogKind::VaultLog)
            .cloned()
            .ok_or(proto(arg_proto::Error::Malformed))?;
        let profile = Profile {
            deployment_id: Text::new(cfg.deployment_id.clone())?,
            email: self.email.clone(),
            user_id: user,
            device_id: self.device.device_id,
            key_storage: self.device.sig.storage(),
            sig_ref: Bytes::new(self.device.sig.reference().to_vec())?,
            sig_pk: *self.device.sig.public_key(),
            enc_ref: Bytes::new(self.device.enc.reference().to_vec())?,
            enc_pk: *self.device.enc.public_key(),
            anchor: offer.subject_anchor,
            personal_vault: vault_head.log_id,
            // Step 4, and 05 section 3.16, case 1.
            vault_pin: Some(vault_head),
        };
        Ok(Verified {
            profile,
            entries,
            handover: *hc,
        })
    }

    /// 06 section 3.4.5, step 5: the device wrap opened with `KEK_mp`, then 02 section 3.2,
    /// C10 to C12, as for an online unlock; the handover is kept with the pinned state.
    pub fn finish(self, api: &Api<'_>, dir: &Path, v: Verified) -> Result<Unlocked, Error> {
        let Pending {
            device,
            kek,
            session,
            ..
        } = self;
        let mut u =
            crate::unlock::finish(api, dir, v.profile, device, session, kek, &v.entries, true)?;
        u.clone_alert |= account::store(&mut u.cache, &u.device.sig_hash(), &[&v.handover])?;
        u.state.accept(&v.handover);
        Ok(u)
    }

    /// `KEK_mp`, for the lock scan's hook only.
    #[cfg(feature = "lock-scan")]
    pub fn scan_key(&self) -> &[u8; 32] {
        self.kek.expose()
    }

    /// Ends the run: the request is closed, the session ended, `KEK_mp` and the chip keys
    /// destroyed.
    pub fn abort(self, api: &Api<'_>) {
        api.farewell(self.close());
    }

    /// Destroys `KEK_mp`, the session's keys and the chip keys, and returns the requests that
    /// tell the server.
    pub fn close(mut self) -> Vec<Request> {
        let p = path(&self.request.request_id, "/cancel");
        let cancel = self.session.request("POST", &p, Vec::new(), None).ok();
        let end = self.session.last_request();
        self.device.delete();
        cancel.into_iter().chain(end).collect()
    }
}

// The approver E.

/// One request this device is approving.
#[derive(Clone)]
pub(crate) struct Approval {
    id: Id,
    request: EnrollmentRequest,
    request_hash: Hash,
    commit: Hash,
    /// The offer of S2, which the code binds.
    first: ApprovalOffer,
    /// The latest offer or re-offer.
    current: ApprovalOffer,
    nonce_e: [u8; 32],
    sas: Option<Sas>,
}

fn view(api: &Api<'_>, u: &mut Unlocked, id: &Id) -> Result<EnrollmentView, Error> {
    decode(&u.session.call(api, "GET", &path(id, ""), Vec::new())?)
}

fn index(u: &Unlocked, id: &Id) -> Result<usize, Error> {
    u.approvals
        .iter()
        .position(|a| a.id == *id)
        .ok_or(Error::NotFound)
}

/// The user's open requests (06 section 3.4.3, step 1).
pub(crate) fn requests(
    api: &Api<'_>,
    u: &mut Unlocked,
) -> Result<Vec<EnrollmentRequestInfo>, Error> {
    let l: EnrollmentList = decode(&u.session.call(api, "GET", "/v1/enroll", Vec::new())?)?;
    Ok(l.requests.iter().map(info).collect())
}

/// 06 section 3.4.2, steps 1 and 4 to 7, in SAS mode (3.4.3, step 1): a fresh password, the
/// list refreshed, the request checked, then the offer with `nonce_e` (S2).
pub(crate) fn begin_approval(
    cfg: &Config,
    api: &Api<'_>,
    u: &mut Unlocked,
    id: &Id,
    pw: &str,
) -> Result<EnrollmentRequestInfo, Error> {
    let user = u.profile.user_id;
    // Step 1: a fresh login also makes step-up 0x0009 possible (02 section 2.5.1).
    let input = crate::password::input(&user, cfg, pw)?;
    let (fresh, _export) = session::login(
        api,
        cfg,
        &user,
        &u.device,
        SessionClass::Full,
        false,
        &input,
    )?;
    drop(input);
    std::mem::replace(&mut u.session, fresh).end(api);
    devlist::advance(api, u)?;
    if u.ak.generation != u.list.current().generation {
        return Err(Error::AwaitingWrap);
    }
    let v = view(api, u, id)?;
    if v.offers != 0 || v.request.request_id != *id {
        return Err(Error::WrongState);
    }
    // Step 4.
    v.request.check(EnrollmentPurpose::Enrollment, &u.list)?;
    if v.request.mode != EnrollmentMode::Sas {
        return Err(Error::Unsupported);
    }
    let commit = v.commit.ok_or(proto(arg_proto::Error::Malformed))?;
    if u.vault.is_none() {
        u.open_vault(api)?;
    }
    // Step 7.
    let offer = ApprovalOffer {
        purpose: EnrollmentPurpose::Enrollment,
        request_hash: v.request.request_hash(),
        subject_user_id: user,
        subject_anchor: u.profile.anchor,
        subject_head: u.list.head.clone(),
        approver_user_id: user,
        approver_anchor: u.profile.anchor,
        approver_device_id: u.device.device_id,
        approver_key_hash: u.device.sig_hash(),
        designation_org: None,
    };
    let nonce_e: [u8; 32] = crate::rng::array()?;
    let m = OfferMessage {
        offer: offer.clone(),
        nonce_e: Some(nonce_e),
        offer_tag: None,
        activation: None,
    };
    u.session
        .call(api, "POST", &path(id, "/offer"), m.to_bytes())?;
    u.approvals.retain(|a| a.id != *id);
    u.approvals.push(Approval {
        id: *id,
        request_hash: v.request.request_hash(),
        request: v.request.clone(),
        commit,
        first: offer.clone(),
        current: offer,
        nonce_e,
        sas: None,
    });
    Ok(info(&v))
}

/// 06 section 3.4.3, steps 3 and 4 on E: N's reveal against its commitment (`SasMismatch`),
/// then the six digits to show.
pub(crate) fn approval_status(
    api: &Api<'_>,
    u: &mut Unlocked,
    id: &Id,
) -> Result<ApproveProgress, Error> {
    let i = index(u, id)?;
    if let Some(sas) = u.approvals[i].sas {
        return Ok(ApproveProgress::ShowCode(sas.text()));
    }
    let v = view(api, u, id)?;
    let a = &mut u.approvals[i];
    let Some(nonce_n) = v.nonce_n else {
        return Ok(ApproveProgress::WaitingForCode);
    };
    check_reveal(&a.commit, &a.request_hash, &nonce_n)?;
    let ctx = SasContext {
        request_hash: a.request_hash,
        commit: a.commit,
        offer: a.first.clone(),
    };
    let sas = Sas::derive(&nonce_n, &a.nonce_e, &ctx)?;
    a.sas = Some(sas);
    Ok(ApproveProgress::ShowCode(sas.text()))
}

/// 06 section 3.4.3, step 5 and 3.4.4, steps 2 to 4 on E: the user saw "Code accepted" on N.
/// With N's possession signature over the current head, `add_device`, N's wrap and the
/// handover go in one append (step-up `0x0009`). On `conflict`: replay, recheck, re-offer.
pub(crate) fn confirm_approval(
    cfg: &Config,
    api: &Api<'_>,
    u: &mut Unlocked,
    id: &Id,
) -> Result<ApproveProgress, Error> {
    let i = index(u, id)?;
    if u.approvals[i].sas.is_none() {
        return Err(Error::WrongState);
    }
    let v = view(api, u, id)?;
    let a = u.approvals[i].clone();
    let Some(p) = v
        .possession
        .filter(|p| p.prev == a.current.subject_head.entry_hash)
    else {
        return Ok(ApproveProgress::WaitingForDevice);
    };
    if a.current.subject_head != u.list.head {
        return reoffer(api, u, i);
    }
    match append(cfg, api, u, &a, p.possession) {
        Ok(()) => {
            u.approvals.remove(i);
            Ok(ApproveProgress::Done)
        }
        Err(Error::Server(ErrorCode::Conflict)) => {
            devlist::advance(api, u)?;
            reoffer(api, u, i)
        }
        Err(e) => Err(e),
    }
}

/// 06 section 3.4.4, step 2, after `conflict`: the request rechecked on the new head and the
/// offer sent again with only `subject_head` changed, without `nonce_e` or a challenge.
fn reoffer(api: &Api<'_>, u: &mut Unlocked, i: usize) -> Result<ApproveProgress, Error> {
    let a = u.approvals[i].clone();
    a.request.check(EnrollmentPurpose::Enrollment, &u.list)?;
    let mut offer = a.first.clone();
    offer.subject_head = u.list.head.clone();
    let m = OfferMessage {
        offer: offer.clone(),
        nonce_e: None,
        offer_tag: None,
        activation: None,
    };
    u.session
        .call(api, "POST", &path(&a.id, "/offer"), m.to_bytes())?;
    u.approvals[i].current = offer;
    Ok(ApproveProgress::WaitingForDevice)
}

/// The append of 06 section 3.4.4, steps 2 to 4, verified locally first (00 section 7.3,
/// step 5): `add_device` (possession checked by the replay: `BadPossession`), N's kind
/// `0x0001` wrap of `AK_n` from this device's inner box, and the handover, both observing the
/// new head.
fn append(
    cfg: &Config,
    api: &Api<'_>,
    u: &mut Unlocked,
    a: &Approval,
    possession: Signature,
) -> Result<(), Error> {
    let user = u.profile.user_id;
    let q = &a.request;
    let record = DeviceRecord {
        device_id: q.device_id,
        sig_pk: q.sig_pk,
        enc_pk: q.enc_pk,
        key_storage: q.key_storage,
        attestation_hash: evidence_hash(&q.attestation),
        possession,
    };
    let entry = account::sign(
        &mut u.cache,
        &u.device,
        &user,
        StatementType::DeviceListEntry,
        Some(ChainLink {
            log_kind: LogKind::DeviceList,
            log_id: user,
            seq: u.list.head.seq + 1,
            prev: u.list.head.entry_hash,
        }),
        Vec::new(),
        DeviceListPayload::AddDevice { device: record }.to_bytes(),
    )?;
    let entry_bytes = entry.to_bytes();
    let mut st = u.state.clone();
    let ec = verify_new(
        &entry_bytes,
        &Expectation {
            suite: SUITE_S1,
            types: &[StatementType::DeviceListEntry],
            log: Some((LogKind::DeviceList, user)),
            genesis_key: None,
        },
        &st,
    )?;
    let mut next = u.list.clone();
    next.apply(&ec)?;
    st.add_device(&user, &q.device_id, &q.sig_pk);
    st.accept(&ec);

    // Step 3.
    let (r, inner) = own_inner_box(u)?;
    let dref = DeviceKeyRef {
        user_id: user,
        device_id: q.device_id,
        key_hash: q.enc_pk.key_hash(KeyUsage::DeviceEncryption),
    };
    let body = seal_to_device(&r, &inner, dref, &q.enc_pk)?;
    let wrap = account::sign(
        &mut u.cache,
        &u.device,
        &user,
        StatementType::KeyWrap,
        None,
        vec![next.head.clone()],
        KeyWrapPayload {
            body: body.clone(),
            grant_id: None,
        }
        .to_bytes(),
    )?;
    let wrap_bytes = wrap.to_bytes();
    let wc = verify_new(
        &wrap_bytes,
        &Expectation {
            suite: SUITE_S1,
            types: &[StatementType::KeyWrap],
            log: None,
            genesis_key: None,
        },
        &st,
    )?;
    next.check_ak_wrap(&wc.statement.tbs, &body)?;
    st.accept(&wc);

    // Step 4.
    let vault_heads = u
        .vault
        .as_ref()
        .map(|v| vec![v.state.head.clone()])
        .unwrap_or_default();
    let handover = account::sign(
        &mut u.cache,
        &u.device,
        &user,
        StatementType::EnrollmentHandover,
        None,
        vec![next.head.clone()],
        EnrollmentHandover {
            new_device_id: q.device_id,
            request_hash: a.request_hash,
            rosters: Set::default(),
            vault_heads: Set::new(vault_heads)?,
            ak_wrap_deferred: false,
        }
        .to_bytes(),
    )?;
    let handover_bytes = handover.to_bytes();
    let hc = verify_new(
        &handover_bytes,
        &Expectation {
            suite: SUITE_S1,
            types: &[StatementType::EnrollmentHandover],
            log: None,
            genesis_key: None,
        },
        &st,
    )?;
    st.accept(&hc);

    let path = format!("/v1/devices/{user}/append");
    let body = ListAppend {
        entry: Bytes::new(entry_bytes)?,
        detached: Detached {
            wraps: None,
            evidence: (!q.attestation.is_empty()).then(|| q.attestation.clone()),
        },
        wraps: List::new(vec![Bytes::new(wrap_bytes)?])?,
        handover: Some(Bytes::new(handover_bytes)?),
    }
    .to_bytes();
    u.session.step_up(
        api,
        cfg,
        &u.device,
        &user,
        StepUpOperation::ApproveEnrollment,
        &path,
        body,
    )?;
    u.clone_alert |= account::store(&mut u.cache, &u.device.sig_hash(), &[&ec, &wc, &hc])?;
    u.state = st;
    u.list = next;
    Ok(())
}

/// Ends this device's part in a run and closes it on the server.
pub(crate) fn cancel_approval(api: &Api<'_>, u: &mut Unlocked, id: &Id) {
    u.approvals.retain(|a| a.id != *id);
    let _ = u
        .session
        .call(api, "POST", &path(id, "/cancel"), Vec::new());
}

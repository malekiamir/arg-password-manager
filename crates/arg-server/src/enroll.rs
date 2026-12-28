//! Device enrollment (spec 06 sections 3.4 and 4.2; 02 section 3.3): the relay between a
//! `pending_device` session's request and the user's `full` sessions, and
//! `POST /v1/devices/{user}/append` for `add_device` with step-up `0x0009` (03 section 4.2),
//! which stores the entry, the new device's wrap and the handover, and upgrades the pending
//! session to `full`. The same endpoint takes `remove_device` (revoke.rs).
//!
//! The relay never vouches for anything: the SAS run and the signed statements carry the
//! authenticity (06 section 4.3). The server binds the unsigned request to the session that
//! submits it and keeps the order S1, S2, S3 of 06 section 2.4.

use arg_proto::auth::{SessionClass, StepUpOperation};
use arg_proto::envelope::SignedStatement;
use arg_proto::lifecycle::{
    ENROLLMENT_VERSION, EnrollmentHandover, EnrollmentMode, EnrollmentPurpose, EnrollmentRequest,
};
use arg_proto::logs::DeviceListPayload;
use arg_proto::registry::{LogKind, StatementType};
use arg_proto::transport::{
    EnrollmentList, EnrollmentSubmit, EnrollmentView, ErrorCode, ListAppend, OfferMessage,
    PossessionMessage, PushKind, SasReveal,
};
use arg_proto::types::{Bytes, Hash, Id, List, Text};
use arg_proto::{Decode, Encode};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};

use crate::db::{self, NewEntry, Tx};
use crate::error::ApiError;
use crate::limits::{self, Bucket, Net};
use crate::login::decode;
use crate::rereg::{check_wrap, code, conflict, encoded, lock_account, store_wrap};
use crate::session::{Authed, Peer};
use crate::signup::dup;
use crate::state::{AppState, SessionView, now_ms};
use crate::vaults::path_id;
use crate::verify::{View, check};

/// A handover is kept this long after approval (06 section 4.1).
const HANDOVER_KEEP_MS: i64 = 24 * 60 * 60 * 1000;

const COLUMNS: &str = "request_id, user_id, origin, request, request_hash, sas_commit, network,
    created_at, approver, offer, offers, nonce_n, possession, handover";

fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

/// One enrollment run as stored.
struct Run {
    request_id: Id,
    user_id: Id,
    origin: Vec<u8>,
    request: EnrollmentRequest,
    request_hash: Hash,
    commit: Option<Hash>,
    network: String,
    created_at: i64,
    approver: Option<Id>,
    offer: Option<OfferMessage>,
    offers: u32,
    nonce_n: Option<[u8; 32]>,
    possession: Option<PossessionMessage>,
    handover: Option<Vec<u8>>,
}

fn id_of(b: Vec<u8>) -> Result<Id, ApiError> {
    let a: [u8; 16] = b.try_into().map_err(|_| code(ErrorCode::Unavailable))?;
    Id::new(a).map_err(|_| code(ErrorCode::Unavailable))
}

fn arr32(b: Vec<u8>) -> Result<[u8; 32], ApiError> {
    b.try_into().map_err(|_| code(ErrorCode::Unavailable))
}

impl Run {
    fn from_row(row: &PgRow) -> Result<Self, ApiError> {
        let opt = |name: &str| -> Result<Option<Vec<u8>>, ApiError> { Ok(row.try_get(name)?) };
        Ok(Self {
            request_id: id_of(row.try_get("request_id")?)?,
            user_id: id_of(row.try_get("user_id")?)?,
            origin: row.try_get("origin")?,
            request: EnrollmentRequest::from_bytes(&row.try_get::<Vec<u8>, _>("request")?)?,
            request_hash: Hash(arr32(row.try_get("request_hash")?)?),
            commit: opt("sas_commit")?.map(arr32).transpose()?.map(Hash),
            network: row.try_get("network")?,
            created_at: row.try_get("created_at")?,
            approver: opt("approver")?.map(id_of).transpose()?,
            offer: opt("offer")?
                .map(|b| OfferMessage::from_bytes(&b))
                .transpose()?,
            offers: u32::try_from(row.try_get::<i32, _>("offers")?).unwrap_or(0),
            nonce_n: opt("nonce_n")?.map(arr32).transpose()?,
            possession: opt("possession")?
                .map(|b| PossessionMessage::from_bytes(&b))
                .transpose()?,
            handover: opt("handover")?,
        })
    }

    fn view(&self) -> Result<EnrollmentView, ApiError> {
        Ok(EnrollmentView {
            request: self.request.clone(),
            commit: self.commit,
            created_at: u64::try_from(self.created_at).unwrap_or(0),
            network: Text::new(self.network.clone())?,
            offer: self.offer.clone(),
            offers: self.offers,
            nonce_n: self.nonce_n,
            possession: self.possession.clone(),
            handover: self.handover.clone().map(Bytes::new).transpose()?,
        })
    }

    /// The request's own session, before or after its upgrade.
    fn own(&self, s: &SessionView) -> bool {
        self.origin[..] == s.origin[..]
    }

    /// The relay's audience: the request's session and the user's `full` sessions (06 section
    /// 4.2).
    fn readable(&self, s: &SessionView) -> bool {
        self.own(s) || (s.class == SessionClass::Full && s.user_id == self.user_id)
    }
}

/// An open run that has not expired; with `lock`, locked until the transaction ends.
async fn load(conn: &mut PgConnection, id: &Id, now: i64, lock: bool) -> Result<Run, ApiError> {
    let sql = format!(
        "SELECT {COLUMNS} FROM enrollments WHERE request_id = $1 AND NOT closed
         AND expires_at > $2{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&id.as_bytes()[..])
        .bind(now)
        .fetch_optional(conn)
        .await?
        .ok_or(code(ErrorCode::NotFound))?;
    Run::from_row(&row)
}

async fn notify(tx: &mut Tx, user: &Id, request: &Id, now: i64) -> Result<(), ApiError> {
    crate::push::enqueue(tx, user, PushKind::Enrollment, Some(*request), 0, None, now).await?;
    Ok(())
}

/// `POST /v1/enroll/request` (06 section 3.4.1, step 3; 02 section 3.3, item 3): accepted only
/// with purpose 1, the session's user and device, `sig_pk` the session's `candidate_key`, keys
/// and `device_id` unseen in the list, and in SAS mode a commitment (S1). One per session.
pub(crate) async fn submit(
    State(st): State<AppState>,
    Peer(ip): Peer,
    a: Authed,
) -> Result<Response, ApiError> {
    let s = &a.session;
    if s.class != SessionClass::PendingDevice {
        return Err(code(ErrorCode::Unauthorized));
    }
    let m: EnrollmentSubmit = decode(&a.body)?;
    let r = &m.request;
    if r.version != ENROLLMENT_VERSION {
        return Err(code(ErrorCode::Malformed));
    }
    if r.purpose != EnrollmentPurpose::Enrollment
        || r.user_id != s.user_id
        || r.device_id != s.device_id
        || Some(r.sig_pk) != s.candidate_key
    {
        return Err(code(ErrorCode::Unauthorized));
    }
    match (r.mode, &m.commit) {
        (EnrollmentMode::Sas, Some(_)) | (EnrollmentMode::Qr, None) => {}
        _ => return Err(code(ErrorCode::Malformed)),
    }
    let now = now_ms();
    let mut tx = st.db().begin().await?;
    lock_account(&mut tx, &s.user_id).await?;
    let mut view = View::default();
    let list = crate::devlist::load(&mut tx, &s.user_id, &mut view).await?;
    if r.sig_pk == r.enc_pk
        || list.id_seen(&r.device_id)
        || list.key_seen(&r.sig_pk)
        || list.key_seen(&r.enc_pk)
    {
        return Err(code(ErrorCode::Duplicate));
    }
    sqlx::query(
        "INSERT INTO enrollments (request_id, user_id, origin, device_id, request, request_hash,
             sas_commit, network, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&r.request_id.as_bytes()[..])
    .bind(&s.user_id.as_bytes()[..])
    .bind(&s.origin[..])
    .bind(&r.device_id.as_bytes()[..])
    .bind(r.to_bytes())
    .bind(&r.request_hash().0[..])
    .bind(m.commit.map(|c| c.0.to_vec()))
    .bind(Net::label(ip))
    .bind(now)
    .bind(a.expires_at)
    .execute(&mut *tx)
    .await
    .map_err(dup)?;
    notify(&mut tx, &s.user_id, &r.request_id, now).await?;
    tx.commit().await?;
    st.wake_outbox();
    Ok(no_content())
}

/// `GET /v1/enroll`: the user's open requests, for an approver (06 section 3.4.3, step 1).
pub(crate) async fn list(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    let s = &a.session;
    if s.class != SessionClass::Full {
        return Err(code(ErrorCode::Unauthorized));
    }
    let sql = format!(
        "SELECT {COLUMNS} FROM enrollments WHERE user_id = $1 AND NOT closed
         AND handover IS NULL AND expires_at > $2 ORDER BY created_at LIMIT 8"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&s.user_id.as_bytes()[..])
        .bind(now_ms())
        .fetch_all(st.db())
        .await?;
    let v = rows
        .iter()
        .map(|r| Run::from_row(r).and_then(|r| r.view()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(encoded(&EnrollmentList {
        requests: List::new(v)?,
    }))
}

/// `GET /v1/enroll/{request}`.
pub(crate) async fn get(
    State(st): State<AppState>,
    Path(id): Path<String>,
    a: Authed,
) -> Result<Response, ApiError> {
    let id = path_id(&id)?;
    let mut conn = st.db().acquire().await?;
    let r = load(&mut conn, &id, now_ms(), false).await?;
    if !r.readable(&a.session) {
        return Err(code(ErrorCode::NotFound));
    }
    Ok(encoded(&r.view()?))
}

/// `POST /v1/enroll/{request}/offer` (S2, or a re-offer after `conflict`): from a `full`
/// session of the user, naming itself as the approver. The first offer counts one SAS run
/// (06 section 4.2: 3 per 24 hours). A re-offer comes from the same device, after S3, without
/// `nonce_e` or an `ActivationChallenge` (06 section 3.4.4, step 2), and voids the possession
/// signed for the old head.
pub(crate) async fn offer(
    State(st): State<AppState>,
    Path(id): Path<String>,
    a: Authed,
) -> Result<Response, ApiError> {
    let s = &a.session;
    if s.class != SessionClass::Full {
        return Err(code(ErrorCode::Unauthorized));
    }
    let id = path_id(&id)?;
    let m: OfferMessage = decode(&a.body)?;
    let o = &m.offer;
    let now = now_ms();
    let mut tx = st.db().begin().await?;
    let r = load(&mut tx, &id, now, true).await?;
    if r.user_id != s.user_id {
        return Err(code(ErrorCode::NotFound));
    }
    if r.handover.is_some() {
        return Err(code(ErrorCode::Unauthorized));
    }
    if o.purpose != EnrollmentPurpose::Enrollment
        || o.request_hash != r.request_hash
        || o.subject_user_id != s.user_id
        || o.approver_user_id != s.user_id
        || o.approver_device_id != s.device_id
    {
        return Err(code(ErrorCode::Integrity));
    }
    let sas = r.request.mode == EnrollmentMode::Sas;
    if r.offers == 0 {
        if sas != m.nonce_e.is_some() || sas == m.offer_tag.is_some() {
            return Err(code(ErrorCode::Malformed));
        }
        if sas {
            let user = s.user_id.as_bytes();
            limits::lock(&mut tx, &[(Bucket::SasRun, &user[..])]).await?;
            if limits::count(&mut tx, Bucket::SasRun, &user[..], now).await?
                >= st.config().limits.sas_runs_per_day
            {
                return Err(code(ErrorCode::RateLimited));
            }
            limits::record(&mut tx, Bucket::SasRun, &user[..], now).await?;
        }
        sqlx::query(
            "UPDATE enrollments SET approver = $2, offer = $3, offers = 1 WHERE request_id = $1",
        )
        .bind(&id.as_bytes()[..])
        .bind(&s.device_id.as_bytes()[..])
        .bind(m.to_bytes())
        .execute(&mut *tx)
        .await?;
    } else {
        if r.approver != Some(s.device_id) || (sas && r.nonce_n.is_none()) {
            return Err(code(ErrorCode::Unauthorized));
        }
        if m.nonce_e.is_some() || m.activation.is_some() || sas == m.offer_tag.is_some() {
            return Err(code(ErrorCode::Malformed));
        }
        sqlx::query(
            "UPDATE enrollments SET offer = $2, offers = offers + 1, possession = NULL
             WHERE request_id = $1",
        )
        .bind(&id.as_bytes()[..])
        .bind(m.to_bytes())
        .execute(&mut *tx)
        .await?;
    }
    notify(&mut tx, &s.user_id, &id, now).await?;
    tx.commit().await?;
    st.wake_outbox();
    Ok(no_content())
}

/// The request's own `pending_device` session, on an open run.
async fn own_run(tx: &mut Tx, a: &Authed, id: &Id, now: i64) -> Result<Run, ApiError> {
    if a.session.class != SessionClass::PendingDevice {
        return Err(code(ErrorCode::Unauthorized));
    }
    let r = load(tx, id, now, true).await?;
    if !r.own(&a.session) {
        return Err(code(ErrorCode::NotFound));
    }
    if r.offers == 0 || r.handover.is_some() {
        return Err(code(ErrorCode::Unauthorized));
    }
    Ok(r)
}

/// `POST /v1/enroll/{request}/reveal` (S3): once, after S2, in SAS mode.
pub(crate) async fn reveal(
    State(st): State<AppState>,
    Path(id): Path<String>,
    a: Authed,
) -> Result<Response, ApiError> {
    let id = path_id(&id)?;
    let m: SasReveal = decode(&a.body)?;
    let now = now_ms();
    let mut tx = st.db().begin().await?;
    let r = own_run(&mut tx, &a, &id, now).await?;
    if r.request.mode != EnrollmentMode::Sas || r.nonce_n.is_some() {
        return Err(code(ErrorCode::Unauthorized));
    }
    sqlx::query("UPDATE enrollments SET nonce_n = $2 WHERE request_id = $1")
        .bind(&id.as_bytes()[..])
        .bind(&m.nonce_n[..])
        .execute(&mut *tx)
        .await?;
    notify(&mut tx, &r.user_id, &id, now).await?;
    tx.commit().await?;
    st.wake_outbox();
    Ok(no_content())
}

/// `POST /v1/enroll/{request}/possession` (06 section 3.4.4, step 1): after S3 in SAS mode;
/// a later one replaces it (re-offer).
pub(crate) async fn possession(
    State(st): State<AppState>,
    Path(id): Path<String>,
    a: Authed,
) -> Result<Response, ApiError> {
    let id = path_id(&id)?;
    let m: PossessionMessage = decode(&a.body)?;
    let now = now_ms();
    let mut tx = st.db().begin().await?;
    let r = own_run(&mut tx, &a, &id, now).await?;
    if r.request.mode == EnrollmentMode::Sas && r.nonce_n.is_none() {
        return Err(code(ErrorCode::Unauthorized));
    }
    sqlx::query("UPDATE enrollments SET possession = $2 WHERE request_id = $1")
        .bind(&id.as_bytes()[..])
        .bind(m.to_bytes())
        .execute(&mut *tx)
        .await?;
    notify(&mut tx, &r.user_id, &id, now).await?;
    tx.commit().await?;
    st.wake_outbox();
    Ok(no_content())
}

/// `POST /v1/enroll/{request}/cancel`: by either side, terminally (06 section 3.4.3, step 6:
/// an aborted run never resumes).
pub(crate) async fn cancel(
    State(st): State<AppState>,
    Path(id): Path<String>,
    a: Authed,
) -> Result<Response, ApiError> {
    let id = path_id(&id)?;
    let now = now_ms();
    let mut tx = st.db().begin().await?;
    let r = load(&mut tx, &id, now, true).await?;
    if !r.readable(&a.session) {
        return Err(code(ErrorCode::NotFound));
    }
    if r.handover.is_some() {
        return Err(code(ErrorCode::Unauthorized));
    }
    sqlx::query("UPDATE enrollments SET closed = TRUE WHERE request_id = $1")
        .bind(&id.as_bytes()[..])
        .execute(&mut *tx)
        .await?;
    notify(&mut tx, &r.user_id, &id, now).await?;
    tx.commit().await?;
    st.wake_outbox();
    Ok(no_content())
}

/// `POST /v1/devices/{user}/append` (03 section 4.2) in a `full` session. In M2 so far only
/// `add_device`, with step-up `0x0009`, for an open SAS or QR run whose request carries the
/// entry's exact keys; with exactly one kind `0x0001` wrap of the current generation to the new
/// device and the handover, both naming the new head (06 section 3.4.4, steps 2 to 4). Then the
/// request's pending session becomes `full` (02 section 3.3, item 4). Removal and kit
/// replacement come with WP6 and WP7.
pub(crate) async fn append(
    State(st): State<AppState>,
    Path(user): Path<String>,
    a: Authed,
) -> Result<Response, ApiError> {
    let user = path_id(&user)?;
    let s = &a.session;
    if s.class != SessionClass::Full || s.user_id != user {
        return Err(code(ErrorCode::NotFound));
    }
    let req: ListAppend = decode(&a.body)?;
    let entry = SignedStatement::from_bytes(&req.entry)?;
    let device = match DeviceListPayload::from_bytes(&entry.tbs.payload)? {
        DeviceListPayload::AddDevice { device } => device,
        DeviceListPayload::RemoveDevice { device_id, .. } => {
            return crate::revoke::remove(&st, &a, user, &req, &entry, device_id).await;
        }
        DeviceListPayload::ReplaceRecoveryKit { .. } => {
            return crate::recovery::replace_kit(&st, &a, user, &req, &entry).await;
        }
        _ => return Err(code(ErrorCode::Unauthorized)),
    };
    a.step_up_operation()
        .filter(|op| *op == StepUpOperation::ApproveEnrollment)
        .ok_or(code(ErrorCode::StepUpRequired))?;
    a.step_up(&st, StepUpOperation::ApproveEnrollment).await?;
    let handover_bytes = req.handover.as_ref().ok_or(code(ErrorCode::Malformed))?;
    let mut incoming = vec![entry.clone(), SignedStatement::from_bytes(handover_bytes)?];
    for w in req.wraps.iter() {
        incoming.push(SignedStatement::from_bytes(w)?);
    }

    let now = now_ms();
    let mut tx = st.db().begin().await?;
    lock_account(&mut tx, &user).await?;
    let mut view = View::default();
    let mut list = crate::devlist::load(&mut tx, &user, &mut view).await?;
    // Steps 3 and 4.
    let ch = entry.tbs.chain.as_ref().ok_or(code(ErrorCode::Malformed))?;
    if ch.seq != list.head.seq + 1 || ch.prev != list.head.entry_hash {
        if ch.seq <= list.head.seq {
            return Err(conflict(&mut tx, &user, ch.seq.saturating_sub(1)).await?);
        }
        return Err(code(ErrorCode::ChainMismatch));
    }
    if entry.tbs.signer_user_id != user || entry.tbs.signer_device_id != s.device_id {
        return Err(code(ErrorCode::Unauthorized));
    }
    view.load_for(&mut tx, LogKind::DeviceList, &user, &incoming)
        .await?;
    // Step 5.
    let c = check(
        &req.entry,
        &[StatementType::DeviceListEntry],
        Some((LogKind::DeviceList, user)),
        None,
        &view,
    )?;
    list.apply(&c)?;
    view.accept(&c);

    // The run this entry approves.
    let sql = format!(
        "SELECT {COLUMNS} FROM enrollments WHERE user_id = $1 AND device_id = $2 AND NOT closed
         AND handover IS NULL AND expires_at > $3 FOR UPDATE"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&user.as_bytes()[..])
        .bind(&device.device_id.as_bytes()[..])
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(code(ErrorCode::Unauthorized))?;
    let r = Run::from_row(&row)?;
    let q = &r.request;
    if q.sig_pk != device.sig_pk
        || q.enc_pk != device.enc_pk
        || q.key_storage != device.key_storage
        || q.attestation != device.attestation
    {
        return Err(code(ErrorCode::Integrity));
    }
    if r.approver != Some(s.device_id)
        || r.possession.is_none()
        || (q.mode == EnrollmentMode::Sas && r.nonce_n.is_none())
    {
        return Err(code(ErrorCode::Unauthorized));
    }
    let n = list.current().generation.get();
    let [w] = &req.wraps[..] else {
        return Err(code(ErrorCode::Integrity));
    };
    let (recipient, wc) = check_wrap(w, &list, &view, &s.device_id, n)?;
    if recipient != device.device_id {
        return Err(code(ErrorCode::Integrity));
    }
    view.accept(&wc);
    let hc = check(
        handover_bytes,
        &[StatementType::EnrollmentHandover],
        None,
        None,
        &view,
    )?;
    let t = &hc.statement.tbs;
    let h = EnrollmentHandover::from_bytes(&t.payload)?;
    if t.signer_device_id != s.device_id
        || h.new_device_id != device.device_id
        || h.request_hash != r.request_hash
        || h.ak_wrap_deferred
        || !t.observed_heads.contains(&list.head)
    {
        return Err(code(ErrorCode::Integrity));
    }

    let et = &c.statement.tbs;
    db::insert_entry(
        &mut tx,
        &NewEntry {
            kind: LogKind::DeviceList.code(),
            log: &user,
            seq: list.head.seq,
            entry_hash: c.statement_hash.0,
            signer: et.signer_key_hash.0,
            counter: et.signer_counter,
            statement: &req.entry,
        },
    )
    .await
    .map_err(dup)?;
    // The login check's copy of the list (02 section 3.2, S3).
    sqlx::query(
        "INSERT INTO devices (user_id, device_id, sig_pk, enc_pk, active) VALUES ($1, $2, $3, $4, TRUE)",
    )
    .bind(&user.as_bytes()[..])
    .bind(&device.device_id.as_bytes()[..])
    .bind(&device.sig_pk.as_bytes()[..])
    .bind(&device.enc_pk.as_bytes()[..])
    .execute(&mut *tx)
    .await
    .map_err(dup)?;
    store_wrap(&mut tx, &user, &recipient, n, &wc, w).await?;
    db::counter(
        &mut tx,
        &t.signer_key_hash.0,
        t.signer_counter,
        &hc.statement_hash.0,
    )
    .await
    .map_err(dup)?;
    sqlx::query("UPDATE enrollments SET handover = $2, expires_at = $3 WHERE request_id = $1")
        .bind(&r.request_id.as_bytes()[..])
        .bind(&handover_bytes[..])
        .bind(now + HANDOVER_KEEP_MS)
        .execute(&mut *tx)
        .await?;
    // 02 section 3.3, item 4.
    let p = &st.config().sessions;
    let expires_at = now + p.total_ms as i64;
    sqlx::query(
        "UPDATE sessions SET class = $2, candidate_key = NULL, epoch_expires = $3, expires_at = $4
         WHERE origin = $1 AND class = $5",
    )
    .bind(&r.origin[..])
    .bind(i32::from(SessionClass::Full.code()))
    .bind((now + p.epoch_ms as i64).min(expires_at))
    .bind(expires_at)
    .bind(i32::from(SessionClass::PendingDevice.code()))
    .execute(&mut *tx)
    .await?;
    crate::push::enqueue(
        &mut tx,
        &user,
        PushKind::DeviceList,
        Some(user),
        list.head.seq,
        None,
        now,
    )
    .await?;
    notify(&mut tx, &user, &r.request_id, now).await?;
    tx.commit().await?;
    st.wake_outbox();
    Ok(no_content())
}

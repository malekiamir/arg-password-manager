//! Recovery Kit replacement (06 section 3.7) and recovery with the kit (02 section 3.13; 06
//! sections 3.8 and 3.10): the recovery session, its signed requests, the request and its
//! waiting period, cancels, and the commit that resets the device list.

use arg_proto::auth::{SessionClass, StepUpOperation};
use arg_proto::envelope::{SignedStatement, VerifiedState};
use arg_proto::keys::RotationReason;
use arg_proto::lifecycle::{
    ENROLLMENT_VERSION, EnrollmentMode, EnrollmentPurpose, EnrollmentRequest, RecoveryCallSession,
    RecoveryHello, RecoveryHelloPath, RecoveryPath, RecoveryPayload, RecoveryRequestState,
    RecoverySigner, check_hello_nonce, check_recovery_call, check_recovery_statement,
    recovery_session_id,
};
use arg_proto::logs::DeviceListPayload;
use arg_proto::registry::{KeyUsage, LogKind, StatementType};
use arg_proto::transport::{
    AccountInfo, Alert, ErrorCode, HEADER_SESSION, HEADER_STEP_UP, ListAppend, MAX_BODY, PushKind,
    RecoveryCancelSubmit, RecoveryCommit, RecoveryCommitted, RecoveryOpenSubmit,
    RecoveryRequestView, RecoveryRequests, RecoverySessionInfo, RegisterStage, RequestNonce,
    StepUp, request_digest,
};
use arg_proto::types::{Bytes, Hash, Id, List, PublicKey, Text};
use arg_proto::{Decode, Encode};
use axum::extract::{FromRequest, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use sqlx::{PgConnection, Row};

use crate::db::{self, NewEntry, Tx};
use crate::error::ApiError;
use crate::limits::{self, Bucket, Net};
use crate::login::decode;
use crate::rereg::{check_wrap, code, conflict, encoded, lock_account, store_wrap};
use crate::session::{Authed, Peer, unhex, unhex_vec};
use crate::signup::dup;
use crate::state::{AppState, CHALLENGE_TTL, now_ms};
use crate::verify::{View, check};

const STATUS_OPEN: i32 = 1;
const STATUS_CLOSED: i32 = 2;
const STATUS_COMMITTED: i32 = 4;

fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

fn integrity() -> ApiError {
    code(ErrorCode::Integrity)
}

fn expired() -> ApiError {
    code(ErrorCode::SessionExpired)
}

// 06 section 3.7: kit replacement through the device-list append.

/// `replace_recovery_kit` appended by an active device R as step-up `0x000A`, with a wrap of
/// generation `n+1` to every active device (03 section 4.2; 01 section 2.7). The reason is
/// `recovery_kit_replaced` or `manual`, or `device_removed` while a removal is uncovered.
pub(crate) async fn replace_kit(
    st: &AppState,
    a: &Authed,
    user: Id,
    req: &ListAppend,
    entry: &SignedStatement,
) -> Result<Response, ApiError> {
    let s = &a.session;
    a.step_up_operation()
        .filter(|op| *op == StepUpOperation::ReplaceRecoveryKit)
        .ok_or(code(ErrorCode::StepUpRequired))?;
    a.step_up(st, StepUpOperation::ReplaceRecoveryKit).await?;
    if req.handover.is_some() {
        return Err(code(ErrorCode::Malformed));
    }
    let mut incoming = vec![entry.clone()];
    for w in req.wraps.iter() {
        incoming.push(SignedStatement::from_bytes(w)?);
    }
    let now = now_ms();
    let mut tx = st.db().begin().await?;
    lock_account(&mut tx, &user).await?;
    let mut view = View::default();
    let mut list = crate::devlist::load(&mut tx, &user, &mut view).await?;
    cas(&mut tx, &user, entry, list.head.seq, &list.head.entry_hash).await?;
    if entry.tbs.signer_user_id != user || entry.tbs.signer_device_id != s.device_id {
        return Err(code(ErrorCode::Unauthorized));
    }
    view.load_for(&mut tx, LogKind::DeviceList, &user, &incoming)
        .await?;
    let c = check(
        &req.entry,
        &[StatementType::DeviceListEntry],
        Some((LogKind::DeviceList, user)),
        None,
        &view,
    )?;
    let uncovered = crate::rereg::removal_uncovered(&list);
    match DeviceListPayload::from_bytes(&c.statement.tbs.payload)? {
        DeviceListPayload::ReplaceRecoveryKit { record, .. }
            if matches!(
                record.reason,
                RotationReason::RecoveryKitReplaced | RotationReason::Manual
            ) || (record.reason == RotationReason::DeviceRemoved && uncovered) => {}
        _ => return Err(integrity()),
    }
    list.apply(&c)?;
    view.accept(&c);
    let n = list.current().generation.get();
    let mut checked = Vec::new();
    let mut covered = std::collections::BTreeSet::new();
    for w in req.wraps.iter() {
        let (recipient, wc) = check_wrap(w, &list, &view, &s.device_id, n)?;
        if !covered.insert(recipient) {
            return Err(code(ErrorCode::Duplicate));
        }
        view.accept(&wc);
        checked.push((recipient, wc, w));
    }
    if covered.len() != list.active_devices().count() {
        return Err(integrity());
    }
    let t = &c.statement.tbs;
    db::insert_entry(
        &mut tx,
        &NewEntry {
            kind: LogKind::DeviceList.code(),
            log: &user,
            seq: list.head.seq,
            entry_hash: c.statement_hash.0,
            signer: t.signer_key_hash.0,
            counter: t.signer_counter,
            statement: &req.entry,
        },
    )
    .await
    .map_err(dup)?;
    for (recipient, wc, bytes) in &checked {
        store_wrap(&mut tx, &user, recipient, n, wc, bytes).await?;
    }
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
    tx.commit().await?;
    st.wake_outbox();
    Ok(no_content())
}

/// 03 section 4.2, steps 3 and 4: the entry extends the stored head.
async fn cas(
    tx: &mut Tx,
    user: &Id,
    entry: &SignedStatement,
    head_seq: u64,
    head_hash: &Hash,
) -> Result<(), ApiError> {
    let ch = entry.tbs.chain.as_ref().ok_or(code(ErrorCode::Malformed))?;
    if ch.seq != head_seq + 1 || ch.prev != *head_hash {
        if ch.seq <= head_seq {
            return Err(conflict(tx, user, ch.seq.saturating_sub(1)).await?);
        }
        return Err(code(ErrorCode::ChainMismatch));
    }
    Ok(())
}

// 02 section 3.13: the recovery session.

/// A request in a `recovery` session (02 section 3.13, Requests): no MAC; a `SignedRequestTBS`
/// with operation `0x0007` over a single-use nonce, signed by `candidate_key`.
pub(crate) struct RecoveryAuthed {
    pub user_id: Id,
    pub device_id: Id,
    pub candidate_key: PublicKey,
    pub body: axum::body::Bytes,
}

struct RecoverySession {
    user_id: Id,
    device_id: Id,
    candidate_key: PublicKey,
}

async fn recovery_session(st: &AppState, id: &[u8; 16]) -> Result<RecoverySession, ApiError> {
    let row = sqlx::query(
        "SELECT user_id, device_id, candidate_key FROM recovery_sessions
         WHERE session_id = $1 AND expires_at > $2",
    )
    .bind(&id[..])
    .bind(now_ms())
    .fetch_optional(st.db())
    .await?
    .ok_or_else(expired)?;
    let ck: Vec<u8> = row.try_get("candidate_key")?;
    Ok(RecoverySession {
        user_id: db::id(row.try_get("user_id")?)?,
        device_id: db::id(row.try_get("device_id")?)?,
        candidate_key: PublicKey::new(&ck).map_err(|_| expired())?,
    })
}

fn session_header(headers: &HeaderMap) -> Result<[u8; 16], ApiError> {
    headers
        .get(HEADER_SESSION)
        .and_then(|v| v.to_str().ok())
        .and_then(unhex::<16>)
        .ok_or_else(expired)
}

impl FromRequest<AppState> for RecoveryAuthed {
    type Rejection = ApiError;
    async fn from_request(req: Request, st: &AppState) -> Result<Self, ApiError> {
        let (parts, body) = req.into_parts();
        let body = axum::body::to_bytes(body, MAX_BODY)
            .await
            .map_err(|_| ApiError::from(ErrorCode::Malformed))?;
        let id = session_header(&parts.headers)?;
        let s = recovery_session(st, &id).await?;
        let up = parts
            .headers
            .get(HEADER_STEP_UP)
            .and_then(|v| v.to_str().ok())
            .and_then(unhex_vec)
            .and_then(|b| StepUp::from_bytes(&b).ok())
            .ok_or_else(integrity)?;
        let target = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let digest = request_digest(parts.method.as_str(), target, &body)?;
        let fresh = sqlx::query(
            "DELETE FROM request_nonces WHERE nonce = $1 AND session_id = $2 AND expires_at > $3",
        )
        .bind(&up.tbs.request_nonce[..])
        .bind(&id[..])
        .bind(now_ms())
        .execute(st.db())
        .await?
        .rows_affected()
            == 1;
        let call = RecoveryCallSession {
            session_id: id,
            user_id: s.user_id,
            device_id: s.device_id,
            candidate_key: s.candidate_key,
        };
        check_recovery_call(&up, &st.config().deployment_id, &call, &digest, fresh)
            .map_err(code)?;
        let s = call;
        Ok(Self {
            user_id: s.user_id,
            device_id: s.device_id,
            candidate_key: s.candidate_key,
            body,
        })
    }
}

/// `POST /v1/recovery/hello` (02 section 3.13, H1 to H4).
pub(crate) async fn hello(
    State(st): State<AppState>,
    Peer(ip): Peer,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    st.b1(ip).await?;
    // H1.
    let hello: RecoveryHello = decode(&body).map_err(|_| integrity())?;
    let t = &hello.tbs;
    {
        let mut mem = st.mem();
        let issued = mem
            .challenges
            .remove(&t.login_nonce)
            .filter(|c| c.issued.elapsed() < CHALLENGE_TTL)
            .map(|c| c.user_id);
        check_hello_nonce(issued.as_ref(), t).map_err(code)?;
    }
    // The designee path needs organizations (M4).
    if t.path != RecoveryHelloPath::Kit {
        return Err(code(ErrorCode::Unauthorized));
    }
    // H2, against the active kit of the server's verified copy of the list.
    let kit = {
        let mut tx = st.db().begin().await?;
        let mut view = View::default();
        match crate::devlist::load(&mut tx, &t.user_id, &mut view).await {
            Ok(list) => Some(list.active_kit().record.sig_pk),
            Err(ApiError::Code(ErrorCode::NotFound)) => None,
            Err(e) => return Err(e),
        }
    };
    let listed = db::key_listed(st.db(), &t.candidate_key).await?;
    hello
        .check(&st.config().deployment_id, listed, kit.as_ref())
        .map_err(code)?;
    // H3.
    let now = now_ms();
    let user = *t.user_id.as_bytes();
    let mut tx = st.db().begin().await?;
    limits::lock(&mut tx, &[(Bucket::KitHello, &user[..])]).await?;
    if limits::count(&mut tx, Bucket::KitHello, &user, now).await?
        >= st.config().limits.kit_hellos_per_day
    {
        return Err(code(ErrorCode::RateLimited));
    }
    limits::record(&mut tx, Bucket::KitHello, &user, now).await?;
    // H4.
    let expires_at = now + st.config().recovery.session_ms as i64;
    sqlx::query(
        "INSERT INTO recovery_sessions (session_id, user_id, device_id, candidate_key, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&recovery_session_id(&t.login_nonce)[..])
    .bind(&user[..])
    .bind(&t.device_id.as_bytes()[..])
    .bind(&t.candidate_key.as_bytes()[..])
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .map_err(dup)?;
    tx.commit().await?;
    Ok(encoded(&RecoverySessionInfo {
        expires_at: expires_at as u64,
    }))
}

/// `POST /v1/recovery/nonce`: a single-use `request_nonce` for a live recovery session (02
/// section 3.13, client step 3). Every use of it is signed by `candidate_key`.
pub(crate) async fn nonce(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let id = session_header(&headers)?;
    recovery_session(&st, &id).await?;
    let nonce: [u8; 32] = arg_crypto::random::array().map_err(|_| code(ErrorCode::Unavailable))?;
    let expires_at = now_ms() + st.config().sessions.nonce_ms as i64;
    sqlx::query("INSERT INTO request_nonces (nonce, session_id, expires_at) VALUES ($1, $2, $3)")
        .bind(&nonce[..])
        .bind(&id[..])
        .bind(expires_at)
        .execute(st.db())
        .await?;
    Ok(encoded(&RequestNonce {
        nonce,
        expires_at: expires_at as u64,
    }))
}

/// `GET /v1/recovery/list`: U's device list (allowed call 4).
pub(crate) async fn list(
    State(st): State<AppState>,
    r: RecoveryAuthed,
) -> Result<Response, ApiError> {
    Ok(encoded(&crate::vaults::entries(
        crate::vaults::range(&st, LogKind::DeviceList, &r.user_id, None).await?,
    )?))
}

/// `POST /v1/recovery/open` (06 section 3.8, steps 6 and 7).
pub(crate) async fn open(
    State(st): State<AppState>,
    Peer(ip): Peer,
    r: RecoveryAuthed,
) -> Result<Response, ApiError> {
    let req: RecoveryOpenSubmit = decode(&r.body)?;
    let q = &req.request;
    // Allowed call 1: purpose 2, mode none, the session's user, device and key.
    let ok = q.version == ENROLLMENT_VERSION
        && q.purpose == EnrollmentPurpose::Recovery
        && q.mode == EnrollmentMode::None
        && q.user_id == r.user_id
        && q.device_id == r.device_id
        && q.sig_pk == r.candidate_key
        && q.sig_pk != q.enc_pk;
    if !ok {
        return Err(integrity());
    }
    let stmt = SignedStatement::from_bytes(&req.open)?;
    let user = r.user_id;
    let now = now_ms();
    let mut tx = st.db().begin().await?;
    lock_account(&mut tx, &user).await?;
    let mut view = View::default();
    let list = crate::devlist::load(&mut tx, &user, &mut view).await?;
    if list.id_seen(&q.device_id) || list.key_seen(&q.sig_pk) || list.key_seen(&q.enc_pk) {
        return Err(code(ErrorCode::Duplicate));
    }
    view.load_for(
        &mut tx,
        LogKind::DeviceList,
        &user,
        std::slice::from_ref(&stmt),
    )
    .await?;
    let c = check(
        &req.open,
        &[StatementType::RecoveryStatement],
        None,
        None,
        &view,
    )?;
    let anchor = view
        .entry_hash(LogKind::DeviceList, &user, 0)
        .ok_or_else(integrity)?;
    let RecoveryPayload::Open(o) = check_recovery_statement(&c, &list, &anchor)?.1 else {
        return Err(code(ErrorCode::Unauthorized));
    };
    if o.device_request_hash != Some(q.request_hash()) {
        return Err(integrity());
    }
    // One open request per subject (2.9).
    let busy = sqlx::query("SELECT 1 FROM recoveries WHERE user_id = $1 AND status = $2")
        .bind(&user.as_bytes()[..])
        .bind(STATUS_OPEN)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if busy {
        return Err(code(ErrorCode::Duplicate));
    }
    // 06 section 4.2: opens per subject.
    let key = user.as_bytes();
    limits::lock(&mut tx, &[(Bucket::RecoveryOpen, &key[..])]).await?;
    if limits::count(&mut tx, Bucket::RecoveryOpen, key, now).await?
        >= st.config().limits.recovery_opens_per_30_days
    {
        return Err(code(ErrorCode::RateLimited));
    }
    limits::record(&mut tx, Bucket::RecoveryOpen, key, now).await?;
    // Step 7: w = 24 hours after a new-device login with this key within 30 minutes.
    let policy = &st.config().recovery;
    let proof = [&key[..], &q.sig_pk.as_bytes()[..]].concat();
    let proved = limits::count_between(
        &mut tx,
        Bucket::PasswordProof,
        &proof,
        now - policy.proof_window_ms as i64,
        now,
    )
    .await?
        > 0;
    let wait = if proved {
        policy.proved_ms
    } else {
        policy.t_kit_ms
    };
    let end_time = now + wait as i64;
    sqlx::query(
        "INSERT INTO recoveries (request_id, user_id, open_hash, open, request, candidate_key,
             created_at, end_time, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&o.request_id.as_bytes()[..])
    .bind(&key[..])
    .bind(&c.statement_hash.0[..])
    .bind(&req.open[..])
    .bind(q.to_bytes())
    .bind(&q.sig_pk.as_bytes()[..])
    .bind(now)
    .bind(end_time)
    .bind(STATUS_OPEN)
    .execute(&mut *tx)
    .await
    .map_err(dup)?;
    let t = &c.statement.tbs;
    db::counter(
        &mut tx,
        &t.signer_key_hash.0,
        t.signer_counter,
        &c.statement_hash.0,
    )
    .await
    .map_err(dup)?;
    // 06 section 3.15: every device and the mailbox.
    let alert = Alert {
        at: now as u64,
        network: Text::new(Net::label(ip))?,
        device_id: q.device_id,
        key_hash: Some(q.sig_pk.key_hash(KeyUsage::DeviceSigning)),
        failures: 0,
    };
    crate::push::enqueue(
        &mut tx,
        &user,
        PushKind::Recovery,
        Some(o.request_id),
        0,
        Some(alert),
        now,
    )
    .await?;
    tx.commit().await?;
    st.wake_outbox();
    Ok(encoded(&RecoveryRequestState {
        request_id: o.request_id,
        open: c.statement_hash,
        subject_user_id: user,
        path: RecoveryPath::Kit.code(),
        end_time: end_time as u64,
        status: STATUS_OPEN as u16,
    }))
}

/// `POST /v1/recovery/cancel`: a cancel signed by the kit, in the recovery session (allowed
/// call 3).
pub(crate) async fn cancel_kit(
    State(st): State<AppState>,
    r: RecoveryAuthed,
) -> Result<Response, ApiError> {
    apply_cancel(&st, &r.user_id, &r.body, None).await
}

/// `POST /v1/recovery/requests/cancel`: a cancel signed by the session's device, in a `full`
/// session only (06 section 4.2).
pub(crate) async fn cancel_device(
    State(st): State<AppState>,
    a: Authed,
) -> Result<Response, ApiError> {
    let s = &a.session;
    if s.class != SessionClass::Full {
        return Err(code(ErrorCode::Unauthorized));
    }
    apply_cancel(&st, &s.user_id, &a.body, Some(s.device_id)).await
}

/// 2.9: the first valid cancel of an open request closes it, applied in the server's current
/// state. `device` is the signing device a `full` session allows; `None` for the kit.
async fn apply_cancel(
    st: &AppState,
    user: &Id,
    body: &[u8],
    device: Option<Id>,
) -> Result<Response, ApiError> {
    let req: RecoveryCancelSubmit = decode(body)?;
    let stmt = SignedStatement::from_bytes(&req.cancel)?;
    let now = now_ms();
    let mut tx = st.db().begin().await?;
    lock_account(&mut tx, user).await?;
    let mut view = View::default();
    let list = crate::devlist::load(&mut tx, user, &mut view).await?;
    view.load_for(
        &mut tx,
        LogKind::DeviceList,
        user,
        std::slice::from_ref(&stmt),
    )
    .await?;
    let c = check(
        &req.cancel,
        &[StatementType::RecoveryStatement],
        None,
        None,
        &view,
    )?;
    let anchor = view
        .entry_hash(LogKind::DeviceList, user, 0)
        .ok_or_else(integrity)?;
    let (signer, payload) = check_recovery_statement(&c, &list, &anchor)?;
    let RecoveryPayload::Cancel(cancel) = payload else {
        return Err(code(ErrorCode::Unauthorized));
    };
    match (device, signer) {
        (None, RecoverySigner::Kit) => {}
        (Some(d), RecoverySigner::Device(s)) if d == s => {}
        _ => return Err(code(ErrorCode::Unauthorized)),
    }
    let row = sqlx::query(
        "SELECT request_id, status FROM recoveries WHERE open_hash = $1 AND user_id = $2
         FOR UPDATE",
    )
    .bind(&cancel.open.0[..])
    .bind(&user.as_bytes()[..])
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(code(ErrorCode::NotFound))?;
    let status: i32 = row.try_get("status")?;
    if status != STATUS_OPEN {
        return Err(code(ErrorCode::RequestClosed));
    }
    let request_id = db::id(row.try_get("request_id")?)?;
    sqlx::query("UPDATE recoveries SET status = $2, cancel = $3 WHERE open_hash = $1")
        .bind(&cancel.open.0[..])
        .bind(STATUS_CLOSED)
        .bind(&req.cancel[..])
        .execute(&mut *tx)
        .await?;
    let t = &c.statement.tbs;
    db::counter(
        &mut tx,
        &t.signer_key_hash.0,
        t.signer_counter,
        &c.statement_hash.0,
    )
    .await
    .map_err(dup)?;
    crate::push::enqueue(
        &mut tx,
        user,
        PushKind::Recovery,
        Some(request_id),
        0,
        None,
        now,
    )
    .await?;
    tx.commit().await?;
    st.wake_outbox();
    Ok(no_content())
}

async fn views(st: &AppState, user: &Id) -> Result<RecoveryRequests, ApiError> {
    let rows = sqlx::query(
        "SELECT request_id, open_hash, open, request, end_time, status, cancel FROM recoveries
         WHERE user_id = $1 ORDER BY created_at DESC LIMIT 64",
    )
    .bind(&user.as_bytes()[..])
    .fetch_all(st.db())
    .await?;
    let mut out = Vec::new();
    for r in rows {
        let open: Vec<u8> = r.try_get("open")?;
        let request: Vec<u8> = r.try_get("request")?;
        let cancel: Option<Vec<u8>> = r.try_get("cancel")?;
        let hash: Vec<u8> = r.try_get("open_hash")?;
        let end_time: i64 = r.try_get("end_time")?;
        let status: i32 = r.try_get("status")?;
        out.push(RecoveryRequestView {
            state: RecoveryRequestState {
                request_id: db::id(r.try_get("request_id")?)?,
                open: Hash(hash.try_into().map_err(|_| integrity())?),
                subject_user_id: *user,
                path: RecoveryPath::Kit.code(),
                end_time: end_time as u64,
                status: status as u16,
            },
            open: Bytes::new(open)?,
            cancel: cancel.map(Bytes::new).transpose()?,
            request: EnrollmentRequest::from_bytes(&request)?,
        });
    }
    Ok(RecoveryRequests {
        requests: List::new(out)?,
    })
}

/// `GET /v1/recovery`: the user's requests, in the recovery session.
pub(crate) async fn status(
    State(st): State<AppState>,
    r: RecoveryAuthed,
) -> Result<Response, ApiError> {
    Ok(encoded(&views(&st, &r.user_id).await?))
}

/// `GET /v1/recovery/requests`: the user's requests, in a `full` session (06 section 3.15).
pub(crate) async fn requests(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    if a.session.class != SessionClass::Full {
        return Err(code(ErrorCode::Unauthorized));
    }
    Ok(encoded(&views(&st, &a.session.user_id).await?))
}

/// The newest request of `user` for `candidate`, which must be open and past its end time:
/// `RequestClosed` or `WaitingPeriod` otherwise (allowed call 5; 06 section 3.10, step 7).
/// Returns `(request_id, open_hash, request)`.
async fn ready(
    conn: &mut PgConnection,
    user: &Id,
    candidate: &PublicKey,
    now: i64,
    lock: bool,
) -> Result<(Id, Hash, EnrollmentRequest), ApiError> {
    let sql = format!(
        "SELECT request_id, open_hash, request, end_time, status FROM recoveries
         WHERE user_id = $1 AND candidate_key = $2 ORDER BY created_at DESC LIMIT 1{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&user.as_bytes()[..])
        .bind(&candidate.as_bytes()[..])
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(code(ErrorCode::RequestClosed))?;
    let status: i32 = row.try_get("status")?;
    let end_time: i64 = row.try_get("end_time")?;
    if status != STATUS_OPEN {
        return Err(code(ErrorCode::RequestClosed));
    }
    if end_time > now {
        return Err(code(ErrorCode::WaitingPeriod));
    }
    let hash: Vec<u8> = row.try_get("open_hash")?;
    let request: Vec<u8> = row.try_get("request")?;
    Ok((
        db::id(row.try_get("request_id")?)?,
        Hash(hash.try_into().map_err(|_| integrity())?),
        EnrollmentRequest::from_bytes(&request)?,
    ))
}

/// 02 section 3.13, Commit: S3 allows the confirmation login with `candidate_key` when the
/// user's request for that key is ready and a record is staged for it.
pub(crate) async fn may_stage(st: &AppState, user: &Id, ck: &PublicKey) -> Result<bool, ApiError> {
    let now = now_ms();
    let mut conn = st.db().acquire().await?;
    if ready(&mut conn, user, ck, now, false).await.is_err() {
        return Ok(false);
    }
    Ok(sqlx::query(
        "SELECT 1 FROM staged_records WHERE user_id = $1 AND candidate_key = $2
         AND record IS NOT NULL AND expires_at > $3",
    )
    .bind(&user.as_bytes()[..])
    .bind(&ck.as_bytes()[..])
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?
    .is_some())
}

/// `POST /v1/recovery/stage` (allowed call 5): one registration, staged for `candidate_key`.
pub(crate) async fn stage(
    State(st): State<AppState>,
    r: RecoveryAuthed,
) -> Result<Response, ApiError> {
    let req: RegisterStage = decode(&r.body)?;
    {
        let mut conn = st.db().acquire().await?;
        ready(&mut conn, &r.user_id, &r.candidate_key, now_ms(), false).await?;
    }
    crate::rereg::stage_record(&st, &r.user_id, &req, Some(&r.candidate_key)).await
}

/// `POST /v1/recovery/commit` (06 section 3.10, step 7) as step-up `0x0008` in the
/// `staged_confirmation` session, in one transaction: the request is ready; the reset extends
/// the head and adds this session's device as the request named it; the staged record
/// replaces the active one; every wrap of the user goes but N's new one; the old devices'
/// sessions become husks (revoke.rs); this session becomes `full`.
pub(crate) async fn commit(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    let s = &a.session;
    let ck = match (s.class, s.candidate_key) {
        (SessionClass::StagedConfirmation, Some(k)) => k,
        _ => return Err(code(ErrorCode::Unauthorized)),
    };
    a.step_up_operation()
        .filter(|op| *op == StepUpOperation::CommitRecovery)
        .ok_or(code(ErrorCode::StepUpRequired))?;
    a.step_up(&st, StepUpOperation::CommitRecovery).await?;
    let req: RecoveryCommit = decode(&a.body)?;
    let reset = SignedStatement::from_bytes(&req.reset)?;
    let wrap = SignedStatement::from_bytes(&req.wrap)?;
    let user = s.user_id;
    let now = now_ms();
    let mut tx = st.db().begin().await?;
    lock_account(&mut tx, &user).await?;
    let (request_id, open_hash, q) = ready(&mut tx, &user, &ck, now, true).await?;
    let mut view = View::default();
    let mut list = crate::devlist::load(&mut tx, &user, &mut view).await?;
    cas(&mut tx, &user, &reset, list.head.seq, &list.head.entry_hash).await?;
    view.load_for(&mut tx, LogKind::DeviceList, &user, &[reset, wrap])
        .await?;
    let c = check(
        &req.reset,
        &[StatementType::DeviceListEntry],
        Some((LogKind::DeviceList, user)),
        None,
        &view,
    )?;
    let DeviceListPayload::RecoveryReset {
        device,
        recovery_request,
        ..
    } = DeviceListPayload::from_bytes(&c.statement.tbs.payload)?
    else {
        return Err(integrity());
    };
    let same = device.device_id == q.device_id
        && device.device_id == s.device_id
        && device.sig_pk == q.sig_pk
        && device.enc_pk == q.enc_pk
        && device.key_storage == q.key_storage
        && device.attestation == q.attestation
        && recovery_request == open_hash;
    if !same {
        return Err(integrity());
    }
    let removed: Vec<Id> = list.active_devices().map(|d| d.record.device_id).collect();
    list.apply(&c)?;
    view.accept(&c);
    list.register_signers(&mut view);
    let n = list.current().generation.get();
    let (recipient, wc) = check_wrap(&req.wrap, &list, &view, &s.device_id, n)?;
    if recipient != s.device_id {
        return Err(integrity());
    }

    // The staged record replaces the active one (02 section 3.1, server step 5).
    let staged = sqlx::query(
        "DELETE FROM staged_records WHERE user_id = $1 AND record IS NOT NULL AND expires_at > $2
         AND candidate_key = $3 RETURNING registration_id, record",
    )
    .bind(&user.as_bytes()[..])
    .bind(now)
    .bind(&ck.as_bytes()[..])
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(code(ErrorCode::Expired))?;
    let (registration_id, record): (Vec<u8>, Vec<u8>) = (
        staged.try_get("registration_id")?,
        staged.try_get("record")?,
    );
    let u = &user.as_bytes()[..];
    sqlx::query("UPDATE opaque_records SET registration_id = $2, record = $3 WHERE user_id = $1")
        .bind(u)
        .bind(&registration_id)
        .bind(&record)
        .execute(&mut *tx)
        .await?;
    // Wraps to removed devices, and every wrap under the old registration.
    sqlx::query("DELETE FROM key_wraps WHERE user_id = $1")
        .bind(u)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE devices SET active = FALSE WHERE user_id = $1")
        .bind(u)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO devices (user_id, device_id, sig_pk, enc_pk, active)
         VALUES ($1, $2, $3, $4, TRUE)",
    )
    .bind(u)
    .bind(&device.device_id.as_bytes()[..])
    .bind(&device.sig_pk.as_bytes()[..])
    .bind(&device.enc_pk.as_bytes()[..])
    .execute(&mut *tx)
    .await
    .map_err(dup)?;
    let t = &c.statement.tbs;
    db::insert_entry(
        &mut tx,
        &NewEntry {
            kind: LogKind::DeviceList.code(),
            log: &user,
            seq: list.head.seq,
            entry_hash: c.statement_hash.0,
            signer: t.signer_key_hash.0,
            counter: t.signer_counter,
            statement: &req.reset,
        },
    )
    .await
    .map_err(dup)?;
    store_wrap(&mut tx, &user, &recipient, n, &wc, &req.wrap).await?;
    sqlx::query("UPDATE recoveries SET status = $2 WHERE request_id = $1")
        .bind(&request_id.as_bytes()[..])
        .bind(STATUS_COMMITTED)
        .execute(&mut *tx)
        .await?;
    // Pending approvals are not restored (3.10, table).
    sqlx::query("UPDATE enrollments SET closed = TRUE WHERE user_id = $1")
        .bind(u)
        .execute(&mut *tx)
        .await?;
    // Removed devices' sessions become husks, as at a removal (revoke.rs).
    let husk = now + crate::revoke::HUSK_MS;
    sqlx::query(
        "UPDATE sessions SET expires_at = LEAST(expires_at, $2),
                epoch_expires = LEAST(epoch_expires, $2)
         WHERE user_id = $1 AND origin <> $3",
    )
    .bind(u)
    .bind(husk)
    .bind(&s.origin[..])
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM recovery_sessions WHERE user_id = $1")
        .bind(u)
        .execute(&mut *tx)
        .await?;
    // This session becomes `full` (02 section 3.13, Commit).
    let policy = &st.config().sessions;
    let expires_at = now + policy.total_ms as i64;
    let epoch_expires = now + policy.epoch_ms as i64;
    sqlx::query(
        "UPDATE sessions SET class = $2, candidate_key = NULL, epoch_expires = $3,
                expires_at = $4
         WHERE origin = $1",
    )
    .bind(&s.origin[..])
    .bind(i32::from(SessionClass::Full.code()))
    .bind(epoch_expires)
    .bind(expires_at)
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
    let info = account_info(&mut tx, &user).await?;
    tx.commit().await?;
    for d in &removed {
        st.hub().close_device(&user, d);
    }
    st.wake_outbox();
    Ok(encoded(&RecoveryCommitted {
        email: info.email,
        vaults: info.vaults,
        expires_at: epoch_expires as u64,
    }))
}

/// The login email and the ids of the user's personal vaults.
async fn account_info(db: &mut PgConnection, user: &Id) -> Result<AccountInfo, ApiError> {
    let u = &user.as_bytes()[..];
    let email: String = sqlx::query("SELECT email FROM accounts WHERE user_id = $1")
        .bind(u)
        .fetch_one(&mut *db)
        .await?
        .try_get("email")?;
    let vaults: Vec<Id> = sqlx::query("SELECT vault_id FROM vaults WHERE owner = $1 LIMIT 64")
        .bind(u)
        .fetch_all(&mut *db)
        .await?
        .into_iter()
        .map(|r| db::id(r.try_get("vault_id")?))
        .collect::<Result<_, _>>()?;
    Ok(AccountInfo {
        email: Text::new(email)?,
        vaults: List::new(vaults)?,
    })
}

/// `GET /v1/account` (`full` sessions): what the answer to a recovery's commit carries, for a
/// device that did not receive it (06 section 3.10, step 7).
pub(crate) async fn account(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    if a.session.class != SessionClass::Full {
        return Err(code(ErrorCode::Unauthorized));
    }
    let mut db = st.db().acquire().await?;
    Ok(encoded(&account_info(&mut db, &a.session.user_id).await?))
}

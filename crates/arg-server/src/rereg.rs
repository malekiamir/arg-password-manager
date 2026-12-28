//! Re-registration and account-key wraps: `POST /v1/register/stage` in a `full` session and
//! `POST /v1/register/commit` in the `staged_confirmation` session with step-up `0x0001` or
//! `0x0002` (spec 02 sections 3.1, 3.6 and 3.7), which activates the staged record together
//! with generation `n+1` (01 section 3.6, rule 2); `POST /v1/wraps/request` and `POST /v1/wraps`
//! (06 section 3.4.7).

use std::collections::BTreeSet;

use arg_crypto::opaque::ArgS1;
use arg_crypto::opaque::opaque_ke::{RegistrationRequest, ServerRegistration};
use arg_proto::auth::{CredentialIdentifier, SessionClass, StepUpOperation};
use arg_proto::envelope::{Checked, SignedStatement};
use arg_proto::keys::{
    AccountKeyRef, DeviceKeyRef, KeyRef, KeyWrapPayload, RotationReason, WrapContext, WrapKind,
};
use arg_proto::logs::{DeviceList, DeviceListPayload};
use arg_proto::registry::{KeyUsage, LogKind, StatementType};
use arg_proto::transport::{
    ErrorCode, PushKind, RegisterCommit, RegisterStage, RegisterStartResponse, WrapRequest,
    WrapUpload,
};
use arg_proto::types::Id;
use arg_proto::{Decode, Encode};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sqlx::Row;

use crate::db::{self, NewEntry, Tx};
use crate::error::ApiError;
use crate::limits::{self, Bucket};
use crate::login::decode;
use crate::session::Authed;
use crate::signup::dup;
use crate::state::{AppState, now_ms};
use crate::verify::{View, check};

/// As at sign-up (02 section 2.5.3).
const STAGED_TTL_MS: i64 = 10 * 60 * 1000;

pub(crate) fn code(c: ErrorCode) -> ApiError {
    ApiError::Code(c)
}

pub(crate) fn encoded(v: &impl Encode) -> Response {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            arg_proto::transport::MEDIA_TYPE,
        )],
        v.to_bytes(),
    )
        .into_response()
}

/// Serializes changes to one account's device list and records.
pub(crate) async fn lock_account(tx: &mut Tx, user: &Id) -> Result<(), ApiError> {
    sqlx::query("SELECT 1 FROM accounts WHERE user_id = $1 FOR UPDATE")
        .bind(&user.as_bytes()[..])
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(code(ErrorCode::NotFound))?;
    Ok(())
}

/// `POST /v1/register/stage` (02 section 3.1, server steps 1 to 3, in a `full` session, within
/// B8).
pub(crate) async fn stage(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    let s = &a.session;
    if s.class != SessionClass::Full {
        return Err(code(ErrorCode::Unauthorized));
    }
    let req: RegisterStage = decode(&a.body)?;
    stage_record(&st, &s.user_id, &req, None).await
}

/// 02 section 3.1, server steps 1 and 2, within B8: the registration staged for `user`, for a
/// confirmation login by an enrolled device, or with `candidate` by a recovering device (02
/// section 3.13).
pub(crate) async fn stage_record(
    st: &AppState,
    user_id: &Id,
    req: &RegisterStage,
    candidate: Option<&arg_proto::types::PublicKey>,
) -> Result<Response, ApiError> {
    let request = RegistrationRequest::<ArgS1>::deserialize(&req.request)
        .map_err(|_| code(ErrorCode::Malformed))?;
    let now = now_ms();
    let user = &user_id.as_bytes()[..];
    let mut tx = st.db().begin().await?;
    limits::lock(&mut tx, &[(Bucket::B8, user)]).await?;
    if limits::count(&mut tx, Bucket::B8, user, now).await? >= st.config().limits.b8_per_day {
        return Err(code(ErrorCode::RateLimited));
    }
    limits::record(&mut tx, Bucket::B8, user, now).await?;
    let email: String = sqlx::query("SELECT email FROM accounts WHERE user_id = $1")
        .bind(user)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(code(ErrorCode::NotFound))?
        .try_get("email")?;
    let fresh = sqlx::query(
        "INSERT INTO registration_ids (user_id, registration_id) VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(user)
    .bind(&req.registration_id.as_bytes()[..])
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if !fresh {
        return Err(code(ErrorCode::Duplicate));
    }
    let credential = CredentialIdentifier {
        user_id: *user_id,
        registration_id: req.registration_id,
    };
    let response =
        ServerRegistration::<ArgS1>::start(&st.keys().setup, request, &credential.to_bytes())
            .map_err(|_| code(ErrorCode::Malformed))?;
    sqlx::query(
        "INSERT INTO staged_records (user_id, registration_id, email, record, expires_at,
             candidate_key)
         VALUES ($1, $2, $3, NULL, $4, $5)
         ON CONFLICT (user_id) DO UPDATE SET registration_id = $2, email = $3, record = NULL,
         expires_at = $4, candidate_key = $5",
    )
    .bind(user)
    .bind(&req.registration_id.as_bytes()[..])
    .bind(&email)
    .bind(now + STAGED_TTL_MS)
    .bind(candidate.map(|k| k.as_bytes().to_vec()))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(encoded(&RegisterStartResponse {
        response: arg_proto::types::Bytes::new(response.message.serialize().to_vec())?,
    }))
}

/// Whether a removal in `list` is not yet covered by a generation (01 section 3.5): only then
/// may a generation give `device_removed` (06 section 3.5, step 3).
pub(crate) fn removal_uncovered(list: &DeviceList) -> bool {
    list.uncovered().iter().any(|seq| {
        list.events
            .iter()
            .any(|e| e.seq == *seq && e.removed.is_some())
    })
}

/// The entries after `seq`, for a `Conflict` answer (03 section 4.2, step 3).
pub(crate) async fn conflict(tx: &mut Tx, user: &Id, after: u64) -> Result<ApiError, ApiError> {
    let rows = sqlx::query(
        "SELECT statement FROM log_entries WHERE log_kind = $1 AND log_id = $2 AND seq > $3
         ORDER BY seq LIMIT 1024",
    )
    .bind(i32::from(LogKind::DeviceList.code()))
    .bind(&user.as_bytes()[..])
    .bind(after.min(i64::MAX as u64) as i64)
    .fetch_all(&mut **tx)
    .await?;
    let v: Vec<Vec<u8>> = rows
        .into_iter()
        .map(|r| r.try_get("statement"))
        .collect::<Result<_, _>>()?;
    Ok(ApiError::Conflict(arg_proto::transport::LogEntries {
        entries: arg_proto::types::List::new(
            v.into_iter()
                .map(arg_proto::types::Bytes::new)
                .collect::<Result<_, _>>()?,
        )?,
    }))
}

/// 01 section 2.7 and 2.5 for one kind `0x0001` wrap of generation `n`, signed by the session's
/// device, against the verified `list`. Returns the recipient.
pub(crate) fn check_wrap(
    w: &[u8],
    list: &DeviceList,
    view: &View,
    signer: &Id,
    n: u32,
) -> Result<(Id, Checked), ApiError> {
    let c = check(w, &[StatementType::KeyWrap], None, None, view)?;
    let t = &c.statement.tbs;
    if t.signer_device_id != *signer {
        return Err(code(ErrorCode::Unauthorized));
    }
    let p = KeyWrapPayload::from_bytes(&t.payload).map_err(|_| code(ErrorCode::Integrity))?;
    if p.grant_id.is_some() || list.check_ak_wrap(t, &p.body)? != n {
        return Err(code(ErrorCode::Integrity));
    }
    let KeyRef::DeviceKey(dk) = &p.body.context.wrapping else {
        return Err(code(ErrorCode::Integrity));
    };
    let d = list
        .active_device(&dk.device_id)
        .ok_or(code(ErrorCode::Unauthorized))?;
    p.body.check(&WrapContext {
        wrap_kind: WrapKind::AkToDevice,
        wrapped: KeyRef::AccountKey(AccountKeyRef {
            user_id: list.user_id,
            generation: std::num::NonZeroU32::new(n).ok_or(code(ErrorCode::Integrity))?,
        }),
        wrapping: KeyRef::DeviceKey(DeviceKeyRef {
            user_id: list.user_id,
            device_id: dk.device_id,
            key_hash: d.record.enc_pk.key_hash(KeyUsage::DeviceEncryption),
        }),
    })?;
    Ok((dk.device_id, c))
}

pub(crate) async fn store_wrap(
    tx: &mut Tx,
    user: &Id,
    recipient: &Id,
    generation: u32,
    c: &Checked,
    bytes: &[u8],
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO key_wraps (device_id, statement_hash, user_id, statement, generation)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&recipient.as_bytes()[..])
    .bind(&c.statement_hash.0[..])
    .bind(&user.as_bytes()[..])
    .bind(bytes)
    .bind(i64::from(generation))
    .execute(&mut **tx)
    .await
    .map_err(dup)?;
    let t = &c.statement.tbs;
    db::counter(
        tx,
        &t.signer_key_hash.0,
        t.signer_counter,
        &c.statement_hash.0,
    )
    .await
    .map_err(dup)?;
    Ok(())
}

/// `POST /v1/register/commit` (02 section 3.6, server paragraph): step-up and confirmation
/// checked; the generation entry and the wraps verified with the shared crate; then, in one
/// transaction, the staged record replaces the active one (01 S-5), superseded device wraps
/// go, and the statements are stored. Every session of the user ends.
pub(crate) async fn commit(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    let s = &a.session;
    if s.class != SessionClass::StagedConfirmation || s.candidate_key.is_some() {
        return Err(code(ErrorCode::Unauthorized));
    }
    let op = a
        .step_up_operation()
        .filter(|op| {
            matches!(
                op,
                StepUpOperation::ReRegisterNewPassword | StepUpOperation::ReRegisterSamePassword
            )
        })
        .ok_or(code(ErrorCode::StepUpRequired))?;
    a.step_up(&st, op).await?;
    let user = s.user_id;
    let req: RegisterCommit = decode(&a.body)?;
    let entry = SignedStatement::from_bytes(&req.entry)?;
    let wraps: Vec<SignedStatement> = req
        .wraps
        .iter()
        .map(|w| SignedStatement::from_bytes(w))
        .collect::<Result<_, _>>()?;

    let now = now_ms();
    let mut tx = st.db().begin().await?;
    lock_account(&mut tx, &user).await?;
    let mut view = View::default();
    let mut list = crate::devlist::load(&mut tx, &user, &mut view).await?;
    // 03 section 4.2, steps 3 and 4.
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
    let mut incoming = vec![entry];
    incoming.extend(wraps);
    view.load_for(&mut tx, LogKind::DeviceList, &user, &incoming)
        .await?;
    // Step 5: the entry, then a wrap of n+1 for every active device.
    let c = check(
        &req.entry,
        &[StatementType::DeviceListEntry],
        Some((LogKind::DeviceList, user)),
        None,
        &view,
    )?;
    // `device_removed` only while a removal is uncovered (06 section 3.5, step 3).
    let removal_uncovered = removal_uncovered(&list);
    match DeviceListPayload::from_bytes(&c.statement.tbs.payload)? {
        DeviceListPayload::AccountKeyGeneration { record }
            if record.reason == RotationReason::RegistrationChanged
                || (record.reason == RotationReason::DeviceRemoved && removal_uncovered) => {}
        _ => return Err(code(ErrorCode::Integrity)),
    }
    list.apply(&c)?;
    view.accept(&c);
    let n = list.current().generation.get();
    let mut checked = Vec::new();
    let mut covered = BTreeSet::new();
    for w in req.wraps.iter() {
        let (recipient, wc) = check_wrap(w, &list, &view, &s.device_id, n)?;
        if !covered.insert(recipient) {
            return Err(code(ErrorCode::Duplicate));
        }
        view.accept(&wc);
        checked.push((recipient, wc, w));
    }
    if covered.len() != list.active_devices().count() {
        return Err(code(ErrorCode::Integrity));
    }

    // Activate the staged record (02 section 3.1, server step 5) in place of the old one.
    let staged = sqlx::query(
        "DELETE FROM staged_records WHERE user_id = $1 AND record IS NOT NULL AND expires_at > $2
         AND candidate_key IS NULL RETURNING registration_id, record",
    )
    .bind(&user.as_bytes()[..])
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(code(ErrorCode::Expired))?;
    let (registration_id, record): (Vec<u8>, Vec<u8>) = (
        staged.try_get("registration_id")?,
        staged.try_get("record")?,
    );
    sqlx::query("UPDATE opaque_records SET registration_id = $2, record = $3 WHERE user_id = $1")
        .bind(&user.as_bytes()[..])
        .bind(&registration_id)
        .bind(&record)
        .execute(&mut *tx)
        .await?;
    // Wraps under the old registration's KEK_mp open nothing any more.
    sqlx::query("DELETE FROM key_wraps WHERE user_id = $1 AND generation < $2")
        .bind(&user.as_bytes()[..])
        .bind(i64::from(n))
        .execute(&mut *tx)
        .await?;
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
    // Removed devices' husks stay (revoke.rs).
    let origins: Vec<[u8; 16]> = sqlx::query(
        "SELECT origin FROM sessions WHERE user_id = $1 AND device_id NOT IN
           (SELECT device_id FROM devices WHERE user_id = $1 AND NOT active)",
    )
    .bind(&user.as_bytes()[..])
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|r| {
        r.try_get::<Vec<u8>, _>("origin")
            .map(|o| o.try_into().unwrap_or([0; 16]))
    })
    .collect::<Result<_, _>>()?;
    tx.commit().await?;
    // 02 section 3.4, item 5: every other session; the confirmation session commits once.
    crate::session::end(&st, &origins).await?;
    st.wake_outbox();
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /v1/wraps/request` (06 section 3.4.7): forwarded to the user's devices as a push.
pub(crate) async fn request(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    let s = &a.session;
    if s.class != SessionClass::Full {
        return Err(code(ErrorCode::Unauthorized));
    }
    let req: WrapRequest = decode(&a.body)?;
    let mut tx = st.db().begin().await?;
    crate::push::enqueue(
        &mut tx,
        &s.user_id,
        PushKind::Wraps,
        Some(s.device_id),
        u64::from(req.generation),
        None,
        now_ms(),
    )
    .await?;
    tx.commit().await?;
    st.wake_outbox();
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /v1/wraps`: wraps of the current generation from the session's device to other active
/// devices of its user (01 section 2.7, checked with the shared crate).
pub(crate) async fn upload(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    let s = &a.session;
    if s.class != SessionClass::Full {
        return Err(code(ErrorCode::Unauthorized));
    }
    let req: WrapUpload = decode(&a.body)?;
    let incoming: Vec<SignedStatement> = req
        .wraps
        .iter()
        .map(|w| SignedStatement::from_bytes(w))
        .collect::<Result<_, _>>()?;
    let mut tx = st.db().begin().await?;
    lock_account(&mut tx, &s.user_id).await?;
    let mut view = View::default();
    let list = crate::devlist::load(&mut tx, &s.user_id, &mut view).await?;
    view.load_for(&mut tx, LogKind::DeviceList, &s.user_id, &incoming)
        .await?;
    let n = list.current().generation.get();
    for w in req.wraps.iter() {
        let (recipient, wc) = check_wrap(w, &list, &view, &s.device_id, n)?;
        store_wrap(&mut tx, &s.user_id, &recipient, n, &wc, w).await?;
        view.accept(&wc);
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

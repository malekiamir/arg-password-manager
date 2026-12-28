//! Device removal on the server (spec 06 section 3.5, step 2; 03 section 4.2): the
//! `remove_device` case of `POST /v1/devices/{user}/append`.
//!
//! In the transaction that stores the entry, the removed device T leaves the login table, its
//! wraps are deleted and every enrollment run it approves ends. T's sessions stay only as
//! husks until [`HUSK_MS`]: each request on them is answered `DeviceNotActive`, except reading
//! T's own device list, so that T can verify its removal and wipe (02 section 3.2, C5; 06
//! section 3.14; session.rs). After the commit T's push streams close, which prompts T to
//! refresh at once. No step-up: a removal is never blocked (03 section 3.7.4), and the signed
//! entry carries its authority.

use arg_proto::envelope::SignedStatement;
use arg_proto::registry::{LogKind, StatementType};
use arg_proto::transport::{ErrorCode, ListAppend, PushKind};
use arg_proto::types::Id;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::db::{self, NewEntry};
use crate::error::ApiError;
use crate::rereg::{code, conflict, lock_account};
use crate::session::Authed;
use crate::signup::dup;
use crate::state::{AppState, now_ms};
use crate::verify::{View, check};

/// How long a removed device's sessions stay to answer `DeviceNotActive` and serve its list.
pub(crate) const HUSK_MS: i64 = 10 * 60 * 1000;

/// `remove_device{target}` in `req.entry`, already decoded as `entry`; the caller checked the
/// session's class and user.
pub(crate) async fn remove(
    st: &AppState,
    a: &Authed,
    user: Id,
    req: &ListAppend,
    entry: &SignedStatement,
    target: Id,
) -> Result<Response, ApiError> {
    let s = &a.session;
    if !req.wraps.is_empty() || req.handover.is_some() {
        return Err(code(ErrorCode::Malformed));
    }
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
    view.load_for(
        &mut tx,
        LogKind::DeviceList,
        &user,
        std::slice::from_ref(entry),
    )
    .await?;
    // Step 5: the shared crate's replay (LastDevice, InvalidTransition for an inactive T).
    let c = check(
        &req.entry,
        &[StatementType::DeviceListEntry],
        Some((LogKind::DeviceList, user)),
        None,
        &view,
    )?;
    list.apply(&c)?;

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
    let (u, d) = (&user.as_bytes()[..], &target.as_bytes()[..]);
    // The login check's copy of the list (02 section 3.2, S3) and the session check.
    sqlx::query("UPDATE devices SET active = FALSE WHERE user_id = $1 AND device_id = $2")
        .bind(u)
        .bind(d)
        .execute(&mut *tx)
        .await?;
    // Every wrap to T (kinds 0x0001 and 0x000D; 01 S-4).
    sqlx::query("DELETE FROM key_wraps WHERE user_id = $1 AND device_id = $2")
        .bind(u)
        .bind(d)
        .execute(&mut *tx)
        .await?;
    let husk = now + HUSK_MS;
    sqlx::query(
        "UPDATE sessions SET expires_at = LEAST(expires_at, $3),
                epoch_expires = LEAST(epoch_expires, $3)
         WHERE user_id = $1 AND device_id = $2",
    )
    .bind(u)
    .bind(d)
    .bind(husk)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE enrollments SET closed = TRUE WHERE user_id = $1 AND approver = $2")
        .bind(u)
        .bind(d)
        .execute(&mut *tx)
        .await?;
    // 06 section 3.15: U's devices, T included.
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
    st.hub().close_device(&user, &target);
    st.wake_outbox();
    Ok(StatusCode::NO_CONTENT.into_response())
}

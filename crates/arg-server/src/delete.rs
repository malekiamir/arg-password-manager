//! Account deletion on the server (spec 06 section 3.17, step 5; docs/m2/DESIGN.md section 4.8):
//! `POST /v1/account/delete`, step-up `0x0006` in a fresh `full` session.
//!
//! The deleting device R has already removed every other device (step 4), so the server
//! refuses with `Conflict` while another device is active. Then, in one transaction: every
//! session of the user, the OPAQUE and staged records, the login email, every wrap (those that
//! the device list names by hash included) and the devices' evidence, the personal vaults' logs and blobs, the recovery sessions and requests, the enrollment runs, the queued
//! notifications, the rate events keyed by the user, the failure counts of its devices, the
//! `(signer, counter)` records of its keys, and the device list. With no organizations in M2,
//! no roster names the user and no remaining statement was signed by its keys, so 06's "What is
//! kept" keeps nothing. After the commit the user's push streams close.

use arg_proto::auth::{SessionClass, StepUpOperation};
use arg_proto::registry::{KeyUsage, LogKind};
use arg_proto::transport::ErrorCode;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sqlx::Row;

use crate::error::ApiError;
use crate::rereg::{code, lock_account};
use crate::session::Authed;
use crate::state::AppState;
use crate::verify::View;

/// `POST /v1/account/delete`, with an empty body.
pub(crate) async fn delete(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    let s = &a.session;
    if s.class != SessionClass::Full || s.candidate_key.is_some() || !a.body.is_empty() {
        return Err(code(ErrorCode::Unauthorized));
    }
    a.step_up_operation()
        .filter(|op| *op == StepUpOperation::DeleteAccount)
        .ok_or(code(ErrorCode::StepUpRequired))?;
    a.step_up(&st, StepUpOperation::DeleteAccount).await?;
    let user = s.user_id;
    let u = &user.as_bytes()[..];

    let mut tx = st.db().begin().await?;
    lock_account(&mut tx, &user).await?;
    // Step 4 first: R is the only active device.
    let active: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT device_id FROM devices WHERE user_id = $1 AND active")
            .bind(u)
            .fetch_all(&mut *tx)
            .await?;
    if active != [s.device_id.as_bytes().to_vec()] {
        return Err(code(ErrorCode::Conflict));
    }

    // Every key the user's list ever held, and every signer of its logs.
    let list = crate::devlist::load(&mut tx, &user, &mut View::default()).await?;
    let vaults: Vec<Vec<u8>> = sqlx::query_scalar("SELECT vault_id FROM vaults WHERE owner = $1")
        .bind(u)
        .fetch_all(&mut *tx)
        .await?;
    let mut signers: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT DISTINCT signer FROM log_entries
         WHERE (log_kind = $1 AND log_id = $2) OR (log_kind = $3 AND log_id = ANY($4))",
    )
    .bind(i32::from(LogKind::DeviceList.code()))
    .bind(u)
    .bind(i32::from(LogKind::VaultLog.code()))
    .bind(&vaults)
    .fetch_all(&mut *tx)
    .await?;
    signers.extend(
        list.devices
            .iter()
            .map(|d| d.record.sig_pk.key_hash(KeyUsage::DeviceSigning).0.to_vec()),
    );
    signers.extend(
        list.kits
            .iter()
            .map(|k| k.record.sig_pk.key_hash(KeyUsage::KitSigning).0.to_vec()),
    );
    let devices: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT device_id FROM devices WHERE user_id = $1")
            .bind(u)
            .fetch_all(&mut *tx)
            .await?;
    let email: String = sqlx::query("SELECT email FROM accounts WHERE user_id = $1")
        .bind(u)
        .fetch_one(&mut *tx)
        .await?
        .try_get("email")?;

    let by_user = [
        "DELETE FROM request_nonces WHERE session_id IN (SELECT session_id FROM sessions WHERE user_id = $1)",
        "DELETE FROM sessions WHERE user_id = $1",
        "DELETE FROM opaque_records WHERE user_id = $1",
        "DELETE FROM staged_records WHERE user_id = $1",
        "DELETE FROM registration_ids WHERE user_id = $1",
        "DELETE FROM key_wraps WHERE user_id = $1",
        "DELETE FROM account_key_wraps WHERE user_id = $1",
        "DELETE FROM device_evidence WHERE user_id = $1",
        "DELETE FROM enrollments WHERE user_id = $1",
        "DELETE FROM outbox WHERE user_id = $1",
        "DELETE FROM recovery_sessions WHERE user_id = $1",
        "DELETE FROM recoveries WHERE user_id = $1",
        // Keys are the user id, or the user id and a candidate key (limits.rs).
        "DELETE FROM rate_events WHERE key = $1 OR (length(key) = 32 AND substring(key FROM 1 FOR 16) = $1)",
    ];
    for q in by_user {
        sqlx::query(q).bind(u).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM device_failures WHERE device_id = ANY($1)")
        .bind(&devices)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM signer_counters WHERE signer = ANY($1)")
        .bind(&signers)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM blobs WHERE vault_id = ANY($1)")
        .bind(&vaults)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM log_entries WHERE log_kind = $1 AND log_id = ANY($2)")
        .bind(i32::from(LogKind::VaultLog.code()))
        .bind(&vaults)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM vaults WHERE owner = $1")
        .bind(u)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM log_entries WHERE log_kind = $1 AND log_id = $2")
        .bind(i32::from(LogKind::DeviceList.code()))
        .bind(u)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM devices WHERE user_id = $1")
        .bind(u)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM signup_tokens WHERE email = $1")
        .bind(&email)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM accounts WHERE user_id = $1")
        .bind(u)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    st.hub().close_user(&user);
    Ok(StatusCode::NO_CONTENT.into_response())
}

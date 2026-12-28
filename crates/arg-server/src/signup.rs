//! `POST /v1/signup/commit` (spec 06 section 3.1, step 10, and its server paragraph): in the
//! `staged_confirmation` session, verify the device-list genesis (03), the device wrap (01 S-1)
//! and the personal vault genesis (05), then activate the staged record and store all three
//! atomically.

use std::num::NonZeroU32;

use arg_proto::auth::SessionClass;
use arg_proto::keys::{
    AccountKeyRef, DeviceKeyRef, KeyRef, KeyWrapPayload, VaultKeyRef, WrapContext, WrapKind,
};
use arg_proto::registry::{KeyUsage, LogKind, StatementType};
use arg_proto::transport::{ErrorCode, SignupCommit};
use arg_proto::vault::{OwnerKind, VaultOwner, VaultPayload};
use arg_proto::{Decode, envelope::SignedStatement};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::db::{self, NewEntry};
use crate::error::ApiError;
use crate::login::decode;
use crate::session::Authed;
use crate::state::{AppState, now_ms};
use crate::verify::{View, check};

fn integrity() -> ApiError {
    ApiError::Code(ErrorCode::Integrity)
}

fn require(ok: bool) -> Result<(), ApiError> {
    if ok { Ok(()) } else { Err(integrity()) }
}

/// A unique or foreign-key violation is a `Duplicate`; anything else is a server failure.
pub(crate) fn dup(e: sqlx::Error) -> ApiError {
    if db::is_conflict(&e) {
        ApiError::Code(ErrorCode::Duplicate)
    } else {
        e.into()
    }
}

pub(crate) async fn commit(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    let s = &a.session;
    let (SessionClass::StagedConfirmation, Some(ck)) = (s.class, &s.candidate_key) else {
        return Err(ApiError::Code(ErrorCode::Unauthorized));
    };
    let user = &s.user_id;
    let req: SignupCommit = decode(&a.body)?;
    let [genesis, wrap, vault]: [_; 3] = req
        .statements
        .into_vec()
        .try_into()
        .map_err(|_| ApiError::Code(ErrorCode::Malformed))?;
    let mut view = View::default();

    // The device-list genesis: 03 section 3.2, the genesis row.
    let g = check(
        &genesis,
        &[StatementType::DeviceListEntry],
        Some((LogKind::DeviceList, *user)),
        Some(*ck),
        &view,
    )?;
    let first = arg_proto::logs::check_genesis(&g.statement.tbs, user).map_err(ApiError::from)?;
    let d = &first.first_device;
    require(d.device_id == s.device_id && d.sig_pk == *ck)?;
    view.add_device(user, &d.device_id, &d.sig_pk);
    view.add_kit(
        user,
        &first.recovery_kit.slot_id,
        &first.recovery_kit.sig_pk,
    );
    view.accept(&g);

    // The device wrap: 01 S-1 and section 2.7, kind 0x0001 to this device's DK_enc.
    let w = check(&wrap, &[StatementType::KeyWrap], None, None, &view)?;
    let wt = &w.statement.tbs;
    let p = KeyWrapPayload::from_bytes(&wt.payload).map_err(|_| integrity())?;
    let generation_1 = NonZeroU32::new(1).expect("one");
    let expected = WrapContext {
        wrap_kind: WrapKind::AkToDevice,
        wrapped: KeyRef::AccountKey(AccountKeyRef {
            user_id: *user,
            generation: generation_1,
        }),
        wrapping: KeyRef::DeviceKey(DeviceKeyRef {
            user_id: *user,
            device_id: d.device_id,
            key_hash: d.enc_pk.key_hash(KeyUsage::DeviceEncryption),
        }),
    };
    require(
        wt.signer_user_id == *user && wt.signer_device_id == s.device_id && p.grant_id.is_none(),
    )?;
    p.body.check(&expected).map_err(ApiError::from)?;
    view.accept(&w);

    // The personal vault genesis: 05, `vault_id` unused (section 4.2, step 3).
    let vault_id = SignedStatement::from_bytes(&vault)?
        .tbs
        .chain
        .map(|c| c.log_id)
        .ok_or(ApiError::Code(ErrorCode::Malformed))?;
    let v = check(
        &vault,
        &[StatementType::VaultWrite],
        Some((LogKind::VaultLog, vault_id)),
        None,
        &view,
    )?;
    // 05 section 3.4's genesis row, with the shared protocol crate (section 4.2, step 5).
    arg_proto::vaultlog::VaultState::genesis(
        &v,
        &arg_proto::vaultlog::StaticOwnerLog {
            head_seq: 0,
            generation: 1,
        },
    )
    .map_err(ApiError::from)?;
    let vt = &v.statement.tbs;
    let Ok(VaultPayload::Genesis {
        owner,
        owner_wrap,
        root_grant_id,
        ..
    }) = VaultPayload::from_bytes(&vt.payload)
    else {
        return Err(integrity());
    };
    require(
        vt.signer_user_id == *user
            && vt.signer_device_id == s.device_id
            && vt.chain.as_ref().is_some_and(|c| c.seq == 0)
            && owner
                == VaultOwner {
                    owner_kind: OwnerKind::Personal,
                    owner_id: *user,
                }
            && root_grant_id.is_none(),
    )?;
    owner_wrap
        .ok_or_else(integrity)?
        .check(&WrapContext {
            wrap_kind: WrapKind::VaultKeyUnderAk,
            wrapped: KeyRef::VaultKey(VaultKeyRef {
                vault_id,
                version: generation_1,
            }),
            wrapping: KeyRef::AccountKey(AccountKeyRef {
                user_id: *user,
                generation: generation_1,
            }),
        })
        .map_err(ApiError::from)?;

    // Store atomically.
    let now = now_ms();
    let mut tx = st.db().begin().await?;
    let staged = sqlx::query(
        "DELETE FROM staged_records WHERE user_id = $1 AND record IS NOT NULL AND expires_at > $2
         RETURNING registration_id, email, record",
    )
    .bind(&user.as_bytes()[..])
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::Code(ErrorCode::Expired))?;
    use sqlx::Row;
    let (registration_id, email, rec): (Vec<u8>, String, Vec<u8>) = (
        staged.try_get("registration_id")?,
        staged.try_get("email")?,
        staged.try_get("record")?,
    );
    sqlx::query("INSERT INTO accounts (user_id, email, created_at) VALUES ($1, $2, $3)")
        .bind(&user.as_bytes()[..])
        .bind(&email)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(dup)?;
    sqlx::query(
        "INSERT INTO opaque_records (user_id, registration_id, record) VALUES ($1, $2, $3)",
    )
    .bind(&user.as_bytes()[..])
    .bind(&registration_id)
    .bind(&rec)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO devices (user_id, device_id, sig_pk, enc_pk, active) VALUES ($1, $2, $3, $4, TRUE)")
        .bind(&user.as_bytes()[..])
        .bind(&d.device_id.as_bytes()[..])
        .bind(&d.sig_pk.as_bytes()[..])
        .bind(&d.enc_pk.as_bytes()[..])
        .execute(&mut *tx)
        .await
        .map_err(dup)?;
    for (c, bytes, kind) in [
        (&g, &genesis, LogKind::DeviceList),
        (&v, &vault, LogKind::VaultLog),
    ] {
        let ch = c.statement.tbs.chain.as_ref().expect("checked");
        db::insert_entry(
            &mut tx,
            &NewEntry {
                kind: kind.code(),
                log: &ch.log_id,
                seq: ch.seq,
                entry_hash: c.statement_hash.0,
                signer: c.statement.tbs.signer_key_hash.0,
                counter: c.statement.tbs.signer_counter,
                statement: bytes,
            },
        )
        .await
        .map_err(dup)?;
    }
    sqlx::query("INSERT INTO key_wraps (device_id, statement_hash, user_id, statement, generation) VALUES ($1, $2, $3, $4, 1)")
        .bind(&d.device_id.as_bytes()[..])
        .bind(&w.statement_hash.0[..])
        .bind(&user.as_bytes()[..])
        .bind(&wrap[..])
        .execute(&mut *tx)
        .await
        .map_err(dup)?;
    db::counter(
        &mut tx,
        &wt.signer_key_hash.0,
        wt.signer_counter,
        &w.statement_hash.0,
    )
    .await
    .map_err(dup)?;
    sqlx::query("INSERT INTO vaults (vault_id, owner) VALUES ($1, $2)")
        .bind(&vault_id.as_bytes()[..])
        .bind(&user.as_bytes()[..])
        .execute(&mut *tx)
        .await
        .map_err(dup)?;
    tx.commit().await?;
    // The staged_confirmation session commits one registration, then ends (02 section 2.5.1).
    crate::session::end(&st, &[s.origin]).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

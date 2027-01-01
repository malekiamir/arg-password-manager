//! A user's device list as stored, replayed with the shared protocol crate (03 section 4.2,
//! step 5, as defence in depth): the server runs the same transition rules as every client. And
//! the one place that stores an entry, with what it names by hash (03 section 2.2).

use arg_proto::envelope::{Checked, HeadRef, SignedStatement};
use arg_proto::keys::AccountKeyWraps;
use arg_proto::logs::{Detached, DeviceList, DeviceListPayload, check_genesis};
use arg_proto::registry::{LogKind, StatementType};
use arg_proto::transport::ErrorCode;
use arg_proto::types::Id;
use arg_proto::{Decode, Encode};
use sqlx::Row;

use crate::db::{self, NewEntry, Tx};
use crate::error::ApiError;
use crate::signup::dup;
use crate::verify::{View, check};

/// The stored list of `user`, replayed from its genesis. `view` gains every device key and
/// accepted entry.
pub(crate) async fn load(tx: &mut Tx, user: &Id, view: &mut View) -> Result<DeviceList, ApiError> {
    let rows = sqlx::query(
        "SELECT statement FROM log_entries WHERE log_kind = $1 AND log_id = $2 ORDER BY seq",
    )
    .bind(i32::from(LogKind::DeviceList.code()))
    .bind(&user.as_bytes()[..])
    .fetch_all(&mut **tx)
    .await?;
    let entries: Vec<Vec<u8>> = rows
        .into_iter()
        .map(|r| r.try_get("statement"))
        .collect::<Result<_, _>>()?;
    let first = entries.first().ok_or(ApiError::Code(ErrorCode::NotFound))?;
    let DeviceListPayload::Genesis { first_device, .. } =
        DeviceListPayload::from_bytes(&SignedStatement::from_bytes(first)?.tbs.payload)?
    else {
        return Err(ApiError::Code(ErrorCode::Integrity));
    };
    let log = Some((LogKind::DeviceList, *user));
    let c = check(
        first,
        &[StatementType::DeviceListEntry],
        log,
        Some(first_device.sig_pk),
        view,
    )?;
    let g = check_genesis(&c.statement.tbs, user)?;
    view.accept(&c);
    let head = HeadRef {
        log_kind: LogKind::DeviceList,
        log_id: *user,
        seq: 0,
        entry_hash: c.statement_hash,
    };
    let mut list = DeviceList::from_genesis(*user, head, &g);
    list.register_signers(view);
    for bytes in &entries[1..] {
        let c = check(bytes, &[StatementType::DeviceListEntry], log, None, view)?;
        list.apply(&c)?;
        list.register_signers(view);
        view.accept(&c);
    }
    Ok(list)
}

/// Stores the accepted entry `c` of `user`'s list, whose bytes are `bytes`, and what came beside
/// it. Refuses anything but what the entry names (`Malformed`, `HashMismatch`): a wrap that is
/// missing here would be missing at the next recovery.
pub(crate) async fn append(
    tx: &mut Tx,
    user: &Id,
    c: &Checked,
    bytes: &[u8],
    detached: &Detached,
) -> Result<(), ApiError> {
    let t = &c.statement.tbs;
    let payload = DeviceListPayload::from_bytes(&t.payload)?;
    payload.check_detached(detached)?;
    let seq = t
        .chain
        .as_ref()
        .ok_or(ApiError::Code(ErrorCode::Malformed))?
        .seq;
    db::insert_entry(
        tx,
        &NewEntry {
            kind: LogKind::DeviceList.code(),
            log: user,
            seq,
            entry_hash: c.statement_hash.0,
            signer: t.signer_key_hash.0,
            counter: t.signer_counter,
            statement: bytes,
        },
    )
    .await
    .map_err(dup)?;
    let u = &user.as_bytes()[..];
    if let Some(w) = &detached.wraps {
        sqlx::query(
            "INSERT INTO account_key_wraps (user_id, generation, wraps) VALUES ($1, $2, $3)",
        )
        .bind(u)
        .bind(i64::from(w.generation.get()))
        .bind(w.to_bytes())
        .execute(&mut **tx)
        .await
        .map_err(dup)?;
    }
    if let (Some(d), Some(e)) = (payload.device(), &detached.evidence) {
        sqlx::query(
            "INSERT INTO device_evidence (user_id, device_id, evidence) VALUES ($1, $2, $3)",
        )
        .bind(u)
        .bind(&d.device_id.as_bytes()[..])
        .bind(&e[..])
        .execute(&mut **tx)
        .await
        .map_err(dup)?;
    }
    Ok(())
}

/// The wraps of `user`'s generations above `after`, by rising generation, at most `limit`.
pub(crate) async fn wraps_after(
    db: &sqlx::PgPool,
    user: &Id,
    after: u64,
    limit: i64,
) -> Result<Vec<AccountKeyWraps>, ApiError> {
    let rows: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT wraps FROM account_key_wraps WHERE user_id = $1 AND generation > $2
         ORDER BY generation LIMIT $3",
    )
    .bind(&user.as_bytes()[..])
    .bind(after.min(i64::MAX as u64) as i64)
    .bind(limit)
    .fetch_all(db)
    .await?;
    Ok(rows
        .iter()
        .map(|b| AccountKeyWraps::from_bytes(b))
        .collect::<Result<_, _>>()?)
}

/// The wraps of `user`'s newest generation.
pub(crate) async fn newest_wraps(
    db: &sqlx::PgPool,
    user: &Id,
) -> Result<AccountKeyWraps, ApiError> {
    let row: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT wraps FROM account_key_wraps WHERE user_id = $1 ORDER BY generation DESC LIMIT 1",
    )
    .bind(&user.as_bytes()[..])
    .fetch_optional(db)
    .await?;
    let row = row.ok_or(ApiError::Code(ErrorCode::NotFound))?;
    Ok(AccountKeyWraps::from_bytes(&row)?)
}

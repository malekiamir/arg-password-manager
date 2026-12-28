//! A user's device list as stored, replayed with the shared protocol crate (03 section 4.2,
//! step 5, as defence in depth): the server runs the same transition rules as every client.

use arg_proto::Decode;
use arg_proto::envelope::{HeadRef, SignedStatement};
use arg_proto::logs::{DeviceList, DeviceListPayload, check_genesis};
use arg_proto::registry::{LogKind, StatementType};
use arg_proto::transport::ErrorCode;
use arg_proto::types::Id;
use sqlx::Row;

use crate::db::Tx;
use crate::error::ApiError;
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

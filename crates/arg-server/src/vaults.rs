//! Reads of device lists, wraps and vault logs (03 section 4.3, 01 S-2, 05 section 4.3) and the
//! vault-log compare-and-swap append (05 section 4.2).

use std::collections::HashMap;

use arg_proto::Decode;
use arg_proto::auth::SessionClass;
use arg_proto::envelope::Checked;
use arg_proto::envelope::SignedStatement;
use arg_proto::logs::DeviceList;
use arg_proto::registry::{LogKind, StatementType};
use arg_proto::transport::{
    AccountKeyWrapsList, ErrorCode, LogEntries, PushKind, VaultAppend, VaultLog,
};
use arg_proto::types::{Bytes, Id, List};
use arg_proto::vault::{ITEM_BUCKETS, ItemBox, ItemVersion, VAULTS_MAX, VaultPayload};
use arg_proto::vaultlog::VaultState;
use axum::extract::{Path, State};
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use sqlx::Row;

use crate::db::{self, NewEntry};
use crate::error::{ApiError, encoded};
use crate::login::decode;
use crate::session::{Authed, unhex};
use crate::signup::dup;
use crate::state::{AppState, SessionView};
use crate::verify::{View, check};

const PAGE: i64 = 1024;

fn code(c: ErrorCode) -> ApiError {
    ApiError::Code(c)
}

pub(crate) fn path_id(s: &str) -> Result<Id, ApiError> {
    unhex::<16>(s)
        .and_then(|b| Id::new(b).ok())
        .ok_or(code(ErrorCode::NotFound))
}

/// `after=N` from the query; absent means from the start.
fn after(uri: &Uri) -> Result<Option<u64>, ApiError> {
    match uri.query() {
        None | Some("") => Ok(None),
        Some(q) => q
            .strip_prefix("after=")
            .and_then(|n| n.parse().ok())
            .map(Some)
            .ok_or(code(ErrorCode::Malformed)),
    }
}

fn full(s: &SessionView) -> Result<(), ApiError> {
    if s.class == SessionClass::Full {
        Ok(())
    } else {
        Err(code(ErrorCode::Unauthorized))
    }
}

pub(crate) fn entries(v: Vec<Vec<u8>>) -> Result<LogEntries, ApiError> {
    Ok(LogEntries {
        entries: List::new(v.into_iter().map(Bytes::new).collect::<Result<_, _>>()?)?,
    })
}

/// Entries after `after` (all when `None`), as `log_after` takes a strict lower bound.
pub(crate) async fn range(
    st: &AppState,
    kind: LogKind,
    log: &Id,
    after: Option<u64>,
) -> Result<Vec<Vec<u8>>, ApiError> {
    let rows = sqlx::query(
        "SELECT statement FROM log_entries WHERE log_kind = $1 AND log_id = $2 AND seq >= $3
         ORDER BY seq LIMIT $4",
    )
    .bind(i32::from(kind.code()))
    .bind(&log.as_bytes()[..])
    .bind(after.map_or(0, |a| a.saturating_add(1).min(i64::MAX as u64) as i64))
    .bind(PAGE)
    .fetch_all(st.db())
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| r.try_get("statement"))
        .collect::<Result<_, _>>()?)
}

/// `GET /v1/devices/{user}`: own list only in M1; a `pending_device` session reads the claimed
/// user's list (02 section 2.5.1).
pub(crate) async fn devices(
    State(st): State<AppState>,
    Path(user): Path<String>,
    uri: Uri,
    a: Authed,
) -> Result<Response, ApiError> {
    let user = path_id(&user)?;
    let s = &a.session;
    if !matches!(s.class, SessionClass::Full | SessionClass::PendingDevice) || s.user_id != user {
        return Err(code(ErrorCode::NotFound));
    }
    Ok(encoded(&entries(
        range(&st, LogKind::DeviceList, &user, after(&uri)?).await?,
    )?))
}

/// `GET /v1/account/wraps?after=<generation>`: what the user's own list names by hash (03
/// section 4.3), in a `full` session only. A `pending_device` session reads the list but gets
/// no wrapped key.
pub(crate) async fn account_wraps(
    State(st): State<AppState>,
    uri: Uri,
    a: Authed,
) -> Result<Response, ApiError> {
    full(&a.session)?;
    let after = after(&uri)?.unwrap_or(0);
    let wraps = crate::devlist::wraps_after(st.db(), &a.session.user_id, after, PAGE).await?;
    Ok(encoded(&AccountKeyWrapsList {
        wraps: List::new(wraps)?,
    }))
}

/// `GET /v1/wraps/{device}`: only to the addressed device, in a `full` session (01 S-2).
pub(crate) async fn wraps(
    State(st): State<AppState>,
    Path(device): Path<String>,
    a: Authed,
) -> Result<Response, ApiError> {
    let device = path_id(&device)?;
    full(&a.session)?;
    if a.session.device_id != device {
        return Err(code(ErrorCode::NotFound));
    }
    let rows = sqlx::query("SELECT statement FROM key_wraps WHERE device_id = $1 AND user_id = $2 ORDER BY serial LIMIT $3")
        .bind(&device.as_bytes()[..])
        .bind(&a.session.user_id.as_bytes()[..])
        .bind(PAGE)
        .fetch_all(st.db())
        .await?;
    let v = rows
        .into_iter()
        .map(|r| r.try_get("statement"))
        .collect::<Result<_, _>>()?;
    Ok(encoded(&entries(v)?))
}

async fn owned(st: &AppState, vault: &Id, user: &Id) -> Result<(), ApiError> {
    let owner = sqlx::query("SELECT owner FROM vaults WHERE vault_id = $1")
        .bind(&vault.as_bytes()[..])
        .fetch_optional(st.db())
        .await?
        .map(|r| r.try_get::<Vec<u8>, _>("owner"))
        .transpose()?;
    if owner.as_deref() == Some(&user.as_bytes()[..]) {
        Ok(())
    } else {
        Err(code(ErrorCode::NotFound))
    }
}

/// `GET /v1/vaults/{vault}/log?after=N`: entries after `N` and the blobs they introduced.
pub(crate) async fn read_log(
    State(st): State<AppState>,
    Path(vault): Path<String>,
    uri: Uri,
    a: Authed,
) -> Result<Response, ApiError> {
    let vault = path_id(&vault)?;
    full(&a.session)?;
    owned(&st, &vault, &a.session.user_id).await?;
    let from = after(&uri)?;
    let list = range(&st, LogKind::VaultLog, &vault, from).await?;
    let last = from.map_or(0, |a| a.saturating_add(1)) + list.len() as u64;
    let rows = sqlx::query(
        "SELECT data FROM blobs WHERE vault_id = $1 AND seq >= $2 AND seq < $3 ORDER BY seq",
    )
    .bind(&vault.as_bytes()[..])
    .bind(from.map_or(0, |a| a.saturating_add(1).min(i64::MAX as u64) as i64))
    .bind(last.min(i64::MAX as u64) as i64)
    .fetch_all(st.db())
    .await?;
    let blobs: Vec<Vec<u8>> = rows
        .into_iter()
        .map(|r| r.try_get("data"))
        .collect::<Result<_, _>>()?;
    Ok(encoded(&VaultLog {
        entries: entries(list)?.entries,
        blobs: List::new(
            blobs
                .into_iter()
                .map(Bytes::new)
                .collect::<Result<_, _>>()?,
        )?,
    }))
}

/// 05 section 4.2, step 6: the blob is present, `len(ciphertext) = blob_size`, `blob_size − 16`
/// is a bucket, and its `CiphertextHash` is `blob_hash` (the map's key).
fn blob_ok(v: &ItemVersion, blobs: &HashMap<[u8; 32], (Vec<u8>, usize, bool)>) -> bool {
    blobs.get(&v.blob_hash.0).is_some_and(|(_, len, _)| {
        *len == v.blob_size as usize
            && len
                .checked_sub(16)
                .is_some_and(|b| ITEM_BUCKETS.contains(&b))
    })
}

/// `POST /v1/vaults/{vault}/log`: compare-and-swap append; a batch is atomic.
pub(crate) async fn append(
    State(st): State<AppState>,
    Path(vault): Path<String>,
    a: Authed,
) -> Result<Response, ApiError> {
    let vault = path_id(&vault)?;
    let s = &a.session;
    full(s)?;
    let req: VaultAppend = decode(&a.body)?;
    let raw: Vec<Bytes<{ arg_proto::transport::STATEMENT_MAX }>> = req.entries.into_vec();
    let statements = raw
        .iter()
        .map(|b| SignedStatement::from_bytes(b))
        .collect::<Result<Vec<_>, _>>()?;
    let first = statements.first().ok_or(code(ErrorCode::Malformed))?;
    let mut blobs: HashMap<[u8; 32], (Vec<u8>, usize, bool)> = HashMap::new();
    for b in req.blobs.into_vec() {
        let boxed = ItemBox::from_bytes(&b)?;
        let len = boxed.ciphertext.len();
        blobs.insert(boxed.ciphertext_hash().0, (b.into_vec(), len, false));
    }

    let mut tx = st.db().begin().await?;
    // Serializes appends to this vault and checks ownership (05 section 4.3: access holders).
    let owner = sqlx::query("SELECT owner FROM vaults WHERE vault_id = $1 FOR UPDATE")
        .bind(&vault.as_bytes()[..])
        .fetch_optional(&mut *tx)
        .await?
        .map(|r| r.try_get::<Vec<u8>, _>("owner"))
        .transpose()?;
    let c = first.tbs.chain.as_ref().ok_or(code(ErrorCode::Malformed))?;
    if c.log_kind != LogKind::VaultLog || c.log_id != vault {
        return Err(code(ErrorCode::ChainMismatch));
    }
    if owner.is_none() && c.seq == 0 {
        let [genesis] = raw.as_slice() else {
            return Err(code(ErrorCode::Malformed));
        };
        if !blobs.is_empty() {
            return Err(code(ErrorCode::Malformed));
        }
        create(&mut tx, s, &vault, genesis, &statements).await?;
        tx.commit().await?;
        st.wake_outbox();
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    if owner.as_deref() != Some(&s.user_id.as_bytes()[..]) {
        return Err(code(ErrorCode::NotFound));
    }
    // Step 4 on the first entry: the batch must extend the head.
    let (head_seq, head_hash) = db::head(&mut tx, LogKind::VaultLog.code(), &vault)
        .await?
        .ok_or(code(ErrorCode::NotFound))?;
    if c.seq != head_seq + 1 || c.prev.0 != head_hash {
        if c.seq > head_seq + 1 {
            return Err(code(ErrorCode::ChainMismatch));
        }
        drop(tx);
        let newer = range(&st, LogKind::VaultLog, &vault, c.seq.checked_sub(1)).await?;
        return Err(ApiError::Conflict(entries(newer)?));
    }

    // 05 section 4.2, step 5: replay the stored log, then run 3.4 on the batch with the
    // shared protocol crate, against the owner's replayed device list.
    let mut list_view = View::default();
    let owner_log = crate::devlist::load(&mut tx, &s.user_id, &mut list_view).await?;
    let mut vs = replay(&mut tx, &vault, &owner_log).await?;
    let mut touched = Vec::new();

    let mut view = View::default();
    view.load_user(&mut tx, &s.user_id).await?;
    view.load_for(&mut tx, LogKind::VaultLog, &vault, &statements)
        .await?;
    let mut stored = Vec::with_capacity(raw.len());
    for (bytes, _) in raw.iter().zip(&statements) {
        let checked = check(
            bytes,
            &[StatementType::VaultWrite],
            Some((LogKind::VaultLog, vault)),
            None,
            &view,
        )?;
        let t = &checked.statement.tbs;
        // Step 2: the session's device is the signer.
        if t.signer_user_id != s.user_id || t.signer_device_id != s.device_id {
            return Err(code(ErrorCode::Unauthorized));
        }
        vs.apply(&checked, &owner_log)?;
        // Step 6: item versions name valid blobs.
        match VaultPayload::from_bytes(&t.payload)? {
            VaultPayload::Genesis { .. } => return Err(code(ErrorCode::ChainMismatch)),
            VaultPayload::CreateItem(v)
            | VaultPayload::UpdateItem(v)
            | VaultPayload::RestoreItem(v) => {
                if !blob_ok(&v, &blobs) {
                    return Err(code(ErrorCode::HashMismatch));
                }
                if let Some(e) = blobs.get_mut(&v.blob_hash.0) {
                    e.2 = true;
                }
                touched.push(v.item_id);
            }
            _ => {}
        }
        view.accept(&checked);
        stored.push((checked, bytes));
    }
    // Every blob sent is named by an entry of the batch.
    if blobs.values().any(|(_, _, used)| !used) {
        return Err(code(ErrorCode::Malformed));
    }
    for (c, bytes) in &stored {
        let ch = c.statement.tbs.chain.as_ref().expect("checked");
        db::insert_entry(
            &mut tx,
            &NewEntry {
                kind: LogKind::VaultLog.code(),
                log: &vault,
                seq: ch.seq,
                entry_hash: c.statement_hash.0,
                signer: c.statement.tbs.signer_key_hash.0,
                counter: c.statement.tbs.signer_counter,
                statement: bytes,
            },
        )
        .await
        .map_err(dup)?;
        if let Ok(
            VaultPayload::CreateItem(v)
            | VaultPayload::UpdateItem(v)
            | VaultPayload::RestoreItem(v),
        ) = VaultPayload::from_bytes(&c.statement.tbs.payload)
        {
            let (data, _, _) = &blobs[&v.blob_hash.0];
            sqlx::query("INSERT INTO blobs (vault_id, blob_hash, seq, data) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING")
                .bind(&vault.as_bytes()[..])
                .bind(&v.blob_hash.0[..])
                .bind(ch.seq as i64)
                .bind(data)
                .execute(&mut *tx)
                .await?;
        }
    }
    // 05 section 3.9 with D-20: keep the blobs of the 32 newest versions of each item.
    for id in touched {
        let Some(item) = vs.items.get(&id) else {
            continue;
        };
        let n = item.versions.len().saturating_sub(HISTORY_KEEP);
        for old in &item.versions[..n] {
            sqlx::query("DELETE FROM blobs WHERE vault_id = $1 AND blob_hash = $2")
                .bind(&vault.as_bytes()[..])
                .bind(&old.blob_hash.0[..])
                .execute(&mut *tx)
                .await?;
        }
    }
    // Push (05 section 3.6): `(vault_id, seq)` to the owner's devices, which then pull.
    if let Some(ch) = stored
        .last()
        .and_then(|(c, _)| c.statement.tbs.chain.as_ref())
    {
        crate::push::enqueue(
            &mut tx,
            &s.user_id,
            PushKind::Vault,
            Some(vault),
            ch.seq,
            None,
            crate::state::now_ms(),
        )
        .await?;
    }
    tx.commit().await?;
    st.wake_outbox();
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// A vault the user creates after sign-up (05 sections 3.1 and 4.2, step 3): its log is unknown,
/// and the request holds the genesis alone.
async fn create(
    tx: &mut db::Tx,
    s: &SessionView,
    vault: &Id,
    bytes: &[u8],
    statements: &[SignedStatement],
) -> Result<(), ApiError> {
    // Step 2: the session's device signs.
    let signed = statements
        .iter()
        .all(|e| (e.tbs.signer_user_id, e.tbs.signer_device_id) == (s.user_id, s.device_id));
    if !signed {
        return Err(code(ErrorCode::Unauthorized));
    }
    // One at a time for each account, so the limit holds.
    crate::rereg::lock_account(tx, &s.user_id).await?;
    let owned: i64 = sqlx::query("SELECT count(*) AS n FROM vaults WHERE owner = $1")
        .bind(&s.user_id.as_bytes()[..])
        .fetch_one(&mut **tx)
        .await?
        .try_get("n")?;
    if owned >= i64::from(VAULTS_MAX) {
        return Err(code(ErrorCode::RateLimited));
    }
    let owner_log = crate::devlist::load(tx, &s.user_id, &mut View::default()).await?;
    let mut view = View::default();
    view.load_user(tx, &s.user_id).await?;
    view.load_for(tx, LogKind::VaultLog, vault, statements)
        .await?;
    let checked = check(
        bytes,
        &[StatementType::VaultWrite],
        Some((LogKind::VaultLog, *vault)),
        None,
        &view,
    )?;
    let t = &checked.statement.tbs;
    VaultState::genesis(&checked, &owner_log)?;
    db::insert_entry(
        tx,
        &NewEntry {
            kind: LogKind::VaultLog.code(),
            log: vault,
            seq: 0,
            entry_hash: checked.statement_hash.0,
            signer: t.signer_key_hash.0,
            counter: t.signer_counter,
            statement: bytes,
        },
    )
    .await
    .map_err(dup)?;
    sqlx::query("INSERT INTO vaults (vault_id, owner) VALUES ($1, $2)")
        .bind(&vault.as_bytes()[..])
        .bind(&s.user_id.as_bytes()[..])
        .execute(&mut **tx)
        .await
        .map_err(dup)?;
    crate::push::enqueue(
        tx,
        &s.user_id,
        PushKind::Vault,
        Some(*vault),
        0,
        None,
        crate::state::now_ms(),
    )
    .await?;
    Ok(())
}

/// Versions per item whose blobs the server keeps (05 section 3.9; DECISIONS.md D-20).
const HISTORY_KEEP: usize = 32;

/// The vault access state after every stored entry of `vault`. Stored entries passed these
/// checks when they were appended, so a failure here is a server fault.
async fn replay(
    tx: &mut sqlx::PgConnection,
    vault: &Id,
    owner_log: &DeviceList,
) -> Result<VaultState, ApiError> {
    let rows = sqlx::query(
        "SELECT statement FROM log_entries WHERE log_kind = $1 AND log_id = $2 ORDER BY seq",
    )
    .bind(i32::from(LogKind::VaultLog.code()))
    .bind(&vault.as_bytes()[..])
    .fetch_all(&mut *tx)
    .await?;
    let mut state: Option<VaultState> = None;
    for r in rows {
        let bytes: Vec<u8> = r.try_get("statement")?;
        let statement = SignedStatement::from_bytes(&bytes)?;
        let c = Checked {
            statement_hash: statement.tbs.statement_hash(),
            statement,
            statement_type: StatementType::VaultWrite,
        };
        match &mut state {
            None => state = Some(VaultState::genesis(&c, owner_log)?),
            Some(vs) => {
                vs.apply(&c, owner_log)?;
            }
        }
    }
    state.ok_or(code(ErrorCode::NotFound))
}

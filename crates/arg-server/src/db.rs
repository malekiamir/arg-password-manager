//! PostgreSQL storage (DESIGN section 6): one table per object kind. Times are milliseconds
//! since the Unix epoch. Every query binds its values.

use arg_proto::types::{Id, PublicKey};
use sqlx::{PgPool, Postgres, Row, Transaction};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS accounts (
    user_id     BYTEA PRIMARY KEY,
    email       TEXT NOT NULL UNIQUE,
    created_at  BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS opaque_records (
    user_id          BYTEA PRIMARY KEY REFERENCES accounts (user_id),
    registration_id  BYTEA NOT NULL,
    record           BYTEA NOT NULL
);
CREATE TABLE IF NOT EXISTS staged_records (
    user_id          BYTEA PRIMARY KEY,
    registration_id  BYTEA NOT NULL,
    email            TEXT NOT NULL,
    record           BYTEA,
    expires_at       BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS registration_ids (
    user_id          BYTEA NOT NULL,
    registration_id  BYTEA NOT NULL,
    PRIMARY KEY (user_id, registration_id)
);
CREATE TABLE IF NOT EXISTS signup_tokens (
    token_hash  BYTEA PRIMARY KEY,
    email       TEXT NOT NULL,
    expires_at  BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    user_id    BYTEA NOT NULL REFERENCES accounts (user_id),
    device_id  BYTEA NOT NULL,
    sig_pk     BYTEA NOT NULL UNIQUE,
    enc_pk     BYTEA NOT NULL,
    active     BOOLEAN NOT NULL,
    PRIMARY KEY (user_id, device_id)
);
CREATE TABLE IF NOT EXISTS log_entries (
    log_kind    INTEGER NOT NULL,
    log_id      BYTEA NOT NULL,
    seq         BIGINT NOT NULL,
    entry_hash  BYTEA NOT NULL UNIQUE,
    signer      BYTEA NOT NULL,
    counter     BIGINT NOT NULL,
    statement   BYTEA NOT NULL,
    PRIMARY KEY (log_kind, log_id, seq)
);
CREATE TABLE IF NOT EXISTS key_wraps (
    serial          BIGSERIAL PRIMARY KEY,
    device_id       BYTEA NOT NULL,
    statement_hash  BYTEA NOT NULL UNIQUE,
    user_id         BYTEA NOT NULL REFERENCES accounts (user_id),
    statement       BYTEA NOT NULL,
    generation      BIGINT
);
-- M2 WP4: the account-key generation of a kind 0x0001 wrap, so that a re-registration deletes
-- the wraps under the old KEK_mp (02 section 3.6).
ALTER TABLE key_wraps ADD COLUMN IF NOT EXISTS generation BIGINT;
CREATE INDEX IF NOT EXISTS key_wraps_device ON key_wraps (device_id, serial);
-- Every stored statement's (signer key hash, counter): one statement per counter per key
-- (00 section 7.4, step 6).
CREATE TABLE IF NOT EXISTS signer_counters (
    signer          BYTEA NOT NULL,
    counter         BIGINT NOT NULL,
    statement_hash  BYTEA NOT NULL,
    PRIMARY KEY (signer, counter)
);
CREATE TABLE IF NOT EXISTS vaults (
    vault_id  BYTEA PRIMARY KEY,
    owner     BYTEA NOT NULL REFERENCES accounts (user_id)
);
CREATE TABLE IF NOT EXISTS blobs (
    vault_id   BYTEA NOT NULL REFERENCES vaults (vault_id),
    blob_hash  BYTEA NOT NULL,
    seq        BIGINT NOT NULL,
    data       BYTEA NOT NULL,
    PRIMARY KEY (vault_id, blob_hash)
);
-- M2 (docs/m2/DESIGN.md section 6). Sessions: `session_id` is the current epoch's id (spec 02
-- section 2.5.3), `origin` the epoch-0 id, which stays. `keys` is request_key || chain_key
-- sealed under the server's session-key key (state.rs), never stored in clear.
CREATE TABLE IF NOT EXISTS sessions (
    session_id     BYTEA PRIMARY KEY,
    origin         BYTEA NOT NULL UNIQUE,
    user_id        BYTEA NOT NULL,
    device_id      BYTEA NOT NULL,
    class          INTEGER NOT NULL,
    candidate_key  BYTEA,
    epoch          INTEGER NOT NULL,
    last_seq       BIGINT NOT NULL,
    keys           BYTEA NOT NULL,
    login_at       BIGINT NOT NULL,
    epoch_at       BIGINT NOT NULL,
    epoch_expires  BIGINT NOT NULL,
    expires_at     BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id, class);
-- Enrollment runs (spec 06 sections 3.4 and 4.1): the request and the relayed messages, for the
-- 30-minute pending session; a stored handover for 24 hours after approval.
CREATE TABLE IF NOT EXISTS enrollments (
    request_id    BYTEA PRIMARY KEY,
    user_id       BYTEA NOT NULL,
    origin        BYTEA NOT NULL UNIQUE,
    device_id     BYTEA NOT NULL,
    request       BYTEA NOT NULL,
    request_hash  BYTEA NOT NULL,
    sas_commit    BYTEA,
    network       TEXT NOT NULL,
    created_at    BIGINT NOT NULL,
    expires_at    BIGINT NOT NULL,
    approver      BYTEA,
    offer         BYTEA,
    offers        INTEGER NOT NULL DEFAULT 0,
    nonce_n       BYTEA,
    possession    BYTEA,
    handover      BYTEA,
    closed        BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS enrollments_user ON enrollments (user_id);
-- Step-up request nonces (spec 02 section 3.5): single use, 60 seconds.
CREATE TABLE IF NOT EXISTS request_nonces (
    nonce       BYTEA PRIMARY KEY,
    session_id  BYTEA NOT NULL,
    expires_at  BIGINT NOT NULL
);
-- Rate-limit events (spec 02 section 4.3; 06 section 4.2), one row per counted event.
CREATE TABLE IF NOT EXISTS rate_events (
    id      BIGSERIAL PRIMARY KEY,
    bucket  INTEGER NOT NULL,
    key     BYTEA NOT NULL,
    at      BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS rate_events_key ON rate_events (bucket, key, at);
-- B3's consecutive failures per enrolled device.
CREATE TABLE IF NOT EXISTS device_failures (
    device_id  BYTEA PRIMARY KEY,
    failures   INTEGER NOT NULL,
    last_at    BIGINT NOT NULL
);
-- Notifications (DESIGN section 6): written in the transaction that causes them, sent by the
-- worker to live push streams and, where `mail`, to the account's address.
CREATE TABLE IF NOT EXISTS outbox (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BYTEA NOT NULL,
    kind        INTEGER NOT NULL,
    subject     BYTEA,
    message     BYTEA NOT NULL,
    mail        BOOLEAN NOT NULL,
    created_at  BIGINT NOT NULL,
    sent_at     BIGINT
);
CREATE INDEX IF NOT EXISTS outbox_unsent ON outbox (id) WHERE sent_at IS NULL;
CREATE INDEX IF NOT EXISTS outbox_user ON outbox (user_id, kind, created_at);
-- M2 WP7. Recovery sessions (spec 02 section 3.13): no keys; every request is signed by
-- `candidate_key` over a single-use nonce.
CREATE TABLE IF NOT EXISTS recovery_sessions (
    session_id     BYTEA PRIMARY KEY,
    user_id        BYTEA NOT NULL,
    device_id      BYTEA NOT NULL,
    candidate_key  BYTEA NOT NULL,
    expires_at     BIGINT NOT NULL
);
-- Recovery requests (06 sections 3.8 and 4.2). `status`: 1 open, 2 closed, 4 committed
-- (06 section 6.3's RecoveryRequestState).
CREATE TABLE IF NOT EXISTS recoveries (
    request_id     BYTEA PRIMARY KEY,
    user_id        BYTEA NOT NULL,
    open_hash      BYTEA NOT NULL UNIQUE,
    open           BYTEA NOT NULL,
    request        BYTEA NOT NULL,
    candidate_key  BYTEA NOT NULL,
    created_at     BIGINT NOT NULL,
    end_time       BIGINT NOT NULL,
    status         INTEGER NOT NULL,
    cancel         BYTEA
);
CREATE INDEX IF NOT EXISTS recoveries_user ON recoveries (user_id, created_at);
-- M4 WP1 (03 sections 2.2 and 4.1): what device-list entries name by hash only. Apart from the
-- entries, so that an account deletion erases them even where the list itself must be kept.
-- `wraps` is an encoded AccountKeyWraps, `evidence` an encoded AttestationEvidence.
CREATE TABLE IF NOT EXISTS account_key_wraps (
    user_id     BYTEA NOT NULL,
    generation  BIGINT NOT NULL,
    wraps       BYTEA NOT NULL,
    PRIMARY KEY (user_id, generation)
);
CREATE TABLE IF NOT EXISTS device_evidence (
    user_id    BYTEA NOT NULL,
    device_id  BYTEA NOT NULL,
    evidence   BYTEA NOT NULL,
    PRIMARY KEY (user_id, device_id)
);
-- The candidate key a recovery staged this record for (02 section 3.13, Commit).
ALTER TABLE staged_records ADD COLUMN IF NOT EXISTS candidate_key BYTEA;
"#;

/// Creates the tables if they do not exist.
pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(SCHEMA).execute(pool).await.map(|_| ())
}

pub(crate) type Tx = Transaction<'static, Postgres>;

pub(crate) fn id(b: Vec<u8>) -> Result<Id, sqlx::Error> {
    let a: [u8; 16] = b
        .try_into()
        .map_err(|_| sqlx::Error::Protocol("bad id".into()))?;
    Id::new(a).map_err(|_| sqlx::Error::Protocol("bad id".into()))
}

/// The account behind an email handle.
pub(crate) async fn user_by_email(db: &PgPool, email: &str) -> Result<Option<Id>, sqlx::Error> {
    sqlx::query("SELECT user_id FROM accounts WHERE email = $1")
        .bind(email)
        .fetch_optional(db)
        .await?
        .map(|r| id(r.try_get("user_id")?))
        .transpose()
}

/// The active OPAQUE record: `(registration_id, serialized record)`.
pub(crate) async fn active_record(
    db: &PgPool,
    user: &Id,
) -> Result<Option<(Id, Vec<u8>)>, sqlx::Error> {
    sqlx::query("SELECT registration_id, record FROM opaque_records WHERE user_id = $1")
        .bind(&user.as_bytes()[..])
        .fetch_optional(db)
        .await?
        .map(|r| Ok((id(r.try_get("registration_id")?)?, r.try_get("record")?)))
        .transpose()
}

/// The staged record, if uploaded and unexpired.
pub(crate) async fn staged_record(
    db: &PgPool,
    user: &Id,
    now: i64,
) -> Result<Option<(Id, Vec<u8>)>, sqlx::Error> {
    sqlx::query(
        "SELECT registration_id, record FROM staged_records
         WHERE user_id = $1 AND record IS NOT NULL AND expires_at > $2",
    )
    .bind(&user.as_bytes()[..])
    .bind(now)
    .fetch_optional(db)
    .await?
    .map(|r| Ok((id(r.try_get("registration_id")?)?, r.try_get("record")?)))
    .transpose()
}

/// Active devices of a user: `(device_id, DK_sig)`.
pub(crate) async fn active_devices(
    db: &PgPool,
    user: &Id,
) -> Result<Vec<(Id, PublicKey)>, sqlx::Error> {
    let rows = sqlx::query("SELECT device_id, sig_pk FROM devices WHERE user_id = $1 AND active")
        .bind(&user.as_bytes()[..])
        .fetch_all(db)
        .await?;
    rows.into_iter()
        .map(|r| {
            let pk: Vec<u8> = r.try_get("sig_pk")?;
            Ok((
                id(r.try_get("device_id")?)?,
                PublicKey::new(&pk).map_err(|_| sqlx::Error::Protocol("bad key".into()))?,
            ))
        })
        .collect()
}

/// Whether a user has any device-list entry at all.
pub(crate) async fn has_devices(db: &PgPool, user: &Id) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("SELECT 1 FROM devices WHERE user_id = $1 LIMIT 1")
            .bind(&user.as_bytes()[..])
            .fetch_optional(db)
            .await?
            .is_some(),
    )
}

/// Whether a signing key is in any device list.
pub(crate) async fn key_listed(db: &PgPool, key: &PublicKey) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query("SELECT 1 FROM devices WHERE sig_pk = $1")
        .bind(&key.as_bytes()[..])
        .fetch_optional(db)
        .await?
        .is_some())
}

/// The head of a log, `(seq, entry_hash)`, read inside a transaction.
pub(crate) async fn head(
    tx: &mut Tx,
    kind: u16,
    log: &Id,
) -> Result<Option<(u64, [u8; 32])>, sqlx::Error> {
    sqlx::query(
        "SELECT seq, entry_hash FROM log_entries WHERE log_kind = $1 AND log_id = $2
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(i32::from(kind))
    .bind(&log.as_bytes()[..])
    .fetch_optional(&mut **tx)
    .await?
    .map(|r| {
        let h: Vec<u8> = r.try_get("entry_hash")?;
        let seq: i64 = r.try_get("seq")?;
        Ok((
            seq as u64,
            h.try_into()
                .map_err(|_| sqlx::Error::Protocol("bad hash".into()))?,
        ))
    })
    .transpose()
}

/// One log entry to store.
pub(crate) struct NewEntry<'a> {
    pub kind: u16,
    pub log: &'a Id,
    pub seq: u64,
    pub entry_hash: [u8; 32],
    pub signer: [u8; 32],
    pub counter: u64,
    pub statement: &'a [u8],
}

pub(crate) async fn insert_entry(tx: &mut Tx, e: &NewEntry<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO log_entries
         (log_kind, log_id, seq, entry_hash, signer, counter, statement)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(i32::from(e.kind))
    .bind(&e.log.as_bytes()[..])
    .bind(e.seq as i64)
    .bind(&e.entry_hash[..])
    .bind(&e.signer[..])
    .bind(e.counter as i64)
    .bind(e.statement)
    .execute(&mut **tx)
    .await?;
    counter(tx, &e.signer, e.counter, &e.entry_hash).await
}

/// Records a stored statement's `(signer, counter)`.
pub(crate) async fn counter(
    tx: &mut Tx,
    signer: &[u8; 32],
    counter: u64,
    hash: &[u8; 32],
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO signer_counters (signer, counter, statement_hash) VALUES ($1, $2, $3)")
        .bind(&signer[..])
        .bind(counter.min(i64::MAX as u64) as i64)
        .bind(&hash[..])
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

/// Whether a unique or foreign-key constraint refused the write.
pub(crate) fn is_conflict(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if matches!(d.code().as_deref(), Some("23505") | Some("23503")))
}

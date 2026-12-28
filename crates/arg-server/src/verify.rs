//! The server's copy of verified state for one request, read from PostgreSQL inside the
//! request's transaction, so `arg-proto`'s envelope verification (00 section 7.4, steps 1 to 8)
//! runs on the server with the clients' code (plan section 5).

use arg_proto::envelope::{Checked, Expectation, MemoryState, SignedStatement, Verdict, verify};
use arg_proto::registry::{LogKind, SUITE_S1, StatementType};
use arg_proto::transport::ErrorCode;
use arg_proto::types::{Hash, Id, PublicKey};
use sqlx::Row;

use crate::db::{self, Tx};
use crate::error::ApiError;

/// The request's verified state: [`MemoryState`], filled from the database.
#[derive(Default)]
pub(crate) struct View(pub MemoryState);

impl std::ops::Deref for View {
    type Target = MemoryState;
    fn deref(&self) -> &MemoryState {
        &self.0
    }
}

impl std::ops::DerefMut for View {
    fn deref_mut(&mut self) -> &mut MemoryState {
        &mut self.0
    }
}

fn hash(b: Vec<u8>) -> Result<Hash, sqlx::Error> {
    Ok(Hash(
        b.try_into()
            .map_err(|_| sqlx::Error::Protocol("bad hash".into()))?,
    ))
}

impl View {
    /// The user's active devices and the entry hashes of their device list.
    pub async fn load_user(&mut self, tx: &mut Tx, user: &Id) -> Result<(), sqlx::Error> {
        let rows =
            sqlx::query("SELECT device_id, sig_pk FROM devices WHERE user_id = $1 AND active")
                .bind(&user.as_bytes()[..])
                .fetch_all(&mut **tx)
                .await?;
        for r in rows {
            let pk: Vec<u8> = r.try_get("sig_pk")?;
            let pk = PublicKey::new(&pk).map_err(|_| sqlx::Error::Protocol("bad key".into()))?;
            self.add_device(user, &db::id(r.try_get("device_id")?)?, &pk);
        }
        let rows = sqlx::query(
            "SELECT seq, entry_hash FROM log_entries WHERE log_kind = $1 AND log_id = $2",
        )
        .bind(i32::from(LogKind::DeviceList.code()))
        .bind(&user.as_bytes()[..])
        .fetch_all(&mut **tx)
        .await?;
        for r in rows {
            let seq: i64 = r.try_get("seq")?;
            self.set_head(
                LogKind::DeviceList,
                user,
                seq as u64,
                &hash(r.try_get("entry_hash")?)?,
            );
        }
        Ok(())
    }

    /// The head of a log and what is already stored of the incoming statements: their hashes,
    /// their signers' counters, and each signer's last counter in the log.
    pub async fn load_for(
        &mut self,
        tx: &mut Tx,
        kind: LogKind,
        log: &Id,
        incoming: &[SignedStatement],
    ) -> Result<(), sqlx::Error> {
        if let Some((seq, h)) = db::head(tx, kind.code(), log).await? {
            self.set_head(kind, log, seq, &Hash(h));
        }
        for s in incoming {
            let t = &s.tbs;
            let sh = t.statement_hash();
            let stored = sqlx::query("SELECT 1 FROM signer_counters WHERE statement_hash = $1")
                .bind(&sh.0[..])
                .fetch_optional(&mut **tx)
                .await?;
            if stored.is_some() {
                // Only "accepted" matters here; the counter is recorded by the next query.
                self.0.record(&sh, &t.signer_key_hash, t.signer_counter);
            }
            if let Some(r) = sqlx::query(
                "SELECT statement_hash FROM signer_counters WHERE signer = $1 AND counter = $2",
            )
            .bind(&t.signer_key_hash.0[..])
            .bind(t.signer_counter.min(i64::MAX as u64) as i64)
            .fetch_optional(&mut **tx)
            .await?
            {
                let stored = hash(r.try_get("statement_hash")?)?;
                if stored != sh {
                    // Another statement holds this counter: equivocation unless it is this one.
                    self.0.record(&stored, &t.signer_key_hash, t.signer_counter);
                }
            }
            let last: Option<i64> = sqlx::query(
                "SELECT max(counter) AS c FROM log_entries WHERE log_kind = $1 AND log_id = $2 AND signer = $3",
            )
            .bind(i32::from(kind.code()))
            .bind(&log.as_bytes()[..])
            .bind(&t.signer_key_hash.0[..])
            .fetch_one(&mut **tx)
            .await?
            .try_get("c")?;
            if let Some(c) = last {
                self.0
                    .set_last_counter(kind, log, &t.signer_key_hash, c as u64);
            }
        }
        Ok(())
    }
}

/// Steps 1 to 8 against `view`. A re-delivery is refused: every store path stores new
/// statements only.
pub(crate) fn check(
    bytes: &[u8],
    types: &[StatementType],
    log: Option<(LogKind, Id)>,
    genesis_key: Option<PublicKey>,
    view: &View,
) -> Result<Checked, ApiError> {
    let expect = Expectation {
        suite: SUITE_S1,
        types,
        log,
        genesis_key,
    };
    match verify(bytes, &expect, &view.0)? {
        Verdict::New(c) => Ok(*c),
        Verdict::Redelivery(_) => Err(ApiError::Code(ErrorCode::Duplicate)),
    }
}

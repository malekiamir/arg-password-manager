//! Signing and storing statements: 00 sections 7.3 to 7.5 on the client, over the cache.

use arg_proto::codec::{Decode, Encode};
use arg_proto::envelope::{
    ChainLink, Checked, HeadRef, MemoryState, SignedStatement, StatementTbs,
};
use arg_proto::registry::{LogKind, SUITE_S1, StatementType};
use arg_proto::types::{Bytes, Hash, Id, Set};

use crate::Error;
use crate::cache::{Cache, META_NEXT_COUNTER, log_key, table};
use crate::keys::Device;
use crate::session::now_ms;
use crate::vault::own_signature_alert;

/// 00 section 7.3, steps 1 to 4: takes the next counter and persists it together with the
/// own-signature record (05 section 3.13) before the chip signs, so the signature never leaves
/// the core with an unrecorded counter.
pub(crate) fn sign(
    cache: &mut Cache,
    device: &Device,
    user: &Id,
    ty: StatementType,
    chain: Option<ChainLink>,
    observed: Vec<HeadRef>,
    payload: Vec<u8>,
) -> Result<SignedStatement, Error> {
    let counter = cache.next_counter()?.ok_or(Error::Storage)?;
    let tbs = StatementTbs {
        suite: SUITE_S1,
        statement_type: ty.code(),
        signer_user_id: *user,
        signer_device_id: device.device_id,
        signer_key_hash: device.sig_hash(),
        signer_counter: counter,
        created_at: now_ms(),
        chain,
        observed_heads: Set::new(observed)?,
        payload: Bytes::new(payload)?,
    };
    let hash = tbs.statement_hash();
    cache.put_all(&[
        (
            table::META,
            META_NEXT_COUNTER.to_vec(),
            (counter + 1).to_be_bytes().to_vec(),
        ),
        (
            table::OWN_SIGNATURE,
            counter.to_be_bytes().to_vec(),
            hash.0.to_vec(),
        ),
    ])?;
    let mut chip = None;
    SignedStatement::sign(tbs, |label, m| {
        device.sign(label, m).map_err(|e| {
            chip = Some(e);
            arg_crypto::Error::BadSignature
        })
    })
    .map_err(|e| chip.unwrap_or(Error::Protocol(e)))
}

/// 00 section 7.4, step 11 for statements that passed: one transaction stores each statement
/// and its log position. The in-memory state is updated by the caller. True if a copy of this
/// device, whose signing key is `own`, made one of them ([`made_by_a_copy`]): the caller sets
/// the alert, unless it has just created the cache.
pub(crate) fn store(cache: &mut Cache, own: &Hash, accepted: &[&Checked]) -> Result<bool, Error> {
    let mut rows = Vec::new();
    let mut copied = false;
    for c in accepted {
        copied |= made_by_a_copy(cache, own, c)?;
        rows.push((
            table::STATEMENT,
            c.statement_hash.0.to_vec(),
            c.statement.to_bytes(),
        ));
        if let Some(ch) = &c.statement.tbs.chain {
            rows.push((
                table::LOG,
                log_key(ch.log_kind.code(), &ch.log_id, ch.seq),
                c.statement_hash.0.to_vec(),
            ));
        }
    }
    cache.put_all(&rows)?;
    Ok(copied)
}

/// 05 section 3.13, "Own-signature check": `c` is signed with this device's key, `own`, but
/// missing from its own-signature record, so a copy of this device made it.
pub(crate) fn made_by_a_copy(cache: &Cache, own: &Hash, c: &Checked) -> Result<bool, Error> {
    let t = &c.statement.tbs;
    if t.signer_key_hash != *own {
        return Ok(false);
    }
    let mine = cache.get(table::OWN_SIGNATURE, &t.signer_counter.to_be_bytes())?;
    Ok(own_signature_alert(
        mine.as_deref().map(|m| &m[..]),
        &c.statement_hash,
        false,
    ))
}

/// What the cache holds, as a verifier's state: every accepted statement recorded, and every
/// log's entries and head. Device keys are added by the caller from the replayed device list.
pub(crate) struct Stored {
    pub state: MemoryState,
    /// Accepted statements by hash.
    pub statements: Vec<(Hash, SignedStatement)>,
}

impl Stored {
    pub fn load(cache: &Cache) -> Result<Self, Error> {
        let mut state = MemoryState::default();
        let mut statements = Vec::new();
        for (k, v) in cache.scan(table::STATEMENT)? {
            let s = SignedStatement::from_bytes(&v).map_err(|_| Error::Storage)?;
            let h = Hash(k.try_into().map_err(|_| Error::Storage)?);
            if s.tbs.statement_hash() != h {
                return Err(Error::Storage);
            }
            let t = &s.tbs;
            state.record(&h, &t.signer_key_hash, t.signer_counter);
            if let Some(ch) = &t.chain {
                state.set_head(ch.log_kind, &ch.log_id, ch.seq, &h);
                state.set_last_counter(
                    ch.log_kind,
                    &ch.log_id,
                    &t.signer_key_hash,
                    t.signer_counter,
                );
            }
            statements.push((h, s));
        }
        Ok(Self { state, statements })
    }

    /// The pinned head of a log.
    pub fn head(&self, kind: LogKind, log: &Id) -> Option<HeadRef> {
        use arg_proto::envelope::VerifiedState;
        self.state.pinned_head(kind, log)
    }
}

/// The highest counter of `signer` among `statements` (00 section 7.5, the counter floor).
pub(crate) fn max_counter<'a>(
    signer: &Hash,
    statements: impl IntoIterator<Item = &'a SignedStatement>,
) -> u64 {
    statements
        .into_iter()
        .filter(|s| s.tbs.signer_key_hash == *signer)
        .map(|s| s.tbs.signer_counter)
        .max()
        .unwrap_or(0)
}

/// Raises the stored next counter above `floor` (00 section 7.5, rule 2).
pub(crate) fn apply_floor(cache: &mut Cache, floor: u64) -> Result<(), Error> {
    let stored = cache.next_counter()?;
    let next = stored.unwrap_or(1);
    // A new device's cache holds no counter yet: it starts at 1 (or above the floor).
    if stored.is_none() || next <= floor {
        let n = next.max(floor.checked_add(1).ok_or(Error::Internal)?);
        cache.put_all(&[(
            table::META,
            META_NEXT_COUNTER.to_vec(),
            n.to_be_bytes().to_vec(),
        )])?;
    }
    Ok(())
}

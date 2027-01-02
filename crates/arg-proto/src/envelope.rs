//! Signed statements, hash chains and verification (spec 00 sections 7 and 8).
//!
//! [`verify`] runs steps 1 to 8 of section 7.4 against the verifier's own state. Steps 9
//! (authorization), 10 (payload) and 11 (commit) belong to the owning sections and the client.

use arg_crypto::label::SigLabel;

use crate::Error;
use crate::codec::{Decode, Encode};
use crate::registry::{KeyUsage, LogKind, SUITE_S1, StatementType};
use crate::types::{Bytes, Hash, Id, PublicKey, Set, Signature};

/// Largest encoded `SignedStatement` (section 4.3, rule 8).
pub const STATEMENT_MAX: usize = 65_536;
/// Largest payload (section 7.1).
pub const PAYLOAD_MAX: u32 = 64_000;
/// Most observed heads in one statement (section 7.1).
pub const OBSERVED_HEADS_MAX: u32 = 16;

arg_struct! {
    /// A reference to one entry of a log (section 4.4). A log's head is the `HeadRef` of its
    /// last entry; its anchor is that of its genesis entry (section 8.2).
    pub struct HeadRef {
        /// Section 8.2.
        pub log_kind: LogKind,
        /// The log's id.
        pub log_id: Id,
        /// 0 for the genesis entry.
        pub seq: u64,
        /// `StatementHash` of the entry at `seq`.
        pub entry_hash: Hash,
    }
}

arg_struct! {
    /// A log entry's link to its predecessor (section 7.1).
    pub struct ChainLink {
        /// Section 8.2.
        pub log_kind: LogKind,
        /// The log's id.
        pub log_id: Id,
        /// 0 for genesis.
        pub seq: u64,
        /// `StatementHash` of entry `seq - 1`; zeros iff `seq = 0`.
        pub prev: Hash,
    }
}

arg_struct! {
    /// The signed part of a statement (section 7.1).
    pub struct StatementTbs {
        /// Kept as a raw `u16` so that step 2 reports `UnknownSuite`, not `Malformed`.
        pub suite: u16,
        /// Kept as a raw `u16` so that step 3 reports `UnknownType`, not `Malformed`.
        pub statement_type: u16,
        /// The signing user.
        pub signer_user_id: Id,
        /// A device, or the Recovery Kit slot.
        pub signer_device_id: Id,
        /// `KeyHash(0x0001 or 0x0004, signing public key)`.
        pub signer_key_hash: Hash,
        /// Section 7.5.
        pub signer_counter: u64,
        /// Timestamp, advisory (section 9).
        pub created_at: u64,
        /// Present iff the type is a log-entry type.
        pub chain: Option<ChainLink>,
        /// Section 7.6.
        pub observed_heads: Set<HeadRef, OBSERVED_HEADS_MAX>,
        /// `Encode` of the type-specific structure.
        pub payload: Bytes<PAYLOAD_MAX>,
    }
}

impl StatementTbs {
    /// `StatementHash(Encode(tbs))`: the statement's id, and its entry hash in a log.
    pub fn statement_hash(&self) -> Hash {
        Hash(arg_crypto::hash::statement_hash(&self.to_bytes()))
    }
}

arg_struct! {
    /// A signed statement (section 7.1). The signature covers
    /// `EncLabel(label of statement_type) || Encode(tbs)` and is not covered by `StatementHash`.
    pub struct SignedStatement {
        /// The signed content.
        pub tbs: StatementTbs,
        /// Fixed `r || s`, low-S.
        pub signature: Signature,
    }
}

impl SignedStatement {
    /// Signs `tbs` (section 7.3, step 4). `sign` receives the type's label and `Encode(tbs)`
    /// and returns fixed, low-S `r || s`: `arg_crypto::ecdsa::sign` for a software key, or a
    /// chip through `arg_crypto::ecdsa::finish_chip_signature`.
    ///
    /// The caller has already taken and persisted the counter (step 2) and runs [`verify`]
    /// on the result before sending it (step 5).
    pub fn sign(
        tbs: StatementTbs,
        sign: impl FnOnce(SigLabel, &[u8]) -> Result<[u8; 64], arg_crypto::Error>,
    ) -> Result<Self, Error> {
        let ty = StatementType::from_code(tbs.statement_type)?;
        let m = tbs.to_bytes();
        if m.len() + 64 > STATEMENT_MAX {
            return Err(Error::Malformed);
        }
        let signature = Signature(sign(ty.label(), &m).map_err(|_| Error::BadSignature)?);
        Ok(Self { tbs, signature })
    }
}

/// What the verifier holds as verified (sections 7.4 and 8.3). The client implements it over
/// its database. Nothing here may come from data the server sent with the statement.
pub trait VerifiedState {
    /// The signing key of `device_id`, with its usage, in the verifier's verified copy of the
    /// device list of `user_id`.
    fn signing_key(&self, user_id: &Id, device_id: &Id) -> Option<(KeyUsage, PublicKey)>;
    /// The pinned head of a log the verifier follows.
    fn pinned_head(&self, log_kind: LogKind, log_id: &Id) -> Option<HeadRef>;
    /// The verified entry hash at `seq`, for any `seq` up to the pinned head.
    fn entry_hash(&self, log_kind: LogKind, log_id: &Id, seq: u64) -> Option<Hash>;
    /// Whether a statement with this hash has been accepted.
    fn is_accepted(&self, statement_hash: &Hash) -> bool;
    /// The hash of an accepted statement by this key with this counter.
    fn statement_by_counter(&self, signer_key_hash: &Hash, counter: u64) -> Option<Hash>;
    /// The counter of this key's last accepted entry in the log.
    fn last_counter_in_log(
        &self,
        log_kind: LogKind,
        log_id: &Id,
        signer_key_hash: &Hash,
    ) -> Option<u64>;
}

/// Section 8.3: a served log may not end before a head the verifier pinned (`RolledBack`) or
/// hold another entry there (`Fork`). `state` holds the served log, verified.
pub fn check_pinned_head(pinned: &HeadRef, state: &dyn VerifiedState) -> Result<(), Error> {
    let served = state.pinned_head(pinned.log_kind, &pinned.log_id);
    if served.is_none_or(|h| h.seq < pinned.seq) {
        return Err(Error::RolledBack);
    }
    match state.entry_hash(pinned.log_kind, &pinned.log_id, pinned.seq) {
        Some(h) if h == pinned.entry_hash => Ok(()),
        _ => Err(Error::Fork),
    }
}

/// Where a statement arrived and what it may be.
#[derive(Clone, Copy, Debug)]
pub struct Expectation<'a> {
    /// The suite pinned for the account, organization or vault.
    pub suite: u16,
    /// The statement types expected here.
    pub types: &'a [StatementType],
    /// For log entries: the log being read.
    pub log: Option<(LogKind, Id)>,
    /// For a device-list genesis entry only: the signing key it introduces, which the owning
    /// section (03) takes from the payload. The genesis is self-signed and trusted through its
    /// anchor (section 8.3).
    pub genesis_key: Option<PublicKey>,
}

/// A statement that passed steps 1 to 8.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// The decoded statement.
    pub statement: SignedStatement,
    /// Its registered type.
    pub statement_type: StatementType,
    /// Its `StatementHash`.
    pub statement_hash: Hash,
}

/// The result of [`verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Passed steps 1 to 8. Steps 9 to 11 remain.
    New(Box<Checked>),
    /// Already accepted: a harmless re-delivery with no further effect (step 6).
    Redelivery(Hash),
}

/// Runs steps 1 to 8 of section 7.4 on the exact bytes received. The first failing step
/// decides the error.
pub fn verify(
    bytes: &[u8],
    expect: &Expectation<'_>,
    state: &impl VerifiedState,
) -> Result<Verdict, Error> {
    let c = authenticate(bytes, expect, state)?;
    let t = &c.statement.tbs;

    // 6. Replay and equivocation.
    if state.is_accepted(&c.statement_hash) {
        return Ok(Verdict::Redelivery(c.statement_hash));
    }
    if state
        .statement_by_counter(&t.signer_key_hash, t.signer_counter)
        .is_some()
    {
        return Err(Error::Equivocation);
    }

    // 7. Chain.
    if let Some(link) = &t.chain {
        check_chain(link, t, expect, state)?;
    }

    // 8. Observed heads.
    check_observed_heads(t, state)?;

    Ok(Verdict::New(Box::new(c)))
}

/// Steps 1 to 5 of section 7.4: who signed what, whatever its place in a log. Besides
/// [`verify`], only fork evidence uses this alone (03 section 3.8, step 5).
pub(crate) fn authenticate(
    bytes: &[u8],
    expect: &Expectation<'_>,
    state: &impl VerifiedState,
) -> Result<Checked, Error> {
    // 1. Decode.
    if bytes.len() > STATEMENT_MAX {
        return Err(Error::Malformed);
    }
    let statement = SignedStatement::from_bytes(bytes)?;
    let t = &statement.tbs;
    // The signed bytes are exactly the bytes received, less the signature
    // (section 4.3, rules 6 and 7).
    let tbs_bytes = &bytes[..bytes.len() - 64];

    // 2. Suite.
    if t.suite != SUITE_S1 {
        return Err(Error::UnknownSuite);
    }
    if t.suite != expect.suite {
        return Err(Error::SuiteMismatch);
    }

    // 3. Type.
    let ty = StatementType::from_code(t.statement_type)?;
    if !expect.types.contains(&ty) {
        return Err(Error::Malformed);
    }
    match (ty.log_kind(), &t.chain) {
        (Some(kind), Some(c)) if c.log_kind == kind => {}
        (None, None) => {}
        _ => return Err(Error::Malformed),
    }

    // 4. Signer.
    let key = signer_key(t, ty, expect, state)?;

    // 5. Signature.
    arg_crypto::ecdsa::verify(
        key.as_bytes(),
        ty.label(),
        tbs_bytes,
        &statement.signature.0,
    )
    .map_err(|_| Error::BadSignature)?;

    let statement_hash = Hash(arg_crypto::hash::statement_hash(tbs_bytes));
    Ok(Checked {
        statement,
        statement_type: ty,
        statement_hash,
    })
}

fn signer_key(
    t: &StatementTbs,
    ty: StatementType,
    expect: &Expectation<'_>,
    state: &impl VerifiedState,
) -> Result<PublicKey, Error> {
    let genesis = ty == StatementType::DeviceListEntry
        && t.chain
            .as_ref()
            .is_some_and(|c| c.seq == 0 && c.log_id == t.signer_user_id);
    let (usage, key) = if genesis {
        (
            KeyUsage::DeviceSigning,
            expect.genesis_key.ok_or(Error::UnknownSigner)?,
        )
    } else {
        match state.signing_key(&t.signer_user_id, &t.signer_device_id) {
            Some(k) => k,
            None if names_newer_device_list(t, state) => return Err(Error::Pending),
            None => return Err(Error::UnknownSigner),
        }
    };
    if !matches!(usage, KeyUsage::DeviceSigning | KeyUsage::KitSigning)
        || key.key_hash(usage) != t.signer_key_hash
    {
        return Err(Error::UnknownSigner);
    }
    Ok(key)
}

/// Whether the statement names a head of the signer's device list newer than the pinned one
/// (section 7.4, step 4), through an observed head or, for an entry of that list, its chain.
fn names_newer_device_list(t: &StatementTbs, state: &impl VerifiedState) -> bool {
    let user = &t.signer_user_id;
    let pinned = state.pinned_head(LogKind::DeviceList, user).map(|h| h.seq);
    let newer = |seq: u64| pinned.is_none_or(|p| seq > p);
    t.observed_heads
        .iter()
        .any(|h| h.log_kind == LogKind::DeviceList && h.log_id == *user && newer(h.seq))
        || t.chain.as_ref().is_some_and(|c| {
            c.log_kind == LogKind::DeviceList && c.log_id == *user && c.seq > 0 && newer(c.seq - 1)
        })
}

/// Step 7 for one entry: it extends the pinned head of the expected log, and the signer's
/// counter increases within the log (sections 7.4, 7.5 and 8.3).
fn check_chain(
    c: &ChainLink,
    t: &StatementTbs,
    expect: &Expectation<'_>,
    state: &impl VerifiedState,
) -> Result<(), Error> {
    if expect
        .log
        .is_some_and(|(kind, id)| kind != c.log_kind || id != c.log_id)
    {
        return Err(Error::ChainMismatch);
    }
    if (c.seq == 0) != (c.prev == Hash::ZERO) {
        return Err(Error::ChainMismatch);
    }
    match state.pinned_head(c.log_kind, &c.log_id) {
        // An unfollowed log starts at its genesis; the caller checks the anchor (section 8.3).
        None if c.seq == 0 => {}
        None => return Err(Error::ChainMismatch),
        // A different entry at a verified `seq`; re-deliveries stopped at step 6.
        Some(p) if c.seq <= p.seq => return Err(Error::Fork),
        Some(p) => {
            if p.seq.checked_add(1) != Some(c.seq) || c.prev != p.entry_hash {
                return Err(Error::ChainMismatch);
            }
        }
    }
    if state
        .last_counter_in_log(c.log_kind, &c.log_id, &t.signer_key_hash)
        .is_some_and(|last| t.signer_counter <= last)
    {
        return Err(Error::ChainMismatch);
    }
    Ok(())
}

/// Step 8: at most one head per log, none for the log the statement extends (section 7.6), and
/// consistency with pinned state (section 8.5). A fork outranks a pending head.
fn check_observed_heads(t: &StatementTbs, state: &impl VerifiedState) -> Result<(), Error> {
    let heads = &t.observed_heads;
    // Encodings start with (log_kind, log_id), so heads of one log are adjacent in a set.
    if heads
        .windows(2)
        .any(|w| w[0].log_kind == w[1].log_kind && w[0].log_id == w[1].log_id)
    {
        return Err(Error::Malformed);
    }
    if let Some(c) = &t.chain
        && heads
            .iter()
            .any(|h| h.log_kind == c.log_kind && h.log_id == c.log_id)
    {
        return Err(Error::Malformed);
    }
    let mut pending = false;
    for h in heads.iter() {
        // A log the verifier does not follow MAY be ignored (section 8.5, rule 3); owning
        // sections that require one check it themselves.
        let Some(p) = state.pinned_head(h.log_kind, &h.log_id) else {
            continue;
        };
        if h.seq <= p.seq {
            if state.entry_hash(h.log_kind, &h.log_id, h.seq) != Some(h.entry_hash) {
                return Err(Error::Fork);
            }
        } else {
            pending = true;
        }
    }
    if pending { Err(Error::Pending) } else { Ok(()) }
}

/// [`VerifiedState`] held in memory: the server builds one per request from its database, and
/// the client one per unlock from its cache, so both run [`verify`] against the same structure.
#[derive(Clone, Debug, Default)]
pub struct MemoryState {
    keys: std::collections::HashMap<(Id, Id), (KeyUsage, PublicKey)>,
    heads: std::collections::HashMap<(LogKind, Id), HeadRef>,
    hashes: std::collections::HashMap<(LogKind, Id, u64), Hash>,
    accepted: std::collections::HashSet<Hash>,
    counters: std::collections::HashMap<(Hash, u64), Hash>,
    last_counter: std::collections::HashMap<(LogKind, Id, Hash), u64>,
}

impl VerifiedState for MemoryState {
    fn signing_key(&self, user_id: &Id, device_id: &Id) -> Option<(KeyUsage, PublicKey)> {
        self.keys.get(&(*user_id, *device_id)).copied()
    }
    fn pinned_head(&self, log_kind: LogKind, log_id: &Id) -> Option<HeadRef> {
        self.heads.get(&(log_kind, *log_id)).cloned()
    }
    fn entry_hash(&self, log_kind: LogKind, log_id: &Id, seq: u64) -> Option<Hash> {
        self.hashes.get(&(log_kind, *log_id, seq)).copied()
    }
    fn is_accepted(&self, statement_hash: &Hash) -> bool {
        self.accepted.contains(statement_hash)
    }
    fn statement_by_counter(&self, signer_key_hash: &Hash, counter: u64) -> Option<Hash> {
        self.counters.get(&(*signer_key_hash, counter)).copied()
    }
    fn last_counter_in_log(
        &self,
        log_kind: LogKind,
        log_id: &Id,
        signer_key_hash: &Hash,
    ) -> Option<u64> {
        self.last_counter
            .get(&(log_kind, *log_id, *signer_key_hash))
            .copied()
    }
}

impl MemoryState {
    /// Adds an active device's signing key, from a verified device list.
    pub fn add_device(&mut self, user_id: &Id, device_id: &Id, sig_pk: &PublicKey) {
        self.keys
            .insert((*user_id, *device_id), (KeyUsage::DeviceSigning, *sig_pk));
    }

    /// Adds a Recovery Kit's `RK_sig` under its slot id, from a verified device list (the
    /// kit signs `recovery_reset` and recovery statements, 03 section 3.2; 06 section 2.9).
    pub fn add_kit(&mut self, user_id: &Id, slot_id: &Id, sig_pk: &PublicKey) {
        self.keys
            .insert((*user_id, *slot_id), (KeyUsage::KitSigning, *sig_pk));
    }

    /// Records a verified entry of a log at `seq`, advancing the pinned head if it is newer.
    pub fn set_head(&mut self, log_kind: LogKind, log_id: &Id, seq: u64, entry_hash: &Hash) {
        self.hashes.insert((log_kind, *log_id, seq), *entry_hash);
        if self
            .heads
            .get(&(log_kind, *log_id))
            .is_none_or(|h| seq > h.seq)
        {
            self.heads.insert(
                (log_kind, *log_id),
                HeadRef {
                    log_kind,
                    log_id: *log_id,
                    seq,
                    entry_hash: *entry_hash,
                },
            );
        }
    }

    /// Records an accepted statement by hash, signer key and counter only (its body is stored
    /// elsewhere).
    pub fn record(&mut self, statement_hash: &Hash, signer_key_hash: &Hash, counter: u64) {
        self.accepted.insert(*statement_hash);
        self.counters
            .insert((*signer_key_hash, counter), *statement_hash);
    }

    /// Records the counter of `signer_key_hash`'s last entry in a log.
    pub fn set_last_counter(&mut self, log_kind: LogKind, log_id: &Id, signer: &Hash, c: u64) {
        let e = self
            .last_counter
            .entry((log_kind, *log_id, *signer))
            .or_insert(c);
        *e = (*e).max(c);
    }

    /// Forgets every entry of a log, as if none had been accepted: the log turned out not to be
    /// the one it was taken for (05 section 3.16).
    pub fn forget(&mut self, log_kind: LogKind, log_id: &Id) {
        let mut gone = std::collections::HashSet::new();
        self.hashes.retain(|(kind, id, _), hash| {
            let of_log = *kind == log_kind && id == log_id;
            if of_log {
                gone.insert(*hash);
            }
            !of_log
        });
        self.heads.remove(&(log_kind, *log_id));
        self.last_counter
            .retain(|(kind, id, _), _| *kind != log_kind || id != log_id);
        self.accepted.retain(|hash| !gone.contains(hash));
        self.counters.retain(|_, hash| !gone.contains(hash));
    }

    /// Step 11 for a statement that passed: record it, and for a log entry advance the head.
    pub fn accept(&mut self, c: &Checked) {
        let t = &c.statement.tbs;
        self.record(&c.statement_hash, &t.signer_key_hash, t.signer_counter);
        if let Some(ch) = &t.chain {
            self.set_head(ch.log_kind, &ch.log_id, ch.seq, &c.statement_hash);
            self.set_last_counter(
                ch.log_kind,
                &ch.log_id,
                &t.signer_key_hash,
                t.signer_counter,
            );
        }
    }
}

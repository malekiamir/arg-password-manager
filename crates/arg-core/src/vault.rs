//! One personal vault (05): item encryption (2.3 to 2.6), replaying the vault log (3.4, in
//! `arg_proto::vaultlog`), reading items (3.3), pull (3.5), push with compare-and-swap (3.6),
//! rebase (3.7), the offline queue (3.8) and history (3.9). Which vaults the user has, and which
//! of them may be written to and filled from, is in [`crate::vaults`].
//!
//! Every write takes a fresh item key (3.2, step 3, "when the device chooses one"), so a queued
//! or rebased write never depends on which serial was current when it was made.
//!
//! In memory, each item's newest content is held as its encoded `ItemRecordV1` in a zeroizing
//! buffer and decoded on demand; nothing decrypted is written to the cache (3.13).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;

use arg_crypto::{Secret, reg};
use arg_proto::codec::{Decode, Encode, Reader};
use arg_proto::envelope::{
    ChainLink, Checked, Expectation, HeadRef, MemoryState, SignedStatement, Verdict, VerifiedState,
    verify,
};
use arg_proto::keys::{KeyRef, VaultKeyRef, WrapBox, WrapContext, WrapKind};
use arg_proto::logs::DeviceList;
use arg_proto::registry::{LogKind, SUITE_S1, StatementType};
use arg_proto::transport::{ErrorCode, VaultAppend, VaultLog};
use arg_proto::types::{AeadBox, Bytes, Hash, Id, List, Set, Text};
use arg_proto::vault::{
    ITEM_BUCKETS, ItemAeadContext, ItemBox, ItemKeyCommitInput, ItemKeyIntro, ItemKeyRef,
    ItemRecordV1, ItemVersion, METADATA_BUCKETS, MetadataBox, NoticeReason, OwnerKind,
    VaultEntryType, VaultKeyCommitInput, VaultMetadataContext, VaultMetadataV1, VaultOwner,
    VaultPayload, pad, plaintext_schema, unpad,
};
use arg_proto::vaultlog::{Effect, OwnerLog, VaultState};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Error;
use crate::account;
use crate::cache::{Cache, Row, log_key, log_prefix, of_vault, table};
use crate::chain::KeyChain;
use crate::fill::Permission;
use crate::held::HeldLogs;
use crate::keys::{AccountKey, Device, VaultKey, ctx_vault_key_under_ak};
use crate::session::Session;
use crate::transport::{Api, decode};

/// Entries per append request (the transport's `VaultAppend` limit).
const BATCH: usize = 64;
/// Versions of history kept per item (D-20; 3.9).
pub(crate) const HISTORY_KEEP: usize = 32;
/// Attempts at one push before the queue waits for the next one.
const PUSH_ATTEMPTS: usize = 4;

fn proto(e: arg_proto::Error) -> Error {
    Error::Protocol(e)
}

// Keys and boxes (2.4 to 2.6).

pub(crate) fn nz(v: u32) -> Result<NonZeroU32, Error> {
    NonZeroU32::new(v).ok_or(proto(arg_proto::Error::Malformed))
}

pub(crate) fn item_key_ref(
    owner: &VaultOwner,
    vault_id: Id,
    item_id: Id,
    serial: u32,
) -> Result<ItemKeyRef, Error> {
    Ok(ItemKeyRef {
        owner: owner.clone(),
        vault_id,
        item_id,
        ik_serial: nz(serial)?,
    })
}

pub(crate) fn vault_key_ref(vault_id: Id, version: u32) -> Result<VaultKeyRef, Error> {
    Ok(VaultKeyRef {
        vault_id,
        version: nz(version)?,
    })
}

/// Kind `0x0008`: `IK` under `VK_w`.
pub(crate) fn ctx_item_key(ik: &ItemKeyRef, vk: &VaultKeyRef) -> WrapContext {
    WrapContext {
        wrap_kind: WrapKind::ItemKey,
        wrapped: KeyRef::ItemKey(ik.clone()),
        wrapping: KeyRef::VaultKey(vk.clone()),
    }
}

/// Kind `0x0007`: `VK_(v−1)` under `VK_v`.
pub(crate) fn ctx_chain(older: &VaultKeyRef, newer: &VaultKeyRef) -> WrapContext {
    WrapContext {
        wrap_kind: WrapKind::VaultKeyChain,
        wrapped: KeyRef::VaultKey(older.clone()),
        wrapping: KeyRef::VaultKey(newer.clone()),
    }
}

/// `ik_commit` (2.5).
pub(crate) fn ik_commit(r: &ItemKeyRef, ik: &Secret<32>) -> Hash {
    let input = Zeroizing::new(
        ItemKeyCommitInput {
            r#ref: r.clone(),
            ik: *ik.expose(),
        }
        .to_bytes(),
    );
    Hash(arg_crypto::hash::lh(reg::HASH_ITEM_KEY_COMMIT, &input))
}

/// `vk_commit` (2.5).
pub(crate) fn vk_commit(r: &VaultKeyRef, vk: &Secret<32>) -> Hash {
    let input = Zeroizing::new(
        VaultKeyCommitInput {
            r#ref: r.clone(),
            vk: *vk.expose(),
        }
        .to_bytes(),
    );
    Hash(arg_crypto::hash::lh(reg::HASH_VAULT_KEY_COMMIT, &input))
}

fn seal<const M: u32>(
    label: arg_crypto::label::AeadLabel,
    key: &Secret<32>,
    ctx: &[u8],
    pt: &[u8],
) -> Result<AeadBox<M>, Error> {
    Ok(AeadBox::from_crypto(arg_crypto::aead::seal_with_nonce(
        label,
        key,
        ctx,
        pt,
        crate::rng::array()?,
    )?)?)
}

fn open_32<const M: u32>(
    label: arg_crypto::label::AeadLabel,
    key: &Secret<32>,
    ctx: &[u8],
    b: &AeadBox<M>,
) -> Result<Secret<32>, Error> {
    let pt = arg_crypto::aead::open(label, key, ctx, &b.to_crypto())?;
    Secret::from_slice(&pt).map_err(|_| proto(arg_proto::Error::Malformed))
}

/// `ik_wrap` (2.5).
pub(crate) fn wrap_ik(
    ik: &Secret<32>,
    ik_ref: &ItemKeyRef,
    vk_ref: &VaultKeyRef,
    vk: &Secret<32>,
) -> Result<AeadBox<48>, Error> {
    seal(
        reg::AEAD_ITEM_KEY,
        vk,
        &ctx_item_key(ik_ref, vk_ref).to_bytes(),
        ik.expose(),
    )
}

/// 3.3, step 3: opens an `ik_wrap` to 32 bytes and checks `ik_commit` in constant time.
pub(crate) fn open_ik(
    wrap: &AeadBox<48>,
    ik_ref: &ItemKeyRef,
    vk_ref: &VaultKeyRef,
    vk: &Secret<32>,
    commit: &Hash,
) -> Result<Secret<32>, Error> {
    let ik = open_32(
        reg::AEAD_ITEM_KEY,
        vk,
        &ctx_item_key(ik_ref, vk_ref).to_bytes(),
        wrap,
    )?;
    if bool::from(ik_commit(ik_ref, &ik).0.ct_eq(&commit.0)) {
        Ok(ik)
    } else {
        Err(proto(arg_proto::Error::ItemKeyMismatch))
    }
}

/// `chain_wrap` (2.6): `VK_(v−1)` under `VK_v`.
pub(crate) fn wrap_chain(
    older: &Secret<32>,
    older_ref: &VaultKeyRef,
    newer: &Secret<32>,
    newer_ref: &VaultKeyRef,
) -> Result<AeadBox<48>, Error> {
    seal(
        reg::AEAD_VAULT_KEY_CHAIN,
        newer,
        &ctx_chain(older_ref, newer_ref).to_bytes(),
        older.expose(),
    )
}

/// Opens a `chain_wrap` and checks the older version's `vk_commit`.
pub(crate) fn open_chain(
    wrap: &AeadBox<48>,
    older_ref: &VaultKeyRef,
    newer: &Secret<32>,
    newer_ref: &VaultKeyRef,
    commit: &Hash,
) -> Result<Secret<32>, Error> {
    let vk = open_32(
        reg::AEAD_VAULT_KEY_CHAIN,
        newer,
        &ctx_chain(older_ref, newer_ref).to_bytes(),
        wrap,
    )?;
    check_vk(older_ref, &vk, commit)?;
    Ok(vk)
}

pub(crate) fn check_vk(r: &VaultKeyRef, vk: &Secret<32>, commit: &Hash) -> Result<(), Error> {
    if bool::from(vk_commit(r, vk).0.ct_eq(&commit.0)) {
        Ok(())
    } else {
        Err(proto(arg_proto::Error::VaultKeyMismatch))
    }
}

/// `item_box` (2.4): pads the encoded record and seals it. A record over 65,532 bytes is
/// `ItemTooLarge` (2.2, rule 3).
pub(crate) fn seal_item(
    ik: &Secret<32>,
    ctx: &ItemAeadContext,
    record: &[u8],
) -> Result<ItemBox, Error> {
    let padded = Zeroizing::new(
        pad(record, &ITEM_BUCKETS).map_err(|_| proto(arg_proto::Error::ItemTooLarge))?,
    );
    seal(reg::AEAD_ITEM, ik, &ctx.to_bytes(), &padded)
}

/// 3.3, steps 5 and 6: opens, unpads and decodes strictly; returns the encoded record.
pub(crate) fn open_item(
    ik: &Secret<32>,
    ctx: &ItemAeadContext,
    b: &ItemBox,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let p = arg_crypto::aead::open(reg::AEAD_ITEM, ik, &ctx.to_bytes(), &b.to_crypto())?;
    let r = unpad(&p, &ITEM_BUCKETS).map_err(|_| proto(arg_proto::Error::BadPadding))?;
    decode_record(r)?;
    Ok(Zeroizing::new(r.to_vec()))
}

/// 3.3, step 6, for a personal vault: an unknown `schema` is `UnsupportedSchema`; the record
/// decodes strictly; a directory entry outside the directory vault is `Malformed` (2.2,
/// rule 7).
pub(crate) fn decode_record(r: &[u8]) -> Result<ItemRecordV1, Error> {
    if plaintext_schema(r)? != ItemRecordV1::SCHEMA {
        return Err(proto(arg_proto::Error::UnsupportedSchema));
    }
    let rec = ItemRecordV1::from_bytes(r)?;
    if matches!(rec.body, arg_proto::vault::ItemBody::DirectoryEntry { .. }) {
        return Err(proto(arg_proto::Error::Malformed));
    }
    Ok(rec)
}

/// 3.3, step 4: the blob's length and `CiphertextHash` match the entry.
pub(crate) fn check_blob(blob_hash: &Hash, blob_size: u32, b: &ItemBox) -> Result<(), Error> {
    if b.ciphertext.len() != blob_size as usize || b.ciphertext_hash() != *blob_hash {
        return Err(proto(arg_proto::Error::HashMismatch));
    }
    Ok(())
}

/// 3.13, "Own-signature check": a committed statement under this device's key that its
/// own-signature record lacks raises the alert, unless a rebuild fetched it.
pub(crate) fn own_signature_alert(
    recorded: Option<&[u8]>,
    statement_hash: &Hash,
    rebuilt: bool,
) -> bool {
    !rebuilt && recorded != Some(&statement_hash.0[..])
}

/// `metadata_box` (2.6).
pub(crate) fn seal_metadata(
    vk: &Secret<32>,
    ctx: &VaultMetadataContext,
    meta: &VaultMetadataV1,
) -> Result<MetadataBox, Error> {
    let padded = Zeroizing::new(pad(&meta.to_bytes(), &METADATA_BUCKETS)?);
    seal(reg::AEAD_VAULT_METADATA, vk, &ctx.to_bytes(), &padded)
}

/// The metadata box of a new personal vault: version 1 under `VK_1`.
pub(crate) fn first_metadata(
    vk: &VaultKey,
    owner: &VaultOwner,
    name: &str,
) -> Result<MetadataBox, Error> {
    let meta = VaultMetadataV1 {
        name: Text::new(name.into())?,
        description: Text::default(),
    };
    let ctx = VaultMetadataContext {
        owner: owner.clone(),
        vault_id: vk.reference.vault_id,
        metadata_version: 1,
        vk_version: vk.reference.version.get(),
    };
    seal_metadata(&vk.key, &ctx, &meta)
}

/// Opens a `metadata_box` (2.6, with the reader's checks of 2.3).
pub(crate) fn open_metadata(
    vk: &Secret<32>,
    ctx: &VaultMetadataContext,
    b: &MetadataBox,
) -> Result<VaultMetadataV1, Error> {
    let p = arg_crypto::aead::open(
        reg::AEAD_VAULT_METADATA,
        vk,
        &ctx.to_bytes(),
        &b.to_crypto(),
    )?;
    let r = unpad(&p, &METADATA_BUCKETS).map_err(|_| proto(arg_proto::Error::BadPadding))?;
    if plaintext_schema(r)? != VaultMetadataV1::SCHEMA {
        return Err(proto(arg_proto::Error::UnsupportedSchema));
    }
    Ok(VaultMetadataV1::from_bytes(r)?)
}

/// Kind `0x0006` (2.5): `VK_v` under the current `AWK_n`.
fn owner_wrap(
    env: &Env<'_>,
    r: &VaultKeyRef,
    vk: &Secret<32>,
) -> Result<arg_proto::keys::KeyWrapBody, Error> {
    let context = ctx_vault_key_under_ak(r, &env.ak.reference());
    let sealed = crate::keys::aead_seal(
        reg::AEAD_VAULT_KEY_UNDER_AK,
        &env.ak.awk()?,
        &context,
        vk.expose(),
    )?;
    Ok(arg_proto::keys::KeyWrapBody {
        context,
        r#box: WrapBox::Aead(sealed),
    })
}

// The offline queue (3.8).

/// A write not yet accepted by the server: the operation and its ciphertext, sealed under the
/// item key for the version it expects. No plaintext and no signature is stored; signing
/// happens at push time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueuedOp {
    pub kind: VaultEntryType,
    pub item_id: Id,
    pub item_version: u64,
    pub base_version: u64,
    pub ik_serial: u32,
    pub new_key: Option<ItemKeyIntro>,
    pub blob: Option<ItemBox>,
    /// Waiting for the user (3.7): an edit of an item deleted elsewhere, or a delete of an item
    /// changed elsewhere.
    pub held: bool,
}

impl Encode for QueuedOp {
    fn encode(&self, out: &mut Vec<u8>) {
        self.kind.encode(out);
        self.item_id.encode(out);
        self.item_version.encode(out);
        self.base_version.encode(out);
        self.ik_serial.encode(out);
        self.new_key.encode(out);
        self.blob.encode(out);
        self.held.encode(out);
    }
}

impl Decode for QueuedOp {
    fn decode(r: &mut Reader<'_>) -> Result<Self, arg_proto::Error> {
        Ok(Self {
            kind: Decode::decode(r)?,
            item_id: Decode::decode(r)?,
            item_version: Decode::decode(r)?,
            base_version: Decode::decode(r)?,
            ik_serial: Decode::decode(r)?,
            new_key: Decode::decode(r)?,
            blob: Decode::decode(r)?,
            held: Decode::decode(r)?,
        })
    }
}

impl QueuedOp {
    fn payload(&self) -> Result<VaultPayload, Error> {
        let version = || -> Result<ItemVersion, Error> {
            let b = self.blob.as_ref().ok_or(Error::Internal)?;
            Ok(ItemVersion {
                item_id: self.item_id,
                item_version: self.item_version,
                base_version: self.base_version,
                ik_serial: self.ik_serial,
                new_key: self.new_key.clone(),
                blob_hash: b.ciphertext_hash(),
                blob_size: b.ciphertext.len() as u32,
            })
        };
        Ok(match self.kind {
            VaultEntryType::CreateItem => VaultPayload::CreateItem(version()?),
            VaultEntryType::UpdateItem => VaultPayload::UpdateItem(version()?),
            VaultEntryType::RestoreItem => VaultPayload::RestoreItem(version()?),
            VaultEntryType::DeleteItem => VaultPayload::DeleteItem {
                item_id: self.item_id,
                item_version: self.item_version,
                base_version: self.base_version,
            },
            _ => return Err(Error::Internal),
        })
    }
}

/// The queued writes of one item while they are rebased: the item as those before the current
/// one leave it.
struct Chain {
    version: u64,
    serial: u32,
    live: bool,
    /// A write before the current one waits for the user, so the later ones do too.
    held: bool,
    /// The committed version the first write was built on: its secrets are the ones the
    /// queued content holds.
    built_on: u64,
    /// The first write's `base_version`: the version the user edited.
    base: u64,
    /// The item changed elsewhere after `built_on`.
    arrived: bool,
}

/// What the vault code needs from the unlocked account.
pub(crate) struct Env<'a> {
    pub api: &'a Api<'a>,
    pub session: &'a mut Session,
    pub cache: &'a mut Cache,
    pub device: &'a Device,
    pub ak: &'a AccountKey,
    pub state: &'a mut MemoryState,
    /// The owner's replayed device list (05 section 2.9: the tracked log).
    pub list: &'a DeviceList,
    /// The links to the owner's older account keys (01 section 3.3).
    pub chain: &'a KeyChain,
    /// How the last answers left the logs (03 section 3.4).
    pub held: &'a mut HeldLogs,
    pub user: Id,
    /// The vaults whose logs a rebuilt cache has not fetched to their ends yet (3.13, "Opening",
    /// step 2).
    pub unfetched: &'a mut BTreeSet<Id>,
}

impl Env<'_> {
    fn list_head(&self) -> Result<HeadRef, Error> {
        self.state
            .pinned_head(LogKind::DeviceList, &self.user)
            .ok_or(Error::Internal)
    }
}

/// How the last push ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncState {
    /// Nothing waits.
    Synced,
    /// Writes wait for the server (offline, or refused for now).
    Pending,
}

/// A personal vault while the account is unlocked. Dropping it zeroizes its keys and every
/// decrypted record.
pub(crate) struct Vault {
    pub state: VaultState,
    /// Whether it is certainly the user's own (3.16). Otherwise it is shown, but neither filled
    /// from nor written to. [`crate::Unlocked::review`] keeps it.
    pub confirmed: bool,
    /// Opened `VK` versions.
    vks: BTreeMap<u32, Secret<32>>,
    /// The newest content of each item, queued writes included: its encoded `ItemRecordV1`,
    /// shared with the fill channel's view.
    plain: BTreeMap<Id, Arc<Zeroizing<Vec<u8>>>>,
    /// Items whose committed content is newer than `plain`: queued content shows instead, or
    /// the committed content could not be read. In the second case the item is not shown, so
    /// that no edit builds on a version the user did not see.
    stale: BTreeSet<Id>,
    /// Queued writes by cache key, in order.
    queue: BTreeMap<u64, QueuedOp>,
    /// Conflict marks the user dismissed: the version each was dismissed at (3.7).
    seen_conflicts: BTreeMap<Id, u64>,
    /// Items that are shared as fill-only (04 section 3.7). Until M4 only a test names one.
    fill_only: BTreeSet<Id>,
    /// Set when a statement under this device's key arrives that its own-signature record
    /// lacks (3.13).
    pub clone_alert: bool,
    pub sync: SyncState,
}

/// Sync errors that are not errors of a queued write: it waits in the cache for the next sync.
pub(crate) fn queued_anyway(e: Error) -> Result<(), Error> {
    match e {
        Error::Unreachable | Error::Server(_) | Error::Protocol(_) => Ok(()),
        e => Err(e),
    }
}

fn checked_of(bytes: &[u8]) -> Result<Checked, Error> {
    let statement = SignedStatement::from_bytes(bytes)?;
    Ok(Checked {
        statement_hash: statement.tbs.statement_hash(),
        statement,
        statement_type: StatementType::VaultWrite,
    })
}

impl Vault {
    /// The vault keys by version, for the lock scan's hook only.
    #[cfg(feature = "lock-scan")]
    pub fn scan_keys(&self) -> impl Iterator<Item = (u32, &[u8; 32])> {
        self.vks.iter().map(|(v, k)| (*v, k.expose()))
    }

    fn id(&self) -> &Id {
        &self.state.vault_id
    }

    /// The vault with nothing of it opened yet.
    fn bare(state: VaultState) -> Self {
        Self {
            state,
            confirmed: false,
            vks: BTreeMap::new(),
            plain: BTreeMap::new(),
            stale: BTreeSet::new(),
            queue: BTreeMap::new(),
            seen_conflicts: BTreeMap::new(),
            fill_only: BTreeSet::new(),
            clone_alert: false,
            sync: SyncState::Synced,
        }
    }

    /// Opens a vault from the cache: replays its log, opens the keys and decrypts every item's
    /// newest content. If the cache does not know the vault and `ask` is set, the genesis comes
    /// from the server; otherwise that is `Unreachable`. Unconfirmed until the caller has looked
    /// at how this device came by it.
    pub fn load(env: &mut Env<'_>, vault_id: Id, ask: bool) -> Result<Self, Error> {
        let owner_log = env.list;
        // The cached log, verified when it was stored.
        let mut state: Option<VaultState> = None;
        let log = log_prefix(LogKind::VaultLog.code(), &vault_id);
        for (_, h) in env.cache.scan_from(table::LOG, &log)? {
            let s = env.cache.get(table::STATEMENT, &h)?.ok_or(Error::Storage)?;
            let c = checked_of(&s)?;
            match &mut state {
                None => state = Some(VaultState::genesis(&c, owner_log)?),
                Some(vs) => {
                    vs.apply(&c, owner_log)?;
                }
            }
            env.state.accept(&c);
        }
        let mut v = match state {
            Some(state) => Self::bare(state),
            None if ask => Self::fetch_genesis(env, vault_id)?,
            None => return Err(Error::Unreachable),
        };
        // The keys of these rows begin with the vault.
        let own = |k: &[u8]| k.get(16..).map(<[u8]>::to_vec).ok_or(Error::Storage);
        for (k, op) in env.cache.scan_from(table::QUEUE, vault_id.as_bytes())? {
            let key = <[u8; 8]>::try_from(own(&k)?).map_err(|_| Error::Storage)?;
            let op = QueuedOp::from_bytes(&op).map_err(|_| Error::Storage)?;
            v.queue.insert(u64::from_be_bytes(key), op);
        }
        if !v.queue.is_empty() {
            v.sync = SyncState::Pending;
        }
        let seen = env
            .cache
            .scan_from(table::SEEN_CONFLICT, vault_id.as_bytes())?;
        for (k, n) in seen {
            let id = <[u8; 16]>::try_from(own(&k)?).map_err(|_| Error::Storage)?;
            let version = <[u8; 8]>::try_from(&n[..]).map_err(|_| Error::Storage)?;
            v.seen_conflicts.insert(
                Id::new(id).map_err(|_| Error::Storage)?,
                u64::from_be_bytes(version),
            );
        }
        v.open_keys(env.ak, &env.list.generations, env.chain)?;
        v.rebuild_plain(env)?;
        Ok(v)
    }

    /// The cached log is all there is for now, and the queue waits: after a local or quick
    /// unlock, which has no session (02 section 3.9, step 8), or when the server gives no answer.
    pub fn stay(&self, env: &mut Env<'_>) -> Result<(), Error> {
        if self.is_complete() {
            Ok(())
        } else {
            self.note(env, Err(proto(arg_proto::Error::BlobMissing)))
        }
    }

    /// The genesis from the server, for a vault that the cache does not hold. Whether the log is
    /// this device's vault is decided once it is pulled (3.16; [`crate::vaults`]).
    fn fetch_genesis(env: &mut Env<'_>, vault_id: Id) -> Result<Self, Error> {
        let log: VaultLog = decode(&env.session.call(
            env.api,
            "GET",
            &format!("/v1/vaults/{vault_id}/log"),
            Vec::new(),
        )?)?;
        let first = log
            .entries
            .first()
            .ok_or(proto(arg_proto::Error::Malformed))?;
        let c = Self::verify_entry(env.state, vault_id, first)?;
        let state = VaultState::genesis(&c, env.list)?;
        if state.owner.owner_id != env.user {
            return Err(proto(arg_proto::Error::Unauthorized));
        }
        let copied = account::store(env.cache, &env.device.sig_hash(), &[&c])?;
        env.state.accept(&c);
        let mut v = Self::bare(state);
        v.clone_alert = copied && !env.unfetched.contains(&vault_id);
        Ok(v)
    }

    /// Creates a personal vault of the user's (3.1) under the current generation, and returns it
    /// once the server has it.
    pub fn create(env: &mut Env<'_>, name: &str) -> Result<Self, Error> {
        let vault_id = crate::rng::id()?;
        let vk = VaultKey::generate(vault_id)?;
        let owner = VaultOwner {
            owner_kind: OwnerKind::Personal,
            owner_id: env.user,
        };
        let payload = VaultPayload::Genesis {
            vk_commit: vk.commit(),
            owner_wrap: Some(vk.owner_wrap(env.ak)?),
            root_grant_id: None,
            metadata: first_metadata(&vk, &owner, name)?,
            owner,
        };
        let s = account::sign(
            env.cache,
            env.device,
            &env.user,
            StatementType::VaultWrite,
            Some(ChainLink {
                log_kind: LogKind::VaultLog,
                log_id: vault_id,
                seq: 0,
                prev: Hash::ZERO,
            }),
            vec![env.list_head()?],
            payload.to_bytes(),
        )?;
        let bytes = s.to_bytes();
        let c = Self::verify_entry(env.state, vault_id, &bytes)?;
        let mut v = Self::bare(VaultState::genesis(&c, env.list)?);
        v.open_keys(env.ak, &env.list.generations, env.chain)?;
        let path = format!("/v1/vaults/{vault_id}/log");
        let body = VaultAppend {
            entries: List::new(vec![Bytes::new(bytes.clone())?])?,
            blobs: List::default(),
        };
        let sent = env.session.call(env.api, "POST", &path, body.to_bytes());
        if let Err(e) = sent {
            // The answer may have been lost on its way: then the vault is there.
            let log = match e {
                Error::Unreachable => env.session.call(env.api, "GET", &path, Vec::new()),
                _ => return Err(e),
            };
            let log: VaultLog = log.and_then(|b| decode(&b)).map_err(|_| e)?;
            if log.entries.first().is_none_or(|first| first[..] != bytes) {
                return Err(e);
            }
        }
        account::store(env.cache, &env.device.sig_hash(), &[&c])?;
        env.state.accept(&c);
        Ok(v)
    }

    fn verify_entry(state: &MemoryState, vault_id: Id, bytes: &[u8]) -> Result<Checked, Error> {
        let expect = Expectation {
            suite: SUITE_S1,
            types: &[StatementType::VaultWrite],
            log: Some((LogKind::VaultLog, vault_id)),
            genesis_key: None,
        };
        match verify(bytes, &expect, state)? {
            Verdict::New(c) => Ok(*c),
            Verdict::Redelivery(_) => Err(proto(arg_proto::Error::Duplicate)),
        }
    }

    /// 3.3, step 2: the current `VK` from the newest `owner_wrap`, then every older version
    /// down the chain, each checked against its `vk_commit`.
    fn open_keys(
        &mut self,
        current: &AccountKey,
        records: &[arg_proto::keys::AccountKeyGeneration],
        chain: &KeyChain,
    ) -> Result<(), Error> {
        let s = &self.state;
        let WrapBox::Aead(b) = &s.owner_wrap.r#box else {
            return Err(proto(arg_proto::Error::Malformed));
        };
        // A wrap under an older generation opens down the chain (01 section 3.3).
        let older;
        let ak = if s.owner_wrap_generation == current.generation.get() {
            current
        } else {
            older = current.walk(s.owner_wrap_generation, records, chain)?;
            &older
        };
        let cur_ref = vault_key_ref(s.vault_id, s.vk_version)?;
        let vk = open_32(
            reg::AEAD_VAULT_KEY_UNDER_AK,
            &ak.awk()?,
            &ctx_vault_key_under_ak(&cur_ref, &ak.reference()).to_bytes(),
            b,
        )?;
        check_vk(&cur_ref, &vk, &s.vk_commits[s.vk_version as usize - 1])?;
        let mut keys = BTreeMap::new();
        keys.insert(s.vk_version, vk);
        // `chain_wraps[v − 1]` holds VK_v under VK_(v+1).
        for v in (1..s.vk_version).rev() {
            let older = open_chain(
                &s.chain_wraps[v as usize - 1],
                &vault_key_ref(s.vault_id, v)?,
                &keys[&(v + 1)],
                &vault_key_ref(s.vault_id, v + 1)?,
                &s.vk_commits[v as usize - 1],
            )?;
            keys.insert(v, older);
        }
        self.vks = keys;
        Ok(())
    }

    /// `VK_v`. Missing only while the vault is under a generation newer than this unlock's
    /// ([`Vault::settle`]).
    fn vk(&self, v: u32) -> Result<&Secret<32>, Error> {
        self.vks.get(&v).ok_or(Error::Conflict)
    }

    /// The vault's name (2.6).
    pub fn name(&self) -> Result<String, Error> {
        Ok(self.metadata()?.name.as_str().to_string())
    }

    fn metadata(&self) -> Result<VaultMetadataV1, Error> {
        let s = &self.state;
        let (b, vkv) = &s.metadata;
        open_metadata(
            self.vk(*vkv)?,
            &VaultMetadataContext {
                owner: s.owner.clone(),
                vault_id: s.vault_id,
                metadata_version: s.metadata_version,
                vk_version: *vkv,
            },
            b,
        )
    }

    /// The item key of `serial` (3.3, steps 2 and 3).
    fn item_key(&self, item_id: Id, serial: u32) -> Result<Secret<32>, Error> {
        let it = self.state.items.get(&item_id).ok_or(Error::NotFound)?;
        let s = it.serial(serial).ok_or(Error::Internal)?;
        open_ik(
            &s.ik_wrap,
            &item_key_ref(&self.state.owner, self.state.vault_id, item_id, serial)?,
            &vault_key_ref(self.state.vault_id, s.vk_version)?,
            self.vk(s.vk_version)?,
            &s.ik_commit,
        )
    }

    fn aead_ctx(&self, item_id: Id, version: u64, serial: u32, vkv: u32) -> ItemAeadContext {
        ItemAeadContext {
            owner: self.state.owner.clone(),
            vault_id: self.state.vault_id,
            item_id,
            item_version: version,
            ik_serial: serial,
            vk_version: vkv,
        }
    }

    /// Reads content version `version` of an item (3.3): the record's encoding.
    pub fn read_version(
        &self,
        cache: &Cache,
        item_id: Id,
        version: u64,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let it = self.state.items.get(&item_id).ok_or(Error::NotFound)?;
        let v = it.version(version).ok_or(Error::NotFound)?;
        let current = it.newest_content().item_version == version;
        let blob = cache.get(table::BLOB, &self.row(&v.blob_hash.0))?;
        let blob = blob.ok_or(if current {
            proto(arg_proto::Error::BlobMissing)
        } else {
            proto(arg_proto::Error::HistoryPurged)
        })?;
        let b = ItemBox::from_bytes(&blob)?;
        check_blob(&v.blob_hash, v.blob_size, &b)?;
        let ik = self.item_key(item_id, v.ik_serial)?;
        let vkv = it.serial(v.ik_serial).ok_or(Error::Internal)?.vk_version;
        open_item(&ik, &self.aead_ctx(item_id, version, v.ik_serial, vkv), &b)
    }

    /// The key of one of this vault's rows.
    fn row(&self, key: &[u8]) -> Vec<u8> {
        of_vault(self.id(), key)
    }

    fn queue_row(&self, key: u64, op: &QueuedOp) -> Row {
        (table::QUEUE, self.row(&key.to_be_bytes()), op.to_bytes())
    }

    /// Whether the cache holds the content of an item's version.
    pub fn has_blob(&self, cache: &Cache, blob_hash: &Hash) -> Result<bool, Error> {
        Ok(cache.get(table::BLOB, &self.row(&blob_hash.0))?.is_some())
    }

    /// Decrypts the newest content of every item, then lays queued writes over it.
    fn rebuild_plain(&mut self, env: &Env<'_>) -> Result<(), Error> {
        let ids: Vec<Id> = self.state.items.keys().copied().collect();
        for id in ids {
            match self.show(env.cache, id) {
                Err(Error::Protocol(arg_proto::Error::BlobMissing)) => {
                    self.stale.insert(id);
                }
                shown => shown?,
            }
        }
        let ops: Vec<QueuedOp> = self.queue.values().cloned().collect();
        for op in ops {
            if let Some(r) = self.queued_content(&op)? {
                self.plain.insert(op.item_id, r.into());
            }
        }
        Ok(())
    }

    /// Shows the committed newest content of an item.
    fn show(&mut self, cache: &Cache, id: Id) -> Result<(), Error> {
        let it = &self.state.items[&id];
        match self.read_version(cache, id, it.newest_content().item_version) {
            Ok(r) => {
                self.plain.insert(id, r.into());
            }
            // 3.9: the server may purge the blobs of a deleted item.
            Err(Error::Protocol(arg_proto::Error::BlobMissing)) if !it.live => {
                self.plain.remove(&id);
            }
            Err(e) => return Err(e),
        }
        self.stale.remove(&id);
        Ok(())
    }

    /// Shows the committed content of every stale item that no queued content covers. One that
    /// cannot be read does not keep the others back, and one whose content is missing stays
    /// hidden without an error ([`Vault::is_complete`]).
    fn refresh(&mut self, cache: &Cache) -> Result<(), Error> {
        let mut done = Ok(());
        for id in self.stale.clone() {
            if !self.is_covered(&id) {
                done = done.and(match self.show(cache, id) {
                    Err(Error::Protocol(arg_proto::Error::BlobMissing)) => Ok(()),
                    shown => shown,
                });
            }
        }
        done
    }

    /// Whether every item shows its newest content. One whose content the server left out is
    /// hidden until a pull brings it (3.5, step 5).
    pub fn is_complete(&self) -> bool {
        self.stale.iter().all(|id| self.is_covered(id))
    }

    /// Whether a queued write with content shows instead of the item's committed content.
    fn is_covered(&self, item_id: &Id) -> bool {
        self.queue
            .values()
            .any(|o| o.item_id == *item_id && o.blob.is_some())
    }

    /// The content a queued write carries, opened with its own item key.
    fn queued_content(&self, op: &QueuedOp) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let (Some(b), Some(k)) = (&op.blob, &op.new_key) else {
            return Ok(None);
        };
        let ik_ref = item_key_ref(
            &self.state.owner,
            self.state.vault_id,
            op.item_id,
            op.ik_serial,
        )?;
        let ik = open_ik(
            &k.ik_wrap,
            &ik_ref,
            &vault_key_ref(self.state.vault_id, k.vk_version)?,
            self.vk(k.vk_version)?,
            &k.ik_commit,
        )?;
        Ok(Some(open_item(
            &ik,
            &self.aead_ctx(op.item_id, op.item_version, op.ik_serial, k.vk_version),
            b,
        )?))
    }

    /// The encoded newest content of an item, queued writes included.
    pub fn content(&self, item_id: &Id) -> Option<&Arc<Zeroizing<Vec<u8>>>> {
        let shown = !self.stale.contains(item_id) || self.is_covered(item_id);
        self.plain.get(item_id).filter(|_| shown)
    }

    /// Items with content, by id.
    pub fn ids(&self) -> impl Iterator<Item = &Id> {
        self.plain.keys().filter(|id| self.content(id).is_some())
    }

    /// Whether the item is live, as the user sees it: the committed state with queued writes.
    pub fn is_live(&self, item_id: &Id) -> bool {
        let mut live = self.state.items.get(item_id).is_some_and(|i| i.live);
        for op in self
            .queue
            .values()
            .filter(|o| o.item_id == *item_id && !o.held)
        {
            live = op.kind != VaultEntryType::DeleteItem;
        }
        live
    }

    /// Every live item that has its content, as [`Vault::is_live`] and [`Vault::content`] say
    /// it of one, in one pass over the queue.
    pub fn shown(&self) -> impl Iterator<Item = (&Id, &Arc<Zeroizing<Vec<u8>>>)> {
        let mut covered = BTreeSet::new();
        let mut live = BTreeMap::new();
        for op in self.queue.values() {
            if op.blob.is_some() {
                covered.insert(op.item_id);
            }
            if !op.held {
                live.insert(op.item_id, op.kind != VaultEntryType::DeleteItem);
            }
        }
        self.plain.iter().filter(move |(id, _)| {
            let committed = || self.state.items.get(id).is_some_and(|i| i.live);
            live.get(id).copied().unwrap_or_else(committed)
                && (!self.stale.contains(id) || covered.contains(id))
        })
    }

    /// The fill channel sees what the vault shows now. Called after every change of it, and
    /// before the server is asked for anything, which can take long.
    pub fn publish(&self, env: &Env<'_>) {
        env.api.gate().follow(self);
    }

    /// What the user may do with an item.
    pub fn permission(&self, item_id: &Id) -> Permission {
        if self.fill_only.contains(item_id) {
            Permission::FillOnly
        } else {
            Permission::Edit
        }
    }

    /// 04 section 3.7, FO-1 and FO-4: no command shows, copies, exports or changes what the
    /// user may only fill.
    pub fn require(&self, item_id: &Id, least: Permission) -> Result<(), Error> {
        if self.permission(item_id) >= least {
            Ok(())
        } else {
            Err(Error::NotPermitted)
        }
    }

    /// A test's fill-only item (docs/m3/DESIGN.md section 6), until the next lock.
    #[cfg(debug_assertions)]
    pub fn mark_fill_only(&mut self, item_id: Id) {
        self.fill_only.insert(item_id);
    }

    /// Whether a queued write of this item waits for the user (3.7).
    pub fn is_held(&self, item_id: &Id) -> bool {
        self.queue.values().any(|o| o.item_id == *item_id && o.held)
    }

    /// The conflict mark (3.7): the newest write was made without seeing the one before it.
    /// `Some` with the marked version until the user dismisses it.
    fn conflict_mark(&self, item_id: &Id) -> Option<u64> {
        let it = self.state.items.get(item_id).filter(|i| i.conflicted)?;
        let seen = self.seen_conflicts.get(item_id) == Some(&it.current_version);
        (!seen).then_some(it.current_version)
    }

    /// Whether the user has something to look at: a write that waits for them, or the mark.
    pub fn is_conflicted(&self, item_id: &Id) -> bool {
        self.is_held(item_id) || self.conflict_mark(item_id).is_some()
    }

    /// The version a new write of this item builds on: the newest queued one, or the
    /// committed one.
    pub fn view_version(&self, item_id: &Id) -> u64 {
        self.queue
            .values()
            .filter(|o| o.item_id == *item_id)
            .map(|o| o.item_version)
            .max()
            .or_else(|| self.state.items.get(item_id).map(|i| i.current_version))
            .unwrap_or(0)
    }

    fn view_serial(&self, item_id: &Id) -> u32 {
        self.queue
            .values()
            .filter(|o| o.item_id == *item_id && o.new_key.is_some())
            .map(|o| o.ik_serial)
            .max()
            .or_else(|| {
                self.state
                    .items
                    .get(item_id)
                    .map(|i| i.current_serial().ik_serial)
            })
            .unwrap_or(0)
    }

    /// Builds a content write at the next version with a fresh item key (3.2, steps 3 and 4).
    fn build_content(
        &self,
        kind: VaultEntryType,
        item_id: Id,
        item_version: u64,
        base_version: u64,
        ik_serial: u32,
        record: &[u8],
    ) -> Result<QueuedOp, Error> {
        let s = &self.state;
        let ik: Secret<32> = crate::rng::secret()?;
        let ik_ref = item_key_ref(&s.owner, s.vault_id, item_id, ik_serial)?;
        let vk_ref = vault_key_ref(s.vault_id, s.vk_version)?;
        let blob = seal_item(
            &ik,
            &self.aead_ctx(item_id, item_version, ik_serial, s.vk_version),
            record,
        )?;
        Ok(QueuedOp {
            kind,
            item_id,
            item_version,
            base_version,
            ik_serial,
            new_key: Some(ItemKeyIntro {
                vk_version: s.vk_version,
                ik_wrap: wrap_ik(&ik, &ik_ref, &vk_ref, self.vk(s.vk_version)?)?,
                ik_commit: ik_commit(&ik_ref, &ik),
            }),
            blob: Some(blob),
            held: false,
        })
    }

    /// 3.16: this device writes nothing to an unconfirmed vault.
    pub fn writable(&self) -> Result<(), Error> {
        if !self.confirmed {
            Err(Error::VaultUnconfirmed)
        } else if self.state.needs_rotation {
            Err(proto(arg_proto::Error::RotationPending))
        } else {
            Ok(())
        }
    }

    /// Queues a write (3.2) and tries to push it. `record` is the encoded `ItemRecordV1`.
    /// `base_version` is the version the user edited, 0 for a new item.
    pub fn write(
        &mut self,
        env: &mut Env<'_>,
        item_id: Id,
        kind: VaultEntryType,
        base_version: u64,
        record: Option<&[u8]>,
    ) -> Result<u64, Error> {
        let version = self.stage(env, item_id, kind, base_version, record, None)?;
        self.publish(env);
        self.try_sync(env)?;
        Ok(version)
    }

    /// The first half of [`Vault::write`]: the write is in the queue, and the cache has stored
    /// it in one step with `also`, a row that belongs to it. The caller publishes and syncs.
    pub fn stage(
        &mut self,
        env: &mut Env<'_>,
        item_id: Id,
        kind: VaultEntryType,
        base_version: u64,
        record: Option<&[u8]>,
        also: Option<Row>,
    ) -> Result<u64, Error> {
        self.writable()?;
        if self.is_held(&item_id) {
            return Err(Error::Conflict);
        }
        let version = self.view_version(&item_id) + 1;
        let op = match (kind, record) {
            (VaultEntryType::DeleteItem, None) => QueuedOp {
                kind,
                item_id,
                item_version: version,
                base_version,
                ik_serial: 0,
                new_key: None,
                blob: None,
                held: false,
            },
            (_, Some(r)) => {
                let serial = self.view_serial(&item_id) + 1;
                self.build_content(kind, item_id, version, base_version, serial, r)?
            }
            _ => return Err(Error::Internal),
        };
        self.enqueue(env.cache, op, also)?;
        if let Some(r) = record {
            let r = Zeroizing::new(r.to_vec());
            self.plain.insert(item_id, r.into());
        }
        Ok(version)
    }

    /// Takes a new item back that the server has not confirmed. Returns whether it has: then the
    /// item stays.
    pub fn is_committed_or_withdraw(
        &mut self,
        env: &mut Env<'_>,
        item_id: Id,
    ) -> Result<bool, Error> {
        if self.state.items.contains_key(&item_id) {
            return Ok(true);
        }
        let queued = self.queue.iter().filter(|(_, o)| o.item_id == item_id);
        let keys: Vec<u64> = queued.map(|(k, _)| *k).collect();
        self.dequeue(env.cache, &keys)?;
        self.plain.remove(&item_id);
        self.publish(env);
        Ok(false)
    }

    /// Syncs after a write was queued. The write is safe in the queue, so neither a server that
    /// gives no answer nor one whose data fails a check makes the write fail: the status shows
    /// what is wrong ([`HeldLogs::problem`]).
    fn try_sync(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        self.sync_now(env).or_else(queued_anyway)
    }

    /// Queues new items in one cache transaction, then tries to push them (import).
    pub fn create_many(
        &mut self,
        env: &mut Env<'_>,
        records: &[Zeroizing<Vec<u8>>],
    ) -> Result<usize, Error> {
        self.writable()?;
        let first = self.queue.keys().next_back().map_or(1, |k| k + 1);
        let mut rows = Vec::with_capacity(records.len());
        let mut ops = Vec::with_capacity(records.len());
        for (key, r) in (first..).zip(records) {
            let id = crate::rng::id()?;
            let op = self.build_content(VaultEntryType::CreateItem, id, 1, 0, 1, r)?;
            rows.push(self.queue_row(key, &op));
            ops.push((key, op, r.clone()));
        }
        env.cache.put_all(&rows)?;
        for (k, op, r) in ops {
            self.plain.insert(op.item_id, r.into());
            self.queue.insert(k, op);
        }
        self.sync = SyncState::Pending;
        self.publish(env);
        self.try_sync(env)?;
        Ok(records.len())
    }

    fn enqueue(&mut self, cache: &mut Cache, op: QueuedOp, also: Option<Row>) -> Result<(), Error> {
        let key = self.queue.keys().next_back().map_or(1, |k| k + 1);
        let mut rows = vec![self.queue_row(key, &op)];
        rows.extend(also);
        cache.put_all(&rows)?;
        self.queue.insert(key, op);
        self.sync = SyncState::Pending;
        Ok(())
    }

    /// Pull, rebase and push (3.6). Network failures leave the queue in place.
    pub fn sync_now(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        self.pull(env)?;
        self.catch_up(env)?;
        self.push(env)
    }

    /// Pull (3.5): entries after the pinned head and their blobs, verified in order. Whatever
    /// was accepted takes effect even if the pull ends in an error: the items show it, and
    /// queued writes move over it. Content that the server left out keeps nothing else back.
    pub fn pull(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        let fetched = match self.fetch(env) {
            // No answer, or a refusal: nothing more to ask for now.
            Err(e @ (Error::Unreachable | Error::Server(_))) => Err(e),
            r => r.and(self.fetch_missing(env)),
        };
        let settled = self.settle(env);
        self.publish(env);
        let done = fetched.and(settled);
        let answer = match done {
            Ok(()) if !self.is_complete() => Err(proto(arg_proto::Error::BlobMissing)),
            r => r,
        };
        self.note(env, answer)?;
        done
    }

    /// Records how an answer of the server left the log (03 section 3.4).
    fn note(&self, env: &mut Env<'_>, answer: Result<(), Error>) -> Result<(), Error> {
        let s = &self.state;
        env.held
            .note(env.cache, LogKind::VaultLog, s.vault_id, s.head.seq, answer)
    }

    /// Fetches, verifies and stores the entries after the pinned head.
    fn fetch(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        let vault_id = self.state.vault_id;
        let owner_log = env.list;
        let own = env.device.sig_hash();
        loop {
            let after = self.state.head.seq;
            let log: VaultLog = decode(&env.session.call(
                env.api,
                "GET",
                &format!("/v1/vaults/{vault_id}/log?after={after}"),
                Vec::new(),
            )?)?;
            if log.entries.is_empty() {
                if env.unfetched.contains(&vault_id) {
                    let row = vault_id.as_bytes().to_vec();
                    env.cache.delete_all(table::UNFETCHED, &[row])?;
                    env.unfetched.remove(&vault_id);
                }
                return Ok(());
            }
            let mut blobs: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
            for b in log.blobs.iter() {
                let boxed = ItemBox::from_bytes(b)?;
                blobs.insert(boxed.ciphertext_hash().0, b.to_vec());
            }
            for e in log.entries.iter() {
                let c = Self::verify_entry(env.state, vault_id, e).map_err(|e| match e {
                    Error::Protocol(arg_proto::Error::ChainMismatch) => {
                        proto(arg_proto::Error::Fork)
                    }
                    e => e,
                })?;
                let mut next = self.state.clone();
                let effect = next.apply(&c, owner_log).map_err(|e| match e {
                    arg_proto::Error::ChainMismatch => proto(arg_proto::Error::Fork),
                    e => proto(e),
                })?;
                let mut rows = Vec::new();
                let mut changed = None;
                if let Effect::Content {
                    item_id,
                    item_version,
                } = &effect
                {
                    let v = next.items[item_id]
                        .version(*item_version)
                        .ok_or(Error::Internal)?;
                    if let Some(b) = blobs.get(&v.blob_hash.0) {
                        let boxed = ItemBox::from_bytes(b)?;
                        if boxed.ciphertext.len() != v.blob_size as usize {
                            return Err(proto(arg_proto::Error::HashMismatch));
                        }
                        rows.push((table::BLOB, self.row(&v.blob_hash.0), b.clone()));
                    }
                    changed = Some(*item_id);
                }
                // 3.13: a statement under this device's key that this copy did not sign.
                let t = &c.statement.tbs;
                let known = !env.unfetched.contains(&vault_id);
                if known && account::made_by_a_copy(env.cache, &own, &c)? {
                    self.clone_alert = true;
                }
                rows.push((
                    table::STATEMENT,
                    c.statement_hash.0.to_vec(),
                    c.statement.to_bytes(),
                ));
                let ch = t.chain.as_ref().ok_or(Error::Internal)?;
                rows.push((
                    table::LOG,
                    log_key(LogKind::VaultLog.code(), &vault_id, ch.seq),
                    c.statement_hash.0.to_vec(),
                ));
                env.cache.put_all(&rows)?;
                env.state.accept(&c);
                self.state = next;
                self.stale.extend(changed);
                // 3.13, "Opening", step 5: the counter floor (00 section 7.5, rule 2), so this
                // device never reuses a counter that a copy of it used.
                if t.signer_key_hash == own {
                    account::apply_floor(env.cache, t.signer_counter)?;
                }
            }
        }
    }

    /// 3.5, step 5: asks again for the current content of live items that earlier answers left
    /// out. The log route gives the entries from a position on, with their blobs. An answer that
    /// brings none of the missing ones ends the search until the next pull.
    fn fetch_missing(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        let vault_id = self.state.vault_id;
        loop {
            // The blobs and their sizes, and the first entry that has one.
            let mut missing: BTreeMap<[u8; 32], u32> = BTreeMap::new();
            let mut entries: BTreeSet<[u8; 32]> = BTreeSet::new();
            for it in self.stale.iter().map(|id| &self.state.items[id]) {
                let v = it.newest_content();
                if it.live && !self.has_blob(env.cache, &v.blob_hash)? {
                    missing.insert(v.blob_hash.0, v.blob_size);
                    entries.insert(v.entry_hash.0);
                }
            }
            if missing.is_empty() {
                return Ok(());
            }
            let first = (1..=self.state.head.seq)
                .find(|seq| {
                    let h = env.state.entry_hash(LogKind::VaultLog, &vault_id, *seq);
                    h.is_some_and(|h| entries.contains(&h.0))
                })
                .ok_or(Error::Internal)?;
            let log: VaultLog = decode(&env.session.call(
                env.api,
                "GET",
                &format!("/v1/vaults/{vault_id}/log?after={}", first - 1),
                Vec::new(),
            )?)?;
            let mut rows = Vec::new();
            for b in log.blobs.iter() {
                let boxed = ItemBox::from_bytes(b)?;
                let hash = boxed.ciphertext_hash().0;
                if missing.get(&hash) == Some(&(boxed.ciphertext.len() as u32)) {
                    rows.push((table::BLOB, self.row(&hash), b.to_vec()));
                }
            }
            if rows.is_empty() {
                return Ok(());
            }
            env.cache.put_all(&rows)?;
        }
    }

    /// What the accepted entries change here: a new `VK` opens, queued writes are rebased, and
    /// the items show their newest content. An item stays stale until its content opens.
    fn settle(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        if !self.vks.contains_key(&self.state.vk_version) {
            // Rotated under a generation made after this unlock: the next password entry opens
            // its wrap. The log itself is fine.
            if self.state.owner_wrap_generation > env.ak.generation.get() {
                return Err(Error::Conflict);
            }
            self.open_keys(env.ak, &env.list.generations, env.chain)?;
        }
        if self.stale.is_empty() && self.queue.is_empty() {
            return Ok(());
        }
        let rebased = self.rebase(env);
        let shown = self.refresh(env.cache);
        rebased.and(shown)?;
        self.purge(env.cache)
    }

    /// Drops cached blobs beyond the 32 newest versions of each item (3.9; D-20).
    fn purge(&self, cache: &mut Cache) -> Result<(), Error> {
        let mut gone = Vec::new();
        for it in self.state.items.values() {
            let n = it.versions.len().saturating_sub(HISTORY_KEEP);
            gone.extend(it.versions[..n].iter().map(|v| self.row(&v.blob_hash.0)));
        }
        if !gone.is_empty() {
            cache.delete_all(table::BLOB, &gone)?;
        }
        Ok(())
    }

    /// Takes writes out of the queue.
    fn dequeue(&mut self, cache: &mut Cache, keys: &[u64]) -> Result<(), Error> {
        if keys.is_empty() {
            return Ok(());
        }
        let rows: Vec<_> = keys.iter().map(|k| self.row(&k.to_be_bytes())).collect();
        cache.delete_all(table::QUEUE, &rows)?;
        for k in keys {
            self.queue.remove(k);
        }
        Ok(())
    }

    /// Rebase (3.7): rebuilds each queued write on the state that arrived first. The writes of
    /// one item form a chain, each built on the one before it. The rebuilt writes are stored in
    /// one step, so an error leaves the queue as it was.
    fn rebase(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        // A write whose answer was lost: the server stored it, and it came back as an entry.
        let stored: Vec<u64> = self
            .queue
            .iter()
            .filter(|(_, op)| {
                let hash = op.blob.as_ref().map(ItemBox::ciphertext_hash);
                hash.is_some_and(|h| {
                    let it = self.state.items.get(&op.item_id);
                    it.is_some_and(|it| it.versions.iter().any(|v| v.blob_hash == h))
                })
            })
            .map(|(k, _)| *k)
            .collect();
        self.dequeue(env.cache, &stored)?;
        let mut chains: BTreeMap<Id, Chain> = BTreeMap::new();
        let mut changed: Vec<(u64, QueuedOp)> = Vec::new();
        let mut dropped: Vec<u64> = Vec::new();
        for (&k, op) in &self.queue {
            let id = op.item_id;
            let st = self.state.items.get(&id);
            let chain = chains.entry(id).or_insert_with(|| {
                let current = st.map_or(0, |i| i.current_version);
                Chain {
                    version: current,
                    serial: st.map_or(0, |i| i.current_serial().ik_serial),
                    live: st.is_some_and(|i| i.live),
                    held: false,
                    built_on: op.item_version - 1,
                    base: op.base_version,
                    arrived: current != op.item_version - 1,
                }
            });
            let key = op.new_key.as_ref();
            let mut new = op.clone();
            if chain.held {
                new.held = true;
            } else if op.item_version == chain.version + 1
                && key.is_none_or(|k| {
                    k.vk_version == self.state.vk_version && op.ik_serial == chain.serial + 1
                })
            {
                // Nothing arrived first; the write stands as built.
            } else {
                match op.kind {
                    VaultEntryType::UpdateItem if !chain.live => new.held = true,
                    VaultEntryType::CreateItem
                    | VaultEntryType::UpdateItem
                    | VaultEntryType::RestoreItem => {
                        let mut r = self.queued_content(op)?.ok_or(Error::Internal)?;
                        let mut base = op.base_version;
                        if chain.arrived {
                            if let Some(merged) =
                                self.carry_secrets(env.cache, &id, chain.built_on, &r)?
                            {
                                r = merged;
                            }
                            // The numbers above `built_on` were this queue's own and name
                            // other writes now: such an edit was made on the chain's base.
                            if base > chain.built_on {
                                base = chain.base;
                            }
                        }
                        // A new random id: only a rotation can require a rebuild of a create.
                        let kind = match op.kind {
                            VaultEntryType::CreateItem => op.kind,
                            _ if chain.live => VaultEntryType::UpdateItem,
                            _ => VaultEntryType::RestoreItem,
                        };
                        new = self.build_content(
                            kind,
                            id,
                            chain.version + 1,
                            base,
                            chain.serial + 1,
                            &r,
                        )?;
                    }
                    VaultEntryType::DeleteItem if !chain.live => {
                        // Deleted elsewhere first: nothing left to do.
                        dropped.push(k);
                        continue;
                    }
                    VaultEntryType::DeleteItem => new.held = true,
                    _ => return Err(Error::Internal),
                }
            }
            if new.held {
                chain.held = true;
            } else {
                chain.version = new.item_version;
                chain.live = new.kind != VaultEntryType::DeleteItem;
                if new.new_key.is_some() {
                    chain.serial = new.ik_serial;
                }
            }
            if new != *op {
                changed.push((k, new));
            }
        }
        if !changed.is_empty() {
            let rows: Vec<_> = changed
                .iter()
                .map(|(k, op)| self.queue_row(*k, op))
                .collect();
            env.cache.put_all(&rows)?;
            let items: BTreeSet<Id> = changed.iter().map(|(_, op)| op.item_id).collect();
            self.queue.extend(changed);
            for id in items {
                let of_item = |o: &&QueuedOp| o.item_id == id && o.blob.is_some();
                if let Some(op) = self.queue.values().rev().find(of_item)
                    && let Some(r) = self.queued_content(op)?
                {
                    self.plain.insert(id, r.into());
                }
            }
        }
        self.dequeue(env.cache, &dropped)
    }

    /// 3.7, first row: secret fields that the arrived updates changed and the local edit did
    /// not are carried into the rebased version, so a rotated password is never reverted.
    /// `seen` is the version the local content was last built on, whose secrets it holds unless
    /// the user changed them.
    fn carry_secrets(
        &self,
        cache: &Cache,
        id: &Id,
        seen: u64,
        local: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let it = &self.state.items[id];
        // A deletion has a version of its own but no content.
        let Some(seen) = it
            .versions
            .iter()
            .rev()
            .map(|v| v.item_version)
            .find(|v| *v <= seen)
        else {
            return Ok(None);
        };
        let Ok(seen_r) = self.read_version(cache, *id, seen) else {
            return Ok(None);
        };
        let cur = self.read_version(cache, *id, it.newest_content().item_version)?;
        let (b, c, mut l) = (
            ItemRecordV1::from_bytes(&seen_r)?,
            ItemRecordV1::from_bytes(&cur)?,
            ItemRecordV1::from_bytes(local)?,
        );
        crate::items::carry_secrets(&b, &c, &mut l);
        Ok(Some(crate::items::encode(&l)))
    }

    /// Push (3.6): signs the queued writes on the pinned head in batches and appends them.
    pub fn push(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        let pushed = self.push_queue(env);
        if pushed.is_err() {
            self.note(env, pushed)?;
        }
        pushed
    }

    fn push_queue(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        for _ in 0..PUSH_ATTEMPTS {
            // What was queued before the vault's creator was removed waits for the user.
            if !self.confirmed && !self.queue.is_empty() {
                break;
            }
            let ready: Vec<(u64, QueuedOp)> = self
                .queue
                .iter()
                .filter(|(_, o)| !o.held)
                .take(BATCH)
                .map(|(k, o)| (*k, o.clone()))
                .collect();
            if ready.is_empty() {
                self.sync = if self.queue.is_empty() {
                    SyncState::Synced
                } else {
                    SyncState::Pending
                };
                return Ok(());
            }
            let owner_log = env.list;
            let list_head = env.list_head()?;
            let mut work = self.state.clone();
            let mut verifier = env.state.clone();
            let mut entries = Vec::new();
            let mut checked = Vec::new();
            let mut blobs = Vec::new();
            for (_, op) in &ready {
                let s = account::sign(
                    env.cache,
                    env.device,
                    &env.user,
                    StatementType::VaultWrite,
                    Some(ChainLink {
                        log_kind: LogKind::VaultLog,
                        log_id: work.vault_id,
                        seq: work.head.seq + 1,
                        prev: work.head.entry_hash,
                    }),
                    vec![list_head.clone()],
                    op.payload()?.to_bytes(),
                )?;
                let bytes = s.to_bytes();
                // 00 section 7.3, step 5: verify locally before sending.
                let c = Self::verify_entry(&verifier, work.vault_id, &bytes)?;
                work.apply(&c, owner_log)?;
                verifier.accept(&c);
                if let Some(b) = &op.blob {
                    blobs.push(Bytes::new(b.to_bytes())?);
                }
                entries.push(Bytes::new(bytes)?);
                checked.push(c);
            }
            let body = VaultAppend {
                entries: List::new(entries)?,
                blobs: List::new(blobs)?,
            }
            .to_bytes();
            let r = env.session.call(
                env.api,
                "POST",
                &format!("/v1/vaults/{}/log", work.vault_id),
                body,
            );
            match r {
                Ok(_) => {
                    // 3.6, step 3: commit locally.
                    let mut rows = Vec::new();
                    for (c, (_, op)) in checked.iter().zip(&ready) {
                        let ch = c.statement.tbs.chain.as_ref().ok_or(Error::Internal)?;
                        rows.push((
                            table::STATEMENT,
                            c.statement_hash.0.to_vec(),
                            c.statement.to_bytes(),
                        ));
                        rows.push((
                            table::LOG,
                            log_key(LogKind::VaultLog.code(), &work.vault_id, ch.seq),
                            c.statement_hash.0.to_vec(),
                        ));
                        if let Some(b) = &op.blob {
                            let key = self.row(&b.ciphertext_hash().0);
                            rows.push((table::BLOB, key, b.to_bytes()));
                        }
                    }
                    env.cache.put_all(&rows)?;
                    let done: Vec<u64> = ready.iter().map(|(k, _)| *k).collect();
                    self.dequeue(env.cache, &done)?;
                    for c in &checked {
                        env.state.accept(c);
                    }
                    self.state = work;
                    let shown = self.refresh(env.cache);
                    self.publish(env);
                    shown?;
                    self.purge(env.cache)?;
                }
                // 3.6, step 4: another write came first. Pull (which rebases), then retry.
                Err(Error::Server(ErrorCode::Conflict)) => self.pull(env)?,
                Err(e) => {
                    self.sync = SyncState::Pending;
                    return Err(e);
                }
            }
        }
        self.sync = SyncState::Pending;
        Ok(())
    }

    /// 3.11, item 2: after a generation with a reason that is not an exposure, appends
    /// `rewrap_vault_key` with the current `VK` under `AWK_(n+1)`, naming the list head that
    /// holds the generation. Nothing to do if the owner wrap is already current.
    pub fn rewrap(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        self.append_one(env, |v, env| {
            if v.state.owner_wrap_generation >= env.ak.generation.get() {
                return Ok(None);
            }
            let r = vault_key_ref(v.state.vault_id, v.state.vk_version)?;
            Ok(Some(VaultPayload::RewrapVaultKey {
                owner_wrap: owner_wrap(env, &r, v.vk(v.state.vk_version)?)?,
            }))
        })
    }

    /// Whether the owner's list holds an exposure that no entry of this log names yet.
    fn unfenced(&self, env: &Env<'_>) -> Result<bool, Error> {
        let named = self.state.named[&(LogKind::DeviceList, env.user)];
        Ok(env.list.exposure_between(named, env.list.head.seq)?)
    }

    /// 3.15, items 1 and 2: a fence notice naming the owner's list head, before anything else
    /// this device writes to the vault (06 section 3.5, step 1, item 3). Nothing to do if an
    /// entry names every exposure already.
    pub fn fence(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        let user = env.user;
        self.append_one(env, |v, env| {
            if !v.unfenced(env)? {
                return Ok(None);
            }
            Ok(Some(VaultPayload::Notice {
                reason: NoticeReason::Fence,
                subjects: Set::new(vec![user])?,
                ended_grants: Set::default(),
            }))
        })
    }

    /// 3.10 and 3.11, item 1: after a generation with an exposure reason, `rotate_vault_key`
    /// with a fresh `VK_(v+1)`, the old key chained under it and the new one under
    /// `AWK_(n+1)`. Nothing to do if no rotation is pending and the owner wrap is current.
    pub fn rotate(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        let mut fresh = None;
        self.append_one(env, |v, env| {
            let s = &v.state;
            if !s.needs_rotation && s.owner_wrap_generation >= env.ak.generation.get() {
                return Ok(None);
            }
            let (old, new) = (s.vk_version, s.vk_version + 1);
            let vk: Secret<32> = crate::rng::secret()?;
            let old_ref = vault_key_ref(s.vault_id, old)?;
            let new_ref = vault_key_ref(s.vault_id, new)?;
            let payload = VaultPayload::RotateVaultKey {
                vk_version: new,
                vk_commit: vk_commit(&new_ref, &vk),
                chain_wrap: wrap_chain(v.vk(old)?, &old_ref, &vk, &new_ref)?,
                owner_wrap: Some(owner_wrap(env, &new_ref, &vk)?),
            };
            fresh = Some((new, vk));
            Ok(Some(payload))
        })?;
        if let Some((v, vk)) = fresh.filter(|(v, _)| *v == self.state.vk_version) {
            self.vks.insert(v, vk);
        }
        Ok(())
    }

    /// The user takes an unconfirmed vault for their own (3.16): a fence notice by this device,
    /// which confirms it for every device, and what that leaves to do.
    pub fn confirm(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        self.confirmed = true;
        let fenced = self.fence(env);
        if fenced.is_err() {
            self.confirmed = false;
            self.publish(env);
            return fenced;
        }
        self.catch_up(env)?;
        self.push(env).or_else(queued_anyway)
    }

    /// `rename_vault` (2.6, 2.7): the same description under another name.
    pub fn rename(&mut self, env: &mut Env<'_>, name: &str) -> Result<(), Error> {
        self.writable()?;
        self.append_one(env, |v, _| {
            v.writable()?;
            let mut meta = v.metadata()?;
            if meta.name.as_str() == name {
                return Ok(None);
            }
            meta.name = Text::new(name.into())?;
            let s = &v.state;
            let ctx = VaultMetadataContext {
                owner: s.owner.clone(),
                vault_id: s.vault_id,
                metadata_version: s.metadata_version + 1,
                vk_version: s.vk_version,
            };
            Ok(Some(VaultPayload::RenameVault {
                metadata_version: ctx.metadata_version,
                metadata: seal_metadata(v.vk(s.vk_version)?, &ctx, &meta)?,
            }))
        })
    }

    /// Finishes what an operation that stopped halfway left in this log: the fence and the
    /// rotation after an exposure in the owner's list (3.11, item 1; 3.15, items 1 and 2), or
    /// the re-wrap after a new generation (3.11, item 2). Until then no verifier accepts a
    /// content write. An exposure that no generation covers comes first and needs the password
    /// (3.10, step 2; `revoke::cover`).
    pub fn catch_up(&mut self, env: &mut Env<'_>) -> Result<(), Error> {
        if !self.confirmed
            || env.session.is_offline()
            || env.ak.generation != env.list.current().generation
            || !env.list.uncovered().is_empty()
        {
            return Ok(());
        }
        if self.unfenced(env)? {
            self.fence(env)?;
        }
        if self.state.needs_rotation {
            self.rotate(env)
        } else if self.state.owner_wrap_generation < env.ak.generation.get() {
            self.rewrap(env)
        } else {
            Ok(())
        }
    }

    /// Pulls, then appends the one entry `make` returns (none: nothing to do), retrying after
    /// a conflict. `make` runs again after each pull.
    fn append_one(
        &mut self,
        env: &mut Env<'_>,
        mut make: impl FnMut(&Self, &Env<'_>) -> Result<Option<VaultPayload>, Error>,
    ) -> Result<(), Error> {
        if !self.confirmed {
            return Err(Error::VaultUnconfirmed);
        }
        for _ in 0..PUSH_ATTEMPTS {
            match self.pull(env) {
                // A fence needs no key, so a vault key this unlock cannot open does not stop it.
                Ok(()) | Err(Error::Conflict) => {}
                Err(e) => return Err(e),
            }
            let Some(payload) = make(self, env)? else {
                return Ok(());
            };
            let vault_id = self.state.vault_id;
            let s = account::sign(
                env.cache,
                env.device,
                &env.user,
                StatementType::VaultWrite,
                Some(ChainLink {
                    log_kind: LogKind::VaultLog,
                    log_id: vault_id,
                    seq: self.state.head.seq + 1,
                    prev: self.state.head.entry_hash,
                }),
                vec![env.list_head()?],
                payload.to_bytes(),
            )?;
            let bytes = s.to_bytes();
            let c = Self::verify_entry(env.state, vault_id, &bytes)?;
            let mut work = self.state.clone();
            work.apply(&c, env.list)?;
            let body = VaultAppend {
                entries: List::new(vec![Bytes::new(bytes)?])?,
                blobs: List::default(),
            }
            .to_bytes();
            match env
                .session
                .call(env.api, "POST", &format!("/v1/vaults/{vault_id}/log"), body)
            {
                Ok(_) => {
                    let ch = c.statement.tbs.chain.as_ref().ok_or(Error::Internal)?;
                    env.cache.put_all(&[
                        (
                            table::STATEMENT,
                            c.statement_hash.0.to_vec(),
                            c.statement.to_bytes(),
                        ),
                        (
                            table::LOG,
                            log_key(LogKind::VaultLog.code(), &vault_id, ch.seq),
                            c.statement_hash.0.to_vec(),
                        ),
                    ])?;
                    env.state.accept(&c);
                    self.state = work;
                    return Ok(());
                }
                Err(Error::Server(ErrorCode::Conflict)) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::Conflict)
    }

    /// Resolves a held write (3.7): `keep` pushes it as the user's choice (a restore with the
    /// local content, or the delete); otherwise it is dropped. With no held write, dismisses the
    /// conflict mark.
    pub fn resolve(&mut self, env: &mut Env<'_>, item_id: Id, keep: bool) -> Result<(), Error> {
        let held: Vec<(u64, QueuedOp)> = self
            .queue
            .iter()
            .filter(|(_, o)| o.item_id == item_id && o.held)
            .map(|(k, o)| (*k, o.clone()))
            .collect();
        if held.is_empty() {
            let version = self.conflict_mark(&item_id).ok_or(Error::NotFound)?;
            env.cache.put_all(&[(
                table::SEEN_CONFLICT,
                self.row(item_id.as_bytes()),
                version.to_be_bytes().to_vec(),
            )])?;
            self.seen_conflicts.insert(item_id, version);
            return Ok(());
        }
        if keep {
            self.writable()?;
        }
        let keys: Vec<u64> = held.iter().map(|(k, _)| *k).collect();
        self.dequeue(env.cache, &keys)?;
        let it = self
            .state
            .items
            .get(&item_id)
            .ok_or(Error::NotFound)?
            .clone();
        // The committed content shows, unless an earlier queued write or the choice covers it.
        self.stale.insert(item_id);
        let shown = self.refresh(env.cache);
        self.publish(env);
        shown?;
        if keep {
            match held[0].1.kind {
                VaultEntryType::DeleteItem => {
                    self.write(
                        env,
                        item_id,
                        VaultEntryType::DeleteItem,
                        it.current_version,
                        None,
                    )?;
                }
                _ => {
                    let last = held.last().map(|(_, o)| o).ok_or(Error::Internal)?;
                    let r = self.queued_content(last)?.ok_or(Error::Internal)?;
                    let kind = if it.live {
                        VaultEntryType::UpdateItem
                    } else {
                        VaultEntryType::RestoreItem
                    };
                    self.write(env, item_id, kind, it.current_version, Some(&r))?;
                }
            }
        }
        Ok(())
    }

    /// Queued writes, held ones included.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }
}

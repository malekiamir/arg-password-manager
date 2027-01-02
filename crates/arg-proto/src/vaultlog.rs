//! Replaying a vault log: the vault access state `VA` (05 section 2.9) and the checks of 05
//! section 3.4, steps 1 to 6, after 00 section 7.4 has passed. Client and server run the same
//! code (05 section 4.2, step 5).
//!
//! Personal vaults with their owner as the only writer, each entry signed by a device active in
//! the owner's list at the newest head the log has named (00 section 8.6: a removed device is
//! fenced once an entry names its removal). M2 adds fence notices (3.15) whose only subject is
//! the owner. Organization vaults, `access_change` (grants, 04) and grant-expiry notices arrive
//! with M4; until then they are `Unauthorized`, as no rule in this state could authorize them.
//! The derived-exposure rule X-3 reads the owner's device list through [`OwnerLog`].

use std::collections::BTreeMap;

use crate::Error;
use crate::codec::Decode;
use crate::envelope::{Checked, HeadRef, VerifiedState, check_pinned_head};
use crate::keys::{AccountKeyRef, KeyRef, KeyWrapBody, VaultKeyRef, WrapContext, WrapKind};
use crate::lifecycle::NoRoster;
use crate::logs::DeviceList;
use crate::registry::LogKind;
use crate::types::{AeadBox, Hash, Id, Set};
use crate::vault::{
    ITEM_BUCKETS, ItemVersion, METADATA_BUCKETS, MetadataBox, NoticeReason, OwnerKind, VaultOwner,
    VaultPayload,
};

/// What the verifier knows of the vault owner's device list (05 section 2.9: tracked logs).
pub trait OwnerLog {
    /// The owner's current account-key generation at list position `seq`. `Pending` if the
    /// list is not verified that far.
    fn generation_at(&self, seq: u64) -> Result<u32, Error>;
    /// Whether the entries after `after` up to and including `upto` hold an X-3 event:
    /// `remove_device`, `recovery_reset`, `replace_recovery_kit`, or an account-key generation
    /// with an exposure reason. `Pending` if the list is not verified that far.
    fn exposure_between(&self, after: u64, upto: u64) -> Result<bool, Error>;
    /// Whether `device` is an active device of the owner at list position `seq`. `Pending` if
    /// the list is not verified that far.
    fn device_active_at(&self, device: &Id, seq: u64) -> Result<bool, Error>;
}

/// A device list verified up to `head_seq` whose only generation is `generation` and which
/// holds no X-3 event: every list in M1, which has one device and no rotation.
#[derive(Clone, Copy, Debug)]
pub struct StaticOwnerLog {
    /// The newest verified `seq`.
    pub head_seq: u64,
    /// The only generation.
    pub generation: u32,
}

impl OwnerLog for StaticOwnerLog {
    fn generation_at(&self, seq: u64) -> Result<u32, Error> {
        if seq <= self.head_seq {
            Ok(self.generation)
        } else {
            Err(Error::Pending)
        }
    }

    fn exposure_between(&self, _after: u64, upto: u64) -> Result<bool, Error> {
        if upto <= self.head_seq {
            Ok(false)
        } else {
            Err(Error::Pending)
        }
    }

    /// The list's one device signs; 00 section 7.4 has already resolved its key.
    fn device_active_at(&self, _device: &Id, seq: u64) -> Result<bool, Error> {
        if seq <= self.head_seq {
            Ok(true)
        } else {
            Err(Error::Pending)
        }
    }
}

/// One IK serial of an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerialState {
    /// The serial, from 1.
    pub ik_serial: u32,
    /// The `VK` version the IK is wrapped under.
    pub vk_version: u32,
    /// `ik_commit`.
    pub ik_commit: Hash,
    /// Hash of the entry that introduced it.
    pub entry_hash: Hash,
    /// That entry's `ik_wrap`. Not part of the state digest.
    pub ik_wrap: AeadBox<48>,
}

/// One content version of an item: a create, update or restore. Tombstones advance the
/// current version but carry no content, so they have no record here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionState {
    /// The item version.
    pub item_version: u64,
    /// The IK serial it is sealed under.
    pub ik_serial: u32,
    /// Hash of its entry.
    pub entry_hash: Hash,
    /// `CiphertextHash` of its blob.
    pub blob_hash: Hash,
    /// Ciphertext length of its blob.
    pub blob_size: u32,
    /// The entry's `created_at`. Not part of the state digest.
    pub created_at: u64,
    /// The entry's `base_version`. Not part of the state digest.
    pub base_version: u64,
}

/// `items[item_id]` of `VA`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemState {
    /// False once deleted.
    pub live: bool,
    /// The current version, tombstones included.
    pub current_version: u64,
    /// Set by the exposure rules; cleared by a fresh IK.
    pub rekey_required: bool,
    /// Every serial, in order (index `serial − 1`).
    pub serials: Vec<SerialState>,
    /// Every content version, in order.
    pub versions: Vec<VersionState>,
    /// Whether the newest write conflicted (05 section 3.7): its `base_version` was below the
    /// version current at its position. Not part of the state digest.
    pub conflicted: bool,
}

impl ItemState {
    /// The newest serial.
    pub fn current_serial(&self) -> &SerialState {
        self.serials
            .last()
            .expect("an item has a serial from its creation")
    }

    /// The newest content version: the live content, or what a restore brings back.
    pub fn newest_content(&self) -> &VersionState {
        self.versions
            .last()
            .expect("an item has content from its creation")
    }

    /// The content version `v`, if `v` is one.
    pub fn version(&self, v: u64) -> Option<&VersionState> {
        self.versions.iter().find(|x| x.item_version == v)
    }

    /// The serial record of `s`.
    pub fn serial(&self, s: u32) -> Option<&SerialState> {
        self.serials.get(s.checked_sub(1)? as usize)
    }
}

/// What one accepted entry changed, for the caller's index and cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// The genesis.
    Genesis,
    /// A content version of an item: create, update or restore.
    Content {
        /// The item.
        item_id: Id,
        /// Its version.
        item_version: u64,
    },
    /// A tombstone.
    Deleted {
        /// The item.
        item_id: Id,
    },
    /// The vault key was rotated or re-wrapped, or the metadata renamed.
    Vault,
}

/// The vault access state `VA` of a personal vault (05 section 2.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultState {
    /// The vault.
    pub vault_id: Id,
    /// Its owner.
    pub owner: VaultOwner,
    /// The suite pinned by the genesis.
    pub suite: u16,
    /// The newest entry.
    pub head: HeadRef,
    /// The current `VK` version.
    pub vk_version: u32,
    /// `vk_commit` of every version (index `v − 1`).
    pub vk_commits: Vec<Hash>,
    /// `chain_wrap` of every version above 1 (index `v − 2`): `VK_(v−1)` under `VK_v`. Not
    /// part of the state digest.
    pub chain_wraps: Vec<AeadBox<48>>,
    /// The generation of the newest `owner_wrap`.
    pub owner_wrap_generation: u32,
    /// The newest `owner_wrap`. Not part of the state digest.
    pub owner_wrap: KeyWrapBody,
    /// True while the current `VK` may be known to a party whose access ended.
    pub needs_rotation: bool,
    /// The current metadata version.
    pub metadata_version: u32,
    /// The newest metadata box and the `VK` version it is sealed under. Not part of the state
    /// digest.
    pub metadata: (MetadataBox, u32),
    /// Items by id.
    pub items: BTreeMap<Id, ItemState>,
    /// `named[log]`: the greatest `seq` named so far of each tracked log.
    pub named: BTreeMap<(LogKind, Id), u64>,
    /// The device that signed the genesis. Not part of the state digest.
    pub creator: Id,
    /// The `seq` of the head of the owner's list that the genesis names, and when it was signed
    /// ([`VaultState::order`]). Not part of the state digest.
    pub made: (u64, u64),
    /// The greatest `seq` of the owner's list that each device's later entries named (3.16,
    /// case 3). Not part of the state digest.
    pub vouched: BTreeMap<Id, u64>,
}

/// How a device comes by a personal vault of its user (05 section 3.16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultSource {
    /// This device pinned this head of it: its own genesis (3.1), the head a verified
    /// enrollment handover listed (case 1), or the head at which it adopted the vault.
    Pinned(HeadRef),
    /// Only the server lists it (cases 2 and 3).
    Server {
        /// This device adopted it before, under case 2.
        adopted: bool,
    },
    /// Only the server lists it, and this device was added by `recovery_reset` (case 4).
    Reset,
}

/// What 05 section 3.16 makes of a vault whose log verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Adoption {
    /// A vault of this device's user.
    Adopted,
    /// Adopted earlier; its creator was removed since, and no device that knew it before vouches
    /// for it yet. Shown as such, never filled from or appended to.
    Unconfirmed,
    /// Ignored: a removed device may have made it after its removal.
    Ignored,
}

/// The expected context of an `owner_wrap` (01 kind `0x0006`).
pub fn owner_wrap_context(
    vault_id: Id,
    vk_version: u32,
    owner: Id,
    generation: u32,
) -> Result<WrapContext, Error> {
    let nz = |v: u32| core::num::NonZeroU32::new(v).ok_or(Error::Malformed);
    Ok(WrapContext {
        wrap_kind: WrapKind::VaultKeyUnderAk,
        wrapped: KeyRef::VaultKey(VaultKeyRef {
            vault_id,
            version: nz(vk_version)?,
        }),
        wrapping: KeyRef::AccountKey(AccountKeyRef {
            user_id: owner,
            generation: nz(generation)?,
        }),
    })
}

fn metadata_ok(m: &MetadataBox) -> bool {
    m.ciphertext
        .len()
        .checked_sub(16)
        .is_some_and(|b| METADATA_BUCKETS.contains(&b))
}

/// 2.11: the signer's device-list head must be named. Returns its `seq`.
fn signer_head(c: &Checked) -> Result<u64, Error> {
    let t = &c.statement.tbs;
    t.observed_heads
        .iter()
        .find(|h| h.log_kind == LogKind::DeviceList && h.log_id == t.signer_user_id)
        .map(|h| h.seq)
        .ok_or(Error::Malformed)
}

fn position(c: &Checked) -> Result<(u64, Hash), Error> {
    let ch = c.statement.tbs.chain.as_ref().ok_or(Error::Malformed)?;
    if ch.log_kind != LogKind::VaultLog {
        return Err(Error::ChainMismatch);
    }
    Ok((ch.seq, ch.prev))
}

impl VaultState {
    /// Accepts a genesis (05 section 3.4, `genesis` row) and returns the state after it.
    pub fn genesis(c: &Checked, owner_log: &dyn OwnerLog) -> Result<Self, Error> {
        let t = &c.statement.tbs;
        let (seq, _) = position(c)?;
        let vault_id = t.chain.as_ref().ok_or(Error::Malformed)?.log_id;
        let head_seq = signer_head(c)?;
        let VaultPayload::Genesis {
            owner,
            vk_commit,
            owner_wrap,
            root_grant_id,
            metadata,
        } = VaultPayload::from_bytes(&t.payload)?
        else {
            return Err(Error::ChainMismatch);
        };
        if owner.owner_kind != OwnerKind::Personal {
            // Organization vaults: M4.
            return Err(Error::Unauthorized);
        }
        // Step 3 (2.9): a device of the signer, active at the head the genesis names. Step 4
        // then checks that the signer is the owner.
        if !owner_log.device_active_at(&t.signer_device_id, head_seq)? {
            return Err(Error::Unauthorized);
        }
        if seq != 0 || owner.owner_id != t.signer_user_id || root_grant_id.is_some() {
            return Err(Error::Malformed);
        }
        let generation = owner_log.generation_at(head_seq)?;
        let owner_wrap = owner_wrap.ok_or(Error::Malformed)?;
        owner_wrap.check(&owner_wrap_context(
            vault_id,
            1,
            owner.owner_id,
            generation,
        )?)?;
        if !metadata_ok(&metadata) {
            return Err(Error::Malformed);
        }
        let mut named = BTreeMap::new();
        named.insert((LogKind::DeviceList, t.signer_user_id), head_seq);
        Ok(Self {
            vault_id,
            owner,
            suite: t.suite,
            head: HeadRef {
                log_kind: LogKind::VaultLog,
                log_id: vault_id,
                seq: 0,
                entry_hash: c.statement_hash,
            },
            vk_version: 1,
            vk_commits: vec![vk_commit],
            chain_wraps: Vec::new(),
            owner_wrap_generation: generation,
            owner_wrap,
            needs_rotation: false,
            metadata_version: 1,
            metadata: (metadata, 1),
            items: BTreeMap::new(),
            named,
            creator: t.signer_device_id,
            made: (head_seq, t.created_at),
            vouched: BTreeMap::new(),
        })
    }

    /// The user's confirmed vault with the lowest of these is their first vault (05 section
    /// 3.16), on every device.
    pub fn order(&self) -> (u64, u64, Id) {
        (self.made.0, self.made.1, self.vault_id)
    }

    /// Whether this vault belongs to the user of `list`, this device's verified copy of the
    /// owner's device list (05 section 3.16). `state` holds this log's entries. A log without the
    /// pinned head is `RolledBack` or `Fork`.
    pub fn adoption(
        &self,
        source: &VaultSource,
        list: &DeviceList,
        state: &dyn VerifiedState,
    ) -> Result<Adoption, Error> {
        if self.owner.owner_id != list.user_id {
            return Err(Error::Unauthorized);
        }
        let adopted = match source {
            VaultSource::Pinned(h) => {
                if h.log_kind != LogKind::VaultLog || h.log_id != self.vault_id {
                    return Err(Error::ChainMismatch);
                }
                check_pinned_head(h, state)?;
                return Ok(Adoption::Adopted);
            }
            VaultSource::Reset => return Ok(Adoption::Adopted),
            VaultSource::Server { adopted } => *adopted,
        };
        let creator = list
            .devices
            .iter()
            .find(|d| d.record.device_id == self.creator)
            .ok_or(Error::Unauthorized)?;
        let Some(removal) = creator.removed_seq else {
            return Ok(Adoption::Adopted); // Case 2.
        };
        // Case 3: a device active now wrote here after the removal, naming it.
        let vouched = self
            .vouched
            .iter()
            .any(|(d, seq)| *seq >= removal && list.active_device(d).is_some());
        Ok(match (vouched, adopted) {
            (true, _) => Adoption::Adopted,
            (false, true) => Adoption::Unconfirmed,
            (false, false) => Adoption::Ignored,
        })
    }

    /// Accepts the next entry (05 section 3.4, steps 1 to 5) or leaves the state unchanged and
    /// returns the first failure.
    pub fn apply(&mut self, c: &Checked, owner_log: &dyn OwnerLog) -> Result<Effect, Error> {
        let mut next = self.clone();
        let effect = next.apply_in_place(c, owner_log)?;
        *self = next;
        Ok(effect)
    }

    fn apply_in_place(&mut self, c: &Checked, owner_log: &dyn OwnerLog) -> Result<Effect, Error> {
        let t = &c.statement.tbs;
        let (seq, prev) = position(c)?;
        let ch = t.chain.as_ref().ok_or(Error::Malformed)?;
        if ch.log_id != self.vault_id || seq != self.head.seq + 1 || prev != self.head.entry_hash {
            return Err(Error::ChainMismatch);
        }
        if t.suite != self.suite {
            return Err(Error::SuiteMismatch);
        }
        // Step 1: heads.
        let head_seq = signer_head(c)?;
        // Step 2: derived exposure (X-3) on the owner's list, the only tracked log in M1.
        if t.signer_user_id == self.owner.owner_id {
            let key = (LogKind::DeviceList, self.owner.owner_id);
            let named = self.named.get(&key).copied().unwrap_or(head_seq);
            if head_seq > named {
                if owner_log.exposure_between(named, head_seq)? {
                    self.needs_rotation = true;
                }
                self.named.insert(key, head_seq);
            }
        }
        // Step 3: authorization. Personal vault, owner only (2.9), from a device active at the
        // newest head this log has named, so a removed device is fenced (00 section 8.6).
        if t.signer_user_id != self.owner.owner_id {
            return Err(Error::Unauthorized);
        }
        let fence = self.named[&(LogKind::DeviceList, self.owner.owner_id)];
        if !owner_log.device_active_at(&t.signer_device_id, fence)? {
            return Err(Error::Unauthorized);
        }
        let generation =
            owner_log.generation_at(self.named[&(LogKind::DeviceList, self.owner.owner_id)])?;
        // Steps 4 and 5.
        let effect = match VaultPayload::from_bytes(&t.payload)? {
            VaultPayload::Genesis { .. } => return Err(Error::ChainMismatch),
            VaultPayload::CreateItem(v) => {
                if self.items.contains_key(&v.item_id) {
                    return Err(Error::Duplicate);
                }
                if v.item_version != 1
                    || v.base_version != 0
                    || v.ik_serial != 1
                    || v.new_key.is_none()
                {
                    return Err(Error::VersionMismatch);
                }
                self.content_checks(&v)?;
                let item = ItemState {
                    live: true,
                    current_version: 0,
                    rekey_required: false,
                    serials: Vec::new(),
                    versions: Vec::new(),
                    conflicted: false,
                };
                self.items.insert(v.item_id, item);
                self.record(c, &v)
            }
            VaultPayload::UpdateItem(v) => self.revise(c, &v, true)?,
            VaultPayload::RestoreItem(v) => self.revise(c, &v, false)?,
            VaultPayload::DeleteItem {
                item_id,
                item_version,
                base_version,
            } => {
                let item = self
                    .items
                    .get_mut(&item_id)
                    .ok_or(Error::ItemStateInvalid)?;
                if !item.live {
                    return Err(Error::ItemStateInvalid);
                }
                if item_version != item.current_version + 1
                    || base_version < 1
                    || base_version > item.current_version
                {
                    return Err(Error::VersionMismatch);
                }
                item.conflicted = base_version < item.current_version;
                item.live = false;
                item.current_version = item_version;
                Effect::Deleted { item_id }
            }
            VaultPayload::RotateVaultKey {
                vk_version,
                vk_commit,
                chain_wrap,
                owner_wrap,
            } => {
                if vk_version != self.vk_version + 1 {
                    return Err(Error::VersionMismatch);
                }
                if chain_wrap.ciphertext.len() != 48 {
                    return Err(Error::Malformed);
                }
                let owner_wrap = owner_wrap.ok_or(Error::Malformed)?;
                owner_wrap.check(&owner_wrap_context(
                    self.vault_id,
                    vk_version,
                    self.owner.owner_id,
                    generation,
                )?)?;
                self.vk_version = vk_version;
                self.vk_commits.push(vk_commit);
                self.chain_wraps.push(chain_wrap);
                self.owner_wrap = owner_wrap;
                self.owner_wrap_generation = generation;
                self.needs_rotation = false;
                Effect::Vault
            }
            VaultPayload::RewrapVaultKey { owner_wrap } => {
                if generation <= self.owner_wrap_generation {
                    return Err(Error::VersionMismatch);
                }
                owner_wrap.check(&owner_wrap_context(
                    self.vault_id,
                    self.vk_version,
                    self.owner.owner_id,
                    generation,
                )?)?;
                self.owner_wrap = owner_wrap;
                self.owner_wrap_generation = generation;
                Effect::Vault
            }
            VaultPayload::RenameVault {
                metadata_version,
                metadata,
            } => {
                if metadata_version != self.metadata_version + 1 {
                    return Err(Error::VersionMismatch);
                }
                if self.needs_rotation {
                    return Err(Error::RotationPending);
                }
                if !metadata_ok(&metadata) {
                    return Err(Error::Malformed);
                }
                self.metadata_version = metadata_version;
                self.metadata = (metadata, self.vk_version);
                Effect::Vault
            }
            // 3.4, step 4, `notice`; 2.11: each subject's list head is named. In a personal vault
            // only the owner's list is tracked, so the owner is the only subject (3.15, item 1).
            // A fence confers nothing; the head it names has already run X-3 above.
            VaultPayload::Notice {
                reason: NoticeReason::Fence,
                subjects,
                ended_grants,
            } => {
                if subjects.is_empty() || !ended_grants.is_empty() {
                    return Err(Error::Malformed);
                }
                if subjects.iter().any(|u| *u != self.owner.owner_id) {
                    return Err(Error::Unauthorized);
                }
                Effect::Vault
            }
            // Grants and their expiry (04): M4.
            VaultPayload::AccessChange { .. } | VaultPayload::Notice { .. } => {
                return Err(Error::Unauthorized);
            }
        };
        let named = self.vouched.entry(t.signer_device_id).or_insert(head_seq);
        *named = (*named).max(head_seq);
        // Step 6 is the caller's: commit the entry and this state together.
        self.head = HeadRef {
            log_kind: LogKind::VaultLog,
            log_id: self.vault_id,
            seq,
            entry_hash: c.statement_hash,
        };
        Ok(effect)
    }

    /// The `create_item`, `update_item`, `restore_item` row of 3.4, step 4.
    fn content_checks(&self, v: &ItemVersion) -> Result<(), Error> {
        if self.needs_rotation {
            return Err(Error::RotationPending);
        }
        if let Some(k) = &v.new_key {
            if k.vk_version != self.vk_version {
                return Err(Error::VersionMismatch);
            }
            if k.ik_wrap.ciphertext.len() != 48 {
                return Err(Error::Malformed);
            }
        }
        let bucket_ok = (v.blob_size as usize)
            .checked_sub(16)
            .is_some_and(|b| ITEM_BUCKETS.contains(&b));
        if !bucket_ok {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// Update (`update = true`) or restore: the rows of 3.4, step 4, then the effects.
    fn revise(&mut self, c: &Checked, v: &ItemVersion, update: bool) -> Result<Effect, Error> {
        let item = self.items.get(&v.item_id).ok_or(Error::ItemStateInvalid)?;
        if item.live != update {
            return Err(Error::ItemStateInvalid);
        }
        if v.item_version != item.current_version + 1
            || v.base_version < 1
            || v.base_version > item.current_version
        {
            return Err(Error::VersionMismatch);
        }
        self.content_checks(v)?;
        let cur = item.current_serial();
        match &v.new_key {
            None if v.ik_serial == cur.ik_serial => {
                if item.rekey_required || cur.vk_version != self.vk_version {
                    return Err(Error::RekeyRequired);
                }
            }
            Some(_) if Some(v.ik_serial) == cur.ik_serial.checked_add(1) => {}
            _ => return Err(Error::VersionMismatch),
        }
        let conflicted = v.base_version < item.current_version;
        let effect = self.record(c, v);
        if let Some(item) = self.items.get_mut(&v.item_id) {
            item.conflicted = conflicted;
            item.live = true;
        }
        Ok(effect)
    }

    /// The effects of a content version (3.4, step 5, first bullet).
    fn record(&mut self, c: &Checked, v: &ItemVersion) -> Effect {
        let item = self
            .items
            .get_mut(&v.item_id)
            .expect("checked by the caller");
        if let Some(k) = &v.new_key {
            item.serials.push(SerialState {
                ik_serial: v.ik_serial,
                vk_version: k.vk_version,
                ik_commit: k.ik_commit,
                entry_hash: c.statement_hash,
                ik_wrap: k.ik_wrap.clone(),
            });
            item.rekey_required = false;
        }
        item.versions.push(VersionState {
            item_version: v.item_version,
            ik_serial: v.ik_serial,
            entry_hash: c.statement_hash,
            blob_hash: v.blob_hash,
            blob_size: v.blob_size,
            created_at: c.statement.tbs.created_at,
            base_version: v.base_version,
        });
        item.current_version = v.item_version;
        Effect::Content {
            item_id: v.item_id,
            item_version: v.item_version,
        }
    }

    /// `VaultAccessState` (05 section 2.9), for state digests (00 section 11, rule 8).
    pub fn digest_state(&self) -> Result<VaultAccessState, Error> {
        let items = self
            .items
            .iter()
            .map(|(id, it)| {
                Ok(VaultItemState {
                    item_id: *id,
                    live: it.live,
                    current_version: it.current_version,
                    rekey_required: it.rekey_required,
                    serials: Set::new(
                        it.serials
                            .iter()
                            .map(|s| IkSerialState {
                                ik_serial: s.ik_serial,
                                vk_version: s.vk_version,
                                ik_commit: s.ik_commit,
                                entry_hash: s.entry_hash,
                            })
                            .collect(),
                    )?,
                    versions: Set::new(
                        it.versions
                            .iter()
                            .map(|v| ItemVersionState {
                                item_version: v.item_version,
                                ik_serial: v.ik_serial,
                                entry_hash: v.entry_hash,
                                blob_hash: v.blob_hash,
                                blob_size: v.blob_size,
                            })
                            .collect(),
                    )?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(VaultAccessState {
            owner: self.owner.clone(),
            suite: self.suite,
            vk_version: self.vk_version,
            vk_commits: Set::new(
                self.vk_commits
                    .iter()
                    .enumerate()
                    .map(|(i, h)| VaultKeyVersionState {
                        version: i as u32 + 1,
                        vk_commit: *h,
                    })
                    .collect(),
            )?,
            owner_wrap_generation: Some(self.owner_wrap_generation),
            needs_rotation: self.needs_rotation,
            metadata_version: self.metadata_version,
            grants: Set::default(),
            items: Set::new(items)?,
            named: Set::new(
                self.named
                    .iter()
                    .map(|((k, id), seq)| NamedHeadState {
                        log_kind: *k,
                        log_id: *id,
                        seq: *seq,
                    })
                    .collect(),
            )?,
        })
    }
}

arg_struct! {
    /// `VaultKeyVersionState` (05 section 2.9).
    pub struct VaultKeyVersionState {
        /// The `VK` version.
        pub version: u32,
        /// Its `vk_commit`.
        pub vk_commit: Hash,
    }
}

arg_struct! {
    /// `IkSerialState` (05 section 2.9).
    pub struct IkSerialState {
        /// The serial.
        pub ik_serial: u32,
        /// The `VK` version it is wrapped under.
        pub vk_version: u32,
        /// `ik_commit`.
        pub ik_commit: Hash,
        /// The introducing entry.
        pub entry_hash: Hash,
    }
}

arg_struct! {
    /// `ItemVersionState` (05 section 2.9). Content versions only: a tombstone has no serial or
    /// blob, and only `current_version` counts it.
    pub struct ItemVersionState {
        /// The version.
        pub item_version: u64,
        /// Its serial.
        pub ik_serial: u32,
        /// Its entry.
        pub entry_hash: Hash,
        /// Its blob's hash.
        pub blob_hash: Hash,
        /// Its blob's ciphertext length.
        pub blob_size: u32,
    }
}

arg_struct! {
    /// `VaultItemState` (05 section 2.9).
    pub struct VaultItemState {
        /// The item.
        pub item_id: Id,
        /// False once deleted.
        pub live: bool,
        /// The current version.
        pub current_version: u64,
        /// Whether a fresh IK is required.
        pub rekey_required: bool,
        /// Every IK serial.
        pub serials: Set<IkSerialState, 1_048_576>,
        /// Every content version.
        pub versions: Set<ItemVersionState, 1_048_576>,
    }
}

arg_struct! {
    /// `NamedHeadState` (05 section 2.9): `named[log]`.
    pub struct NamedHeadState {
        /// The log's kind.
        pub log_kind: LogKind,
        /// The log.
        pub log_id: Id,
        /// The greatest `seq` named.
        pub seq: u64,
    }
}

arg_struct! {
    /// `VaultAccessState` (05 section 2.9). Grants arrive with M4, so `grants` is always empty
    /// in M1.
    pub struct VaultAccessState {
        /// The owner.
        pub owner: VaultOwner,
        /// The suite.
        pub suite: u16,
        /// The current `VK` version.
        pub vk_version: u32,
        /// Every `vk_commit`.
        pub vk_commits: Set<VaultKeyVersionState, 1_048_576>,
        /// Personal vaults: the newest `owner_wrap`'s generation.
        pub owner_wrap_generation: Option<u32>,
        /// See [`VaultState::needs_rotation`].
        pub needs_rotation: bool,
        /// The metadata version.
        pub metadata_version: u32,
        /// `VaultGrantState` entries: none until M4.
        pub grants: Set<NoRoster, 1_048_576>,
        /// Every item.
        pub items: Set<VaultItemState, 1_048_576>,
        /// `named[log]`.
        pub named: Set<NamedHeadState, 1_048_576>,
    }
}

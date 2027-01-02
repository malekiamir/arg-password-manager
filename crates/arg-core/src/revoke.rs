//! Device removal (06 section 3.5) on the remover R, its covering generation, and the removed
//! device's side: verifying its own removal and wiping itself (3.14).
//!
//! R, in one operation: a fresh password (step 0); `remove_device` for T and, for "lost" and
//! "compromised", for the active devices T introduced (I(T), 01 section 3.5, rule 5); a fence
//! notice to each personal vault (step 1, item 3); then the re-registration with generation
//! `n+1`, reason `device_removed`, and the vault keys rotated (steps 2 and 3). If the
//! active Recovery Kit was introduced by T or by a device in I(T), the generation would not
//! cover the removal, so it waits for the kit's replacement (`KitReplacementRequired`) while
//! the removal and the fence stand. A device that finds a removal uncovered at its next
//! password entry covers it then ([`cover`]).

use std::collections::BTreeMap;
use std::path::Path;

use arg_proto::envelope::{ChainLink, Checked, Expectation, SignedStatement, VerifiedState};
use arg_proto::keys::RotationReason;
use arg_proto::logs::{
    Detached, DeviceList, DeviceListPayload, DeviceState, RemoveDeviceReason, fingerprint_text,
};
use arg_proto::registry::{KeyStorage, KeyUsage, LogKind, SUITE_S1, StatementType};
use arg_proto::transport::{ErrorCode, ListAppend};
use arg_proto::types::{Bytes, Hash, Id, List};
use arg_proto::{Decode, Encode};
use zeroize::Zeroizing;

use crate::cache::table;
use crate::enroll::{Tier, tier_of};
use crate::generation::{fresh_login, reregister_with, verify_new};
use crate::profile::{Profile, write_atomic};
use crate::session::Session;
use crate::transport::Api;
use crate::{Config, Error, Unlocked, account, devlist, names, vault};

/// Attempts at one removal append against a moving list head.
pub(crate) const ATTEMPTS: usize = 4;
/// The file that records a wipe, so the app can say who removed this device after a restart.
const REMOVED_FILE: &str = "removed";

/// Why a device is removed (03 section 2.2). Advisory, but "lost" and "compromised" remove the
/// devices it introduced and list the exposed items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoveReason {
    /// No longer used.
    Retired,
    /// Lost or stolen.
    Lost,
    /// Someone else may have used it unlocked.
    Compromised,
    /// Anything else.
    Other,
}

impl RemoveReason {
    /// 06 section 3.5, step 0: "someone else could have used it unlocked" means 2 or 3.
    fn code(self, used_unlocked: bool) -> RemoveDeviceReason {
        match (self, used_unlocked) {
            (Self::Lost, _) => RemoveDeviceReason::Lost,
            (Self::Compromised, _) | (_, true) => RemoveDeviceReason::Compromised,
            (Self::Retired, false) => RemoveDeviceReason::Retired,
            (Self::Other, false) => RemoveDeviceReason::Other,
        }
    }
}

/// One active device of the account, as `devices()` shows it (DESIGN section 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The device, as hex.
    pub id: String,
    /// The name that the user gave it. Show it next to `id`, not in its place
    /// ([`crate::Core::rename_device`]).
    pub name: Option<String>,
    /// Where its keys live.
    pub key_storage: KeyStorage,
    /// Its tier, from `key_storage`.
    pub tier: Tier,
    /// Its signing key's hash, in 16 groups of four hex characters. Never shortened: a shorter
    /// one could be matched by a key made for it (03 section 2.7).
    pub fingerprint: String,
    /// The device that added it; `None` for the first device.
    pub added_by: Option<String>,
    /// The adding entry's `created_at`, ms (signer's clock).
    pub added_at: u64,
    /// Whether it is this device.
    pub this_device: bool,
}

/// What removing a device takes with it, for confirmation (06 section 3.5, step 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalPreview {
    /// The device to remove.
    pub device: DeviceInfo,
    /// I(T): active devices it added, directly or through devices it added. Removed with it
    /// for "lost" and "compromised"; this device never is.
    pub introduced: Vec<DeviceInfo>,
    /// The active Recovery Kit was set up by it or by a device in I(T). For "lost" and
    /// "compromised" the account key then cannot change until the kit is replaced.
    pub kit_introduced: bool,
    /// For this device itself: the names of the vaults that it made and that no other device is
    /// known to have. They are lost with it unless another device syncs first (05 section 3.16).
    pub only_here: Vec<String>,
}

/// What a removal did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalOutcome {
    /// The devices removed, as hex.
    pub removed: Vec<String>,
    /// Generation `n+1` and the rotation of the vault keys are committed.
    pub rotated: bool,
    /// The generation waits for the kit's replacement (01 section 3.5, rule 5).
    pub kit_replacement_required: bool,
    /// For "lost" and "compromised": the items the removed devices could decrypt, as commands
    /// take them (06 section 3.5, step 5). Change those passwords.
    pub exposed: Vec<String>,
}

/// Who removed this device and when, shown after the wipe (06 section 3.14, item 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    /// The removing device, as hex; for a recovery, the Recovery Kit's slot.
    pub by: String,
    /// The removal entry's `created_at`, ms (the remover's clock).
    pub at: u64,
    /// Removed by a recovery with the Recovery Kit (06 section 3.10), not by a device.
    pub recovery: bool,
}

fn sig_hash(d: &DeviceState) -> Hash {
    d.record.sig_pk.key_hash(KeyUsage::DeviceSigning)
}

/// The stored statement at `seq` of the user's list.
pub(crate) fn stored_entry(u: &Unlocked, seq: u64) -> Option<SignedStatement> {
    let hash = u
        .state
        .entry_hash(LogKind::DeviceList, &u.profile.user_id, seq)?;
    let bytes = u.cache.get(table::STATEMENT, &hash.0).ok()??;
    SignedStatement::from_bytes(&bytes).ok()
}

/// The names that the user gave their devices. They count only in the first vault (05 section
/// 3.16).
pub(crate) fn device_names(u: &Unlocked) -> BTreeMap<Id, String> {
    let first = u.vaults.get(&u.first_vault()).ok();
    first
        .filter(|v| v.confirmed)
        .map(names::all)
        .unwrap_or_default()
}

/// The live items that a device of the user's could read, as commands take them.
fn readable(u: &Unlocked) -> Vec<String> {
    let first = u.first_vault();
    let mut all = Vec::new();
    for (id, v) in u.vaults.confirmed() {
        // No password is among the names of the devices.
        let is_names = |r: &[u8]| vault::decode_record(r).is_ok_and(|r| names::is_names(&r));
        let items = v.shown().filter(|(_, r)| *id != first || !is_names(r));
        all.extend(items.map(|(item, _)| u.item_name(id, item)));
    }
    all
}

fn info(u: &Unlocked, d: &DeviceState, names: &BTreeMap<Id, String>) -> DeviceInfo {
    let me = sig_hash(d);
    let added_by = (d.introducer != me)
        .then(|| {
            u.list
                .devices
                .iter()
                .find(|x| sig_hash(x) == d.introducer)
                .map(|x| x.record.device_id.to_string())
        })
        .flatten();
    DeviceInfo {
        id: d.record.device_id.to_string(),
        name: names.get(&d.record.device_id).cloned(),
        key_storage: d.record.key_storage,
        tier: tier_of(d.record.key_storage),
        fingerprint: fingerprint_text(&me),
        added_by,
        added_at: stored_entry(u, d.added_seq).map_or(0, |s| s.tbs.created_at),
        this_device: d.record.device_id == u.profile.device_id,
    }
}

/// `devices()`: the active devices, in the order added.
pub(crate) fn devices(u: &Unlocked) -> Vec<DeviceInfo> {
    let names = device_names(u);
    let active = u.list.active_devices();
    active.map(|d| info(u, d, &names)).collect()
}

/// The active devices in I(T), other than this one.
fn introduced(list: &DeviceList, target: &Id, me: &Id) -> Vec<Id> {
    let set = list.introduced_by(target);
    list.active_devices()
        .filter(|d| set.contains(&sig_hash(d)) && d.record.device_id != *me)
        .map(|d| d.record.device_id)
        .collect()
}

/// `removal_preview(id)`.
pub(crate) fn preview(
    api: &Api<'_>,
    u: &mut Unlocked,
    target: &Id,
) -> Result<RemovalPreview, Error> {
    devlist::advance(api, u)?;
    let t = u.list.active_device(target).ok_or(Error::NotFound)?;
    let mut hashes = u.list.introduced_by(target);
    hashes.push(sig_hash(t));
    let kit_introduced = hashes.contains(&u.list.active_kit().introducer);
    let names = device_names(u);
    Ok(RemovalPreview {
        device: info(u, t, &names),
        introduced: introduced(&u.list, target, &u.profile.device_id)
            .iter()
            .filter_map(|id| u.list.active_device(id))
            .map(|d| info(u, d, &names))
            .collect(),
        kit_introduced,
        only_here: if *target == u.profile.device_id {
            u.only_here()
        } else {
            Vec::new()
        },
    })
}

/// Appends `remove_device{target, reason}` (03 section 4.2), replaying newer entries after a
/// conflict. `Ok(false)` if `target` is no longer active.
pub(crate) fn append_removal(
    api: &Api<'_>,
    u: &mut Unlocked,
    target: &Id,
    reason: RemoveDeviceReason,
) -> Result<bool, Error> {
    let user = u.profile.user_id;
    for _ in 0..ATTEMPTS {
        if u.list.active_device(target).is_none() {
            return Ok(false);
        }
        let s = account::sign(
            &mut u.cache,
            &u.device,
            &user,
            StatementType::DeviceListEntry,
            Some(ChainLink {
                log_kind: LogKind::DeviceList,
                log_id: user,
                seq: u.list.head.seq + 1,
                prev: u.list.head.entry_hash,
            }),
            Vec::new(),
            DeviceListPayload::RemoveDevice {
                device_id: *target,
                reason,
            }
            .to_bytes(),
        )?;
        let bytes = s.to_bytes();
        let c = verify_new(
            &bytes,
            &Expectation {
                suite: SUITE_S1,
                types: &[StatementType::DeviceListEntry],
                log: Some((LogKind::DeviceList, user)),
                genesis_key: None,
            },
            &u.state,
        )?;
        let mut list = u.list.clone();
        list.apply(&c)?;
        let body = ListAppend {
            entry: Bytes::new(bytes)?,
            detached: Detached::none(),
            wraps: List::default(),
            handover: None,
        };
        match u.session.call(
            api,
            "POST",
            &format!("/v1/devices/{user}/append"),
            body.to_bytes(),
        ) {
            Ok(_) => {
                let mut state = u.state.clone();
                state.accept(&c);
                devlist::commit(api, u, list, state, &[c])?;
                return Ok(true);
            }
            Err(Error::Server(ErrorCode::Conflict)) => devlist::advance(api, u)?,
            Err(e) => return Err(e),
        }
    }
    Err(Error::Conflict)
}

/// Whether the list holds a removal that no generation covers (01 section 3.5, rule 3).
pub(crate) fn removal_uncovered(list: &DeviceList) -> bool {
    let open = list.uncovered();
    list.events
        .iter()
        .any(|e| e.removed.is_some() && open.contains(&e.seq))
}

/// Step 1, item 3, then steps 2 and 3, with the session and input of a fresh login.
fn fence_and_rotate(
    cfg: &Config,
    api: &Api<'_>,
    dir: &Path,
    u: &mut Unlocked,
    (full, input): (Session, Zeroizing<Vec<u8>>),
    new_pw: Option<&str>,
) -> Result<bool, Error> {
    // What is wrong with one vault does not keep the new generation back. It gets its fence when
    // it is in order again ([`vault::Vault::catch_up`]).
    let vaults = u.own_vaults();
    if let Err(e) = u.each(api, &vaults, |env, v| v.fence(env)) {
        full.end(api);
        return Err(e);
    }
    // 01 section 3.5, rule 5: no registration is staged for a generation that cannot cover.
    if !u.list.next_generation_covers() {
        full.end(api);
        return Ok(false);
    }
    match reregister_with(
        cfg,
        api,
        dir,
        u,
        full,
        &input,
        new_pw,
        RotationReason::DeviceRemoved,
    ) {
        Ok(()) => Ok(true),
        Err(Error::KitReplacementRequired) => Ok(false),
        Err(e) => Err(e),
    }
}

/// `remove_device(id, reason, used_unlocked, password, new_password)` (06 section 3.5). A
/// `new_password` changes the password in the same operation (step 2), as 06 recommends for
/// "lost" and "compromised". Removing this device itself appends the removal only; the caller
/// then wipes, and another device covers it at its next password entry.
#[allow(
    clippy::too_many_arguments,
    reason = "the command's inputs, plus the core's configuration and transport"
)]
pub(crate) fn remove(
    cfg: &Config,
    api: &Api<'_>,
    dir: &Path,
    u: &mut Unlocked,
    target: &Id,
    reason: RemoveReason,
    used_unlocked: bool,
    pw: &str,
    new_pw: Option<&str>,
) -> Result<RemovalOutcome, Error> {
    let me = u.profile.device_id;
    let reason = reason.code(used_unlocked);
    // Step 0: the password, fresh; its session serves the re-registration.
    let fresh = fresh_login(cfg, api, u, pw)?;
    let checked = devlist::advance(api, u).and_then(|()| {
        u.list
            .active_device(target)
            .map(|_| ())
            .ok_or(Error::NotFound)
    });
    if let Err(e) = checked {
        fresh.0.end(api);
        return Err(e);
    }
    if *target != me {
        // A vault that the device made and nobody adopted before its removal is lost (05 section
        // 3.16). The removal does not wait for a server that keeps the list of vaults back.
        let _ = u.find_vaults(api);
    }
    let exposing = matches!(
        reason,
        RemoveDeviceReason::Lost | RemoveDeviceReason::Compromised
    );
    let mut targets = vec![*target];
    if exposing && *target != me {
        targets.extend(introduced(&u.list, target, &me));
    }
    // Step 5's list, from what the devices could read before their removal.
    let exposed = if exposing { readable(u) } else { Vec::new() };
    // Step 1, item 1.
    let mut removed = Vec::new();
    for t in &targets {
        match append_removal(api, u, t, reason) {
            Ok(true) => removed.push(t.to_string()),
            Ok(false) => {}
            Err(e) => {
                fresh.0.end(api);
                return Err(e);
            }
        }
    }
    let mut outcome = RemovalOutcome {
        removed,
        rotated: false,
        kit_replacement_required: false,
        exposed,
    };
    if *target == me {
        fresh.0.end(api);
        return Ok(outcome);
    }
    outcome.rotated = fence_and_rotate(cfg, api, dir, u, fresh, new_pw)?;
    outcome.kit_replacement_required = !outcome.rotated;
    Ok(outcome)
}

/// At a password entry on an active device: covers a removal that no generation covers yet
/// (06 section 3.5, self-removal and a postponed rotation). `Ok(false)` if nothing was
/// uncovered or the kit must be replaced first.
pub(crate) fn cover(
    cfg: &Config,
    api: &Api<'_>,
    dir: &Path,
    u: &mut Unlocked,
    pw: &str,
) -> Result<bool, Error> {
    if !removal_uncovered(&u.list) {
        return Ok(false);
    }
    let fresh = fresh_login(cfg, api, u, pw)?;
    fence_and_rotate(cfg, api, dir, u, fresh, None)
}

/// 02 section 3.2, C5, and 06 section 3.5, step 6: the newer entries of this device's own
/// list, verified. `Some` if they remove this device; otherwise they are stored.
pub(crate) fn refresh(api: &Api<'_>, u: &mut Unlocked) -> Result<Option<Removal>, Error> {
    let newer = devlist::fetch_newer(api, u)?;
    let me = u.profile.device_id;
    if newer.list.active_device(&me).is_none() {
        let removal = newer.accepted.iter().find_map(|c: &Checked| {
            let t = &c.statement.tbs;
            match DeviceListPayload::from_bytes(&t.payload) {
                Ok(DeviceListPayload::RemoveDevice { device_id, .. }) if device_id == me => {
                    Some(Removal {
                        by: t.signer_device_id.to_string(),
                        at: t.created_at,
                        recovery: false,
                    })
                }
                // 06 section 3.10: a reset removes every device; the kit signed it.
                Ok(DeviceListPayload::RecoveryReset { .. }) => Some(Removal {
                    by: t.signer_device_id.to_string(),
                    at: t.created_at,
                    recovery: true,
                }),
                _ => None,
            }
        });
        // Removed before the replayed head: not possible for an unlocked device.
        return removal.map(Some).ok_or(Error::Internal);
    }
    devlist::commit_newer(api, u, newer)?;
    Ok(None)
}

/// 06 section 3.14, item 1 to 3: destroys the session keys (dropped with `u`), the local-unlock
/// record with its `LK` and settings, the cache and its key file, `DK_sig` and `DK_enc`, and
/// the profile.
pub(crate) fn erase(dir: &Path, u: Box<Unlocked>) {
    crate::local::destroy(dir, &u.device.platform);
    crate::local::forget_settings(dir);
    u.device.delete();
    drop(u);
    crate::cache::delete(dir);
    let _ = std::fs::remove_file(Profile::path(dir));
}

/// 06 section 3.14: [`erase`], then a record of who removed this device.
pub(crate) fn wipe(dir: &Path, u: Box<Unlocked>, removal: &Removal) {
    erase(dir, u);
    let _ = write_atomic(
        &dir.join(REMOVED_FILE),
        format!(
            "{} {}{}\n",
            removal.by,
            removal.at,
            if removal.recovery { " recovery" } else { "" }
        )
        .as_bytes(),
    );
}

/// The wipe record, if this data directory holds one.
pub(crate) fn load_removal(dir: &Path) -> Option<Removal> {
    let s = std::fs::read_to_string(dir.join(REMOVED_FILE)).ok()?;
    let mut parts = s.split_whitespace();
    let (by, at) = (parts.next()?, parts.next()?);
    Some(Removal {
        by: by.to_string(),
        at: at.parse().ok()?,
        recovery: parts.next() == Some("recovery"),
    })
}

/// Clears the wipe record when the user starts again.
pub(crate) fn clear_removal(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(REMOVED_FILE));
}

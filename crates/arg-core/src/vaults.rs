//! The user's personal vaults while the account is unlocked (05 section 3.16, "Several vaults").
//!
//! Each vault stands for itself: it has its own pin in the profile, its own queue, its own held
//! state and its own answer to whether it is confirmed. A vault that fails a check is closed and
//! named, and the others go on. What is wrong with the account, the session or the connection
//! concerns all of them, so it ends an operation at once.
//!
//! How this device comes by a vault:
//! - it created the vault, or a verified handover listed it (case 1): the pin has no mark;
//! - only the server lists it (cases 2 and 3): the genesis has to come from a device that is
//!   active, or an active device has to vouch for it. The pin is marked while the creator is
//!   active, and if the creator is removed, the vault is unconfirmed until a device vouches for
//!   it or the user does;
//! - this device recovered the account (case 4): it takes what the server lists at that time.
//!   What the server brings up later, of a device from before the recovery, is unconfirmed.

use std::collections::{BTreeMap, BTreeSet};

use arg_proto::envelope::check_pinned_head;
use arg_proto::logs::DeviceState;
use arg_proto::registry::LogKind;
use arg_proto::transport::{AccountInfo, ErrorCode};
use arg_proto::types::Id;
use arg_proto::vaultlog::{Adoption, VaultSource};

use crate::held::SyncProblem;
use crate::profile::VaultPin;
use crate::transport::{Api, decode};
use crate::vault::{Env, SyncState, Vault, queued_anyway};
use crate::{Error, Unlocked, cache, devlist, revoke, session};

/// What the user may do with a vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultAccess {
    /// Everything.
    Open,
    /// Look at it only ([`Error::VaultUnconfirmed`]), until [`crate::Core::confirm_vault`].
    Unconfirmed,
    /// Nothing ([`Error::VaultClosed`]): this is what went wrong. Arg tries again at the next
    /// sync if it may have been the connection, and otherwise at the next unlock.
    Closed(Error),
}

/// One of the user's vaults, as [`crate::Core::vaults`] shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultInfo {
    /// Identifier: 32 hex digits.
    pub id: String,
    /// Its name. `None` if this device cannot read it.
    pub name: Option<String>,
    /// The first vault: new logins go there unless the user picks another one.
    pub first: bool,
    /// What the user may do with it.
    pub access: VaultAccess,
    /// Why this device may not show its newest state.
    pub problem: Option<SyncProblem>,
    /// Its writes waiting for the server or for the user.
    pub queued: usize,
}

/// A vault of the user's that is not open.
struct Closed {
    error: Error,
    name: Option<String>,
    /// [`arg_proto::vaultlog::VaultState::order`], if its log could be read.
    order: Option<(u64, u64, Id)>,
    confirmed: bool,
    queued: usize,
    /// Since when, ms since 1970.
    since: u64,
}

impl Closed {
    /// The server handed out every pinned vault before. One that it does not know any more is
    /// withheld (03 section 3.4).
    fn problem(&self) -> Option<SyncProblem> {
        match self.error {
            Error::Protocol(_) => Some(SyncProblem::Rejected),
            Error::Server(ErrorCode::NotFound) => Some(SyncProblem::Withheld { since: self.since }),
            _ => None,
        }
    }

    /// Whether another attempt in this session may go better.
    fn may_return(&self) -> bool {
        matches!(self.error, Error::Unreachable | Error::Server(_))
    }
}

/// The vaults of an unlocked account.
#[derive(Default)]
pub(crate) struct Vaults {
    open: BTreeMap<Id, Vault>,
    closed: BTreeMap<Id, Closed>,
    /// What the server listed and 3.16 does not let in, until the next unlock.
    ignored: BTreeSet<Id>,
    /// Some vault that did not open has its rows in the cache, or may have.
    kept: bool,
}

impl Vaults {
    /// An open vault. `VaultClosed` if it is closed, `NotFound` if the user has no such vault.
    pub fn get(&self, id: &Id) -> Result<&Vault, Error> {
        self.open.get(id).ok_or_else(|| self.missing(id))
    }

    fn missing(&self, id: &Id) -> Error {
        if self.closed.contains_key(id) {
            Error::VaultClosed
        } else {
            Error::NotFound
        }
    }

    /// The open vaults that are certainly the user's own, by id.
    pub fn confirmed(&self) -> impl Iterator<Item = (&Id, &Vault)> {
        self.open.iter().filter(|(_, v)| v.confirmed)
    }

    /// Every open vault, by id.
    pub fn open(&self) -> impl Iterator<Item = (&Id, &Vault)> {
        self.open.iter()
    }

    /// Whether the connection closed a vault, so that another attempt may open it.
    pub fn may_return(&self) -> bool {
        self.closed.values().any(Closed::may_return)
    }

    /// How many vaults are closed or unconfirmed.
    pub fn shut(&self) -> usize {
        self.closed.len() + self.open.values().filter(|v| !v.confirmed).count()
    }

    /// Whether every write of every vault has reached the server.
    pub fn sync(&self) -> SyncState {
        let waits = self.open.values().any(|v| v.sync == SyncState::Pending)
            || self.closed.values().any(|c| c.queued > 0);
        if waits {
            SyncState::Pending
        } else {
            SyncState::Synced
        }
    }

    /// The writes that wait, in all vaults.
    pub fn queued(&self) -> usize {
        let open = self.open.values().map(Vault::queued).sum::<usize>();
        open + self.closed.values().map(|c| c.queued).sum::<usize>()
    }

    /// Whether a copy of this device has written to one of them (3.13).
    pub fn clone_alert(&self) -> bool {
        self.open.values().any(|v| v.clone_alert)
    }

    /// The worst that closed a vault.
    pub fn problem(&self) -> Option<SyncProblem> {
        let all = || self.closed.values().filter_map(Closed::problem);
        all()
            .find(|p| *p == SyncProblem::Rejected)
            .or_else(|| all().next())
    }
}

/// Whether `e` is about one vault. Everything else, above all a server that gives no answer or
/// refuses this device, would happen with the next vault too.
pub(crate) fn of_one_vault(e: &Error) -> bool {
    use ErrorCode as C;
    match e {
        Error::Protocol(_) | Error::Conflict | Error::VaultUnconfirmed | Error::VaultClosed => true,
        Error::Server(c) => !matches!(
            c,
            C::DeviceNotActive
                | C::SessionExpired
                | C::Unauthorized
                | C::StepUpRequired
                | C::AuthFailed
                | C::RateLimited
                | C::Unavailable
        ),
        _ => false,
    }
}

/// What happened to some of the vaults.
#[derive(Default)]
pub(crate) struct Failed(Vec<(Id, Error)>);

impl Failed {
    /// The vaults that wait for data the server has not shown.
    pub fn held(&self) -> Vec<Id> {
        let held = Error::Protocol(arg_proto::Error::Pending);
        let held = self.0.iter().filter(|(_, e)| *e == held);
        held.map(|(id, _)| *id).collect()
    }

    /// The first error, if there is any.
    pub fn result(&self) -> Result<(), Error> {
        self.0.first().map_or(Ok(()), |(_, e)| Err(*e))
    }

    /// Forgets what happened to these vaults: they are tried again.
    pub fn without(mut self, vaults: &[Id]) -> Self {
        self.0.retain(|(id, _)| !vaults.contains(id));
        self
    }

    pub fn and(mut self, other: Self) -> Self {
        self.0.extend(other.0);
        self
    }
}

/// The name of a vault as the user typed it, without the spaces around it: as the name of a
/// device, but not empty.
pub(crate) fn check_name(name: &str) -> Result<&str, Error> {
    let name = crate::names::check(name)?;
    (!name.is_empty())
        .then_some(name)
        .ok_or(Error::InvalidInput)
}

/// One vault, and its environment.
impl Unlocked {
    fn env<'a>(&'a mut self, api: &'a Api<'a>) -> (Env<'a>, &'a mut Vaults) {
        (
            Env {
                api,
                session: &mut self.session,
                cache: &mut self.cache,
                device: &self.device,
                ak: &self.ak,
                state: &mut self.state,
                list: &self.list,
                chain: &self.chain,
                held: &mut self.held,
                user: self.profile.user_id,
                unfetched: &mut self.unfetched,
            },
            &mut self.vaults,
        )
    }

    /// Does something with an open vault.
    pub fn with<T>(
        &mut self,
        api: &Api<'_>,
        id: &Id,
        f: impl FnOnce(&mut Env<'_>, &mut Vault) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let (mut env, vaults) = self.env(api);
        let Some(vault) = vaults.open.get_mut(id) else {
            return Err(vaults.missing(id));
        };
        let done = f(&mut env, vault);
        // Its log may have gained an entry that vouches for it.
        self.review(api);
        done
    }

    /// Does the same with each of `ids`. What is wrong with one vault does not keep the others
    /// back and is in the result; anything else ends it at once.
    pub fn each(
        &mut self,
        api: &Api<'_>,
        ids: &[Id],
        mut f: impl FnMut(&mut Env<'_>, &mut Vault) -> Result<(), Error>,
    ) -> Result<Failed, Error> {
        let mut failed = Failed::default();
        for id in ids {
            match self.with(api, id, &mut f) {
                Ok(()) => {}
                Err(e) if of_one_vault(&e) => failed.0.push((*id, e)),
                Err(e) => return Err(e),
            }
        }
        Ok(failed)
    }

    /// At an unlock: [`Vault::catch_up`] in every vault, then the queued writes that waited for
    /// it.
    pub fn catch_up(&mut self, api: &Api<'_>) -> Result<Failed, Error> {
        let vaults = self.own_vaults();
        self.each(api, &vaults, |env, v| {
            v.catch_up(env)?;
            v.push(env)
        })
    }

    /// The open vaults that this device may write to. The first one comes first.
    pub fn own_vaults(&self) -> Vec<Id> {
        let first = self.first_vault();
        let mut ids: Vec<Id> = self.vaults.confirmed().map(|(id, _)| *id).collect();
        ids.sort_by_key(|id| *id != first);
        ids
    }

    /// All open vaults. The first one comes first.
    pub fn open_vaults(&self) -> Vec<Id> {
        let first = self.first_vault();
        let mut ids: Vec<Id> = self.vaults.open.keys().copied().collect();
        ids.sort_by_key(|id| *id != first);
        ids
    }

    /// Whether the vault's log waits for data the server has not shown.
    pub fn is_held(&self, id: &Id) -> bool {
        self.held.is_held(LogKind::VaultLog, id)
    }

    /// The vaults that the server still owes something: the log is held, or content is missing.
    pub fn waiting_vaults(&self) -> Vec<Id> {
        let waits = |(id, v): &(&Id, &Vault)| self.is_held(id) || !v.is_complete();
        let all = self.vaults.open.iter().filter(waits);
        all.map(|(id, _)| *id).collect()
    }

    /// Why this device may not show the account's newest state, the worst first.
    pub fn problem(&self) -> Option<SyncProblem> {
        let rank = |p: &SyncProblem| match p {
            SyncProblem::Rejected => 0,
            SyncProblem::Withheld { .. } => 1,
            SyncProblem::Incomplete => 2,
            SyncProblem::Held { .. } => 3,
        };
        let all = [self.held.problem(), self.vaults.problem()];
        all.into_iter().flatten().min_by_key(rank)
    }
}

/// Which vaults are the user's own (05 section 3.16).
impl Unlocked {
    /// The user's first vault: of the confirmed ones, the one whose genesis names the lowest
    /// head of their device list, then the earliest, then the one with the lowest id. If the
    /// vault that was it last is closed and its log unread, it stays.
    pub fn first_vault(&self) -> Id {
        let last = self.profile.first_vault;
        let closed = &self.vaults.closed;
        if closed.get(&last).is_some_and(|c| c.order.is_none()) {
            return last;
        }
        let open = self.vaults.confirmed().map(|(_, v)| v.state.order());
        let closed = closed.values().filter(|c| c.confirmed);
        let first = open.chain(closed.filter_map(|c| c.order)).min();
        first.map_or(last, |(_, _, id)| id)
    }

    /// Writes an item's id as commands take it: the id alone in the first vault, and behind the
    /// vault's in any other. Two vaults can hold items of the same id: the server, or later the
    /// member of a shared vault, can make them so.
    pub fn item_name(&self, vault: &Id, item: &Id) -> String {
        if *vault == self.first_vault() {
            item.to_string()
        } else {
            format!("{vault}:{item}")
        }
    }

    /// [`Unlocked::item_name`] read back: the vault and the item.
    pub fn item_named(&self, name: &str) -> Result<(Id, Id), Error> {
        let id = crate::items::parse_id;
        match name.split_once(':') {
            Some((vault, item)) => Ok((id(vault)?, id(item)?)),
            None => Ok((self.first_vault(), id(name)?)),
        }
    }

    /// Whether the vault is confirmed, and whether that stands for good: then its pin loses the
    /// mark.
    fn standing(&self, v: &Vault) -> (bool, bool) {
        let Some(pin) = self.profile.pin(&v.state.vault_id) else {
            return (false, false);
        };
        let Some(since) = pin.from_server else {
            return (true, false);
        };
        let all = &self.list.devices;
        let creator = all.iter().find(|d| d.record.device_id == v.state.creator);
        let Some(creator) = creator else {
            return (false, false);
        };
        let Some(removal) = creator.removed_seq else {
            return (true, false);
        };
        let source = VaultSource::Server { adopted: true };
        if v.state.adoption(&source, &self.list, &self.state) == Ok(Adoption::Adopted) {
            return (true, true);
        }
        // The device that removed the creator knew the vault before, so it may vouch for it: its
        // fence does.
        let by_me = || {
            let entry = revoke::stored_entry(self, removal);
            entry.is_some_and(|s| s.tbs.signer_device_id == self.profile.device_id)
        };
        (removal > since && by_me(), false)
    }

    /// Looks again at which vaults are confirmed. Called after every change of the device list
    /// or of a vault's log; the fill channel follows at once.
    pub fn review(&mut self, api: &Api<'_>) {
        let all = self.vaults.open.iter();
        let found: Vec<_> = all.map(|(id, v)| (*id, self.standing(v))).collect();
        let mut settled = false;
        for (id, (confirmed, for_good)) in found {
            if for_good && let Some(pin) = self.profile.pin(&id) {
                let pin = VaultPin::confirmed(pin.head.clone());
                settled |= self.profile.set_pin(pin).is_ok();
            }
            if let Some(v) = self
                .vaults
                .open
                .get_mut(&id)
                .filter(|v| v.confirmed != confirmed)
            {
                v.confirmed = confirmed;
                api.gate().follow(v);
            }
        }
        if settled {
            // If this fails, the same is found again at the next unlock.
            let _ = self.profile.save(&self.dir);
        }
        api.gate().save_to(self.new_logins());
    }

    /// Where a browser's new logins go: the first vault, if it takes any.
    pub fn new_logins(&self) -> Option<Id> {
        let first = self.first_vault();
        let open = self.vaults.open.get(&first);
        open.filter(|v| v.confirmed).map(|_| first)
    }

    /// Remembers which vault is the first one, for a time when its log cannot be read.
    fn keep_first(&mut self) -> Result<(), Error> {
        let first = self.first_vault();
        if self.profile.first_vault != first {
            self.profile.first_vault = first;
            self.profile.save(&self.dir)?;
        }
        Ok(())
    }
}

/// Opening vaults at an unlock, and finding new ones.
impl Unlocked {
    /// Opens the vaults for an unlock that just gave the account key. Fails if none opens; then
    /// a cache that holds nothing of a pinned vault goes, since it was never in use.
    pub fn enter(mut self, api: &Api<'_>) -> Result<Self, Error> {
        let Err(e) = self.open_all(api) else {
            return Ok(self);
        };
        let keep = self.session.is_offline() || self.vaults.kept;
        let Self {
            session,
            cache,
            dir,
            ..
        } = self;
        session.end(api);
        drop(cache);
        if !keep {
            cache::delete(&dir);
        }
        Err(e)
    }

    fn open_all(&mut self, api: &Api<'_>) -> Result<(), Error> {
        let first = self.profile.first_vault;
        self.cache.name_vault(&first)?;
        if self.profile.vaults.is_empty() {
            self.take_all(api)?;
        } else {
            self.open_pinned(api)?;
        }
        self.review(api);
        self.keep_first()
    }

    /// This device has adopted no vault yet: it has recovered the account, or its profile is
    /// from before M3 and its cache is lost. It takes what the server lists, if 3.16 lets it in.
    /// The pins are stored together: if the connection fails in between, the next unlock begins
    /// again.
    fn take_all(&mut self, api: &Api<'_>) -> Result<(), Error> {
        let first = self.profile.first_vault;
        if self.session.is_offline() {
            return Err(Error::Unreachable);
        }
        let listed = match std::mem::take(&mut self.listed) {
            l if l.is_empty() => self.list_vaults(api)?,
            l => l,
        };
        let others = listed.into_iter().filter(|id| *id != first);
        let mut failed = Ok(());
        for id in std::iter::once(first).chain(others) {
            match self.adopt(api, id, true) {
                Ok(()) => {}
                Err(e) if of_one_vault(&e) => failed = failed.and(Err(e)),
                Err(e) => return Err(e),
            }
        }
        if self.profile.vaults.is_empty() {
            return failed.and(Err(Error::NotFound));
        }
        self.profile.save(&self.dir)
    }

    /// Opens every vault this device has adopted, the first one first. Once the server gives no
    /// answer, the rest opens from the cache, if there was an answer before.
    fn open_pinned(&mut self, api: &Api<'_>) -> Result<(), Error> {
        let first = self.profile.first_vault;
        let mut ids: Vec<Id> = self.profile.vaults.iter().map(|p| *p.vault_id()).collect();
        ids.sort_by_key(|id| *id != first);
        let mut ask = !self.session.is_offline();
        let mut answered = !ask;
        let mut failed = Ok(());
        for id in ids {
            let mut opened = self.open_one(api, id, ask);
            if let Err(e) = opened
                && ask
                && !of_one_vault(&e)
            {
                if !answered {
                    self.close(id, e);
                    return Err(e);
                }
                ask = false;
                self.vaults.open.remove(&id);
                opened = self.open_one(api, id, ask);
            }
            answered |= opened.is_ok();
            if let Err(e) = opened {
                self.close(id, e);
                failed = failed.and(Err(e));
            }
        }
        if self.vaults.open.is_empty() {
            failed
        } else {
            Ok(())
        }
    }

    /// Opens a vault this device has adopted, and holds it to its pin. With `ask`, the server
    /// brings it up to date first.
    fn open_one(&mut self, api: &Api<'_>, id: Id, ask: bool) -> Result<(), Error> {
        let (mut env, vaults) = self.env(api);
        let vault = Vault::load(&mut env, id, ask)?;
        if !ask {
            vault.stay(&mut env)?;
        }
        vaults.open.insert(id, vault);
        let pulled = if ask { self.first_pull(api, id)? } else { None };
        let pin = self.profile.pin(&id).ok_or(Error::Internal)?;
        let source = VaultSource::Pinned(pin.head.clone());
        let state = &self.vaults.get(&id)?.state;
        state.adoption(&source, &self.list, &self.state)?;
        self.review(api);
        match pulled {
            // Queued writes that cannot be pushed now do not keep the vault closed.
            Some(Pulled::Whole) => self.with(api, &id, |env, v| v.push(env).or_else(queued_anyway)),
            Some(Pulled::Resumed) => {
                let _ = self.with(api, &id, |env, v| v.sync_now(env));
                Ok(())
            }
            Some(Pulled::Waits) | None => Ok(()),
        }
    }

    /// Brings a vault up to date for the first time in this session. An entry may name a list
    /// head that is newer than this unlock's own fetch: then the list is refreshed, and the pull
    /// resumes (3.5, step 4). If the log stays held, or this device was removed meanwhile, the
    /// vault opens at its last accepted entry and the next sync decides.
    fn first_pull(&mut self, api: &Api<'_>, id: Id) -> Result<Option<Pulled>, Error> {
        let pull = |u: &mut Self| {
            let (mut env, vaults) = u.env(api);
            let vault = vaults.open.get_mut(&id).ok_or(Error::Internal)?;
            vault.pull(&mut env)
        };
        let pulled = match pull(self) {
            Ok(()) => Pulled::Whole,
            // Held, not invalid (03 section 3.4). Nor does it stay closed because the server left
            // out an item's content.
            Err(Error::Protocol(arg_proto::Error::Pending | arg_proto::Error::BlobMissing)) => {
                Pulled::Waits
            }
            Err(e) => return Err(e),
        };
        if !self.is_held(&id) {
            return Ok(Some(pulled));
        }
        if devlist::advance(api, self).is_err() {
            return Ok(Some(pulled));
        }
        let _ = pull(self);
        Ok(Some(Pulled::Resumed))
    }

    /// A pinned vault did not open, or failed its check. Its rows in the cache stay unless they
    /// are of another log than the one this device adopted: such a log was never in use here, so
    /// it has no queued write to lose.
    fn close(&mut self, id: Id, error: Error) {
        let Some(pin) = self.profile.pin(&id).cloned() else {
            return;
        };
        let vault = self.vaults.open.remove(&id);
        let is_pinned = check_pinned_head(&pin.head, &self.state).is_ok();
        let silent = matches!(error, Error::Unreachable | Error::Server(_));
        if is_pinned || silent || self.session.is_offline() {
            self.vaults.kept = true;
        } else {
            self.forget(&id);
        }
        let mut closed = Closed {
            error,
            name: None,
            order: None,
            confirmed: pin.from_server.is_none(),
            queued: 0,
            since: session::now_ms(),
        };
        if let Some(v) = vault {
            self.clone_alert |= v.clone_alert;
            if is_pinned {
                closed.name = v.name().ok();
                closed.order = Some(v.state.order());
                closed.confirmed = self.standing(&v).0;
                closed.queued = v.queued();
            }
        }
        self.vaults.closed.insert(id, closed);
    }

    /// Forgets everything about a vault that is not this device's.
    fn forget(&mut self, id: &Id) {
        if let Some(v) = self.vaults.open.remove(id) {
            self.clone_alert |= v.clone_alert;
        }
        self.state.forget(LogKind::VaultLog, id);
        self.held.forget(LogKind::VaultLog, id);
        // What stays there of it is refused again at the next unlock.
        let _ = self.cache.forget_vault(id);
    }

    /// The vaults that the server lists.
    fn list_vaults(&mut self, api: &Api<'_>) -> Result<Vec<Id>, Error> {
        let answer = self.session.call(api, "GET", "/v1/account", Vec::new())?;
        let info: AccountInfo = decode(&answer)?;
        Ok(info.vaults.into_vec())
    }

    /// Adopts a vault that only the server lists, or refuses it: then nothing of it stays. `all`:
    /// this device has no vault yet.
    fn adopt(&mut self, api: &Api<'_>, id: Id, all: bool) -> Result<(), Error> {
        let adopted = self.try_adopt(api, id, all);
        if adopted.is_err() {
            self.forget(&id);
        }
        adopted
    }

    fn try_adopt(&mut self, api: &Api<'_>, id: Id, all: bool) -> Result<(), Error> {
        let (mut env, vaults) = self.env(api);
        let vault = Vault::load(&mut env, id, true)?;
        vaults.open.insert(id, vault);
        self.first_pull(api, id)?;
        let state = &self.vaults.get(&id)?.state;
        let creator = state.creator;
        let source = VaultSource::Server { adopted: false };
        let adoption = state.adoption(&source, &self.list, &self.state)?;
        let devices = &self.list.devices;
        let of = |id: &Id| devices.iter().find(|d| d.record.device_id == *id);
        let (me, creator) = (of(&self.profile.device_id), of(&creator));
        let (Some(me), Some(creator)) = (me, creator) else {
            return Err(Error::Internal);
        };
        let now = self.list.head.seq;
        let from_server = match (adoption, creator.removed_seq) {
            // Case 3.
            (Adoption::Adopted, Some(_)) => None,
            // Case 2. This device's own vault is one that it made before its profile had pins, or
            // whose creation it saw no answer to.
            (Adoption::Adopted, None) => {
                (creator.record.device_id != me.record.device_id).then_some(now)
            }
            // Case 4.
            (_, Some(removed))
                if self.list.added_by_reset(&me.record.device_id) && removed <= me.added_seq =>
            {
                (!all).then_some(now)
            }
            // What vouches for it may be in the entries that wait.
            _ if self.is_held(&id) => return Err(Error::Protocol(arg_proto::Error::Pending)),
            _ => return Err(Error::Protocol(arg_proto::Error::Unauthorized)),
        };
        let head = self.vaults.get(&id)?.state.head.clone();
        self.profile.set_pin(VaultPin { head, from_server })?;
        if !all {
            self.profile.save(&self.dir)?;
        }
        self.review(api);
        Ok(())
    }

    /// Looks for vaults that the user's other devices made (3.16, case 2), and tries those again
    /// that the connection closed.
    pub fn find_vaults(&mut self, api: &Api<'_>) -> Result<(), Error> {
        if self.session.is_offline() {
            return Ok(());
        }
        self.reopen(api)?;
        let mut new = self.list_vaults(api)?;
        new.retain(|id| self.profile.pin(id).is_none() && !self.vaults.ignored.contains(id));
        if new.is_empty() {
            return Ok(());
        }
        // Whether their creators are active is in the newest list.
        devlist::advance(api, self)?;
        for id in new {
            match self.adopt(api, id, false) {
                Ok(()) | Err(Error::Protocol(arg_proto::Error::Pending)) => {}
                Err(e) if of_one_vault(&e) => {
                    self.vaults.ignored.insert(id);
                }
                Err(e) => return Err(e),
            }
        }
        self.keep_first()
    }

    /// Opens the vaults again that the connection closed.
    fn reopen(&mut self, api: &Api<'_>) -> Result<(), Error> {
        let again = self.vaults.closed.iter().filter(|(_, c)| c.may_return());
        let again: Vec<Id> = again.map(|(id, _)| *id).collect();
        for id in again {
            let before = self.vaults.closed.remove(&id);
            let Err(e) = self.open_one(api, id, true) else {
                continue;
            };
            self.close(id, e);
            // What was known about it stays known.
            if let (Some(c), Some(b)) = (self.vaults.closed.get_mut(&id), before) {
                c.name = c.name.take().or(b.name);
                c.order = c.order.or(b.order);
                c.queued = c.queued.max(b.queued);
                c.since = b.since;
            }
            if !of_one_vault(&e) {
                return Err(e);
            }
        }
        self.keep_first()
    }

    /// Creates a vault of this user's (05 section 3.1). `RotationPending` while a removal is not
    /// covered yet: the removed device knows the key that would protect it.
    pub fn create_vault(&mut self, api: &Api<'_>, name: &str) -> Result<Id, Error> {
        devlist::advance(api, self)?;
        if !self.list.uncovered().is_empty() {
            return Err(Error::Protocol(arg_proto::Error::RotationPending));
        }
        if self.ak.generation != self.list.current().generation {
            return Err(Error::AwaitingWrap);
        }
        if self.profile.vaults.len() >= arg_proto::vault::VAULTS_MAX as usize {
            return Err(Error::InvalidInput);
        }
        let (mut env, vaults) = self.env(api);
        let vault = Vault::create(&mut env, name)?;
        let head = vault.state.head.clone();
        let id = head.log_id;
        vaults.open.insert(id, vault);
        // Its own genesis is this device's pin of it.
        self.profile.set_pin(VaultPin::confirmed(head))?;
        self.profile.save(&self.dir)?;
        self.review(api);
        Ok(id)
    }

    /// The heads for a handover (3.16, case 1): of the confirmed vaults only.
    pub fn heads(&self) -> Vec<arg_proto::envelope::HeadRef> {
        let open = self.vaults.confirmed().map(|(_, v)| v.state.head.clone());
        let closed = self.vaults.closed.iter().filter(|(_, c)| c.confirmed);
        let closed = closed.filter_map(|(id, _)| Some(self.profile.pin(id)?.head.clone()));
        open.chain(closed).collect()
    }

    /// The names of the vaults that this device made and that no other active device is known to
    /// have: none wrote to them, or came to the account through this device after they were made.
    pub fn only_here(&self) -> Vec<String> {
        let me = &self.profile.device_id;
        let my_key = self.device.sig_hash();
        let only = |v: &&Vault| {
            let has = |d: &DeviceState| {
                let (wrote, seq) = (&v.state.vouched, v.state.made.0);
                d.record.device_id != *me
                    && (wrote.contains_key(&d.record.device_id)
                        || d.introducer == my_key && d.added_seq > seq)
            };
            v.state.creator == *me && !self.list.active_devices().any(has)
        };
        let open = self.vaults.confirmed().map(|(_, v)| v).filter(only);
        open.filter_map(|v| v.name().ok()).collect()
    }

    /// [`crate::Core::vaults`]: the first one first, then in the order they were made.
    pub fn vault_infos(&self) -> Vec<VaultInfo> {
        let first = self.first_vault();
        let open = self.vaults.open.iter().map(|(id, v)| {
            let info = VaultInfo {
                id: id.to_string(),
                name: v.name().ok(),
                first: *id == first,
                access: if v.confirmed {
                    VaultAccess::Open
                } else {
                    VaultAccess::Unconfirmed
                },
                problem: self.held.problem_of(LogKind::VaultLog, id),
                queued: v.queued(),
            };
            (Some(v.state.order()), info)
        });
        let closed = self.vaults.closed.iter().map(|(id, c)| {
            let info = VaultInfo {
                id: id.to_string(),
                name: c.name.clone(),
                first: *id == first,
                access: VaultAccess::Closed(c.error),
                problem: c.problem(),
                queued: c.queued,
            };
            (c.order, info)
        });
        let mut all: Vec<_> = open.chain(closed).collect();
        all.sort_by_key(|(order, i)| (!i.first, order.is_none(), *order));
        all.into_iter().map(|(_, i)| i).collect()
    }
}

/// How the first pull of a vault ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pulled {
    /// Everything is here.
    Whole,
    /// The server owes something.
    Waits,
    /// It waited for a newer device list, which is here now.
    Resumed,
}

#[cfg(test)]
mod tests;

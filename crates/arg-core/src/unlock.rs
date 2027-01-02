//! Online unlock of an enrolled device: spec 02 section 3.2, client steps C1 to C12, with 01
//! section 3.2 for the device wrap and 05 section 3.13 for the cache.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use arg_platform::Platform;
use arg_proto::auth::SessionClass;
use arg_proto::envelope::{Checked, Expectation, MemoryState, Verdict, VerifiedState, verify};
use arg_proto::keys::{KeyWrapBody, KeyWrapPayload, WrapKind};
use arg_proto::registry::{LogKind, SUITE_S1, StatementType};
use arg_proto::transport::{LogEntries, WrapRequest};
use arg_proto::types::Id;
use arg_proto::{Decode, Encode};

use crate::account::{self, Stored, apply_floor, max_counter};
use crate::cache::{Cache, OpenError, Row, table};
use crate::chain::KeyChain;
use crate::devlist;
use crate::held::HeldLogs;
use crate::keys::{AccountKey, Device, kek_mp, open_device_wrap};
use crate::profile::{Profile, VaultPin};
use crate::session;
use crate::transport::{Api, decode};
use crate::{Config, Error, Unlocked, password};

/// Counter jump after a cache rebuild (05 section 3.13, Opening, step 2).
const REBUILD_JUMP: u64 = 1 << 32;

pub(crate) fn unlock(
    cfg: &Config,
    api: &Api<'_>,
    dir: &Path,
    profile: Profile,
    platform: Arc<Platform>,
    pw: &str,
) -> Result<Unlocked, Error> {
    let user = profile.user_id;
    let device = Device {
        platform,
        device_id: profile.device_id,
        sig: profile.sig_key(),
        enc: profile.enc_key(),
    };
    // C1 to C9.
    let input = password::input(&user, cfg, pw)?;
    let (mut session, export) =
        session::login(api, cfg, &user, &device, SessionClass::Full, false, &input)?;
    drop(input);
    let kek = kek_mp(&export, &user)?;
    drop(export);
    let entries = devlist::fetch(&mut session, api, &user)?;
    finish(api, dir, profile, device, session, kek, &entries, false)
}

/// C10 to C12 with an open `full` session and `KEK_mp`: after a login, or for a new device
/// once its handover is verified (06 section 3.4.5, step 5). A `new_device` creates its cache
/// without counting it as a rebuild: it has signed nothing yet.
#[allow(
    clippy::too_many_arguments,
    reason = "the login's results and the device's own state"
)]
pub(crate) fn finish(
    api: &Api<'_>,
    dir: &Path,
    mut profile: Profile,
    device: Device,
    mut session: session::Session,
    kek: arg_crypto::Secret<32>,
    entries: &[Vec<u8>],
    new_device: bool,
) -> Result<Unlocked, Error> {
    let user = profile.user_id;
    // C10.
    let mut state = MemoryState::default();
    let (list, list_checked) = devlist::replay(&profile, entries, &mut state)?;

    // C11: 01 section 3.2, steps 2 to 12, with n from the replayed list.
    let n = list.current().generation.get();
    let wraps: LogEntries = decode(&session.call(
        api,
        "GET",
        &format!("/v1/wraps/{}", profile.device_id),
        Vec::new(),
    )?)?;
    let mut accepted_wraps = Vec::new();
    let mut candidates: Vec<(u32, KeyWrapBody)> = Vec::new();
    let mut first_error = None;
    for w in wraps.entries.iter() {
        let expect = Expectation {
            suite: SUITE_S1,
            types: &[StatementType::KeyWrap],
            log: None,
            genesis_key: None,
        };
        // Step 3: a wrap that fails is rejected; the others are still tried.
        let checked = match verify(w, &expect, &state) {
            Ok(Verdict::New(c)) => *c,
            Ok(Verdict::Redelivery(_)) => continue,
            Err(e) => {
                first_error.get_or_insert(Error::Protocol(e));
                continue;
            }
        };
        let payload = match KeyWrapPayload::from_bytes(&checked.statement.tbs.payload) {
            Ok(p) if p.grant_id.is_none() => p,
            Ok(_) => {
                first_error.get_or_insert(Error::Protocol(arg_proto::Error::Unauthorized));
                continue;
            }
            Err(e) => {
                first_error.get_or_insert(Error::Protocol(e));
                continue;
            }
        };
        if payload.body.context.wrap_kind != WrapKind::AkToDevice {
            continue;
        }
        // 01 section 2.7: signer at the head it names, recipient active now.
        match list.check_ak_wrap(&checked.statement.tbs, &payload.body) {
            Ok(g) => candidates.push((g, payload.body)),
            Err(e) => {
                first_error.get_or_insert(Error::Protocol(e));
                continue;
            }
        }
        state.accept(&checked);
        accepted_wraps.push(checked);
    }
    // Steps 4 to 10 for the newest generation first; step 12 below it. A wrap whose inner box
    // fails is a wrap under an older registration; the client never tries another key.
    candidates.sort_by_key(|c| std::cmp::Reverse(c.0));
    let mut ak: Option<AccountKey> = None;
    for (g, body) in &candidates {
        let record = list.generation(*g).ok_or(Error::Internal)?;
        match open_device_wrap(&device, &user, record, body, &kek) {
            Ok(k) => {
                ak = Some(k);
                break;
            }
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    drop(kek);
    let Some(ak) = ak else {
        // Step 12: no valid wrap for any generation.
        return Err(first_error.unwrap_or(Error::NoKeyPath));
    };
    if ak.generation.get() < n {
        // Step 12: behind. The vault keys are wrapped under generation n, so nothing is readable
        // yet: ask the other devices for a wrap (06 section 3.4.7).
        let _ = session.call(
            api,
            "POST",
            "/v1/wraps/request",
            WrapRequest { generation: n }.to_bytes(),
        );
        session.end(api);
        return Err(Error::AwaitingWrap);
    }

    // C12: the cache.
    let mut chain = KeyChain::default();
    let opened = Cache::open(dir, &device, &ak, |g| {
        chain
            .complete(&mut session, api, &list)
            .map_err(OpenError::Failed)?;
        ak.walk(g, &list.generations, &chain).map_err(|e| match e {
            // The server kept a link back: nothing says that the key file is broken.
            Error::Protocol(arg_proto::Error::BlobMissing | arg_proto::Error::HashMismatch) => {
                OpenError::Failed(e)
            }
            _ => OpenError::Unreadable,
        })
    });
    let (mut cache, created) = match opened {
        Ok(c) => (c, false),
        Err(OpenError::Missing) | Err(OpenError::Unreadable) => {
            (Cache::create(dir, &device, &ak)?, true)
        }
        Err(OpenError::Failed(e)) => return Err(e),
        // A served list behind the cache's generation (DESIGN section 8.2, row 4).
        Err(OpenError::Newer) => return Err(Error::Protocol(arg_proto::Error::RolledBack)),
    };
    let rebuilt = created && !new_device;
    if rebuilt {
        // This device's own entries in them are not in the new own-signature record.
        let pinned = profile.vaults.iter().map(|p| p.vault_id());
        let all = pinned.chain([&profile.first_vault]);
        let rows: Vec<Row> = all
            .map(|id| (table::UNFETCHED, id.as_bytes().to_vec(), Vec::new()))
            .collect();
        cache.put_all(&rows)?;
    }
    let stored = Stored::load(&cache)?;
    // The pinned head may not be ahead of what the server serves (00 section 8.3).
    devlist::check_pin(stored.head(LogKind::DeviceList, &user), &state)?;
    // A device that recovered the account adopts all that the server lists first.
    if !list.added_by_reset(&profile.device_id) {
        pin_followed_vault(&mut profile, &stored, dir)?;
    }
    let mut new: Vec<&Checked> = Vec::new();
    for c in list_checked.iter().chain(&accepted_wraps) {
        if !stored.state.is_accepted(&c.statement_hash) {
            new.push(c);
        }
    }
    // A new cache has no own-signature record to compare with (05 section 3.13).
    let own = device.sig_hash();
    let clone_alert = account::store(&mut cache, &own, &new)? && !created;

    // 00 section 7.5, rule 2: the counter floor, from what is held and what was served.
    let mut floor = max_counter(
        &own,
        stored
            .statements
            .iter()
            .map(|(_, s)| s)
            .chain(list_checked.iter().map(|c| &c.statement))
            .chain(accepted_wraps.iter().map(|c| &c.statement)),
    );
    if rebuilt {
        floor = floor.saturating_add(REBUILD_JUMP);
    }
    apply_floor(&mut cache, floor)?;
    // The links to older account keys, for what is still wrapped under one of them. If the
    // server leaves one out, only what needs it fails, and the next unlock asks again.
    let cached = chain.merge(KeyChain::load(&cache, &list)?);
    let _ = chain.complete(&mut session, api, &list);
    if chain.len() > cached {
        chain.store(&mut cache)?;
    }
    // The served list verified to its end.
    let mut held = HeldLogs::load(&cache)?;
    held.note(&mut cache, LogKind::DeviceList, user, list.head.seq, Ok(()))?;
    let unfetched = unfetched(&cache)?;

    Ok(Unlocked {
        profile,
        device,
        ak,
        session,
        cache,
        state,
        list,
        chain,
        held,
        unfetched,
        clone_alert,
        vaults: Default::default(),
        listed: Vec::new(),
        dir: dir.to_path_buf(),
        approvals: Vec::new(),
    })
}

/// The vaults whose logs a rebuilt cache has not fetched to their ends yet.
fn unfetched(cache: &Cache) -> Result<BTreeSet<Id>, Error> {
    let rows = cache.scan(table::UNFETCHED)?.into_iter();
    rows.map(|(k, _)| {
        let id = <[u8; 16]>::try_from(k).map_err(|_| Error::Storage)?;
        Id::new(id).map_err(|_| Error::Storage)
    })
    .collect()
}

/// A profile from before it kept the pin: the vault log this device already follows is the vault
/// it adopted.
fn pin_followed_vault(profile: &mut Profile, stored: &Stored, dir: &Path) -> Result<(), Error> {
    if profile.vaults.is_empty()
        && let Some(head) = stored.head(LogKind::VaultLog, &profile.first_vault)
    {
        profile.set_pin(VaultPin::confirmed(head))?;
        profile.save(dir)?;
    }
    Ok(())
}

/// 02 section 3.9, steps 6 and 8, after a local or quick unlock gave `AK_k`: the cache opens
/// under it, the device list replays from the statements the cache holds, key confirmation
/// runs against the cached generation record (01 section 3.2, steps 8 and 10), and the device
/// works offline with no session.
pub(crate) fn offline(
    dir: &Path,
    mut profile: Profile,
    platform: Arc<Platform>,
    generation: u32,
    key: arg_crypto::Secret<32>,
) -> Result<Unlocked, Error> {
    let user = profile.user_id;
    let device = Device {
        platform,
        device_id: profile.device_id,
        sig: profile.sig_key(),
        enc: profile.enc_key(),
    };
    let g = std::num::NonZeroU32::new(generation)
        .ok_or(Error::Protocol(arg_proto::Error::LocalRecordInvalid))?;
    let ak = AccountKey::from_local(user, g, key);
    let cache = match Cache::open(dir, &device, &ak, |_| Err(OpenError::Unreadable)) {
        Ok(c) => c,
        Err(OpenError::Failed(e)) => return Err(e),
        // 02 section 3.9, step 6: the record is older than the cache.
        Err(OpenError::Newer) => {
            return Err(Error::Protocol(arg_proto::Error::LocalRecordInvalid));
        }
        // Only the server can rebuild a cache (05 section 3.13), and it gave no answer.
        Err(OpenError::Missing | OpenError::Unreadable) => return Err(Error::Unreachable),
    };
    let stored = Stored::load(&cache)?;
    pin_followed_vault(&mut profile, &stored, dir)?;
    let mut entries: Vec<(u64, Vec<u8>)> = stored
        .statements
        .iter()
        .filter_map(|(_, s)| {
            s.tbs
                .chain
                .as_ref()
                .filter(|c| c.log_kind == LogKind::DeviceList && c.log_id == user)
                .map(|c| (c.seq, s.to_bytes()))
        })
        .collect();
    entries.sort_by_key(|e| e.0);
    let entries: Vec<Vec<u8>> = entries.into_iter().map(|e| e.1).collect();
    let mut state = MemoryState::default();
    let (list, _) = devlist::replay(&profile, &entries, &mut state)?;
    // Step 6.
    let record = list
        .generation(generation)
        .ok_or(Error::Protocol(arg_proto::Error::LocalRecordInvalid))?;
    ak.confirm(record)?;
    if generation < list.current().generation.get() {
        return Err(Error::AwaitingWrap);
    }
    let held = HeldLogs::load(&cache)?;
    let chain = KeyChain::load(&cache, &list)?;
    let unfetched = unfetched(&cache)?;
    Ok(Unlocked {
        profile,
        device,
        ak,
        session: session::Session::offline(),
        cache,
        state,
        list,
        chain,
        held,
        unfetched,
        clone_alert: false,
        vaults: Default::default(),
        listed: Vec::new(),
        dir: dir.to_path_buf(),
        approvals: Vec::new(),
    })
}

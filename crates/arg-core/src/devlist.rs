//! The user's device list on the client (03 section 3.1): fetched in pages and replayed from the
//! pinned anchor with the shared protocol crate, so the client and the server run one set of
//! transition rules (plan section 5).

use arg_proto::Decode;
use arg_proto::envelope::{
    Checked, Expectation, HeadRef, MemoryState, SignedStatement, Verdict, check_pinned_head, verify,
};
use arg_proto::logs::{DeviceList, DeviceListPayload, check_genesis};
use arg_proto::registry::{LogKind, SUITE_S1, StatementType};
use arg_proto::transport::LogEntries;
use arg_proto::types::{Hash, Id};

use crate::Error;
use crate::profile::Profile;
use crate::session::Session;
use crate::transport::{Api, decode};

/// The server's page size for log ranges.
const PAGE: usize = 1024;

fn proto(e: arg_proto::Error) -> Error {
    Error::Protocol(e)
}

/// Every entry of `user`'s list, in `seq` order.
pub(crate) fn fetch(
    session: &mut Session,
    api: &Api<'_>,
    user: &Id,
) -> Result<Vec<Vec<u8>>, Error> {
    fetch_after(session, api, user, None)
}

/// The entries after `seq` (all with `None`), in `seq` order.
pub(crate) fn fetch_after(
    session: &mut Session,
    api: &Api<'_>,
    user: &Id,
    after: Option<u64>,
) -> Result<Vec<Vec<u8>>, Error> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    loop {
        let last = match (out.len() as u64, after) {
            (0, a) => a,
            (n, None) => Some(n - 1),
            (n, Some(a)) => Some(a + n),
        };
        let path = match last {
            None => format!("/v1/devices/{user}"),
            Some(l) => format!("/v1/devices/{user}?after={l}"),
        };
        let page: LogEntries = decode(&session.call(api, "GET", &path, Vec::new())?)?;
        let len = page.entries.len();
        out.extend(page.entries.into_vec().into_iter().map(|b| b.into_vec()));
        if len < PAGE {
            return Ok(out);
        }
    }
}

/// 03 section 3.1 from the profile's anchor: the genesis (whose hash is the anchor, 03 section
/// 3.10), then each entry through 00 section 7.4 and [`DeviceList::apply`]. `state` gains every
/// device key and accepted entry. This device must be active with the keys it pinned.
pub(crate) fn replay(
    profile: &Profile,
    entries: &[Vec<u8>],
    state: &mut MemoryState,
) -> Result<(DeviceList, Vec<Checked>), Error> {
    let (list, accepted) = replay_from(&profile.anchor, &profile.user_id, entries, state)?;
    let me = list
        .active_device(&profile.device_id)
        .ok_or(proto(arg_proto::Error::Unauthorized))?;
    if me.record.sig_pk != profile.sig_pk || me.record.enc_pk != profile.enc_pk {
        return Err(proto(arg_proto::Error::KeyMismatch));
    }
    Ok((list, accepted))
}

/// 03 section 3.1 from `anchor` over `entries`, with no condition on which devices are active:
/// for a device not yet listed (06 section 3.4.4, step 1).
pub(crate) fn replay_from(
    anchor: &Hash,
    user: &Id,
    entries: &[Vec<u8>],
    state: &mut MemoryState,
) -> Result<(DeviceList, Vec<Checked>), Error> {
    let user = *user;
    let first = entries.first().ok_or(proto(arg_proto::Error::Malformed))?;
    let s = SignedStatement::from_bytes(first)?;
    // The anchor authenticates the whole genesis, so its payload may be read for the genesis
    // key before the signature check.
    if s.tbs.statement_hash() != *anchor {
        return Err(proto(arg_proto::Error::Fork));
    }
    let DeviceListPayload::Genesis { first_device, .. } =
        DeviceListPayload::from_bytes(&s.tbs.payload)?
    else {
        return Err(proto(arg_proto::Error::InvalidTransition));
    };
    let expect = |genesis_key| Expectation {
        suite: SUITE_S1,
        types: &[StatementType::DeviceListEntry],
        log: Some((LogKind::DeviceList, user)),
        genesis_key,
    };
    let Verdict::New(c) = verify(first, &expect(Some(first_device.sig_pk)), state)? else {
        return Err(proto(arg_proto::Error::Duplicate));
    };
    let g = check_genesis(&c.statement.tbs, &user)?;
    state.accept(&c);
    let head = HeadRef {
        log_kind: LogKind::DeviceList,
        log_id: user,
        seq: 0,
        entry_hash: c.statement_hash,
    };
    let mut list = DeviceList::from_genesis(user, head, &g);
    list.register_signers(state);
    let mut accepted = vec![*c];
    for bytes in &entries[1..] {
        let Verdict::New(c) = verify(bytes, &expect(None), state)? else {
            return Err(proto(arg_proto::Error::Duplicate));
        };
        list.apply(&c)?;
        list.register_signers(state);
        state.accept(&c);
        accepted.push(*c);
    }
    Ok((list, accepted))
}

/// What [`fetch_newer`] found.
pub(crate) struct Newer {
    /// The list and the verification state after the accepted entries.
    pub list: DeviceList,
    state: MemoryState,
    /// The accepted entries.
    pub accepted: Vec<Checked>,
    /// Why the list stops there, if an entry after them is `Pending` or invalid (03 section
    /// 3.4).
    end: Result<(), Error>,
}

/// The entries after the replayed head, each verified (00 section 7.4) and applied to a copy
/// of the list, up to the last valid one.
pub(crate) fn fetch_newer(api: &Api<'_>, u: &mut crate::Unlocked) -> Result<Newer, Error> {
    let user = u.profile.user_id;
    let entries = fetch_after(&mut u.session, api, &user, Some(u.list.head.seq))?;
    let mut out = Newer {
        list: u.list.clone(),
        state: u.state.clone(),
        accepted: Vec::new(),
        end: Ok(()),
    };
    for bytes in &entries {
        match accept_newer(&mut out, &user, bytes) {
            Ok(c) => out.accepted.push(c),
            Err(e) => {
                out.end = Err(proto(e));
                break;
            }
        }
    }
    u.held.note(
        &mut u.cache,
        LogKind::DeviceList,
        user,
        out.list.head.seq,
        out.end,
    )?;
    Ok(out)
}

fn accept_newer(n: &mut Newer, user: &Id, bytes: &[u8]) -> Result<Checked, arg_proto::Error> {
    let expect = Expectation {
        suite: SUITE_S1,
        types: &[StatementType::DeviceListEntry],
        log: Some((LogKind::DeviceList, *user)),
        genesis_key: None,
    };
    let Verdict::New(c) = verify(bytes, &expect, &n.state)? else {
        return Err(arg_proto::Error::Duplicate);
    };
    n.list.apply(&c)?;
    n.list.register_signers(&mut n.state);
    n.state.accept(&c);
    Ok(*c)
}

/// Stores what [`fetch_newer`] accepted and makes it the unlocked state. Returns why the list
/// stops there, if it does.
pub(crate) fn commit_newer(api: &Api<'_>, u: &mut crate::Unlocked, n: Newer) -> Result<(), Error> {
    commit(api, u, n.list, n.state, &n.accepted)?;
    n.end
}

/// Stores accepted entries and makes the state after them the unlocked one. Without the device
/// that made it, a vault may be unconfirmed from now on ([`crate::Unlocked::review`]).
pub(crate) fn commit(
    api: &Api<'_>,
    u: &mut crate::Unlocked,
    list: DeviceList,
    state: MemoryState,
    accepted: &[Checked],
) -> Result<(), Error> {
    let own = u.device.sig_hash();
    let accepted: Vec<&Checked> = accepted.iter().collect();
    u.clone_alert |= crate::account::store(&mut u.cache, &own, &accepted)?;
    u.list = list;
    u.state = state;
    u.review(api);
    Ok(())
}

/// 03 section 3.5, step 1, for an unlocked device: the entries after the replayed head, each
/// verified and applied, then stored. This device must stay active.
pub(crate) fn advance(api: &Api<'_>, u: &mut crate::Unlocked) -> Result<(), Error> {
    let n = fetch_newer(api, u)?;
    let me = n
        .list
        .active_device(&u.profile.device_id)
        .ok_or(proto(arg_proto::Error::Unauthorized))?;
    if me.record.sig_pk != u.profile.sig_pk {
        return Err(proto(arg_proto::Error::KeyMismatch));
    }
    commit_newer(api, u, n)
}

/// The served list, verified into `served`, holds the head this device pinned, if any (00
/// section 8.3).
pub(crate) fn check_pin(pinned: Option<HeadRef>, served: &MemoryState) -> Result<(), Error> {
    match pinned {
        Some(h) => check_pinned_head(&h, served).map_err(proto),
        None => Ok(()),
    }
}

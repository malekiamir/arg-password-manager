//! What Arg keeps about connected browsers (docs/spec/08-extension.md sections 2.8 and 3.8): a
//! record for each pairing, the counts behind its limits, and the list of fills. All are values
//! of the encrypted cache, so they can be read only while Arg is unlocked, and they never leave
//! the device.
//!
//! Times are ms since 1970 by the system's clock, because the counts must survive a restart. An
//! entry dated in the future, after the clock went back, counts as made now.

use std::collections::BTreeMap;

use arg_crypto::Secret;
use arg_proto::codec::{Decode, Encode, Reader};
use arg_proto::extension::{ExtensionId, LoginRef, RequestType, to_secret_bytes};
use arg_proto::types::{Id, Text};
use zeroize::Zeroizing;

use crate::Error;
use crate::cache::{Cache, Row, table};

/// Pairings of one profile (08 section 2.8).
const PAIRINGS: usize = 32;
/// Entries that the list of fills keeps (08 section 3.8, rule 3).
const FILLS: usize = 500;

const MINUTE: u64 = 60_000;
const DAY: u64 = 24 * 60 * MINUTE;
/// 08 section 3.8: how many different logins a pairing may name in how long.
const LOGINS: [(u64, usize); 2] = [(10 * MINUTE, 10), (DAY, 50)];
/// How many requests with an address, over how many minutes.
const REQUESTS: [(u64, u64); 2] = [(10, 200), (24 * 60, 1_000)];
/// How often it may change one login in a day.
const CHANGES: usize = 10;
/// For how long a yes of the user lifts the limits.
const LIFTED: u64 = 60 * MINUTE;
/// A pairing that has had no session is deleted after this time (08 section 3.4, step 7).
const UNUSED: u64 = 10 * MINUTE;

/// The version that starts every record.
const VERSION: u16 = 0x0001;
/// The row of the list of fills.
const FILLS_KEY: &[u8] = b"fills";

/// The program that connected, as Arg identified it (08 section 3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// Its name, for display.
    pub name: String,
    /// What Arg recognizes it by.
    pub identity: String,
}

/// A browser that the user connected: what the channel needs (08 section 2.8).
pub struct Browser {
    /// Drawn by the extension.
    pub pairing_id: Id,
    /// The extension.
    pub extension_id: ExtensionId,
    /// Arg's private key for this pairing.
    pub private: Zeroizing<[u8; 32]>,
    /// The extension's public key.
    pub extension_public: [u8; 32],
    /// The program that connected.
    pub program: Program,
}

arg_proto::redacted_debug!(Browser);

/// A limit of 08 section 3.8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// Different logins.
    Logins,
    /// Requests.
    Requests,
    /// Changes to one login.
    Changes,
}

/// A connected browser, as Arg's window shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserInfo {
    /// The pairing: 32 hex digits.
    pub id: String,
    /// The program that connected.
    pub program: Program,
    /// When it was connected.
    pub paired_at: u64,
    /// When it was last used. `None` until its first request.
    pub last_used: Option<u64>,
    /// The limits are lifted until then.
    pub lifted_until: Option<u64>,
    /// A limit that stopped a request, until the user answers ([`crate::Gate::answer_limit`])
    /// or Arg locks.
    pub reached: Option<Limit>,
}

/// A line of the list of fills.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fill {
    /// Which login.
    pub login: LoginRef,
    /// Which pairing.
    pub pairing_id: Id,
    /// What was done with it.
    pub what: RequestType,
    /// When.
    pub at: u64,
}

/// A line of the list of fills, as Arg's window shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct FillInfo {
    /// Which login.
    pub login: LoginRef,
    /// Its title now. `None` if it is deleted, or if its content is missing.
    pub title: Option<String>,
    /// Which pairing.
    pub pairing_id: Id,
    /// The browser's program. `None` if that browser is no longer connected.
    pub program: Option<String>,
    /// What was done.
    pub what: RequestType,
    /// When.
    pub at: u64,
}

arg_proto::redacted_debug!(FillInfo);

/// The last use of a login by a pairing.
struct Use {
    login: LoginRef,
    at: u64,
    /// When the pairing changed it: the last [`CHANGES`] times.
    changes: Vec<u64>,
}

/// What a pairing did, for its limits. It changes with every request.
#[derive(Default)]
struct Counts {
    last_used: Option<u64>,
    lifted_at: Option<u64>,
    /// Requests by the minute they came in.
    minutes: BTreeMap<u64, u32>,
    uses: Vec<Use>,
}

/// Written once, when the browser is connected.
struct Pairing {
    extension_id: ExtensionId,
    private: Secret<32>,
    extension_public: [u8; 32],
    program: Program,
    paired_at: u64,
    /// In a row of its own.
    counts: Counts,
    /// What Arg's window asks about. Not stored.
    reached: Option<Limit>,
}

fn read_list<T>(
    r: &mut Reader<'_>,
    mut item: impl FnMut(&mut Reader<'_>) -> Result<T, arg_proto::Error>,
) -> Result<Vec<T>, arg_proto::Error> {
    let n = u32::decode(r)?;
    (0..n).map(|_| item(r)).collect()
}

fn read_version(r: &mut Reader<'_>) -> Result<(), arg_proto::Error> {
    if u16::decode(r)? == VERSION {
        Ok(())
    } else {
        Err(arg_proto::Error::UnsupportedVersion)
    }
}

fn text<const M: u32>(s: &str) -> Text<M> {
    // The longest start that fits; the texts come from the operating system.
    let mut end = s.len().min(M as usize);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    Text::new(s[..end].replace('\0', "")).unwrap_or_default()
}

impl Encode for Pairing {
    fn encode(&self, out: &mut Vec<u8>) {
        VERSION.encode(out);
        self.extension_id.encode(out);
        self.private.expose().encode(out);
        self.extension_public.encode(out);
        text::<256>(&self.program.name).encode(out);
        text::<1024>(&self.program.identity).encode(out);
        self.paired_at.encode(out);
    }
}

impl Decode for Pairing {
    fn decode(r: &mut Reader<'_>) -> Result<Self, arg_proto::Error> {
        read_version(r)?;
        Ok(Self {
            extension_id: Decode::decode(r)?,
            private: Secret::new(Decode::decode(r)?),
            extension_public: Decode::decode(r)?,
            program: Program {
                name: Text::<256>::decode(r)?.as_str().into(),
                identity: Text::<1024>::decode(r)?.as_str().into(),
            },
            paired_at: Decode::decode(r)?,
            counts: Counts::default(),
            reached: None,
        })
    }
}

impl Encode for Counts {
    fn encode(&self, out: &mut Vec<u8>) {
        VERSION.encode(out);
        self.last_used.encode(out);
        self.lifted_at.encode(out);
        (self.minutes.len() as u32).encode(out);
        for (minute, n) in &self.minutes {
            minute.encode(out);
            n.encode(out);
        }
        (self.uses.len() as u32).encode(out);
        for u in &self.uses {
            u.login.encode(out);
            u.at.encode(out);
            (u.changes.len() as u32).encode(out);
            u.changes.iter().for_each(|at| at.encode(out));
        }
    }
}

impl Decode for Counts {
    fn decode(r: &mut Reader<'_>) -> Result<Self, arg_proto::Error> {
        read_version(r)?;
        Ok(Self {
            last_used: Decode::decode(r)?,
            lifted_at: Decode::decode(r)?,
            minutes: read_list(r, |r| Ok((u64::decode(r)?, u32::decode(r)?)))?
                .into_iter()
                .collect(),
            uses: read_list(r, |r| {
                Ok(Use {
                    login: Decode::decode(r)?,
                    at: Decode::decode(r)?,
                    changes: read_list(r, u64::decode)?,
                })
            })?,
        })
    }
}

impl Encode for Fill {
    fn encode(&self, out: &mut Vec<u8>) {
        self.login.encode(out);
        self.pairing_id.encode(out);
        self.what.encode(out);
        self.at.encode(out);
    }
}

impl Decode for Fill {
    fn decode(r: &mut Reader<'_>) -> Result<Self, arg_proto::Error> {
        Ok(Self {
            login: Decode::decode(r)?,
            pairing_id: Decode::decode(r)?,
            what: Decode::decode(r)?,
            at: Decode::decode(r)?,
        })
    }
}

fn read_fills(b: &[u8]) -> Result<Vec<Fill>, arg_proto::Error> {
    let mut r = Reader::new(b);
    read_version(&mut r)?;
    read_list(&mut r, Fill::decode)
}

fn write_fills(fills: &[Fill]) -> Vec<u8> {
    let mut out = VERSION.to_bytes();
    (fills.len() as u32).encode(&mut out);
    fills.iter().for_each(|f| f.encode(&mut out));
    out
}

impl Counts {
    /// Forgets what no window reaches any more, and dates what lies in the future now.
    fn settle(&mut self, now: u64) {
        let minute = now / MINUTE;
        let ahead: u32 = self.minutes.split_off(&(minute + 1)).into_values().sum();
        if ahead > 0 {
            *self.minutes.entry(minute).or_default() += ahead;
        }
        self.minutes.retain(|m, _| m + REQUESTS[1].0 >= minute);
        for u in &mut self.uses {
            u.at = u.at.min(now);
            u.changes.iter_mut().for_each(|at| *at = (*at).min(now));
            u.changes.retain(|at| now - at < DAY);
        }
        self.uses.retain(|u| now - u.at < DAY);
        // A yes that lies in the future is none.
        self.lifted_at = self.lifted_at.filter(|at| now >= *at && now - at < LIFTED);
        self.last_used = self.last_used.map(|at| at.min(now));
    }

    /// The requests of a window: those of the minute that is under way and of the full ones
    /// before it.
    fn asked(&self, minutes: u64, now: u64) -> u64 {
        let from = (now / MINUTE).saturating_sub(minutes);
        self.minutes.range(from..).map(|(_, n)| u64::from(*n)).sum()
    }

    fn may_ask(&self, now: u64) -> bool {
        self.lifted_at.is_some() || REQUESTS.iter().all(|(m, max)| self.asked(*m, now) < *max)
    }

    fn may_use(&self, login: &LoginRef, change: bool, now: u64) -> Result<(), Limit> {
        let changes = self.uses.iter().find(|u| u.login == *login);
        if change && changes.is_some_and(|u| u.changes.len() >= CHANGES) {
            return Err(Limit::Changes);
        }
        if self.lifted_at.is_some() {
            return Ok(());
        }
        for (window, max) in LOGINS {
            let others = self
                .uses
                .iter()
                .filter(|u| u.login != *login && now - u.at < window)
                .count();
            if others >= max {
                return Err(Limit::Logins);
            }
        }
        Ok(())
    }

    fn uses(&mut self, login: &LoginRef, change: bool, now: u64) {
        let at = self.uses.iter().position(|u| u.login == *login);
        let at = at.unwrap_or_else(|| {
            self.uses.push(Use {
                login: *login,
                at: now,
                changes: Vec::new(),
            });
            self.uses.len() - 1
        });
        let u = &mut self.uses[at];
        u.at = now;
        if change {
            u.changes.push(now);
            let old = u.changes.len().saturating_sub(CHANGES);
            u.changes.drain(..old);
        }
    }
}

/// The pairings and the list of fills of an unlocked account, with their own connection to the
/// cache.
pub(crate) struct Browsers {
    cache: Cache,
    pairings: BTreeMap<Id, Pairing>,
    /// The oldest first.
    fills: Vec<Fill>,
}

impl Browsers {
    /// Reads everything from the cache. A pairing whose records are not both there, or have an
    /// unknown form, is left out: that browser has to be connected again.
    pub fn load(cache: Cache, now: u64) -> Result<Self, Error> {
        let mut pairings = BTreeMap::new();
        for (key, row) in cache.scan(table::PAIRING)? {
            let id = <[u8; 16]>::try_from(&key[..]).ok().map(Id::new);
            let counts = cache.get(table::PAIRING_COUNTS, &key)?;
            let counts = counts.and_then(|b| Counts::from_bytes(&b).ok());
            if let (Some(Ok(id)), Ok(p), Some(counts)) = (id, Pairing::from_bytes(&row), counts) {
                pairings.insert(id, Pairing { counts, ..p });
            }
        }
        let fills = cache.get(table::FILLS, FILLS_KEY)?;
        let mut all = Self {
            cache,
            pairings,
            fills: fills.and_then(|b| read_fills(&b).ok()).unwrap_or_default(),
        };
        all.sweep(now)?;
        Ok(all)
    }

    /// Deletes the pairings that never had a session (08 section 3.4, step 7).
    fn sweep(&mut self, now: u64) -> Result<(), Error> {
        let old = |p: &Pairing| {
            // A time in the future says nothing, so it counts as past.
            p.counts.last_used.is_none() && now.checked_sub(p.paired_at).is_none_or(|t| t >= UNUSED)
        };
        let gone: Vec<Id> = self
            .pairings
            .iter()
            .filter(|(_, p)| old(p))
            .map(|(id, _)| *id)
            .collect();
        gone.iter().try_for_each(|id| self.remove(id).map(|_| ()))
    }

    /// The private keys, for the lock scan's hook only.
    #[cfg(feature = "lock-scan")]
    pub fn scan_keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.pairings.values().map(|p| p.private.expose())
    }

    /// What the channel needs of a pairing.
    pub fn browser(&mut self, id: &Id, now: u64) -> Result<Option<Browser>, Error> {
        self.sweep(now)?;
        Ok(self.pairings.get(id).map(|p| Browser {
            pairing_id: *id,
            extension_id: p.extension_id.clone(),
            private: Zeroizing::new(*p.private.expose()),
            extension_public: p.extension_public,
            program: p.program.clone(),
        }))
    }

    /// The name of a pairing's program.
    pub fn program(&self, id: &Id) -> Option<&str> {
        self.pairings.get(id).map(|p| p.program.name.as_str())
    }

    /// Whether the pairing exists.
    pub fn has(&self, id: &Id) -> bool {
        self.pairings.contains_key(id)
    }

    /// Stores a new pairing (08 section 3.4, step 5).
    pub fn add(&mut self, b: &Browser, now: u64) -> Result<(), Error> {
        self.sweep(now)?;
        if self.has(&b.pairing_id) || self.pairings.len() >= PAIRINGS {
            return Err(Error::InvalidInput);
        }
        let p = Pairing {
            extension_id: b.extension_id.clone(),
            private: Secret::new(*b.private),
            extension_public: b.extension_public,
            program: b.program.clone(),
            paired_at: now,
            counts: Counts::default(),
            reached: None,
        };
        let key = b.pairing_id.as_bytes();
        self.cache.put_all(&[
            (table::PAIRING, key.to_vec(), to_secret_bytes(&p)),
            (
                table::PAIRING_COUNTS,
                key.to_vec(),
                Zeroizing::new(p.counts.to_bytes()),
            ),
        ])?;
        self.pairings.insert(b.pairing_id, p);
        Ok(())
    }

    /// Deletes a pairing. Its lines in the list of fills stay.
    pub fn remove(&mut self, id: &Id) -> Result<bool, Error> {
        // The record goes first: without it the counts mean nothing.
        for t in [table::PAIRING, table::PAIRING_COUNTS] {
            self.cache.delete_all(t, &[id.as_bytes().to_vec()])?;
        }
        Ok(self.pairings.remove(id).is_some())
    }

    /// The user's answer in Arg's window (08 section 3.8, rule 1). With `more`, the limits on
    /// logins and requests are lifted for an hour. The one on changes never is: after a question
    /// about that one, each login can be changed ten more times. Otherwise all stay.
    pub fn answer_limit(&mut self, id: &Id, more: bool, now: u64) -> Result<(), Error> {
        let p = self.pairings.get_mut(id).ok_or(Error::NotFound)?;
        if more {
            p.counts.settle(now);
            if p.reached == Some(Limit::Changes) {
                p.counts.uses.iter_mut().for_each(|u| u.changes.clear());
            } else {
                p.counts.lifted_at = Some(now);
            }
            self.store(id, None)?;
        }
        if let Some(p) = self.pairings.get_mut(id) {
            p.reached = None;
        }
        Ok(())
    }

    /// What Arg's window shows.
    pub fn info(&mut self, now: u64) -> Result<Vec<BrowserInfo>, Error> {
        self.sweep(now)?;
        Ok(self
            .pairings
            .iter_mut()
            .map(|(id, p)| {
                p.counts.settle(now);
                BrowserInfo {
                    id: id.to_string(),
                    program: p.program.clone(),
                    paired_at: p.paired_at,
                    last_used: p.counts.last_used,
                    lifted_until: p.counts.lifted_at.map(|at| at + LIFTED),
                    reached: p.reached,
                }
            })
            .collect())
    }

    /// The list of fills, the oldest first.
    pub fn fills(&self) -> &[Fill] {
        &self.fills
    }

    /// When a login was last used by any browser, for the order of `match`.
    pub fn last_use(&self, login: &LoginRef) -> Option<u64> {
        let of = self.fills.iter().filter(|f| f.login == *login);
        of.map(|f| f.at).max()
    }

    /// 08 section 3.7, step 3: counts a request with an address, unless it is one too many.
    /// [`Browsers::store`] must follow before the answer.
    pub fn ask(&mut self, id: &Id, now: u64) -> Result<(), Limit> {
        let Some(p) = self.pairings.get_mut(id) else {
            return Ok(());
        };
        p.counts.settle(now);
        if !p.counts.may_ask(now) {
            p.reached.get_or_insert(Limit::Requests);
            return Err(Limit::Requests);
        }
        *p.counts.minutes.entry(now / MINUTE).or_default() += 1;
        Ok(())
    }

    /// Step 6: counts a login that is about to be handed out, or changed. As [`Browsers::ask`].
    pub fn uses(&mut self, id: &Id, login: &LoginRef, change: bool, now: u64) -> Result<(), Limit> {
        let Some(p) = self.pairings.get_mut(id) else {
            return Ok(());
        };
        p.counts.settle(now);
        if let Err(l) = p.counts.may_use(login, change, now) {
            p.reached.get_or_insert(l);
            return Err(l);
        }
        p.counts.uses(login, change, now);
        Ok(())
    }

    /// Notes that a pairing has had a session. Returns whether it is the first time.
    pub fn used(&mut self, id: &Id, now: u64) -> bool {
        self.pairings
            .get_mut(id)
            .is_some_and(|p| p.counts.last_used.replace(now).is_none())
    }

    /// Stores a pairing's counts, and with them a line of the list of fills.
    pub fn store(&mut self, id: &Id, fill: Option<Fill>) -> Result<(), Error> {
        let p = self.pairings.get(id).ok_or(Error::NotFound)?;
        let mut rows = vec![(
            table::PAIRING_COUNTS,
            id.as_bytes().to_vec(),
            p.counts.to_bytes(),
        )];
        let fills = fill.map(|f| {
            let (row, all) = self.with_line(f);
            rows.push(row);
            all
        });
        self.cache.put_all(&rows)?;
        if let Some(all) = fills {
            self.fills = all;
        }
        Ok(())
    }

    /// The list with one more line, and its row to store.
    pub fn with_line(&self, line: Fill) -> (Row, Vec<Fill>) {
        let old = (self.fills.len() + 1).saturating_sub(FILLS);
        let mut all = self.fills[old..].to_vec();
        all.push(line);
        ((table::FILLS, FILLS_KEY.to_vec(), write_fills(&all)), all)
    }

    /// The list, once its row is stored.
    pub fn set_fills(&mut self, fills: Vec<Fill>) {
        self.fills = fills;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000_000;

    fn id(n: u32) -> Id {
        let mut b = [7u8; 16];
        b[..4].copy_from_slice(&n.to_be_bytes());
        Id::new(b).expect("an id")
    }

    fn login(n: u32) -> LoginRef {
        LoginRef {
            vault_id: id(1),
            item_id: id(n),
        }
    }

    fn browser(n: u32) -> Browser {
        Browser {
            pairing_id: id(n),
            extension_id: Text::new("abcdefghijklmnopabcdefghijklmnop".into()).expect("an id"),
            private: Zeroizing::new([0x5A; 32]),
            extension_public: [3; 32],
            program: Program {
                name: "Google Chrome".into(),
                identity: "com.google.Chrome".into(),
            },
        }
    }

    fn fill(n: u32, at: u64) -> Fill {
        Fill {
            login: login(n),
            pairing_id: id(1),
            what: RequestType::Fill,
            at,
        }
    }

    /// A directory of the test's own, deleted at its end.
    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A cache with one pairing that has been used, and its directory.
    fn paired() -> (Dir, Browsers) {
        let name = format!("arg-browsers-{}", Id::random().expect("an id"));
        let dir = Dir(std::env::temp_dir().join(name));
        std::fs::create_dir(&dir.0).expect("a directory");
        let mut b = Browsers::load(Cache::for_tests(&dir.0), T).expect("an empty cache");
        b.add(&browser(1), T).expect("a pairing");
        assert!(b.used(&id(1), T), "the first use");
        assert!(!b.used(&id(1), T), "not the first");
        b.store(&id(1), None).expect("stored");
        (dir, b)
    }

    /// The same cache, read again.
    fn again(dir: &Dir, b: &Browsers, now: u64) -> Browsers {
        let cache = b.cache.again(&dir.0).expect("a second connection");
        Browsers::load(cache, now).expect("loads")
    }

    #[test]
    fn records_come_back_as_they_were_stored() {
        let (dir, mut b) = paired();
        b.ask(&id(1), T + 1).expect("allowed");
        b.uses(&id(1), &login(2), true, T + 1).expect("allowed");
        b.store(&id(1), Some(fill(2, T + 1))).expect("stored");
        b.answer_limit(&id(1), true, T + 2).expect("lifted");

        let mut c = again(&dir, &b, T + 3);
        let back = c.browser(&id(1), T + 3).expect("reads").expect("is there");
        let was = browser(1);
        assert_eq!(back.pairing_id, was.pairing_id);
        assert_eq!(back.extension_id, was.extension_id);
        assert_eq!(*back.private, *was.private);
        assert_eq!(back.extension_public, was.extension_public);
        assert_eq!(back.program, was.program);
        assert_eq!(c.fills(), [fill(2, T + 1)]);
        assert_eq!(c.last_use(&login(2)), Some(T + 1));
        assert_eq!(c.last_use(&login(3)), None);
        let info = c.info(T + 3).expect("reads");
        assert_eq!(
            info,
            [BrowserInfo {
                id: id(1).to_string(),
                program: was.program.clone(),
                paired_at: T,
                last_used: Some(T),
                lifted_until: Some(T + 2 + LIFTED),
                reached: None,
            }]
        );
        let (ours, theirs) = (&b.pairings[&id(1)].counts, &c.pairings[&id(1)].counts);
        assert_eq!(ours.to_bytes(), theirs.to_bytes());
        assert_eq!(theirs.uses[0].changes, [T + 1]);

        // Nothing of it is in the file in the clear.
        let file = std::fs::read(dir.0.join("cache.sqlite")).expect("the database");
        for part in [
            &was.private[..],
            b"Google Chrome",
            login(2).item_id.as_bytes(),
        ] {
            assert!(!file.windows(part.len()).any(|w| w == part));
        }
    }

    #[test]
    fn ten_logins_in_ten_minutes_and_fifty_in_a_day() {
        let (dir, mut b) = paired();
        let mut now = T;
        for n in 0..10 {
            b.uses(&id(1), &login(n), false, now).expect("up to ten");
        }
        assert_eq!(b.uses(&id(1), &login(10), false, now), Err(Limit::Logins));
        assert_eq!(b.info(now).expect("reads")[0].reached, Some(Limit::Logins));
        b.uses(&id(1), &login(3), false, now).expect("the same one");
        // The question stays until it is answered.
        assert_eq!(b.info(now).expect("reads")[0].reached, Some(Limit::Logins));
        b.answer_limit(&id(1), false, now).expect("answered");
        assert_eq!(b.info(now).expect("reads")[0].reached, None);
        assert_eq!(b.uses(&id(1), &login(10), false, now), Err(Limit::Logins));

        // Another reading of the same records counts alike, just before the ten minutes end.
        b.store(&id(1), None).expect("stored");
        now += 10 * MINUTE - 1;
        let mut c = again(&dir, &b, now);
        assert_eq!(c.uses(&id(1), &login(10), false, now), Err(Limit::Logins));

        now += 1;
        for n in 10..50 {
            b.uses(&id(1), &login(n), false, now).expect("up to fifty");
            now += 10 * MINUTE / 9;
        }
        assert_eq!(b.uses(&id(1), &login(50), false, now), Err(Limit::Logins));
        b.uses(&id(1), &login(20), false, now)
            .expect("the same one");
        b.answer_limit(&id(1), true, now).expect("lifted");
        for n in 50..80 {
            b.uses(&id(1), &login(n), false, now + LIFTED - 1)
                .expect("no limit for an hour");
        }
        let late = b.uses(&id(1), &login(80), false, now + LIFTED);
        assert_eq!(late, Err(Limit::Logins));
        b.uses(&id(1), &login(80), false, now + 2 * DAY)
            .expect("all of it is old");
        assert_eq!(b.pairings[&id(1)].counts.uses.len(), 1);
    }

    #[test]
    fn requests_are_limited_too() {
        let (_dir, mut b) = paired();
        for _ in 0..200 {
            b.ask(&id(1), T).expect("up to 200");
        }
        assert_eq!(b.ask(&id(1), T), Err(Limit::Requests));
        assert_eq!(b.ask(&id(1), T + 10 * MINUTE), Err(Limit::Requests));
        assert_eq!(b.info(T).expect("reads")[0].reached, Some(Limit::Requests));
        for i in 0..4 {
            for _ in 0..200 {
                b.ask(&id(1), T + (11 + 11 * i) * MINUTE).expect("allowed");
            }
        }
        let late = T + 55 * MINUTE;
        assert_eq!(b.ask(&id(1), late), Err(Limit::Requests), "1,000 a day");
        b.answer_limit(&id(1), true, late).expect("lifted");
        b.ask(&id(1), late).expect("no limit for an hour");
        b.ask(&id(1), T + DAY + MINUTE).expect("the first are old");
        // A refused request is not counted, so that it cannot keep the limit up.
        assert_eq!(b.pairings[&id(1)].counts.asked(24 * 60, late), 802);
    }

    #[test]
    fn one_login_changes_ten_times_a_day() {
        let (_dir, mut b) = paired();
        for i in 0..10 {
            b.uses(&id(1), &login(2), true, T + i).expect("up to ten");
        }
        let more = T + DAY - 1;
        assert_eq!(b.uses(&id(1), &login(2), true, more), Err(Limit::Changes));
        b.uses(&id(1), &login(2), false, more).expect("a fill");
        b.uses(&id(1), &login(3), true, more).expect("another one");
        b.uses(&id(1), &login(2), true, T + DAY)
            .expect("one is old");
        let again = b.uses(&id(1), &login(2), true, T + DAY);
        assert_eq!(again, Err(Limit::Changes));
    }

    /// A yes to another limit must not let a hijacked extension push the real password out of the
    /// login's 32 versions.
    #[test]
    fn a_yes_lifts_the_limit_on_changes_only_if_it_was_about_changes() {
        let (dir, mut b) = paired();
        b.answer_limit(&id(1), true, T).expect("lifted");
        for n in 0..30 {
            b.uses(&id(1), &login(n), true, T).expect("any number");
        }
        for _ in 1..10 {
            b.uses(&id(1), &login(2), true, T).expect("up to ten");
        }
        assert_eq!(b.uses(&id(1), &login(2), true, T), Err(Limit::Changes));
        assert_eq!(b.info(T).expect("reads")[0].reached, Some(Limit::Changes));
        b.answer_limit(&id(1), false, T).expect("answered");
        assert_eq!(b.uses(&id(1), &login(2), true, T), Err(Limit::Changes));
        b.answer_limit(&id(1), true, T).expect("answered");
        let mut c = again(&dir, &b, T);
        for _ in 0..10 {
            c.uses(&id(1), &login(2), true, T).expect("ten more");
        }
        assert_eq!(c.uses(&id(1), &login(2), true, T), Err(Limit::Changes));
    }

    /// The user must not say yes to one limit and lift another, which the browser reached while they
    /// read the question.
    #[test]
    fn a_question_about_a_limit_stays_until_it_is_answered() {
        let (_dir, mut b) = paired();
        let reached = |b: &mut Browsers| b.info(T).expect("reads")[0].reached;
        for _ in 0..10 {
            b.uses(&id(1), &login(1), true, T).expect("up to ten");
        }
        assert_eq!(b.uses(&id(1), &login(1), true, T), Err(Limit::Changes));
        while b.ask(&id(1), T).is_ok() {}
        assert_eq!(b.ask(&id(1), T), Err(Limit::Requests));
        assert_eq!(reached(&mut b), Some(Limit::Changes));
        b.answer_limit(&id(1), true, T).expect("answered");
        assert_eq!(b.ask(&id(1), T), Err(Limit::Requests), "not lifted");
        for _ in 0..11 {
            let _ = b.uses(&id(1), &login(1), true, T);
        }
        assert_eq!(reached(&mut b), Some(Limit::Requests));
    }

    #[test]
    fn a_clock_set_back_does_not_help() {
        let (dir, mut b) = paired();
        let ahead = T + 30 * DAY;
        b.ask(&id(1), ahead).expect("allowed");
        for n in 0..10 {
            b.uses(&id(1), &login(n), true, ahead).expect("up to ten");
        }
        b.answer_limit(&id(1), true, ahead).expect("lifted");
        b.store(&id(1), None).expect("stored");
        let mut c = again(&dir, &b, T);
        for _ in 0..199 {
            c.ask(&id(1), T).expect("one of 200 was in the future");
        }
        assert_eq!(c.ask(&id(1), T), Err(Limit::Requests), "nothing is lifted");
        assert_eq!(c.uses(&id(1), &login(10), false, T), Err(Limit::Logins));
        assert_eq!(c.info(T).expect("reads")[0].lifted_until, None);
        assert_eq!(c.pairings[&id(1)].counts.uses[0].changes, [T]);
    }

    #[test]
    fn a_pairing_without_a_session_goes_after_ten_minutes() {
        let (dir, mut b) = paired();
        b.add(&browser(2), T).expect("a pairing");
        assert!(b.browser(&id(2), T + UNUSED - 1).expect("reads").is_some());
        assert!(b.browser(&id(2), T + UNUSED).expect("reads").is_none());
        assert!(b.browser(&id(1), T + 90 * DAY).expect("reads").is_some());
        // At an unlock too, and one from the future says nothing.
        b.add(&browser(3), T).expect("a pairing");
        assert!(again(&dir, &b, T).has(&id(3)));
        assert!(!again(&dir, &b, T - 1).has(&id(3)));
        assert!(!again(&dir, &b, T).has(&id(3)), "deleted, not hidden");
    }

    #[test]
    fn at_most_32_pairings_and_no_id_twice() {
        let (_dir, mut b) = paired();
        assert_eq!(b.add(&browser(1), T), Err(Error::InvalidInput));
        for n in 2..=32 {
            b.add(&browser(n), T).expect("up to 32");
        }
        assert_eq!(b.add(&browser(33), T), Err(Error::InvalidInput));
        assert!(b.remove(&id(2)).expect("removes"));
        assert!(!b.remove(&id(2)).expect("nothing left"));
        b.add(&browser(33), T).expect("room for one");
        assert_eq!(b.answer_limit(&id(2), true, T), Err(Error::NotFound));
        assert_eq!(b.store(&id(2), None), Err(Error::NotFound));
    }

    #[test]
    fn the_list_keeps_the_last_500() {
        let (dir, mut b) = paired();
        for n in 0..510 {
            b.store(&id(1), Some(fill(n, T))).expect("stored");
        }
        let c = again(&dir, &b, T);
        assert_eq!(c.fills().len(), 500);
        assert_eq!(c.fills(), b.fills());
        assert_eq!(c.fills()[0], fill(10, T));
        assert_eq!(c.fills()[499], fill(509, T));
        // They outlive their pairing.
        b.remove(&id(1)).expect("removes");
        assert_eq!(again(&dir, &b, T).fills().len(), 500);
    }

    #[test]
    fn records_that_cannot_be_read_are_left_out() {
        let (dir, mut b) = paired();
        b.add(&browser(2), T).expect("a pairing");
        b.add(&browser(3), T).expect("a pairing");
        let key = |n| id(n).as_bytes().to_vec();
        let newer = 0x0002u16.to_bytes();
        b.cache
            .put_all(&[
                (table::PAIRING, key(1), newer.clone()),
                (table::PAIRING_COUNTS, key(2), newer.clone()),
                (table::FILLS, FILLS_KEY.to_vec(), newer),
            ])
            .expect("written");
        let c = again(&dir, &b, T);
        assert!(!c.has(&id(1)) && !c.has(&id(2)) && c.has(&id(3)));
        assert!(c.fills().is_empty());
    }

    #[test]
    fn long_and_odd_program_names_are_cut() {
        let (dir, mut b) = paired();
        let mut long = browser(2);
        long.program.name = "è".repeat(200);
        long.program.identity = "a\0b".into();
        b.add(&long, T).expect("a pairing");
        let mut c = again(&dir, &b, T);
        let back = c.browser(&id(2), T).expect("reads").expect("is there");
        assert_eq!(back.program.name, "è".repeat(128));
        assert_eq!(back.program.identity, "ab");
    }
}

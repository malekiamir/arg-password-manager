//! How the server's answers left the logs this device follows (03 section 3.4). A log whose next
//! entry is `Pending`, because it depends on data the server has not shown, is held at its last
//! accepted entry. After 24 hours the user is told that data may be withheld. A log whose next
//! entry failed a check has stopped, and the user is told at once.
//!
//! A held log is recorded in the cache, so neither a lock nor a restart starts the time again.
//! The record goes only when the log passes the position: a server that shows an entry and then
//! hides it changes nothing. That a log stopped, or that content is missing, is kept in memory
//! only, since the next pull finds it again.

use std::collections::{BTreeMap, BTreeSet};

use arg_proto::registry::LogKind;
use arg_proto::types::Id;

use crate::cache::{Cache, table};
use crate::{Error, session};

/// How long a log may be held before the user is told that data may be withheld.
const WARN_AFTER_MS: u64 = 24 * 60 * 60 * 1000;

/// Why this device may not show the account's newest state although the server answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncProblem {
    /// The server showed a change that depends on data it has not sent, at `since` (ms since
    /// 1970). It usually arrives with the next answers.
    Held {
        /// When the server's answer first left the log held.
        since: u64,
    },
    /// Held for 24 hours or more: the server may be withholding data.
    Withheld {
        /// When the server's answer first left the log held.
        since: u64,
    },
    /// The server left out the content of an item (05 section 3.5, step 5). The item is hidden
    /// until its content arrives; everything else goes on.
    Incomplete,
    /// Data from the server failed a check. Nothing after it is accepted.
    Rejected,
}

/// One held log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Hold {
    /// The position it waits at.
    seq: u64,
    /// When an answer of the server first left it held there, ms since 1970.
    since: u64,
    /// When an answer last did. Only answers count, so being offline never raises the warning.
    last: u64,
}

type LogId = (u16, Id);

/// The logs of one unlocked account.
#[derive(Default)]
pub(crate) struct HeldLogs {
    holds: BTreeMap<LogId, Hold>,
    stopped: BTreeSet<LogId>,
    incomplete: BTreeSet<LogId>,
    /// The time to record instead of the clock's, for tests.
    pub at: Option<u64>,
}

fn row_key((kind, id): &LogId) -> Vec<u8> {
    let mut k = kind.to_be_bytes().to_vec();
    k.extend_from_slice(id.as_bytes());
    k
}

impl HeldLogs {
    /// The records the cache holds.
    pub fn load(cache: &Cache) -> Result<Self, Error> {
        let mut out = Self::default();
        for (k, v) in cache.scan(table::HELD)? {
            let kind = k.get(..2).and_then(|b| b.try_into().ok());
            let id = k.get(2..).and_then(|b| <[u8; 16]>::try_from(b).ok());
            let (Some(kind), Some(id), 24) = (kind, id, v.len()) else {
                return Err(Error::Storage);
            };
            let id = Id::new(id).map_err(|_| Error::Storage)?;
            let n = |i: usize| u64::from_be_bytes(v[i..i + 8].try_into().expect("8 bytes"));
            out.holds.insert(
                (u16::from_be_bytes(kind), id),
                Hold {
                    seq: n(0),
                    since: n(8),
                    last: n(16),
                },
            );
        }
        Ok(out)
    }

    /// After a pull of the log, which ended in `answer` with `head` as the last accepted
    /// position. Only an answer that verified, or is `Pending`, moves the times. `BlobMissing`
    /// is about content: the entries verified.
    pub fn note(
        &mut self,
        cache: &mut Cache,
        kind: LogKind,
        id: Id,
        head: u64,
        answer: Result<(), Error>,
    ) -> Result<(), Error> {
        let log = (kind.code(), id);
        let waits = answer == Err(Error::Protocol(arg_proto::Error::Pending));
        let incomplete = answer == Err(Error::Protocol(arg_proto::Error::BlobMissing));
        let answered = waits || incomplete || answer.is_ok();
        if answered {
            self.stopped.remove(&log);
        } else if matches!(answer, Err(Error::Protocol(_))) {
            self.stopped.insert(log);
        }
        if incomplete {
            self.incomplete.insert(log);
        } else if answer.is_ok() {
            self.incomplete.remove(&log);
        }
        let now = self.at.unwrap_or_else(session::now_ms);
        let old = self.holds.get(&log).copied();
        let new = match old.filter(|h| h.seq > head) {
            // A clock that went back starts the time again.
            Some(h) if answered => Some(Hold {
                since: h.since.min(now),
                last: now,
                ..h
            }),
            Some(h) => Some(h),
            None => waits.then_some(Hold {
                seq: head + 1,
                since: now,
                last: now,
            }),
        };
        if new == old {
            return Ok(());
        }
        match new {
            Some(h) => {
                let v = [h.seq, h.since, h.last].map(u64::to_be_bytes).concat();
                cache.put_all(&[(table::HELD, row_key(&log), v)])?;
                self.holds.insert(log, h);
            }
            None => {
                cache.delete_all(table::HELD, &[row_key(&log)])?;
                self.holds.remove(&log);
            }
        }
        Ok(())
    }

    /// Forgets a log. Its row in the cache goes with the log's other rows
    /// ([`Cache::forget_vault`]).
    pub fn forget(&mut self, kind: LogKind, id: &Id) {
        let log = (kind.code(), *id);
        self.holds.remove(&log);
        self.stopped.remove(&log);
        self.incomplete.remove(&log);
    }

    /// Whether the log waits for data the server has not shown.
    pub fn is_held(&self, kind: LogKind, id: &Id) -> bool {
        self.holds.contains_key(&(kind.code(), *id))
    }

    /// The worst problem of any log.
    pub fn problem(&self) -> Option<SyncProblem> {
        self.worst(|_| true)
    }

    /// The worst problem of one log.
    pub fn problem_of(&self, kind: LogKind, id: &Id) -> Option<SyncProblem> {
        self.worst(|log| *log == (kind.code(), *id))
    }

    fn worst(&self, of: impl Fn(&LogId) -> bool) -> Option<SyncProblem> {
        if self.stopped.iter().any(&of) {
            return Some(SyncProblem::Rejected);
        }
        let oldest = |late: bool| {
            self.holds
                .iter()
                .filter(|(log, h)| of(log) && (h.last - h.since >= WARN_AFTER_MS) == late)
                .map(|(_, h)| h.since)
                .min()
        };
        let incomplete = self.incomplete.iter().any(&of);
        let incomplete = incomplete.then_some(SyncProblem::Incomplete);
        oldest(true)
            .map(|since| SyncProblem::Withheld { since })
            .or(incomplete)
            .or_else(|| oldest(false).map(|since| SyncProblem::Held { since }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{AccountKey, Device};
    use arg_platform::{KeyRole, Platform};
    use arg_proto::registry::KeyStorage;
    use std::sync::Arc;

    const HOUR: u64 = 60 * 60 * 1000;
    const PENDING: Result<(), Error> = Err(Error::Protocol(arg_proto::Error::Pending));

    /// The times: only answers move them, a lock keeps them, and only passing the position
    /// ends them.
    #[test]
    fn a_hold_lasts_until_the_log_passes_the_position() {
        let dir = std::env::temp_dir().join(format!("arg-held-{}", Id::random().unwrap()));
        std::fs::create_dir_all(&dir).unwrap();
        let platform = Arc::new(Platform::software(KeyStorage::SecureEnclave));
        let device_id = Id::random().unwrap();
        let device = Device {
            device_id,
            sig: platform.create(&device_id, KeyRole::Signing).unwrap(),
            enc: platform.create(&device_id, KeyRole::Encryption).unwrap(),
            platform,
        };
        let ak = AccountKey::generate(Id::random().unwrap()).unwrap();
        let mut cache = Cache::create(&dir, &device, &ak).unwrap();
        let (vault, other) = (Id::random().unwrap(), Id::random().unwrap());
        let mut logs = HeldLogs::load(&cache).unwrap();
        let mut note = |logs: &mut HeldLogs, id, head, answer, at| {
            logs.at = Some(at);
            logs.note(&mut cache, LogKind::VaultLog, id, head, answer)
                .unwrap();
            // What a restart would load is what this run shows.
            let stored = HeldLogs::load(&cache).unwrap();
            assert_eq!(stored.holds, logs.holds);
            logs.problem()
        };
        let t = 1_000 * HOUR;
        assert_eq!(note(&mut logs, vault, 4, Ok(()), t), None);
        let held = Some(SyncProblem::Held { since: t });
        assert_eq!(note(&mut logs, vault, 4, PENDING, t), held);
        // The server hides the entry again: the log still waits.
        assert_eq!(note(&mut logs, vault, 4, Ok(()), t + 23 * HOUR), held);
        // No answer, for however long, is not an answer.
        let none = Err(Error::Unreachable);
        assert_eq!(note(&mut logs, vault, 4, none, t + 90 * HOUR), held);
        let withheld = Some(SyncProblem::Withheld { since: t });
        assert_eq!(
            note(&mut logs, vault, 4, PENDING, t + 24 * HOUR),
            withheld,
            "24 hours"
        );
        // A second held log does not hide the first; data that failed a check comes first.
        assert_eq!(note(&mut logs, other, 0, PENDING, t + 25 * HOUR), withheld);
        let bad = Err(Error::Protocol(arg_proto::Error::BadSignature));
        assert_eq!(
            note(&mut logs, vault, 4, bad, t + 25 * HOUR),
            Some(SyncProblem::Rejected)
        );
        // An answer that got past position 5 ends the first hold, even if the next request
        // got no answer.
        let t2 = t + 25 * HOUR;
        assert_eq!(
            note(&mut logs, vault, 5, PENDING, t2),
            Some(SyncProblem::Held { since: t2 }),
            "position 6 is a new hold"
        );
        // The clock went back: the time starts again.
        assert_eq!(
            note(&mut logs, vault, 5, PENDING, t),
            Some(SyncProblem::Held { since: t })
        );
        note(&mut logs, vault, 6, none, t2);
        assert!(!logs.is_held(LogKind::VaultLog, &vault));
        // Missing content is told at once, and lasts until an answer leaves nothing out. The
        // log itself verified, so its hold ends as usual.
        let missing = Err(Error::Protocol(arg_proto::Error::BlobMissing));
        let incomplete = Some(SyncProblem::Incomplete);
        assert_eq!(note(&mut logs, other, 1, missing, t2), incomplete);
        assert!(!logs.is_held(LogKind::VaultLog, &other));
        assert_eq!(note(&mut logs, other, 1, none, t2), incomplete);
        assert_eq!(note(&mut logs, other, 1, Ok(()), t2), None);
        // Each log has its own problem, and a forgotten one has none.
        note(&mut logs, other, 1, bad, t2);
        note(&mut logs, vault, 6, PENDING, t2);
        let of = |logs: &HeldLogs, id| logs.problem_of(LogKind::VaultLog, id);
        assert_eq!(of(&logs, &other), Some(SyncProblem::Rejected));
        let held = Some(SyncProblem::Held { since: t2 });
        assert_eq!(of(&logs, &vault), held);
        logs.forget(LogKind::VaultLog, &other);
        assert_eq!((of(&logs, &other), logs.problem()), (None, held));
        logs.forget(LogKind::VaultLog, &vault);
        assert_eq!(logs.problem(), None);
        drop(cache);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

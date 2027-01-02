//! M2 WP10: the malicious-server suite, DESIGN section 8.2 (the M2 exit criterion). Two parts:
//! - a hostile transport (`common::Hooks`), which rewrites, withholds or replays the server's
//!   answers and, for the hello, a request;
//! - a hostile server: the real one, whose database the test edits so that it stores and
//!   serves what an attack needs. It holds no user key, so it signs nothing.
//!
//! Each test names the row of section 8.2 it covers.

mod common;

use std::sync::{Arc, Mutex};

use arg_core::{ApproveProgress, Core, EnrollProgress, Error, ItemDraft, ItemKind, Phase};
use arg_core::{NoticeKind, RecoverState, RemoveReason, SyncProblem, SyncState};
use arg_proto::codec::Reader;
use arg_proto::envelope::{ChainLink, HeadRef, SignedStatement, StatementTbs};
use arg_proto::logs::{DesignationAction, DeviceListPayload};
use arg_proto::registry::{KeyStorage, KeyUsage, LogKind, SUITE_S1, StatementType};
use arg_proto::transport::{
    AccountKeyWrapsList, EnrollmentView, ErrorCode, LogEntries, RecoveryRequests, VaultLog,
};
use arg_proto::{Bytes, Decode, Encode, Hash, Id, List, PublicKey, Set, Text};
use common::{Harness, groups, harness, sign_up};

const PW: &str = "a fine horse battery staple";
const NEW_PW: &str = "another fine horse battery";

fn proto(e: arg_proto::Error) -> Error {
    Error::Protocol(e)
}

fn note(title: &str) -> ItemDraft {
    ItemDraft::new(ItemKind::Note, title)
}

/// Titles in the local copy, without syncing.
fn local_titles(core: &mut Core) -> Vec<String> {
    let mut t: Vec<String> = core
        .list_items("", false)
        .unwrap()
        .into_iter()
        .map(|s| s.title)
        .collect();
    t.sort();
    t
}

fn own_id(c: &mut Core) -> String {
    c.devices()
        .unwrap()
        .into_iter()
        .find(|d| d.this_device)
        .unwrap()
        .id
}

fn count(h: &Harness, sql: &str) -> i64 {
    let sql = sqlx::AssertSqlSafe(sql.to_string());
    h.rt.block_on(async { sqlx::query_scalar(sql).fetch_one(&h.db).await.unwrap() })
}

fn exec(h: &Harness, sql: String) {
    h.rt.block_on(async {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&h.db)
            .await
            .unwrap();
    });
}

/// Entries of the only account's device list (its log id is the user id).
fn list_len(h: &Harness) -> usize {
    count(
        h,
        "SELECT count(*) FROM log_entries WHERE log_id IN (SELECT user_id FROM accounts)",
    ) as usize
}

/// A `GET` of a device list.
fn is_list(path: &str) -> bool {
    path.starts_with("/v1/devices/") && !path.ends_with("/append")
}

/// Answers recorded by path.
type Answers = Vec<(String, Vec<u8>)>;

/// Decodes a body as `T`, changes it and encodes it again; other bodies pass unchanged.
fn rewrite<T: Decode + Encode>(body: &mut Vec<u8>, f: impl FnOnce(&mut T)) {
    if let Ok(mut v) = T::from_bytes(body) {
        f(&mut v);
        *body = v.to_bytes();
    }
}

fn map_entries(l: &mut LogEntries, f: impl Fn(&[u8]) -> Vec<u8>) {
    let v: Vec<_> = std::mem::take(&mut l.entries)
        .into_vec()
        .into_iter()
        .map(|e| Bytes::new(f(&e)).unwrap())
        .collect();
    l.entries = List::new(v).unwrap();
}

fn keep_entries(l: &mut LogEntries, n: usize) {
    let mut v = std::mem::take(&mut l.entries).into_vec();
    v.truncate(n);
    l.entries = List::new(v).unwrap();
}

/// Serves a device list as if it ended before position `seen`, for a full fetch and for an
/// `after=k` fetch (entries above `k`).
fn withhold(path: &str, body: &mut Vec<u8>, seen: usize) {
    if !is_list(path) {
        return;
    }
    let after = path
        .split("after=")
        .nth(1)
        .and_then(|k| k.parse::<usize>().ok());
    let keep = match after {
        None => seen,
        Some(k) => seen.saturating_sub(k + 1),
    };
    rewrite::<LogEntries>(body, |l| keep_entries(l, keep));
}

fn flip_last(b: &[u8]) -> Vec<u8> {
    let mut b = b.to_vec();
    let n = b.len();
    b[n - 1] ^= 1;
    b
}

/// An `add_device` entry whose encryption key the server replaced (here with the device's
/// own signing key, a valid point).
fn substitute_added_key(entry: &[u8]) -> Vec<u8> {
    let mut s = SignedStatement::from_bytes(entry).unwrap();
    if let Ok(DeviceListPayload::AddDevice { mut device }) =
        DeviceListPayload::from_bytes(&s.tbs.payload)
    {
        device.enc_pk = device.sig_pk;
        s.tbs.payload = Bytes::new(DeviceListPayload::AddDevice { device }.to_bytes()).unwrap();
    }
    s.to_bytes()
}

/// The SAS run up to E's confirmation; returns N's status after it.
fn enroll(e: &mut Core, n: &mut Core, email: &str) -> Result<EnrollProgress, Error> {
    to_code(e, n, email).unwrap();
    let id = e.approve_requests().unwrap().last().unwrap().id.clone();
    assert_eq!(e.approve_confirm(&id).unwrap(), ApproveProgress::Done);
    n.enroll_status()
}

/// The SAS run up to N typing E's code; returns N's answer.
fn to_code(e: &mut Core, n: &mut Core, email: &str) -> Result<EnrollProgress, Error> {
    n.enroll_begin(email, PW).unwrap();
    let id = e.approve_requests().unwrap().last().unwrap().id.clone();
    e.approve_begin(&id, PW).unwrap();
    e.approve_status(&id).unwrap();
    assert_eq!(n.enroll_status().unwrap(), EnrollProgress::EnterCode);
    let ApproveProgress::ShowCode(code) = e.approve_status(&id).unwrap() else {
        panic!("no code");
    };
    n.enroll_enter_code(&code)
}

/// Row 1: a substituted key in a served device-list entry fails the signature check, and
/// nothing is sealed to it: the rotation that would seal generation 2 to every listed device
/// stops before it writes anything.
#[test]
fn a_substituted_list_key_is_refused_and_nothing_is_sealed_to_it() {
    let Some(h) = harness() else { return };
    let email = "subst@example.org";
    let (mut a, hooks) = h.hostile_core("a");
    sign_up(&h, &mut a, email, PW).unwrap();
    let (mut b, _) = h.hostile_core("b");
    assert_eq!(enroll(&mut a, &mut b, email), Ok(EnrollProgress::Done));
    let wraps = count(&h, "SELECT count(*) FROM key_wraps");
    let entries = count(&h, "SELECT count(*) FROM log_entries");

    hooks.on_response(|path, body| {
        if is_list(path) {
            rewrite::<LogEntries>(body, |l| map_entries(l, substitute_added_key));
        }
    });
    assert_eq!(
        a.change_password(PW, NEW_PW),
        Err(proto(arg_proto::Error::BadSignature))
    );
    assert_eq!(count(&h, "SELECT count(*) FROM key_wraps"), wraps);
    assert_eq!(count(&h, "SELECT count(*) FROM log_entries"), entries);
    a.lock();
    assert_eq!(a.unlock(PW), Err(proto(arg_proto::Error::BadSignature)));
    assert_eq!(a.status().phase, Phase::Locked);

    // Served honestly again, the unchanged password opens it.
    hooks.clear();
    a.unlock(PW).unwrap();
}

/// Row 2: substituted keys in a relayed request (toward E) or offer (toward N). E's offer then
/// names a request N never made (`EnrollmentMismatch` on N). A substituted offer changes N's
/// code, since the SAS covers the offer (`SasMismatch`, M2 has only SAS mode).
#[test]
fn substituted_keys_in_relayed_enrollment_messages_are_caught() {
    let Some(h) = harness() else { return };
    let email = "relay@example.org";
    let (mut e, e_hooks) = h.hostile_core("e");
    sign_up(&h, &mut e, email, PW).unwrap();

    // The request as relayed to E carries another key. The server stores the hash of what it
    // showed E, so that E's offer passes its own check (as a hostile server's would).
    let other = arg_crypto::keys::SoftwareKeyPair::generate().unwrap();
    let other = PublicKey::new(other.public()).unwrap();
    let (rt, db) = (h.rt.clone(), h.db.clone());
    e_hooks.on_response(move |path, body| {
        if path.starts_with("/v1/enroll/") {
            rewrite::<EnrollmentView>(body, |v| {
                v.request.enc_pk = other;
                rt.block_on(async {
                    sqlx::query("UPDATE enrollments SET request_hash = $1 WHERE request_id = $2")
                        .bind(&v.request.request_hash().0[..])
                        .bind(&v.request.request_id.as_bytes()[..])
                        .execute(&db)
                        .await
                        .unwrap();
                });
            });
        }
    });
    let (mut n, _) = h.hostile_core("n");
    n.enroll_begin(email, PW).unwrap();
    let id = e.approve_requests().unwrap()[0].id.clone();
    e.approve_begin(&id, PW).unwrap();
    assert_eq!(
        n.enroll_status(),
        Err(proto(arg_proto::Error::EnrollmentMismatch))
    );
    assert_eq!(n.status().phase, Phase::NoAccount);
    e_hooks.clear();

    // The offer as relayed to N names another approver key.
    let (mut n, n_hooks) = h.hostile_core("n2");
    n_hooks.on_response(|path, body| {
        if path.starts_with("/v1/enroll/") {
            rewrite::<EnrollmentView>(body, |v| {
                if let Some(m) = v.offer.as_mut() {
                    m.offer.approver_key_hash = m.offer.request_hash;
                }
            });
        }
    });
    assert_eq!(
        to_code(&mut e, &mut n, email).map(|_| ()),
        Err(proto(arg_proto::Error::SasMismatch))
    );
}

/// Row 3: a wrap or handover the server made or replayed. A's wrap served to B fails the
/// recipient check; B's own wrap with a changed signature fails the signature check; B's
/// handover replayed into N's run fails N's `new_device_id` check (M2-16 (c)).
#[test]
fn wraps_and_handovers_the_server_made_or_replayed_are_refused() {
    let Some(h) = harness() else { return };
    let email = "wraps@example.org";
    let (mut a, _) = h.hostile_core("a");
    sign_up(&h, &mut a, email, PW).unwrap();
    let a_id = own_id(&mut a);

    let (mut b, b_hooks) = h.hostile_core("b");
    let handover: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
    let rec = handover.clone();
    b_hooks.on_response(move |path, body| {
        if path.starts_with("/v1/enroll/")
            && let Ok(v) = EnrollmentView::from_bytes(body)
            && let Some(x) = v.handover
        {
            *rec.lock().unwrap() = Some(x.into_vec());
        }
    });
    assert_eq!(enroll(&mut a, &mut b, email), Ok(EnrollProgress::Done));
    b.lock();

    let a_wrap: Vec<u8> = h.rt.block_on(async {
        sqlx::query_scalar("SELECT statement FROM key_wraps WHERE device_id = decode($1, 'hex')")
            .bind(&a_id)
            .fetch_one(&h.db)
            .await
            .unwrap()
    });
    b_hooks.on_response(move |path, body| {
        if path.starts_with("/v1/wraps/") {
            *body = LogEntries {
                entries: List::new(vec![Bytes::new(a_wrap.clone()).unwrap()]).unwrap(),
            }
            .to_bytes();
        }
    });
    assert_eq!(b.unlock(PW), Err(proto(arg_proto::Error::WrongRecipient)));
    b_hooks.on_response(|path, body| {
        if path.starts_with("/v1/wraps/") {
            rewrite::<LogEntries>(body, |l| map_entries(l, flip_last));
        }
    });
    assert_eq!(b.unlock(PW), Err(proto(arg_proto::Error::BadSignature)));
    assert_eq!(b.status().phase, Phase::Locked);
    b_hooks.clear();
    b.unlock(PW).unwrap();

    let old = handover.lock().unwrap().clone().expect("B's handover");
    let (mut n, n_hooks) = h.hostile_core("n");
    n_hooks.on_response(move |path, body| {
        if path.starts_with("/v1/enroll/") {
            rewrite::<EnrollmentView>(body, |v| {
                if v.handover.is_some() {
                    v.handover = Some(Bytes::new(old.clone()).unwrap());
                }
            });
        }
    });
    assert_eq!(
        enroll(&mut b, &mut n, email),
        Err(proto(arg_proto::Error::EnrollmentMismatch))
    );
    assert_ne!(n.status().phase, Phase::Unlocked);
}

/// Rows 4 and 5: a device list, generation or vault head older than a pinned one, and new
/// entries withheld from a device that has seen them: `RolledBack`. The server here kept the
/// old list and A's wrap of generation 1, and serves them after a kit replacement (a rotation
/// that keeps the password, so the old wrap still opens).
#[test]
fn older_lists_generations_and_vault_heads_are_rolled_back() {
    let Some(h) = harness() else { return };
    let email = "rollback@example.org";
    let (mut a, hooks) = h.hostile_core("a");
    sign_up(&h, &mut a, email, PW).unwrap();
    a.save_item(&note("one")).unwrap();

    let kept: Arc<Mutex<Answers>> = Arc::default();
    let rec = kept.clone();
    hooks.on_response(move |path, body| {
        if is_list(path) || path.starts_with("/v1/wraps/") {
            rec.lock().unwrap().push((path.to_string(), body.clone()));
        }
    });
    a.lock();
    a.unlock(PW).unwrap();
    hooks.clear();
    let new_kit = a.replace_kit().unwrap().to_string();
    let typed = groups(&new_kit, a.replace_kit_challenge().unwrap());
    let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
    assert!(a.replace_kit_confirm(&typed, PW).unwrap());
    a.lock();
    // The local copy, with its pins and anything not yet sent, must survive the attempts.
    let cache_key = std::fs::read(h.dir.join("a").join("cache.key")).unwrap();

    let old = kept.lock().unwrap().clone();
    hooks.on_response(move |path, body| {
        if let Some((_, b)) = old.iter().find(|(p, _)| p == path) {
            *body = b.clone();
        }
    });
    assert_eq!(a.unlock(PW), Err(proto(arg_proto::Error::RolledBack)));
    // The current list with its newest entry (generation 2) withheld, and the kept wrap.
    let n = list_len(&h);
    let old = kept.lock().unwrap().clone();
    hooks.on_response(move |path, body| {
        withhold(path, body, n - 1);
        if path.starts_with("/v1/wraps/")
            && let Some((_, b)) = old.iter().find(|(p, _)| p == path)
        {
            *body = b.clone();
        }
    });
    assert_eq!(a.unlock(PW), Err(proto(arg_proto::Error::RolledBack)));
    assert_eq!(a.status().phase, Phase::Locked);
    assert_eq!(
        std::fs::read(h.dir.join("a").join("cache.key")).unwrap(),
        cache_key
    );
    hooks.clear();
    a.unlock(PW).unwrap();
    a.save_item(&note("two")).unwrap();

    // A vault head older than the one N's handover pins: the newest vault entry withheld.
    let newest: Vec<u8> = h.rt.block_on(async {
        sqlx::query_scalar(
            "SELECT l.statement FROM log_entries l JOIN vaults v ON l.log_id = v.vault_id \
             ORDER BY l.seq DESC LIMIT 1",
        )
        .fetch_one(&h.db)
        .await
        .unwrap()
    });
    let (mut n, n_hooks) = h.hostile_core("n");
    n_hooks.on_response(move |path, body| {
        if path.starts_with("/v1/vaults/") {
            rewrite::<VaultLog>(body, |l| {
                let v = std::mem::take(&mut l.entries)
                    .into_vec()
                    .into_iter()
                    .filter(|e| e[..] != newest[..])
                    .collect();
                l.entries = List::new(v).unwrap();
            });
        }
    });
    assert_eq!(
        enroll(&mut a, &mut n, email),
        Err(proto(arg_proto::Error::RolledBack))
    );
    assert_eq!(n.status().phase, Phase::Locked);
}

/// M4 WP1 (03 section 2.2): the links to older account keys come beside the list, so the server
/// can now leave one out or send another. Neither opens, and neither makes the device throw away
/// its local copy, with its pins and what was not yet sent. The next unlock asks again.
#[test]
fn links_to_older_keys_that_the_server_keeps_back_or_changes() {
    let Some(h) = harness() else { return };
    let email = "links@example.org";
    let mut a = common::core_in(&h, "a");
    sign_up(&h, &mut a, email, PW).unwrap();
    let (mut b, hooks) = h.hostile_core("b");
    common::enroll(&mut a, &mut b, email, PW);
    // Something that only B has.
    h.set_offline(true);
    b.save_item(&note("not yet sent")).unwrap();
    h.set_offline(false);
    b.lock();
    // B's cache key is under generation 1. The password moves to generation 2.
    a.change_password(PW, NEW_PW).unwrap();
    let key_file = h.dir.join("b").join("cache.key");
    let before = std::fs::read(&key_file).unwrap();

    let links = |path: &str| path.starts_with("/v1/account/wraps");
    let asked = Arc::new(Mutex::new(0));
    let n = asked.clone();
    hooks.on_response(move |path, body| {
        if links(path) {
            *n.lock().unwrap() += 1;
            rewrite::<AccountKeyWrapsList>(body, |l| l.wraps = List::default());
        }
    });
    let kept_back = Err(proto(arg_proto::Error::BlobMissing));
    assert_eq!(b.unlock(NEW_PW), kept_back);
    assert_eq!(*asked.lock().unwrap(), 1);
    hooks.on_response(move |path, body| {
        if links(path) {
            rewrite::<AccountKeyWrapsList>(body, |l| {
                let mut v = std::mem::take(&mut l.wraps).into_vec();
                for w in &mut v {
                    let b = w.previous_wrap.as_mut().unwrap();
                    b.ciphertext = Bytes::new(flip_last(&b.ciphertext)).unwrap();
                }
                l.wraps = List::new(v).unwrap();
            });
        }
    });
    assert_eq!(b.unlock(NEW_PW), kept_back);
    assert_eq!(b.status().phase, Phase::Locked);
    assert_eq!(std::fs::read(&key_file).unwrap(), before);

    hooks.clear();
    b.unlock(NEW_PW).unwrap();
    assert_ne!(std::fs::read(&key_file).unwrap(), before);
    a.sync().unwrap();
    assert_eq!(local_titles(&mut a), ["not yet sent"]);
    // B holds the link now, and asks no more.
    let asked = Arc::new(Mutex::new(0));
    let n = asked.clone();
    hooks.on_response(move |path, _| {
        if links(path) {
            *n.lock().unwrap() += 1;
        }
    });
    b.lock();
    b.unlock(NEW_PW).unwrap();
    assert_eq!(*asked.lock().unwrap(), 0);
}

/// The same for what the Recovery Kit opens: another wrap than the list names is refused before
/// the kit's key touches it, and the recovery works once the server sends the right one.
#[test]
fn a_recovery_wrap_that_the_list_does_not_name_is_refused() {
    let Some(h) = harness() else { return };
    let mut a = common::core_in(&h, "a");
    let kit = sign_up(&h, &mut a, "kit-wrap@example.org", PW).unwrap();
    let (mut n, hooks) = h.hostile_core("n");
    hooks.on_response(|path, body| {
        if path == "/v1/recovery/wraps" {
            *body = flip_last(body);
        }
    });
    assert_eq!(
        n.recover_begin(&kit, None).unwrap_err(),
        proto(arg_proto::Error::HashMismatch)
    );
    assert_eq!(count(&h, "SELECT count(*) FROM recoveries"), 0);
    hooks.clear();
    n.recover_begin(&kit, None).unwrap();
}

/// Row 6: entries withheld from a device that has not seen them go unnoticed for a personal
/// account (OQ-11, decision 4). Row 7: a removed device T that the server keeps serving, with
/// its session, its old wraps and its removal withheld, cannot open generation `n+1` or
/// anything written after it. That the server deleted anything is unverifiable (06 section
/// 3.5).
#[test]
fn withheld_entries_and_a_removed_device_still_served() {
    let Some(h) = harness() else { return };
    let email = "withheld@example.org";
    let (mut a, _) = h.hostile_core("a");
    sign_up(&h, &mut a, email, PW).unwrap();
    a.save_item(&note("before")).unwrap();
    let (mut b, _) = h.hostile_core("b");
    assert_eq!(enroll(&mut a, &mut b, email), Ok(EnrollProgress::Done));
    b.sync().unwrap();
    let b_seen = list_len(&h);
    b.lock();
    drop(b);

    let (mut t, t_hooks) = h.hostile_core("t");
    assert_eq!(enroll(&mut a, &mut t, email), Ok(EnrollProgress::Done));
    t.sync().unwrap();
    assert_eq!(local_titles(&mut t), ["before"]);
    let t_seen = list_len(&h);
    let t_id = own_id(&mut t);

    // Row 6: B, restarted, is served its list without T's add_device.
    let (mut b, b_hooks) = h.hostile_core("b");
    b_hooks.on_response(move |path, body| withhold(path, body, b_seen));
    b.unlock(PW).unwrap();
    assert_eq!(b.devices().unwrap().len(), 2);
    assert_eq!(a.devices().unwrap().len(), 3);
    b.lock();

    // Row 7: the server keeps T's session and wraps, removes T, and serves T on.
    exec(
        &h,
        format!(
            "CREATE TABLE kept_sessions AS SELECT * FROM sessions \
                 WHERE device_id = decode('{t_id}', 'hex');
             CREATE TABLE kept_wraps AS SELECT * FROM key_wraps \
                 WHERE device_id = decode('{t_id}', 'hex');"
        ),
    );
    let out = a
        .remove_device(&t_id, RemoveReason::Lost, false, PW, None)
        .unwrap();
    assert!(out.rotated);
    a.save_item(&note("after")).unwrap();
    exec(
        &h,
        format!(
            "INSERT INTO sessions SELECT * FROM kept_sessions ON CONFLICT DO NOTHING;
             INSERT INTO key_wraps SELECT * FROM kept_wraps ON CONFLICT DO NOTHING;
             UPDATE devices SET active = true WHERE device_id = decode('{t_id}', 'hex');"
        ),
    );
    t_hooks.on_response(move |path, body| withhold(path, body, t_seen));
    // Everything a server can serve T: no wrap of generation 2 exists for it.
    assert_eq!(
        count(
            &h,
            &format!(
                "SELECT count(*) FROM key_wraps \
                 WHERE device_id = decode('{t_id}', 'hex') AND generation >= 2"
            )
        ),
        0
    );
    // T's vault entries name a list head it was never served.
    assert_eq!(t.sync(), Err(proto(arg_proto::Error::Pending)));
    assert_eq!(local_titles(&mut t), ["before"]);
}

fn now_ms() -> u64 {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    t.unwrap().as_millis() as u64
}

/// 03 section 3.4 (T-SRV-06): the server shows B a vault entry that names a list head it
/// withholds. The vault is held before the entry: what B has stays readable, edits wait, and
/// after 24 hours the user is told that data may be withheld. Neither a lock, nor a restart, nor
/// the server hiding the entry again starts the time anew; the missing list entry ends it.
#[test]
fn a_held_vault_warns_after_a_day() {
    const HOUR: u64 = 60 * 60 * 1000;
    let Some(h) = harness() else { return };
    let email = "held@example.org";
    let (mut a, _) = h.hostile_core("a");
    sign_up(&h, &mut a, email, PW).unwrap();
    a.save_item(&note("before")).unwrap();
    let (mut b, hooks) = h.hostile_core("b");
    assert_eq!(enroll(&mut a, &mut b, email), Ok(EnrollProgress::Done));
    b.sync().unwrap();
    assert_eq!(b.status().sync_problem, None);
    let b_seen = list_len(&h);

    // A third device joins, and A writes: the entry names the list head with it. A served list
    // resolves that at once, whatever prompts the sync.
    let (mut c, _) = h.hostile_core("c");
    assert_eq!(enroll(&mut a, &mut c, email), Ok(EnrollProgress::Done));
    a.save_item(&note("first")).unwrap();
    assert_eq!(b.sync(), Ok(SyncState::Synced));
    assert_eq!(local_titles(&mut b), ["before", "first"]);
    assert_eq!(b.status().sync_problem, None);

    // A removes C, which ends B's session. An unlock against the older list fails closed: B's
    // new wrap names a head the server withholds (01 section 3.2).
    let c_id = own_id(&mut c);
    a.remove_device(&c_id, RemoveReason::Lost, false, PW, None)
        .unwrap();
    a.save_item(&note("second")).unwrap();
    b.lock();
    hooks.on_response(move |path, body| withhold(path, body, b_seen + 1));
    let pending = Err(proto(arg_proto::Error::Pending));
    assert_eq!(b.unlock(PW), pending);
    hooks.clear();
    b.unlock(PW).unwrap();
    assert_eq!(local_titles(&mut b), ["before", "first", "second"]);

    // A fourth device joins, and the server withholds the list entry from B.
    let b_seen = list_len(&h);
    let (mut d, _) = h.hostile_core("d");
    assert_eq!(enroll(&mut a, &mut d, email), Ok(EnrollProgress::Done));
    a.save_item(&note("third")).unwrap();
    hooks.on_response(move |path, body| withhold(path, body, b_seen));
    let start = now_ms() - 25 * HOUR;
    let pending = Err(proto(arg_proto::Error::Pending));
    assert_eq!(b.sync_at(start), pending);
    let held = Some(SyncProblem::Held { since: start });
    assert_eq!(b.status().sync_problem, held);
    assert_eq!(local_titles(&mut b), ["before", "first", "second"]);
    // An edit waits in the queue; it is not an error.
    b.save_item(&note("from b")).unwrap();
    assert_eq!(b.status().sync, Some(SyncState::Pending));
    assert_eq!(b.status().queued, 1);
    // That sync ran at the real time, a day after the first.
    let withheld = Some(SyncProblem::Withheld { since: start });
    assert_eq!(b.status().sync_problem, withheld);

    // Through a lock and a restart. The unlock opens the vault as B last verified it.
    b.lock();
    assert_eq!(b.status().sync_problem, None);
    b.unlock(PW).unwrap();
    assert_eq!(b.status().sync_problem, withheld);
    b.lock();
    drop(b);
    let (mut b, hooks) = h.hostile_core("b");
    let hide_vault = |path: &str, body: &mut Vec<u8>| {
        if path.starts_with("/v1/vaults/") {
            rewrite::<VaultLog>(body, |l| {
                l.entries = List::default();
                l.blobs = List::default();
            });
        }
    };
    hooks.on_response(move |path, body| {
        withhold(path, body, b_seen);
        hide_vault(path, body);
    });
    h.set_offline(true);
    b.unlock(PW).unwrap();
    assert!(b.status().offline);
    assert_eq!(b.status().sync_problem, withheld);
    assert_eq!(
        local_titles(&mut b),
        ["before", "first", "from b", "second"]
    );
    b.lock();
    // The server hides the vault entry too.
    h.set_offline(false);
    b.unlock(PW).unwrap();
    assert_eq!(b.status().sync_problem, withheld);

    // The minute poll finds the list entry once it is served, and the vault follows.
    hooks.clear();
    b.notices().unwrap();
    assert_eq!(b.status().sync_problem, None);
    assert_eq!(b.status().sync, Some(SyncState::Synced));
    assert_eq!(
        local_titles(&mut b),
        ["before", "first", "from b", "second", "third"]
    );
}

/// 03 section 3.4: an invalid entry stops the log at the one before it, and the user is told,
/// also when nobody asked for the sync. A valid entry before it still counts: here the removal
/// of the device itself.
#[test]
fn data_that_fails_a_check_is_reported() {
    let Some(h) = harness() else { return };
    let email = "rejected@example.org";
    let (mut a, _) = h.hostile_core("a");
    sign_up(&h, &mut a, email, PW).unwrap();
    let (mut b, hooks) = h.hostile_core("b");
    assert_eq!(enroll(&mut a, &mut b, email), Ok(EnrollProgress::Done));
    a.save_item(&note("one")).unwrap();
    let spoil = |path: &str, body: &mut Vec<u8>| {
        if path.contains("/log?after=") {
            rewrite::<VaultLog>(body, |l| {
                let v = std::mem::take(&mut l.entries).into_vec().into_iter();
                let v = v.map(|e| Bytes::new(flip_last(&e)).unwrap()).collect();
                l.entries = List::new(v).unwrap();
            });
        }
    };
    hooks.on_response(spoil);
    let bad = Err(proto(arg_proto::Error::BadSignature));
    assert_eq!(b.on_push(None), bad);
    assert_eq!(b.status().sync_problem, Some(SyncProblem::Rejected));
    // An edit still waits safely.
    b.save_item(&note("two")).unwrap();
    assert_eq!(b.status().queued, 1);
    assert_eq!(b.status().sync_problem, Some(SyncProblem::Rejected));
    hooks.clear();
    b.on_push(None).unwrap();
    assert_eq!(b.status().sync_problem, None);
    assert_eq!(local_titles(&mut b), ["one", "two"]);

    // The device list: B's removal, then an entry with a bad signature.
    let b_id = own_id(&mut b);
    let seen = list_len(&h);
    exec(
        &h,
        format!(
            "CREATE TABLE kept AS SELECT * FROM sessions \
             WHERE device_id = decode('{b_id}', 'hex')"
        ),
    );
    a.remove_device(&b_id, RemoveReason::Lost, false, PW, None)
        .unwrap();
    assert!(list_len(&h) >= seen + 2, "the removal and its generation");
    exec(
        &h,
        format!(
            "INSERT INTO sessions SELECT * FROM kept ON CONFLICT DO NOTHING; \
             UPDATE devices SET active = true WHERE device_id = decode('{b_id}', 'hex')"
        ),
    );
    hooks.on_response(|path, body| {
        if is_list(path) {
            rewrite::<LogEntries>(body, |l| {
                let mut v = std::mem::take(&mut l.entries).into_vec();
                if v.len() > 1 {
                    let last = v.pop().unwrap();
                    v.push(Bytes::new(flip_last(&last)).unwrap());
                }
                l.entries = List::new(v).unwrap();
            });
        }
    });
    assert_eq!(b.on_push(None), Err(Error::DeviceRemoved));
    assert_eq!(b.status().phase, Phase::Wiped);
}

/// Rows 8 and 9: a forged hello (refused by the server, 02 section 3.13, H2), a forged open
/// (dropped by A), a waiting period the server cuts short (residual risk 7: nothing on the
/// client stops it) and a forged reset (refused by A, which does not wipe for it).
#[test]
fn forged_recovery_statements_and_a_shortened_waiting_period() {
    let Some(h) = harness() else { return };
    let email = "forged@example.org";
    let (mut a, a_hooks) = h.hostile_core("a");
    let kit = sign_up(&h, &mut a, email, PW).unwrap();
    a.save_item(&note("one")).unwrap();

    let (mut n, n_hooks) = h.hostile_core("n");
    // The hello's last field is the kit signature.
    n_hooks.on_request(|path, body| {
        if path == "/v1/recovery/hello" {
            *body = flip_last(body);
        }
    });
    assert_eq!(
        n.recover_begin(&kit, None).map(|p| p.state),
        Err(Error::Server(ErrorCode::Integrity))
    );
    n_hooks.clear();
    assert_eq!(
        n.recover_begin(&kit, None).unwrap().state,
        RecoverState::Waiting
    );

    a_hooks.on_response(|path, body| {
        if path == "/v1/recovery/requests" {
            rewrite::<RecoveryRequests>(body, |r| {
                let v = std::mem::take(&mut r.requests)
                    .into_vec()
                    .into_iter()
                    .map(|mut x| {
                        x.open = Bytes::new(flip_last(&x.open)).unwrap();
                        x
                    })
                    .collect();
                r.requests = List::new(v).unwrap();
            });
        }
    });
    assert!(a.recovery_requests().unwrap().is_empty());
    a_hooks.clear();
    assert_eq!(a.recovery_requests().unwrap().len(), 1);

    // The server ends the waiting period at once; N commits and A is removed.
    h.rt.block_on(async {
        sqlx::query("UPDATE recoveries SET end_time = 0 WHERE status = 1")
            .execute(&h.db)
            .await
            .unwrap();
    });
    assert_eq!(n.recover_status().unwrap().state, RecoverState::Ready);
    let new_kit = n.recover_kit().unwrap().to_string();
    let typed = groups(&new_kit, n.recover_kit_challenge().unwrap());
    let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
    assert!(n.recover_confirm_kit(&typed).unwrap());
    n.recover_finish(PW).unwrap();
    assert_eq!(n.status().phase, Phase::Unlocked);

    // The reset as served to A, with its signature changed.
    a_hooks.on_response(|path, body| {
        if is_list(path) {
            rewrite::<LogEntries>(body, |l| {
                let mut v = std::mem::take(&mut l.entries).into_vec();
                let last = v.pop().unwrap();
                v.push(Bytes::new(flip_last(&last)).unwrap());
                l.entries = List::new(v).unwrap();
            });
        }
    });
    assert_eq!(a.sync(), Err(proto(arg_proto::Error::BadSignature)));
    assert_ne!(a.status().phase, Phase::Wiped);
    a_hooks.clear();
    assert_eq!(a.sync(), Err(Error::DeviceRemoved));
    assert_eq!(a.status().phase, Phase::Wiped);
}

/// A device's ids and signing key, read from its files: what malware on it could use.
struct Signer {
    user: Id,
    device: Id,
    key: arg_platform::DeviceKey,
    sig_pk: PublicKey,
    /// The list's genesis hash.
    anchor: Hash,
    vault: Id,
}

impl Signer {
    fn of(h: &Harness, dir: &str) -> Self {
        let profile = std::fs::read(h.dir.join(dir).join("profile.arg")).unwrap();
        let r = &mut Reader::new(&profile);
        u16::decode(r).unwrap();
        Text::<64>::decode(r).unwrap();
        Text::<320>::decode(r).unwrap();
        let (user, device) = (Id::decode(r).unwrap(), Id::decode(r).unwrap());
        let storage = KeyStorage::decode(r).unwrap();
        let sig_ref = Bytes::<8192>::decode(r).unwrap();
        let sig_pk = PublicKey::decode(r).unwrap();
        Bytes::<8192>::decode(r).unwrap();
        PublicKey::decode(r).unwrap();
        let role = arg_platform::KeyRole::Signing;
        Self {
            user,
            device,
            key: arg_platform::DeviceKey::from_parts(storage, role, sig_ref.to_vec(), sig_pk),
            sig_pk,
            anchor: Hash::decode(r).unwrap(),
            vault: Id::decode(r).unwrap(),
        }
    }

    /// A signed entry of type `ty` at `chain`.
    fn entry(
        &self,
        h: &Harness,
        ty: StatementType,
        (counter, created_at): (u64, u64),
        chain: ChainLink,
        observed: HeadRef,
        payload: Vec<u8>,
    ) -> SignedStatement {
        let tbs = StatementTbs {
            suite: SUITE_S1,
            statement_type: ty.code(),
            signer_user_id: self.user,
            signer_device_id: self.device,
            signer_key_hash: self.sig_pk.key_hash(KeyUsage::DeviceSigning),
            signer_counter: counter,
            created_at,
            chain: Some(chain),
            observed_heads: Set::new(vec![observed]).unwrap(),
            payload: Bytes::new(payload).unwrap(),
        };
        SignedStatement::sign(tbs, |label, m| {
            Ok(h.platform.sign(&self.key, label, m).unwrap())
        })
        .unwrap()
    }
}

/// What a removed device keeps: its keys, and generation 1's account key, which it held in
/// memory (here opened with the kit). With them it signs a second genesis for the personal
/// vault, under a vault key it chose, placed before its removal.
fn forged_vault(h: &Harness, dir: &str, kit: &str) -> Vec<u8> {
    use arg_crypto::{Secret, kdf, reg};
    use arg_proto::keys::{
        AccountKeyRef, AccountKeyWraps, KeyRef, KeyWrapBody, RecoveryKeyRef, UserRef,
    };
    use arg_proto::keys::{VaultKeyRef, WrapBox, WrapContext, WrapKind};
    use arg_proto::types::AeadBox;
    use arg_proto::vault::{
        METADATA_BUCKETS, OwnerKind, VaultKeyCommitInput, VaultMetadataContext,
    };
    use arg_proto::vault::{VaultMetadataV1, VaultOwner, VaultPayload, pad};
    use std::num::NonZeroU32;

    let signer = Signer::of(h, dir);
    let (user, vault_id) = (signer.user, signer.vault);

    // AK_1 and AWK_1.
    let genesis: Vec<u8> = h.rt.block_on(async {
        sqlx::query_scalar("SELECT statement FROM log_entries WHERE log_id = $1 AND seq = 0")
            .bind(&user.as_bytes()[..])
            .fetch_one(&h.db)
            .await
            .unwrap()
    });
    let genesis = SignedStatement::from_bytes(&genesis).unwrap();
    let DeviceListPayload::Genesis { recovery_kit, .. } =
        DeviceListPayload::from_bytes(&genesis.tbs.payload).unwrap()
    else {
        panic!("no genesis")
    };
    let wraps: Vec<u8> = h.rt.block_on(async {
        sqlx::query_scalar(
            "SELECT wraps FROM account_key_wraps WHERE user_id = $1 AND generation = 1",
        )
        .bind(&user.as_bytes()[..])
        .fetch_one(&h.db)
        .await
        .unwrap()
    });
    let wraps = AccountKeyWraps::from_bytes(&wraps).unwrap();
    let rks = arg_proto::lifecycle::RecoveryKit::parse(kit).unwrap().rks;
    let user_ref = UserRef { user_id: user }.to_bytes();
    let kit_enc = kdf::derive_p256(reg::KDF_RECOVERY_ENC, rks.expose(), &user_ref).unwrap();
    let ak_ref = AccountKeyRef {
        user_id: user,
        generation: NonZeroU32::MIN,
    };
    let to_kit = WrapContext {
        wrap_kind: WrapKind::AkToRecoveryKit,
        wrapped: KeyRef::AccountKey(ak_ref.clone()),
        wrapping: KeyRef::RecoveryKey(RecoveryKeyRef {
            user_id: user,
            device_id: recovery_kit.slot_id,
            key_hash: recovery_kit.enc_pk.key_hash(KeyUsage::KitEncryption),
        }),
    };
    let ak = arg_crypto::hpke::open_software(
        reg::HPKE_AK_TO_RECOVERY_KIT,
        &kit_enc,
        &to_kit.to_bytes(),
        &wraps.recovery_wrap.to_crypto(),
    )
    .unwrap();
    let awk = kdf::derive32(reg::KDF_AK_WRAP, &ak, &[], &ak_ref.to_bytes()).unwrap();

    // The vault key of its choice, and the genesis.
    let vk = Secret::new([7u8; 32]);
    let vk_ref = VaultKeyRef {
        vault_id,
        version: NonZeroU32::MIN,
    };
    let commit = VaultKeyCommitInput {
        r#ref: vk_ref.clone(),
        vk: *vk.expose(),
    };
    let under_ak = WrapContext {
        wrap_kind: WrapKind::VaultKeyUnderAk,
        wrapped: KeyRef::VaultKey(vk_ref),
        wrapping: KeyRef::AccountKey(ak_ref),
    };
    let seal = |label, key: &Secret<32>, ctx: &[u8], pt: &[u8]| {
        arg_crypto::aead::seal_with_nonce(label, key, ctx, pt, [9; 24]).unwrap()
    };
    let wrap = seal(
        reg::AEAD_VAULT_KEY_UNDER_AK,
        &awk,
        &under_ak.to_bytes(),
        vk.expose(),
    );
    let owner = VaultOwner {
        owner_kind: OwnerKind::Personal,
        owner_id: user,
    };
    let metadata = VaultMetadataV1 {
        name: Text::new("Personal".into()).unwrap(),
        description: Text::new(String::new()).unwrap(),
    };
    let metadata_ctx = VaultMetadataContext {
        owner: owner.clone(),
        vault_id,
        metadata_version: 1,
        vk_version: 1,
    };
    let metadata = seal(
        reg::AEAD_VAULT_METADATA,
        &vk,
        &metadata_ctx.to_bytes(),
        &pad(&metadata.to_bytes(), &METADATA_BUCKETS).unwrap(),
    );
    let payload = VaultPayload::Genesis {
        owner,
        vk_commit: Hash(arg_crypto::hash::lh(
            reg::HASH_VAULT_KEY_COMMIT,
            &commit.to_bytes(),
        )),
        owner_wrap: Some(KeyWrapBody {
            context: under_ak,
            r#box: WrapBox::Aead(AeadBox::from_crypto(wrap).unwrap()),
        }),
        root_grant_id: None,
        metadata: AeadBox::from_crypto(metadata).unwrap(),
    };
    let link = ChainLink {
        log_kind: LogKind::VaultLog,
        log_id: vault_id,
        seq: 0,
        prev: Hash::ZERO,
    };
    let named = HeadRef {
        log_kind: LogKind::DeviceList,
        log_id: user,
        seq: 0,
        entry_hash: signer.anchor,
    };
    let at = (1 << 40, genesis.tbs.created_at);
    let ty = StatementType::VaultWrite;
    let entry = signer.entry(h, ty, at, link, named, payload.to_bytes());
    entry.to_bytes()
}

/// A `recovery_designation` entry signed with the keys of the device in `dir` and stored at the
/// list's head. No version of Arg makes one yet (M4), and no route of the server takes one.
fn designate(h: &Harness, dir: &str, action: DesignationAction) {
    let signer = Signer::of(h, dir);
    let list = i32::from(LogKind::DeviceList.code());
    let (seq, head): (i64, Vec<u8>) = h.rt.block_on(async {
        sqlx::query_as(
            "SELECT seq, entry_hash FROM log_entries WHERE log_kind = $1 AND log_id = $2
             ORDER BY seq DESC LIMIT 1",
        )
        .bind(list)
        .bind(&signer.user.as_bytes()[..])
        .fetch_one(&h.db)
        .await
        .unwrap()
    });
    let org = Id::new([5; 16]).unwrap();
    let payload = DeviceListPayload::RecoveryDesignation {
        action,
        org_id: org,
        roster_anchor: Hash([6; 32]),
        designee_user_id: Id::new([7; 16]).unwrap(),
        designee_anchor: Hash([8; 32]),
    };
    let link = ChainLink {
        log_kind: LogKind::DeviceList,
        log_id: signer.user,
        seq: seq as u64 + 1,
        prev: Hash(head.try_into().unwrap()),
    };
    let named = HeadRef {
        log_kind: LogKind::Roster,
        log_id: org,
        seq: 3,
        entry_hash: Hash([9; 32]),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let ty = StatementType::DeviceListEntry;
    let entry = signer.entry(h, ty, (now, now), link, named, payload.to_bytes());
    h.rt.block_on(async {
        sqlx::query(
            "INSERT INTO log_entries (log_kind, log_id, seq, entry_hash, signer, counter, statement)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(list)
        .bind(&signer.user.as_bytes()[..])
        .bind(seq + 1)
        .bind(&entry.tbs.statement_hash().0[..])
        .bind(&entry.tbs.signer_key_hash.0[..])
        .bind(now as i64)
        .bind(entry.to_bytes())
        .execute(&h.db)
        .await
        .unwrap()
    });
}

/// 06 section 3.15: whoever adds a recovery contact from one of the user's devices cannot do it
/// unseen. The other devices accept the entry, name the device that signed it, and go on.
#[test]
fn a_recovery_contact_from_another_device_is_announced() {
    let Some(h) = harness() else { return };
    let email = "contact@example.org";
    let (mut b, _) = h.hostile_core("b");
    sign_up(&h, &mut b, email, PW).unwrap();
    let (mut a, _) = h.hostile_core("a");
    assert_eq!(enroll(&mut b, &mut a, email), Ok(EnrollProgress::Done));
    let b_id = own_id(&mut b);
    let of = |c: &mut Core, kind| {
        let all = c.notices().unwrap();
        let first = all.first().map(|n| n.kind) == Some(kind);
        let mut found = all.into_iter().filter(|n| n.kind == kind);
        (found.next(), first)
    };

    designate(&h, "b", DesignationAction::Add);
    let (on_a, first) = of(&mut a, NoticeKind::RecoveryContactAdded);
    let on_a = on_a.expect("a notice");
    assert!(on_a.prominent && first && on_a.active && !on_a.by_this_device);
    assert!(!on_a.server_reported && on_a.at > 0);
    assert_eq!(on_a.by.as_deref(), Some(b_id.as_str()));
    let on_b = of(&mut b, NoticeKind::RecoveryContactAdded).0.unwrap();
    assert!(on_b.by_this_device && !on_b.prominent);

    // Once removed, both are listed and neither stands out.
    designate(&h, "b", DesignationAction::Remove);
    let gone = of(&mut a, NoticeKind::RecoveryContactRemoved).0.unwrap();
    assert!(!gone.prominent && !gone.by_this_device);
    assert!(
        !of(&mut a, NoticeKind::RecoveryContactAdded)
            .0
            .unwrap()
            .prominent
    );

    // The list goes on after them, on the devices and on the server.
    a.save_item(&note("Kept")).unwrap();
    a.remove_device(&b_id, RemoveReason::Retired, false, PW, None)
        .unwrap();
    a.lock();
    a.unlock(PW).unwrap();
    assert_eq!(local_titles(&mut a), ["Kept"]);
}

/// A fingerprint is the whole key hash (03 section 2.7), and both devices show the same one.
#[test]
fn devices_show_whole_fingerprints() {
    let Some(h) = harness() else { return };
    let email = "fingerprint@example.org";
    let (mut b, _) = h.hostile_core("b");
    sign_up(&h, &mut b, email, PW).unwrap();
    let (mut a, _) = h.hostile_core("a");
    assert_eq!(enroll(&mut b, &mut a, email), Ok(EnrollProgress::Done));
    let shown = |c: &mut Core, id: &str| {
        let d = c.devices().unwrap().into_iter().find(|d| d.id == id);
        d.unwrap().fingerprint
    };
    let (a_id, b_id) = (own_id(&mut a), own_id(&mut b));
    for (dir, id) in [("a", &a_id), ("b", &b_id)] {
        let hash = Signer::of(&h, dir).sig_pk.key_hash(KeyUsage::DeviceSigning);
        let whole: String = hash.0.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(shown(&mut a, id).replace(' ', ""), whole);
        assert_eq!(shown(&mut b, id), shown(&mut a, id));
    }
}

/// Serves `entries` as the whole vault log.
fn serve_vault(hooks: &common::Hooks, entries: Vec<Vec<u8>>) {
    hooks.on_response(move |path, body| {
        if !path.starts_with("/v1/vaults/") {
            return;
        }
        let after = path
            .split("after=")
            .nth(1)
            .and_then(|k| k.parse::<usize>().ok());
        let rest = entries.iter().skip(after.map_or(0, |k| k + 1));
        let rest: Vec<_> = rest.map(|e| Bytes::new(e.clone()).unwrap()).collect();
        rewrite::<VaultLog>(body, |l| l.entries = List::new(rest).unwrap());
    });
}

/// 06 section 3.4.5, step 4: the vault head of the handover is a minimum, at the first unlock and
/// at every later one.
#[test]
fn a_vault_older_than_the_handover_is_refused_at_every_unlock() {
    let Some(h) = harness() else { return };
    let email = "minimum@example.org";
    let (mut b, _) = h.hostile_core("b");
    sign_up(&h, &mut b, email, PW).unwrap();
    b.save_item(&note("Kept")).unwrap();
    let genesis: Vec<u8> = h.rt.block_on(async {
        sqlx::query_scalar("SELECT statement FROM log_entries WHERE seq = 0 AND log_kind = 3")
            .fetch_one(&h.db)
            .await
            .unwrap()
    });
    let (mut a, hooks) = h.hostile_core("a");
    serve_vault(&hooks, vec![genesis]);
    let old = Err(proto(arg_proto::Error::RolledBack));
    assert_eq!(enroll(&mut b, &mut a, email).map(|_| ()), old);
    assert_eq!(a.unlock(PW), old);
    assert_eq!(a.status().phase, Phase::Locked);
    hooks.clear();
    a.unlock(PW).unwrap();
    assert_eq!(local_titles(&mut a), ["Kept"]);
}

/// 05 section 3.16: a device that lost its cache takes back only the vault it had, not one that
/// a removed device made with the keys it kept and the server serves under the same id.
#[test]
fn a_vault_forged_by_a_removed_device_is_refused() {
    let Some(h) = harness() else { return };
    let email = "forged@example.org";
    let (mut b, _) = h.hostile_core("b");
    let kit = sign_up(&h, &mut b, email, PW).unwrap();
    let (mut a, hooks) = h.hostile_core("a");
    assert_eq!(enroll(&mut b, &mut a, email), Ok(EnrollProgress::Done));
    b.save_item(&note("Kept")).unwrap();
    let b_id = own_id(&mut b);
    a.remove_device(&b_id, RemoveReason::Lost, false, PW, None)
        .unwrap();
    a.lock();
    for f in ["cache.sqlite", "cache.key"] {
        std::fs::remove_file(h.dir.join("a").join(f)).unwrap();
    }
    serve_vault(&hooks, vec![forged_vault(&h, "b", &kit)]);
    assert_eq!(a.unlock(PW), Err(proto(arg_proto::Error::Fork)));
    assert_eq!(a.status().phase, Phase::Locked);
    // Served honestly again, the real vault opens.
    hooks.clear();
    a.unlock(PW).unwrap();
    assert_eq!(local_titles(&mut a), ["Kept"]);

    // A profile from before it kept the pin (format 1) takes the pin from the cache.
    let profile = h.dir.join("a").join("profile.arg");
    let pinned = std::fs::read(&profile).unwrap();
    // Format 3 ends with the list of pins: its length, and here one head without a mark.
    let mut old = pinned[..pinned.len() - (4 + 58 + 1)].to_vec();
    old[..2].copy_from_slice(&[0, 1]);
    let reopen = |a: arg_core::Core, unpinned: bool| {
        drop(a);
        if unpinned {
            std::fs::write(&profile, &old).unwrap();
        }
        h.hostile_core("a")
    };
    a.lock();
    let (mut a, _) = reopen(a, true);
    a.unlock(PW).unwrap();
    let now = std::fs::read(&profile).unwrap();
    assert_eq!((now.len(), &now[..2]), (pinned.len(), &pinned[..2]));
    // Without cache and pin only a vault that a device active now vouches for is taken: not the
    // forged one, but the one the remover fenced.
    a.lock();
    let (mut a, hooks) = reopen(a, true);
    for f in ["cache.sqlite", "cache.key"] {
        std::fs::remove_file(h.dir.join("a").join(f)).unwrap();
    }
    serve_vault(&hooks, vec![forged_vault(&h, "b", &kit)]);
    assert_eq!(a.unlock(PW), Err(proto(arg_proto::Error::Unauthorized)));
    hooks.clear();
    a.unlock(PW).unwrap();
    assert_eq!(local_titles(&mut a), ["Kept"]);
}

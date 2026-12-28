//! WP5 (DESIGN section 9): the personal vault end to end against the server: items, history,
//! the trash, restart and cache rebuild, the offline queue, rebase, the clipboard, auto-lock
//! and import.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arg_core::{
    Clipboard, Core, Error, Field, FieldDraft, FieldKind, FieldValue, ImportFormat, InputClock,
    ItemDraft, ItemKind, Phase, RemoveReason, SecretEdit, SyncProblem, SyncState, SystemEvent,
    TotpEdit, UrlMatch, UrlView,
};
use arg_proto::transport::VaultLog;
use arg_proto::{Bytes, Decode, Encode, List};
use common::{core_in, enroll, harness, sign_up};
use zeroize::Zeroizing;

const PW: &str = "a fine horse battery staple";

fn z(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_string())
}

fn login(title: &str, user: &str, pw: &str) -> ItemDraft {
    let mut d = ItemDraft::new(ItemKind::Login, title);
    d.username = user.into();
    d.password = SecretEdit::Set(z(pw));
    d.urls = vec![UrlView {
        url: format!("https://{}.example/login", title.to_lowercase()),
        matching: UrlMatch::Origin,
    }];
    d.totp = TotpEdit::Set(z("otpauth://totp/X:ann?secret=JBSWY3DPEHPK3PXP&issuer=X"));
    d.tags = vec!["work".into()];
    d.fields = vec![FieldDraft {
        name: "PIN".into(),
        kind: FieldKind::Hidden,
        value: FieldValue::Value(z("4321")),
    }];
    d
}

#[test]
fn items_history_trash_restart_and_rebuild() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "v1@example.org", PW).unwrap();
    assert_eq!(core.vault_name().unwrap(), "Personal");

    let (bank, v1) = core.save_item(&login("Bank", "ann", "pw-one")).unwrap();
    assert_eq!(v1, 1);
    let mut note = ItemDraft::new(ItemKind::Note, "Wifi");
    note.notes = "router in the hall".into();
    let (wifi, _) = core.save_item(&note).unwrap();
    assert_eq!(core.status().sync, Some(SyncState::Synced));

    // The view never carries a secret value.
    let view = core.get_item(&bank).unwrap();
    assert!(view.password_present);
    assert_eq!(view.fields[0].value, None);
    assert_eq!(view.urls[0].url, "https://bank.example/login");
    assert_eq!(
        &*core.reveal_field(&bank, Field::Password).unwrap(),
        "pw-one"
    );
    assert_eq!(
        &*core.reveal_field(&bank, Field::Custom(0)).unwrap(),
        "4321"
    );
    let (code, left) = core.totp_code(&bank).unwrap();
    assert_eq!(code.len(), 6);
    assert!((1..=30).contains(&left));

    // Search, then an update that keeps the secrets the UI never saw.
    assert_eq!(core.list_items("bank.example", false).unwrap().len(), 1);
    assert_eq!(core.list_items("", false).unwrap().len(), 2);
    let mut d = login("Bank", "ann2", "");
    d.id = Some(bank.clone());
    d.base_version = view.version;
    d.password = SecretEdit::Keep;
    d.totp = TotpEdit::Keep;
    d.fields[0].value = FieldValue::KeepFrom(0);
    assert_eq!(core.save_item(&d).unwrap().1, 2);
    assert_eq!(
        &*core.reveal_field(&bank, Field::Password).unwrap(),
        "pw-one"
    );
    assert_eq!(
        &*core.reveal_field(&bank, Field::Custom(0)).unwrap(),
        "4321"
    );
    let mut d2 = d.clone();
    d2.base_version = 2;
    d2.password = SecretEdit::Set(z("pw-two"));
    core.save_item(&d2).unwrap();

    // History, then restoring version 1 as version 4.
    let hist = core.item_history(&bank).unwrap();
    assert_eq!(
        hist.iter().map(|e| e.version).collect::<Vec<_>>(),
        [3, 2, 1]
    );
    assert!(hist[0].current && hist.iter().all(|e| e.available));
    assert_eq!(core.restore_version(&bank, 1).unwrap(), 4);
    assert_eq!(
        &*core.reveal_field(&bank, Field::Password).unwrap(),
        "pw-one"
    );
    assert_eq!(core.get_item(&bank).unwrap().username, "ann");

    // Trash and restore.
    assert_eq!(core.delete_item(&wifi).unwrap(), 2);
    assert_eq!(core.list_items("", false).unwrap().len(), 1);
    assert_eq!(core.list_items("", true).unwrap()[0].title, "Wifi");
    assert_eq!(
        core.save_item(&{
            let mut n = note.clone();
            n.id = Some(wifi.clone());
            n.base_version = 1;
            n
        }),
        Err(Error::Protocol(arg_proto::Error::ItemStateInvalid))
    );
    assert_eq!(core.restore_item(&wifi).unwrap(), 3);
    assert_eq!(core.get_item(&wifi).unwrap().notes, "router in the hall");

    // A restart replays the cache; a lost cache is rebuilt from the server.
    core.lock();
    assert_eq!(core.list_items("", false), Err(Error::Locked));
    drop(core);
    let mut core = h.core();
    core.unlock(PW).unwrap();
    assert_eq!(core.list_items("", false).unwrap().len(), 2);
    core.lock();
    drop(core);
    for f in ["cache.sqlite", "cache.key"] {
        std::fs::remove_file(h.dir.join(f)).unwrap();
    }
    let mut core = h.core();
    core.unlock(PW).unwrap();
    let all = core.list_items("", false).unwrap();
    assert_eq!(
        all.iter().map(|s| s.title.as_str()).collect::<Vec<_>>(),
        ["Bank", "Wifi"]
    );
    assert_eq!(
        &*core.reveal_field(&bank, Field::Password).unwrap(),
        "pw-one"
    );
    assert_eq!(core.item_history(&bank).unwrap().len(), 4);
    assert!(
        !core.status().clone_alert,
        "a rebuild fetches own statements silently"
    );
}

#[test]
fn offline_edits_wait_in_the_queue() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "v2@example.org", PW).unwrap();
    h.set_offline(true);
    let (id, v) = core.save_item(&login("Mail", "bo", "secret-1")).unwrap();
    assert_eq!(v, 1);
    let st = core.status();
    assert_eq!((st.sync, st.queued), (Some(SyncState::Pending), 1));
    assert_eq!(
        &*core.reveal_field(&id, Field::Password).unwrap(),
        "secret-1"
    );
    // The queue survives a lock and a local unlock (02 section 3.9); the next online unlock
    // pushes it.
    core.lock();
    core.unlock(PW).unwrap();
    assert!(core.status().offline);
    assert_eq!(core.status().queued, 1);
    core.lock();
    h.set_offline(false);
    core.unlock(PW).unwrap();
    let st = core.status();
    assert_eq!((st.sync, st.queued), (Some(SyncState::Synced), 0));
    // It reached the server: a rebuilt cache has it.
    core.lock();
    drop(core);
    std::fs::remove_file(h.dir.join("cache.key")).unwrap();
    let mut core = h.core();
    core.unlock(PW).unwrap();
    assert_eq!(
        &*core.reveal_field(&id, Field::Password).unwrap(),
        "secret-1"
    );

    // Offline again: an edit, then sync() once the server is back.
    h.set_offline(true);
    let mut d = login("Mail", "bo", "secret-2");
    d.id = Some(id.clone());
    d.base_version = 1;
    assert_eq!(core.save_item(&d).unwrap().1, 2);
    assert_eq!(core.sync(), Err(Error::Unreachable));
    h.set_offline(false);
    assert_eq!(core.sync().unwrap(), SyncState::Synced);
}

/// A copy of the profile writes first (a second writer under the same device key, as after a
/// restore). The original's queued edit is rebased over it, keeps the password the copy
/// rotated (05 section 3.7), and the original raises the clone alert (section 3.13).
#[test]
fn rebase_carries_a_rotated_password_and_detects_the_copy() {
    let Some(h) = harness() else { return };
    let mut a = h.core();
    sign_up(&h, &mut a, "v3@example.org", PW).unwrap();
    let (id, _) = a.save_item(&login("Shop", "cy", "old-pw")).unwrap();
    a.lock();
    drop(a);
    let copy = h.dir.with_extension("copy");
    std::fs::create_dir_all(&copy).unwrap();
    for f in std::fs::read_dir(&h.dir).unwrap() {
        let f = f.unwrap();
        std::fs::copy(f.path(), copy.join(f.file_name())).unwrap();
    }

    let mut a = h.core();
    a.unlock(PW).unwrap();
    h.set_offline(true);
    let mut edit = login("Shop", "cy", "");
    edit.id = Some(id.clone());
    edit.base_version = 1;
    edit.password = SecretEdit::Keep;
    edit.totp = TotpEdit::Keep;
    edit.fields[0].value = FieldValue::KeepFrom(0);
    edit.notes = "edited offline".into();
    a.save_item(&edit).unwrap();

    h.set_offline(false);
    let mut b = h.core_at(&copy);
    b.unlock(PW).unwrap();
    let mut rotate = login("Shop", "cy", "new-pw");
    rotate.id = Some(id.clone());
    rotate.base_version = 1;
    rotate.totp = TotpEdit::Keep;
    rotate.fields[0].value = FieldValue::KeepFrom(0);
    b.save_item(&rotate).unwrap();

    assert_eq!(a.sync().unwrap(), SyncState::Synced);
    let v = a.get_item(&id).unwrap();
    assert_eq!(
        (v.version, v.notes.as_str(), v.conflicted),
        (3, "edited offline", true)
    );
    assert_eq!(&*a.reveal_field(&id, Field::Password).unwrap(), "new-pw");
    assert!(a.status().clone_alert);
    // Windows does not delete a file that is still open: close the copy's cache first.
    drop(b);
    std::fs::remove_dir_all(&copy).unwrap();
}

/// An edit of `id` as the page sends it: the version it shows, and only `f`'s changes.
fn edit(core: &mut Core, id: &str, f: impl FnOnce(&mut ItemDraft)) -> u64 {
    let v = core.get_item(id).unwrap();
    let mut d = ItemDraft::new(v.kind, &v.title);
    d.id = Some(id.to_string());
    d.base_version = v.version;
    d.username = v.username;
    d.urls = v.urls;
    d.tags = v.tags;
    d.notes = v.notes;
    d.password = SecretEdit::Keep;
    d.totp = TotpEdit::Keep;
    d.fields = v
        .fields
        .iter()
        .enumerate()
        .map(|(i, x)| FieldDraft {
            name: x.name.clone(),
            kind: x.kind,
            value: FieldValue::KeepFrom(i),
        })
        .collect();
    f(&mut d);
    core.save_item(&d).unwrap().1
}

fn password(core: &mut Core, id: &str) -> String {
    core.reveal_field(id, Field::Password).unwrap().to_string()
}

/// 05 section 3.7: a password that another device changed is never reverted by edits that did
/// not touch it, however many of them wait, and however often they are rebased.
#[test]
fn rebase_keeps_a_changed_password_through_every_queued_edit() {
    let Some(h) = harness() else { return };
    let email = "v5@example.org";
    let (mut a, hooks) = h.hostile_core("a");
    sign_up(&h, &mut a, email, PW).unwrap();
    let (id, _) = a.save_item(&login("Shop", "cy", "one")).unwrap();
    let mut b = core_in(&h, "b");
    enroll(&mut a, &mut b, email, PW);

    // Two edits of the notes wait on A while B changes the password.
    h.set_offline(true);
    edit(&mut a, &id, |d| d.notes = "first".into());
    edit(&mut a, &id, |d| d.notes = "second".into());
    h.set_offline(false);
    edit(&mut b, &id, |d| d.password = SecretEdit::Set(z("two")));
    assert_eq!(a.sync().unwrap(), SyncState::Synced);
    assert_eq!(password(&mut a, &id), "two");
    let v = a.get_item(&id).unwrap();
    assert_eq!((v.notes.as_str(), v.version), ("second", 4));
    assert!(v.conflicted, "A's edits were made without seeing B's");
    b.sync().unwrap();
    assert_eq!(password(&mut b, &id), "two");

    // One edit, rebased twice: the server refuses A's first push, and B writes in between.
    h.set_offline(true);
    edit(&mut a, &id, |d| d.notes = "third".into());
    h.set_offline(false);
    edit(&mut b, &id, |d| d.password = SecretEdit::Set(z("three")));
    hooks.on_request(|path, body| {
        if path.ends_with("/log") {
            body.clear();
        }
    });
    a.sync().unwrap_err();
    assert_eq!(password(&mut a, &id), "three");
    edit(&mut b, &id, |d| d.password = SecretEdit::Set(z("four")));
    hooks.clear();
    assert_eq!(a.sync().unwrap(), SyncState::Synced);
    assert_eq!(password(&mut a, &id), "four");
    assert_eq!(a.get_item(&id).unwrap().notes, "third");
    b.sync().unwrap();
    assert_eq!(password(&mut b, &id), "four");

    // An edit that does change the password keeps the user's own.
    h.set_offline(true);
    edit(&mut a, &id, |d| d.password = SecretEdit::Set(z("mine")));
    edit(&mut a, &id, |d| d.notes = "fourth".into());
    h.set_offline(false);
    edit(&mut b, &id, |d| d.password = SecretEdit::Set(z("five")));
    assert_eq!(a.sync().unwrap(), SyncState::Synced);
    assert_eq!(password(&mut a, &id), "mine");
}

/// A pull that stops partway (the connection broke, or an entry failed its check) shows what
/// arrived before it. An item's content and its version move together, so an edit never
/// overwrites a change the user could not see.
#[test]
fn a_pull_that_stops_partway_shows_what_arrived() {
    let Some(h) = harness() else { return };
    let email = "v6@example.org";
    let mut a = core_in(&h, "a");
    sign_up(&h, &mut a, email, PW).unwrap();
    let (id, _) = a.save_item(&login("Shop", "cy", "one")).unwrap();
    let (mut b, hooks) = h.hostile_core("b");
    enroll(&mut a, &mut b, email, PW);
    assert_eq!(password(&mut b, &id), "one");

    // The connection breaks after the first page.
    edit(&mut a, &id, |d| d.password = SecretEdit::Set(z("two")));
    let pages = Mutex::new(0);
    hooks.on_response(move |path, body| {
        if path.contains("/log?after=") {
            let mut n = pages.lock().unwrap();
            *n += 1;
            if *n == 2 {
                body.push(0);
            }
        }
    });
    assert_eq!(b.sync(), Err(Error::Unreachable));
    assert_eq!(b.get_item(&id).unwrap().version, 2);
    assert_eq!(password(&mut b, &id), "two");
    hooks.clear();
    b.sync().unwrap();

    // The second of two new entries fails its signature check.
    edit(&mut a, &id, |d| d.password = SecretEdit::Set(z("three")));
    a.save_item(&ItemDraft::new(ItemKind::Note, "later"))
        .unwrap();
    hooks.on_response(|path, body| {
        if path.contains("/log?after=")
            && let Ok(mut l) = VaultLog::from_bytes(body)
        {
            let mut v = std::mem::take(&mut l.entries).into_vec();
            if let Some(last) = v.pop() {
                let mut e = last.into_vec();
                let n = e.len();
                e[n - 1] ^= 1;
                v.push(Bytes::new(e).unwrap());
            }
            l.entries = List::new(v).unwrap();
            *body = l.to_bytes();
        }
    });
    assert_eq!(
        b.sync(),
        Err(Error::Protocol(arg_proto::Error::BadSignature))
    );
    assert_eq!(b.get_item(&id).unwrap().version, 3);
    assert_eq!(password(&mut b, &id), "three");
    // An edit made now builds on it.
    hooks.clear();
    edit(&mut b, &id, |d| d.notes = "from b".into());
    assert_eq!(password(&mut b, &id), "three");
    a.sync().unwrap();
    assert_eq!(password(&mut a, &id), "three");
}

/// 05 section 3.5, step 5: content that the server leaves out keeps nothing else back. The item
/// is hidden, the user is told, and every pull asks for it again.
#[test]
fn content_the_server_leaves_out_is_asked_for_again() {
    let Some(h) = harness() else { return };
    let email = "v9@example.org";
    let mut a = core_in(&h, "a");
    sign_up(&h, &mut a, email, PW).unwrap();
    let (id, _) = a.save_item(&login("Shop", "cy", "one")).unwrap();
    let (mut b, hooks) = h.hostile_core("b");
    enroll(&mut a, &mut b, email, PW);
    edit(&mut a, &id, |d| d.password = SecretEdit::Set(z("two")));
    let note = |t: &str| ItemDraft::new(ItemKind::Note, t);
    a.save_item(&note("Later")).unwrap();

    // Every answer lacks the first content it should have: the login's.
    hooks.on_response(|path, body| {
        if path.contains("/log?after=")
            && let Ok(mut l) = VaultLog::from_bytes(body)
        {
            let v = std::mem::take(&mut l.blobs).into_vec();
            l.blobs = List::new(v.into_iter().skip(1).collect()).unwrap();
            *body = l.to_bytes();
        }
    });
    let hidden = |b: &mut Core, titles: &[&str]| {
        assert_eq!(b.status().sync_problem, Some(SyncProblem::Incomplete));
        assert_eq!(b.get_item(&id), Err(Error::NotFound));
        let shown = b.list_items("", false).unwrap();
        assert_eq!(
            shown.iter().map(|s| &s.title[..]).collect::<Vec<_>>(),
            titles
        );
    };
    assert_eq!(b.sync(), Ok(SyncState::Synced));
    hidden(&mut b, &["Later"]);
    // Changes still reach the server, and the vault still opens, online and offline.
    b.save_item(&note("From b")).unwrap();
    assert_eq!(b.status().queued, 0);
    b.lock();
    b.unlock(PW).unwrap();
    hidden(&mut b, &["From b", "Later"]);
    b.lock();
    h.set_offline(true);
    b.unlock(PW).unwrap();
    hidden(&mut b, &["From b", "Later"]);
    b.lock();
    h.set_offline(false);
    b.unlock(PW).unwrap();
    // A backup would lack the item without saying so.
    let file = h.dir.join("backup.json");
    assert_eq!(
        b.export(PW, &file),
        Err(Error::Protocol(arg_proto::Error::BlobMissing))
    );
    assert!(!file.exists());

    // The server gives it: the minute's check is enough.
    hooks.clear();
    b.notices().unwrap();
    assert_eq!(b.status().sync_problem, None);
    assert_eq!(password(&mut b, &id), "two");
    assert_eq!(b.export(PW, &file).unwrap().items, 3);
}

/// 05 section 3.7: a write made without seeing another one leaves a mark until the user
/// dismisses it, and blocks nothing. A write that needs the user's decision says so.
#[test]
fn conflict_marks_are_dismissed_and_waiting_writes_are_decided() {
    let Some(h) = harness() else { return };
    let email = "v10@example.org";
    let mut a = core_in(&h, "a");
    sign_up(&h, &mut a, email, PW).unwrap();
    let (id, _) = a.save_item(&login("Shop", "cy", "one")).unwrap();
    let mut b = core_in(&h, "b");
    enroll(&mut a, &mut b, email, PW);
    let shown = |c: &mut Core, id: &str| {
        let v = c.get_item(id).unwrap();
        let s = c.list_items("", v.deleted).unwrap();
        assert_eq!(s[0].conflicted, v.conflicted);
        (v.conflicted, v.waiting, v.notes)
    };
    let mark = |a: &mut Core, b: &mut Core, notes: &str| {
        h.set_offline(true);
        edit(a, &id, |d| d.notes = notes.into());
        h.set_offline(false);
        b.sync().unwrap();
        edit(b, &id, |d| d.username = format!("before {notes}"));
        a.sync().unwrap();
    };
    assert_eq!(a.resolve_conflict(&id, true), Err(Error::NotFound));
    mark(&mut a, &mut b, "x");
    assert_eq!(shown(&mut a, &id), (true, false, "x".into()));
    b.sync().unwrap();
    assert_eq!(shown(&mut b, &id), (true, false, "x".into()));
    a.resolve_conflict(&id, true).unwrap();
    assert_eq!(shown(&mut a, &id), (false, false, "x".into()));
    a.lock();
    a.unlock(PW).unwrap();
    assert_eq!(shown(&mut a, &id), (false, false, "x".into()));
    // An edit is possible while the mark stands, and clears it. The next conflict marks again.
    edit(&mut b, &id, |d| d.notes = "y".into());
    assert_eq!(shown(&mut b, &id), (false, false, "y".into()));
    a.sync().unwrap();
    mark(&mut a, &mut b, "z");
    assert_eq!(shown(&mut a, &id), (true, false, "z".into()));

    // Deleted elsewhere while an edit waits: the user decides (here: keep the edit).
    h.set_offline(true);
    edit(&mut a, &id, |d| d.notes = "kept".into());
    h.set_offline(false);
    b.sync().unwrap();
    b.delete_item(&id).unwrap();
    a.sync().unwrap();
    assert_eq!(shown(&mut a, &id), (true, true, "kept".into()));
    a.resolve_conflict(&id, true).unwrap();
    assert_eq!(shown(&mut a, &id), (false, false, "kept".into()));
    assert_eq!(a.status().sync, Some(SyncState::Synced));

    // Changed elsewhere while a delete waits: the item shows the change the user has not seen,
    // and dropping the delete keeps it.
    b.sync().unwrap();
    h.set_offline(true);
    a.delete_item(&id).unwrap();
    h.set_offline(false);
    edit(&mut b, &id, |d| d.password = SecretEdit::Set(z("two")));
    a.sync().unwrap();
    assert_eq!(shown(&mut a, &id), (true, true, "kept".into()));
    assert_eq!(password(&mut a, &id), "two");
    a.resolve_conflict(&id, false).unwrap();
    assert_eq!(shown(&mut a, &id), (false, false, "kept".into()));
    assert_eq!(password(&mut a, &id), "two");
    assert!(a.list_items("", true).unwrap().is_empty());
}

/// A write whose answer was lost: the server stored it, so it comes back with the next pull
/// and leaves the queue. It is neither sent twice nor taken for a conflict.
#[test]
fn a_push_whose_answer_is_lost_is_not_sent_again() {
    let Some(h) = harness() else { return };
    let (mut a, hooks) = h.hostile_core("a");
    sign_up(&h, &mut a, "v9@example.org", PW).unwrap();
    let lost = |a: &mut Core, f: &mut dyn FnMut(&mut Core)| {
        hooks.lose_answer("/log");
        f(a);
        assert_eq!(a.status().sync, Some(SyncState::Pending));
        assert_eq!(a.sync().unwrap(), SyncState::Synced);
        assert_eq!(a.status().queued, 0);
    };
    let mut id = String::new();
    lost(&mut a, &mut |a| {
        id = a.save_item(&login("Shop", "cy", "one")).unwrap().0;
    });
    lost(&mut a, &mut |a| {
        edit(a, &id, |d| d.password = SecretEdit::Set(z("two")));
    });
    let v = a.get_item(&id).unwrap();
    assert_eq!((v.version, v.conflicted), (2, false));
    assert_eq!(password(&mut a, &id), "two");
    lost(&mut a, &mut |a| {
        a.delete_item(&id).unwrap();
    });
    assert_eq!(a.list_items("", true).unwrap().len(), 1);
    a.restore_item(&id).unwrap();
    assert_eq!(password(&mut a, &id), "two");
    // The same after a restart, and with a second edit behind the one that was stored.
    hooks.lose_answer("/log");
    edit(&mut a, &id, |d| d.password = SecretEdit::Set(z("three")));
    h.set_offline(true);
    edit(&mut a, &id, |d| d.notes = "later".into());
    h.set_offline(false);
    a.lock();
    a.unlock(PW).unwrap();
    let v = a.get_item(&id).unwrap();
    assert_eq!((v.notes.as_str(), v.conflicted), ("later", false));
    assert_eq!(password(&mut a, &id), "three");
    assert_eq!(a.status().sync, Some(SyncState::Synced));
}

/// 05 section 3.10: a device that receives another's vault-key rotation opens the new key at
/// once and can write under it.
#[test]
fn a_rotated_vault_key_opens_at_once() {
    let Some(h) = harness() else { return };
    let email = "v7@example.org";
    let mut a = core_in(&h, "a");
    sign_up(&h, &mut a, email, PW).unwrap();
    let (id, _) = a.save_item(&login("Shop", "cy", "one")).unwrap();
    let mut b = core_in(&h, "b");
    enroll(&mut a, &mut b, email, PW);
    b.lock();
    let mut c = core_in(&h, "c");
    enroll(&mut a, &mut c, email, PW);
    let c_id = c
        .devices()
        .unwrap()
        .into_iter()
        .find(|d| d.this_device)
        .unwrap()
        .id;
    let out = a
        .remove_device(&c_id, RemoveReason::Lost, false, PW, None)
        .unwrap();
    assert!(out.rotated);
    b.unlock(PW).unwrap();
    edit(&mut b, &id, |d| d.notes = "after the rotation".into());
    assert_eq!(b.status().sync, Some(SyncState::Synced));
}

#[derive(Clone, Default)]
struct FakeClipboard(Arc<Mutex<(Option<String>, u64)>>);

impl Clipboard for FakeClipboard {
    fn write_secret(&mut self, text: &str) -> Result<u64, Error> {
        let mut g = self.0.lock().unwrap();
        g.1 += 1;
        g.0 = Some(text.to_string());
        Ok(g.1)
    }
    fn holds(&mut self, token: u64) -> bool {
        self.0.lock().unwrap().1 == token
    }
    fn clear(&mut self) {
        let mut g = self.0.lock().unwrap();
        g.0 = None;
        g.1 += 1;
    }
}

#[test]
fn clipboard_clears_and_idle_locks() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "v4@example.org", PW).unwrap();
    let (id, _) = core.save_item(&login("Git", "dee", "pw-git")).unwrap();
    assert_eq!(
        core.copy_field(&id, Field::Password),
        Err(Error::Unsupported)
    );
    let clip = FakeClipboard::default();
    core.set_clipboard(Box::new(clip.clone()));

    let t0 = Instant::now();
    core.note_activity_at(t0);
    core.copy_field(&id, Field::Password).unwrap();
    assert_eq!(clip.0.lock().unwrap().0.as_deref(), Some("pw-git"));
    core.tick_at(t0 + Duration::from_secs(29));
    assert!(clip.0.lock().unwrap().0.is_some());
    core.tick_at(t0 + Duration::from_secs(31));
    assert!(clip.0.lock().unwrap().0.is_none(), "cleared after 30 s");

    // Not cleared if the user copied something else meanwhile.
    core.copy_field(&id, Field::Username).unwrap();
    {
        let mut g = clip.0.lock().unwrap();
        g.0 = Some("user's own text".into());
        g.1 += 1;
    }
    core.tick_at(Instant::now() + Duration::from_secs(31));
    assert_eq!(clip.0.lock().unwrap().0.as_deref(), Some("user's own text"));

    // Idle: ten minutes without input to Arg.
    let t1 = Instant::now();
    core.note_activity_at(t1);
    core.tick_at(t1 + Duration::from_secs(599));
    assert_eq!(core.status().phase, Phase::Unlocked);
    core.tick_at(t1 + Duration::from_secs(600));
    assert_eq!(core.status().phase, Phase::Locked);

    // Lock triggers; a copied value is cleared at lock.
    core.unlock(PW).unwrap();
    core.copy_field(&id, Field::Password).unwrap();
    core.system_event(SystemEvent::ScreenLock);
    assert_eq!(core.status().phase, Phase::Locked);
    assert!(clip.0.lock().unwrap().0.is_none());

    let mut s = core.settings_get();
    s.idle_lock_minutes = 0;
    assert_eq!(core.settings_set(s), Err(Error::InvalidInput));
    s.idle_lock_minutes = 2;
    core.settings_set(s).unwrap();
    assert_eq!(h.core().settings_get().idle_lock_minutes, 2);
}

/// How long ago the computer was used, as the test sets it.
#[derive(Clone, Default)]
struct FakeClock(Arc<Mutex<Option<Duration>>>);

impl InputClock for FakeClock {
    fn since_input(&mut self) -> Option<Duration> {
        *self.0.lock().unwrap()
    }
}

/// Use of any program keeps Arg unlocked (DESIGN section 4.6), unless the user wants only use of
/// Arg to count or the system does not say.
#[test]
fn use_of_the_computer_keeps_arg_unlocked() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "v9@example.org", PW).unwrap();
    let clock = FakeClock::default();
    core.set_input_clock(Box::new(clock.clone()));
    // Whether Arg locks: the last input to it and to the computer were that many seconds ago.
    let mut locks = |arg: u64, computer: Option<u64>, only_arg_counts: bool| {
        let mut s = core.settings_get();
        s.only_arg_counts = only_arg_counts;
        core.settings_set(s).unwrap();
        let t0 = Instant::now();
        core.note_activity_at(t0);
        *clock.0.lock().unwrap() = computer.map(Duration::from_secs);
        assert_eq!(core.status().sees_input, computer.is_some());
        core.tick_at(t0 + Duration::from_secs(arg));
        let locked = core.status().phase == Phase::Locked;
        if locked {
            core.unlock(PW).unwrap();
        }
        locked
    };
    assert!(!locks(600, Some(0), false));
    assert!(!locks(36_000, Some(599), false));
    assert!(locks(600, Some(600), false));
    // A fill counts as use of Arg, although nobody typed.
    assert!(!locks(599, Some(36_000), false));
    // The stricter rule, by choice and where the system does not say.
    assert!(locks(600, Some(0), true));
    assert!(!locks(599, Some(0), true));
    assert!(locks(600, None, false));
}

/// Only input to Arg restarts the idle timer (DESIGN section 4.6): not the server's pushes, a
/// background sync or the one-time code that an open item refreshes every second.
#[test]
fn background_work_does_not_keep_arg_unlocked() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "v8@example.org", PW).unwrap();
    let (id, _) = core.save_item(&login("Git", "dee", "pw-git")).unwrap();
    let t0 = Instant::now();
    core.note_activity_at(t0);
    core.on_push(None).unwrap();
    core.totp_code(&id).unwrap();
    core.sync().unwrap();
    core.notices().unwrap();
    core.tick_at(t0 + Duration::from_secs(600));
    assert_eq!(core.status().phase, Phase::Locked);
}

#[test]
fn import_bitwarden_json() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "v5@example.org", PW).unwrap();
    let file = h.dir.with_extension("bitwarden.json");
    let mut items = Vec::new();
    for i in 0..70 {
        items.push(format!(
            r#"{{"type":1,"name":"Site {i}","login":{{"username":"u{i}","password":"p{i}","uris":[{{"uri":"https://s{i}.example"}}]}}}}"#
        ));
    }
    items.push(r#"{"type":2,"name":"","notes":""}"#.into());
    std::fs::write(
        &file,
        format!(r#"{{"encrypted":false,"items":[{}]}}"#, items.join(",")),
    )
    .unwrap();
    let s = core.import(ImportFormat::BitwardenJson, &file).unwrap();
    assert_eq!((s.imported, s.skipped, s.changed), (70, 1, 0));
    assert_eq!(core.status().queued, 0);
    let list = core.list_items("s42.example", false).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(
        &*core.reveal_field(&list[0].id, Field::Password).unwrap(),
        "p42"
    );
    std::fs::remove_file(&file).unwrap();
    assert_eq!(
        core.import(ImportFormat::BitwardenJson, &file),
        Err(Error::NotFound)
    );
}

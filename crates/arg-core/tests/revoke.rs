//! M2 WP6's exit tests (docs/m2/DESIGN.md sections 1 and 9): device removal (06 section 3.5)
//! with fences and the covering generation, the removed device's wipe (3.14), and the timing
//! test: T online with a push stream is refused, verifies its removal and wipes within 5 s.

mod common;

use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use arg_core::{
    ApproveProgress, Config, Core, EnrollProgress, Error, ItemDraft, ItemKind, Keys, NoticeKind,
    Phase, RemoveReason, Request, Response, Transport,
};
use arg_proto::Decode;
use arg_proto::envelope::SignedStatement;
use arg_proto::transport::{ErrorCode, ErrorResponse};
use arg_proto::vault::{VaultEntryType, VaultPayload};
use axum::body::{Body, HttpBody};
use axum::extract::ConnectInfo;
use common::{Harness, InProcess, groups, harness, sign_up};
use tower::ServiceExt;

const PW: &str = "a fine horse battery staple";
const NEW_PW: &str = "another fine horse battery";

fn note(title: &str) -> ItemDraft {
    ItemDraft::new(ItemKind::Note, title)
}

fn titles(core: &mut Core) -> Vec<String> {
    core.sync().unwrap();
    let mut t: Vec<String> = core
        .list_items("", false)
        .unwrap()
        .into_iter()
        .map(|s| s.title)
        .collect();
    t.sort();
    t
}

/// Records the error code of every refused response.
struct Recording {
    inner: InProcess,
    refusals: Arc<Mutex<Vec<ErrorCode>>>,
}

impl Transport for Recording {
    fn send(&self, req: Request) -> Result<Response, Error> {
        let r = self.inner.send(req)?;
        if !(200..300).contains(&r.status)
            && let Ok(e) = ErrorResponse::from_bytes(&r.body)
        {
            self.refusals.lock().unwrap().push(e.code);
        }
        Ok(r)
    }
}

fn dir_of(h: &Harness, name: &str) -> std::path::PathBuf {
    let dir = h.dir.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A core on `name`'s directory whose refusals are recorded.
fn recorded_core(h: &Harness, name: &str) -> (Core, Arc<Mutex<Vec<ErrorCode>>>) {
    let refusals = Arc::new(Mutex::new(Vec::new()));
    let core = Core::new(
        Config {
            data_dir: dir_of(h, name),
            ..h.config()
        },
        Box::new(Recording {
            inner: h.transport(),
            refusals: refusals.clone(),
        }),
        Keys::Fixed(h.platform.clone()),
    )
    .unwrap();
    (core, refusals)
}

/// `n` enrolls through `e` (06 section 3.4, SAS mode).
fn enroll(e: &mut Core, n: &mut Core, email: &str) {
    assert_eq!(
        n.enroll_begin(email, PW).unwrap(),
        EnrollProgress::WaitingForApprover
    );
    let r = e.approve_requests().unwrap();
    assert_eq!(r.len(), 1);
    let id = r[0].id.clone();
    e.approve_begin(&id, PW).unwrap();
    assert_eq!(
        e.approve_status(&id).unwrap(),
        ApproveProgress::WaitingForCode
    );
    assert_eq!(n.enroll_status().unwrap(), EnrollProgress::EnterCode);
    let ApproveProgress::ShowCode(code) = e.approve_status(&id).unwrap() else {
        panic!("no code");
    };
    n.enroll_enter_code(&code).unwrap();
    assert_eq!(e.approve_confirm(&id).unwrap(), ApproveProgress::Done);
    assert_eq!(n.enroll_status().unwrap(), EnrollProgress::Done);
    assert_eq!(n.status().phase, Phase::Unlocked);
}

fn own_id(c: &mut Core) -> String {
    let d = c.devices().unwrap();
    d.into_iter().find(|d| d.this_device).unwrap().id
}

/// What a wipe leaves: only the removal record (and app settings).
fn assert_wiped(dir: &Path) {
    for f in std::fs::read_dir(dir).unwrap() {
        let name = f.unwrap().file_name().into_string().unwrap();
        assert!(
            name == "removed" || name.starts_with("settings"),
            "{name} survived the wipe"
        );
    }
}

/// The types of the entries in the server's only vault log.
fn vault_log(h: &Harness) -> Vec<VaultEntryType> {
    let entries: Vec<Vec<u8>> = h.rt.block_on(async {
        sqlx::query_scalar("SELECT statement FROM log_entries WHERE log_kind = 3 ORDER BY seq")
            .fetch_all(&h.db)
            .await
            .unwrap()
    });
    entries
        .iter()
        .map(|s| {
            let s = SignedStatement::from_bytes(s).unwrap();
            VaultPayload::from_bytes(&s.tbs.payload)
                .unwrap()
                .entry_type()
        })
        .collect()
}

fn wraps_to(h: &Harness, device: &str) -> i64 {
    let id: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&device[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    h.rt.block_on(async {
        sqlx::query_scalar("SELECT count(*) FROM key_wraps WHERE device_id = $1")
            .bind(id)
            .fetch_one(&h.db)
            .await
            .unwrap()
    })
}

/// Plays the app's push loop for `t` (DESIGN section 4.7): the stream's events, and its end,
/// go to `on_push` until the core reports the removal. Sends `()` once the stream is open,
/// then the instant of the wipe.
fn push_loop(
    h: &Harness,
    mut t: Core,
    ready: mpsc::Sender<()>,
) -> (Core, Instant, Result<(), Error>) {
    let req = t.push_request().unwrap();
    let mut b = axum::http::Request::builder()
        .method(req.method)
        .uri(&req.path);
    for (k, v) in &req.headers {
        b = b.header(*k, v);
    }
    let mut r = b.body(Body::from(req.body)).unwrap();
    r.extensions_mut()
        .insert(ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))));
    let resp = h.rt.block_on(h.app.clone().oneshot(r)).unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    ready.send(()).unwrap();
    loop {
        let frame = h.rt.block_on(std::future::poll_fn(|cx| {
            Pin::new(&mut body).poll_frame(cx)
        }));
        let data = match frame {
            Some(Ok(f)) => match f.into_data() {
                Ok(bytes) => String::from_utf8_lossy(&bytes)
                    .lines()
                    .find_map(|l| l.strip_prefix("data:").map(|d| d.trim().to_string())),
                Err(_) => continue,
            },
            _ => None,
        };
        let ended = data.is_none();
        let r = t.on_push(data.as_deref());
        if t.status().phase == Phase::Wiped {
            return (t, Instant::now(), r);
        }
        assert!(!ended, "the stream ended without a removal: {r:?}");
    }
}

#[test]
fn an_online_device_is_refused_verifies_its_removal_and_wipes_within_five_seconds() {
    let Some(h) = harness() else { return };
    let email = "revoke@example.org";
    let mut r = h.core();
    sign_up(&h, &mut r, email, PW).unwrap();
    r.save_item(&note("before")).unwrap();
    let (mut t, refusals) = recorded_core(&h, "t");
    enroll(&mut r, &mut t, email);
    assert_eq!(titles(&mut t), ["before"]);
    let r_id = own_id(&mut r);
    let t_id = own_id(&mut t);
    assert_eq!(r.devices().unwrap().len(), 2);
    assert_eq!(wraps_to(&h, &t_id), 1);

    // T holds its push stream open in another thread, as the app does.
    let (ready_tx, ready_rx) = mpsc::channel();
    let watcher = std::thread::scope(|s| {
        let w = s.spawn(|| push_loop(&h, t, ready_tx));
        ready_rx.recv_timeout(Duration::from_secs(30)).unwrap();
        let start = Instant::now();
        let out = r
            .remove_device(&t_id, RemoveReason::Retired, false, PW, None)
            .unwrap();
        let removed_at = Instant::now();
        let (t, wiped_at, result) = w.join().unwrap();
        (start, removed_at, out, t, wiped_at, result)
    });
    let (start, removed_at, out, t, wiped_at, result) = watcher;
    let elapsed = wiped_at.saturating_duration_since(start);
    eprintln!(
        "revocation timing (loopback): wiped {elapsed:?} after remove_device began; \
         remove_device with re-registration took {:?}",
        removed_at - start
    );
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");

    // T: refused by the server, verified, wiped, and says who removed it.
    assert_eq!(result, Err(Error::DeviceRemoved));
    assert!(
        refusals
            .lock()
            .unwrap()
            .contains(&ErrorCode::DeviceNotActive)
    );
    let s = t.status();
    assert_eq!(s.phase, Phase::Wiped);
    let removal = s.removal.unwrap();
    assert_eq!(removal.by, r_id);
    drop(t);
    assert_wiped(&h.dir.join("t"));
    assert_eq!(wraps_to(&h, &t_id), 0);
    // After a restart it still says so, and can start again.
    let mut t = h.core_at(&h.dir.join("t"));
    assert_eq!(t.status().phase, Phase::Wiped);
    assert_eq!(t.status().removal.unwrap().by, r_id);
    t.signup_begin("someone-else@example.org").unwrap();
    assert_eq!(t.status().phase, Phase::SigningUp);

    // R: the removal is covered, the vault key rotated, and the account works on.
    assert_eq!(out.removed, std::slice::from_ref(&t_id));
    assert!(out.rotated && !out.kit_replacement_required);
    assert!(out.exposed.is_empty());
    assert!(!r.status().rotation_pending);
    assert_eq!(r.devices().unwrap().len(), 1);
    r.save_item(&note("after")).unwrap();
    assert_eq!(titles(&mut r), ["after", "before"]);
    r.lock();
    let mut r = h.core();
    r.unlock(PW).unwrap();
    assert_eq!(titles(&mut r), ["after", "before"]);
}

#[test]
fn losing_the_first_device_waits_for_the_kit_and_the_lost_device_wipes() {
    let Some(h) = harness() else { return };
    let email = "lost@example.org";
    // A signs up, so the kit's introducer is A.
    let (mut a, _) = recorded_core(&h, "a");
    sign_up(&h, &mut a, email, PW).unwrap();
    a.save_item(&note("secret")).unwrap();
    let mut b = h.core_at(&dir_of(&h, "b"));
    enroll(&mut a, &mut b, email);
    let a_id = own_id(&mut a);
    let b_id = own_id(&mut b);

    let p = b.removal_preview(&a_id).unwrap();
    assert!(p.kit_introduced);
    // B was added by A, but this device is never in the set it removes.
    assert!(p.introduced.is_empty());
    assert_eq!(p.device.added_by, None);
    let out = b
        .remove_device(&a_id, RemoveReason::Lost, false, PW, Some(NEW_PW))
        .unwrap();
    assert_eq!(out.removed, [a_id]);
    assert!(!out.rotated && out.kit_replacement_required);
    assert_eq!(out.exposed.len(), 1);
    // The fence stands and writes wait for the rotation (01 section 3.5, rule 4).
    assert!(b.status().rotation_pending);
    assert!(b.save_item(&note("new")).is_err());
    // The password did not change; the next unlock tries to cover the removal and cannot.
    b.lock();
    let mut b = h.core_at(&h.dir.join("b"));
    b.unlock(PW).unwrap();
    assert!(b.status().rotation_pending);
    assert_eq!(titles(&mut b), ["secret"]);

    // A, still unlocked without a push stream: its next sync is refused, and it wipes.
    assert_eq!(a.sync(), Err(Error::DeviceRemoved));
    assert_eq!(a.status().phase, Phase::Wiped);
    assert_eq!(a.status().removal.unwrap().by, b_id);
    drop(a);
    assert_wiped(&h.dir.join("a"));
}

#[test]
fn compromise_removes_the_devices_it_added_and_changes_the_password() {
    let Some(h) = harness() else { return };
    let email = "chain@example.org";
    let mut a = h.core();
    sign_up(&h, &mut a, email, PW).unwrap();
    a.save_item(&note("one")).unwrap();
    let mut b = h.core_at(&dir_of(&h, "b"));
    enroll(&mut a, &mut b, email);
    let mut c = h.core_at(&dir_of(&h, "c"));
    enroll(&mut b, &mut c, email);
    let b_id = own_id(&mut b);
    let c_id = own_id(&mut c);

    let p = a.removal_preview(&b_id).unwrap();
    assert!(!p.kit_introduced);
    assert_eq!(p.introduced.len(), 1);
    assert_eq!(p.introduced[0].id, c_id);
    assert_eq!(p.introduced[0].added_by.as_deref(), Some(b_id.as_str()));
    let out = a
        .remove_device(&b_id, RemoveReason::Retired, true, PW, Some(NEW_PW))
        .unwrap();
    let mut removed = out.removed.clone();
    removed.sort();
    let mut want = vec![b_id, c_id];
    want.sort();
    assert_eq!(removed, want);
    assert!(out.rotated);
    assert_eq!(out.exposed.len(), 1);
    assert_eq!(a.devices().unwrap().len(), 1);
    assert_eq!(b.sync(), Err(Error::DeviceRemoved));
    assert_eq!(c.sync(), Err(Error::DeviceRemoved));

    // The new password is the one that works now.
    a.lock();
    let mut a = h.core();
    assert_eq!(a.unlock(PW), Err(Error::AuthFailed));
    a.unlock(NEW_PW).unwrap();
    a.save_item(&note("two")).unwrap();
    assert_eq!(titles(&mut a), ["one", "two"]);
}

#[test]
fn a_device_that_removes_itself_wipes_and_another_covers_it_at_its_next_unlock() {
    let Some(h) = harness() else { return };
    let email = "self@example.org";
    let mut a = h.core();
    sign_up(&h, &mut a, email, PW).unwrap();
    a.save_item(&note("kept")).unwrap();
    let mut b = h.core_at(&dir_of(&h, "b"));
    enroll(&mut a, &mut b, email);
    let b_id = own_id(&mut b);

    let out = b
        .remove_device(&b_id, RemoveReason::Retired, false, PW, None)
        .unwrap();
    assert_eq!(out.removed, std::slice::from_ref(&b_id));
    assert!(!out.rotated);
    assert_eq!(b.status().phase, Phase::Wiped);
    assert_eq!(b.status().removal.unwrap().by, b_id);
    drop(b);
    assert_wiped(&h.dir.join("b"));

    // A sees the removal uncovered; its next password entry fences and rotates.
    assert_eq!(a.devices().unwrap().len(), 1);
    assert!(a.status().rotation_pending);
    a.lock();
    let mut a = h.core();
    a.unlock(PW).unwrap();
    assert!(!a.status().rotation_pending);
    a.save_item(&note("new")).unwrap();
    assert_eq!(titles(&mut a), ["kept", "new"]);
}

/// Each removal is fenced by itself, also while an earlier one still waits for its generation
/// (05 section 3.15, item 1).
#[test]
fn every_removal_is_fenced() {
    let Some(h) = harness() else { return };
    let email = "fences@example.org";
    let (mut a, hooks) = h.hostile_core("a");
    sign_up(&h, &mut a, email, PW).unwrap();
    let mut b = h.core_at(&dir_of(&h, "b"));
    enroll(&mut a, &mut b, email);
    let mut c = h.core_at(&dir_of(&h, "c"));
    enroll(&mut a, &mut c, email);

    // The connection drops before the first removal's generation.
    let offline = h.offline.clone();
    hooks.on_response(move |path, _| {
        if path.ends_with("/log") {
            offline.store(true, Ordering::SeqCst);
        }
    });
    let b_id = own_id(&mut b);
    assert_eq!(
        a.remove_device(&b_id, RemoveReason::Retired, false, PW, None),
        Err(Error::Unreachable)
    );
    hooks.clear();
    h.set_offline(false);
    assert!(a.status().rotation_pending);
    let c_id = own_id(&mut c);
    a.remove_device(&c_id, RemoveReason::Retired, false, PW, None)
        .unwrap();
    use VaultEntryType::{Genesis, Notice, RotateVaultKey};
    assert_eq!(vault_log(&h), [Genesis, Notice, Notice, RotateVaultKey]);
    assert!(!a.status().rotation_pending);
}

/// The connection drops between the new generation and the vault's rotation. Until the vault key
/// is rotated no content write is valid, so the next unlock has to finish the job (05 section
/// 3.11), on any device, and the next sync if the app stays unlocked.
#[test]
fn a_rotation_cut_short_is_finished_later() {
    let Some(h) = harness() else { return };
    let email = "cut@example.org";
    let (mut a, hooks) = h.hostile_core("a");
    sign_up(&h, &mut a, email, PW).unwrap();
    a.save_item(&note("kept")).unwrap();
    let mut b = h.core_at(&dir_of(&h, "b"));
    enroll(&mut a, &mut b, email);
    let mut c = h.core_at(&dir_of(&h, "c"));
    enroll(&mut a, &mut c, email);

    // The server's answer to the new generation is lost: fenced, covered, not rotated.
    let b_id = own_id(&mut b);
    hooks.lose_answer("/v1/register/commit");
    assert_eq!(
        a.remove_device(&b_id, RemoveReason::Retired, false, PW, None),
        Err(Error::Unreachable)
    );
    // Another device finishes it at its next unlock.
    c.lock();
    c.unlock(PW).unwrap();
    assert!(!c.status().rotation_pending);
    c.save_item(&note("from c")).unwrap();
    assert_eq!(c.status().queued, 0);
    a.lock();
    a.unlock(PW).unwrap();
    assert_eq!(titles(&mut a), ["from c", "kept"]);

    // The generation is stored, the login after it fails: the session is gone, the unlock
    // finishes the rest.
    let c_id = own_id(&mut c);
    let offline = h.offline.clone();
    hooks.on_response(move |path, _| {
        if path.ends_with("/v1/register/commit") {
            offline.store(true, Ordering::SeqCst);
        }
    });
    assert_eq!(
        a.remove_device(&c_id, RemoveReason::Retired, false, PW, None),
        Err(Error::Unreachable)
    );
    hooks.clear();
    h.set_offline(false);
    a.lock();
    a.unlock(PW).unwrap();
    a.save_item(&note("last")).unwrap();
    assert_eq!(a.status().queued, 0);
    assert_eq!(titles(&mut a), ["from c", "kept", "last"]);

    // A password change cut short before the re-wrap.
    hooks.lose_answer("/v1/register/commit");
    assert_eq!(a.change_password(PW, NEW_PW), Err(Error::Unreachable));
    a.lock();
    a.unlock(NEW_PW).unwrap();
    assert_eq!(vault_log(&h).last(), Some(&VaultEntryType::RewrapVaultKey));
    a.save_item(&note("later")).unwrap();
    assert_eq!(titles(&mut a), ["from c", "kept", "last", "later"]);
}

/// The names of the active devices, in the order added.
fn device_names(c: &mut Core) -> Vec<Option<String>> {
    c.sync().unwrap();
    let d = c.devices().unwrap();
    d.into_iter().map(|d| d.name).collect()
}

fn named(names: &[&str]) -> Vec<Option<String>> {
    let name = |n: &&str| (!n.is_empty()).then(|| n.to_string());
    names.iter().map(name).collect()
}

/// 05 section 2.2, rule 8: every device of the user shows the names, next to the ids, and no
/// list shows the item that holds them.
#[test]
fn a_device_has_the_same_name_on_every_device() {
    let Some(h) = harness() else { return };
    let email = "names@example.org";
    let mut a = h.core_at(&dir_of(&h, "a"));
    sign_up(&h, &mut a, email, PW).unwrap();
    let mut b = h.core_at(&dir_of(&h, "b"));
    enroll(&mut a, &mut b, email);
    let (a_id, b_id) = (own_id(&mut a), own_id(&mut b));
    assert_eq!(device_names(&mut a), named(&["", ""]));

    // Each adds to what the other wrote, without a sync in between.
    a.rename_device(&b_id, "  Work laptop ").unwrap();
    b.rename_device(&a_id, "Home").unwrap();
    assert_eq!(device_names(&mut a), named(&["Home", "Work laptop"]));
    assert_eq!(device_names(&mut b), named(&["Home", "Work laptop"]));
    a.rename_device(&b_id, "").unwrap();
    assert_eq!(device_names(&mut b), named(&["Home", ""]));
    a.rename_device(&b_id, "Laptop").unwrap();

    // Refused: another account's or no device, and what is not a name.
    let none = arg_proto::Id::new([7; 16]).unwrap().to_string();
    assert_eq!(a.rename_device(&none, "x"), Err(Error::NotFound));
    assert_eq!(a.rename_device("x", "x"), Err(Error::NotFound));
    let long = "x".repeat(65);
    assert_eq!(a.rename_device(&a_id, &long), Err(Error::InvalidInput));
    assert_eq!(a.rename_device(&a_id, "a\nb"), Err(Error::InvalidInput));

    // Nothing shows the item, and nobody else can make one.
    a.save_item(&note("Mine")).unwrap();
    for query in ["", "device", "laptop", "arg:"] {
        let found = a.list_items(query, false).unwrap();
        assert_eq!(found.len(), usize::from(query.is_empty()), "{query}");
    }
    assert!(a.list_items("", true).unwrap().is_empty());
    let file = h.dir.join("export.json");
    assert_eq!(a.export(PW, &file).unwrap().items, 1);
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("Mine") && !text.contains("Laptop"));
    let mut d = note("Device names");
    d.tags = vec!["arg:device-names".into()];
    assert_eq!(a.save_item(&d), Err(Error::InvalidInput));

    // They are there after a restart, and gone while Arg is locked.
    a.lock();
    assert_eq!(a.rename_device(&a_id, "x"), Err(Error::Locked));
    drop(a);
    let mut a = h.core_at(&h.dir.join("a"));
    a.unlock(PW).unwrap();
    assert_eq!(device_names(&mut a), named(&["Home", "Laptop"]));

    // The notices have them too, after the removal of the device as well.
    let about_b = |c: &mut Core, kind| {
        let n = c.notices().unwrap();
        let n = n.into_iter().find(|n| n.kind == kind).unwrap();
        assert_eq!(n.device.as_deref(), Some(b_id.as_str()));
        (n.device_name, n.by_name)
    };
    let both = (Some("Laptop".into()), Some("Home".into()));
    assert_eq!(about_b(&mut a, NoticeKind::DeviceAdded), both);
    let preview = a.removal_preview(&b_id).unwrap();
    assert_eq!(preview.device.name.as_deref(), Some("Laptop"));
    let out = a
        .remove_device(&b_id, RemoveReason::Lost, false, PW, Some(NEW_PW))
        .unwrap();
    // The names are no password to change.
    assert_eq!(out.exposed.len(), 1);
    assert_eq!(about_b(&mut a, NoticeKind::DeviceRemoved), both);
    assert_eq!(a.rename_device(&b_id, "x"), Err(Error::NotFound));
    a.rename_device(&a_id, "Mac").unwrap();
    assert_eq!(device_names(&mut a), named(&["Mac"]));
    let both = (Some("Laptop".into()), Some("Mac".into()));
    assert_eq!(about_b(&mut a, NoticeKind::DeviceRemoved), both);
}

/// Without the server a name waits, as every write does. Two devices that each give the first
/// name before they hear of each other make two items, which count as one.
#[test]
fn device_names_given_without_the_server_come_together() {
    let Some(h) = harness() else { return };
    let email = "names2@example.org";
    let mut a = h.core_at(&dir_of(&h, "a"));
    sign_up(&h, &mut a, email, PW).unwrap();
    let mut b = h.core_at(&dir_of(&h, "b"));
    enroll(&mut a, &mut b, email);
    let (a_id, b_id) = (own_id(&mut a), own_id(&mut b));
    h.set_offline(true);
    a.rename_device(&a_id, "From A").unwrap();
    a.rename_device(&b_id, "B by A").unwrap();
    b.rename_device(&b_id, "From B").unwrap();
    assert_eq!((a.status().queued, b.status().queued), (2, 1));
    h.set_offline(false);
    a.sync().unwrap();
    // The later one counts where both named the same device, and it is B's.
    assert_eq!(device_names(&mut b), named(&["From A", "From B"]));
    assert_eq!(device_names(&mut a), named(&["From A", "From B"]));
    assert!(a.list_items("", false).unwrap().is_empty());
    // The next name leaves the others as they are.
    a.rename_device(&a_id, "Again A").unwrap();
    assert_eq!(device_names(&mut b), named(&["Again A", "From B"]));
    a.rename_device(&b_id, "").unwrap();
    assert_eq!(device_names(&mut b), named(&["Again A", ""]));
    assert_eq!(device_names(&mut a), named(&["Again A", ""]));
}

/// `notices()` (06 section 3.15): added, kit replaced by another device (prominent, naming it),
/// removed with its rotation, and the server-reported new-device login, labelled as such.
#[test]
fn notices_come_from_the_verified_list_and_label_the_servers_alerts() {
    let Some(h) = harness() else { return };
    let email = "notices@example.org";
    let mut r = h.core();
    sign_up(&h, &mut r, email, PW).unwrap();
    assert!(r.notices().unwrap().iter().all(|n| n.server_reported));
    let mut t = h.core_at(&h.dir.join("t"));
    enroll(&mut r, &mut t, email);
    let r_id = own_id(&mut r);
    let t_id = own_id(&mut t);

    let n = t.notices().unwrap();
    let added = n
        .iter()
        .find(|n| n.kind == NoticeKind::DeviceAdded)
        .unwrap();
    assert_eq!(added.device.as_deref(), Some(t_id.as_str()));
    assert_eq!(added.by.as_deref(), Some(r_id.as_str()));
    assert!(added.active && !added.by_this_device && !added.server_reported);
    assert!(!n.iter().any(|n| n.prominent));

    // T replaces the kit: prominent on R, naming T; not on T.
    let kit = t.replace_kit().unwrap().to_string();
    let typed = groups(&kit, t.replace_kit_challenge().unwrap());
    let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
    assert!(t.replace_kit_confirm(&typed, PW).unwrap());
    let on_t = t.notices().unwrap();
    let k = on_t
        .iter()
        .find(|n| n.kind == NoticeKind::KitReplaced)
        .unwrap();
    assert!(k.by_this_device && !k.prominent);
    let on_r = r.notices().unwrap();
    assert_eq!(on_r[0].kind, NoticeKind::KitReplaced);
    assert!(on_r[0].prominent && on_r[0].active);
    assert_eq!(on_r[0].by.as_deref(), Some(t_id.as_str()));
    let login = on_r
        .iter()
        .find(|n| n.kind == NoticeKind::NewDeviceLogin)
        .expect("the pending-device login alert");
    assert!(login.server_reported && login.network.is_some());

    // R removes T. T's kit replacement made a generation R has not opened, so the removal and
    // the fence are appended and the rotation waits for R's next unlock (06 section 3.5). R
    // cannot read the vault meanwhile, but its log is not in question.
    assert_eq!(
        r.remove_device(&t_id, RemoveReason::Retired, false, PW, None),
        Err(Error::Conflict)
    );
    assert_eq!(vault_log(&h).last(), Some(&VaultEntryType::Notice));
    assert!(r.status().rotation_pending);
    assert_eq!(r.sync(), Err(Error::Conflict));
    assert_eq!(r.status().sync_problem, None);
    r.lock();
    r.unlock(PW).unwrap();
    assert!(!r.status().rotation_pending);
    let on_r = r.notices().unwrap();
    let gone = on_r
        .iter()
        .find(|n| n.kind == NoticeKind::DeviceRemoved)
        .unwrap();
    assert_eq!(gone.device.as_deref(), Some(t_id.as_str()));
    assert_eq!(gone.removal_reason, Some(RemoveReason::Retired));
    assert!(gone.by_this_device);
    assert!(on_r.iter().any(|n| n.kind == NoticeKind::NewGeneration));
    let k = on_r
        .iter()
        .find(|n| n.kind == NoticeKind::KitReplaced)
        .unwrap();
    assert!(!k.active);
}

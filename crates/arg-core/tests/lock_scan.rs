//! The lock scan (docs/m1/DESIGN.md section 8.4): once the core locks, no copy of the account key
//! or of the keys derived from it is left anywhere in the process's writable memory.
//!
//! As in the desktop app, each core call runs on a worker thread and the lock on another one.
//! The core reports its keys XOR a random mask (`lock-scan` feature) and arg-memscan searches
//! this process's memory for them. Before locking, the same scan must find the keys the core
//! holds, which shows the scanner works. DESIGN describes a parent reading a child's
//! `/proc/<pid>/mem` on Linux; this test reads its own memory instead, on Linux and macOS
//! (crates/arg-memscan explains why). The server runs in this process too, which is why session
//! keys are not searched for (the server holds them as well).
//!
//! Needs PostgreSQL: run under scripts/ci/with-postgres.sh with `--features lock-scan`.

#![cfg(feature = "lock-scan")]

mod common;

use arg_core::{
    Browser, Clipboard, Core, Error, Field, ItemDraft, ItemKind, Phase, Program, Reply, SecretEdit,
    Ticket,
};
use arg_memscan::{Needle, scan};
use arg_proto::extension::{
    Answer, CheckAnswer, Done, ExtensionId, Field as Asked, LoginRef, Origin, PageAddress,
    Password, Request, to_secret_bytes,
};
use arg_proto::{Id, Set, Text};
use common::{core_in, harness, sign_up};
use zeroize::Zeroizing;

/// So that a copy in freed memory is found too.
#[global_allocator]
static ALLOCATOR: arg_memscan::KeepFreed = arg_memscan::KeepFreed;

const PW: &str = "a fine horse battery staple";

fn needle((name, masked): (String, [u8; 32])) -> Needle {
    let masked = masked.to_vec();
    Needle { name, masked }
}

/// Runs `f` on a new thread, as the app runs core calls on its worker threads.
fn on_worker<T: Send>(core: &mut Core, f: impl FnOnce(&mut Core) -> T + Send) -> T {
    std::thread::scope(|s| s.spawn(move || f(core)).join().unwrap())
}

#[test]
fn lock_leaves_no_key_in_memory() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "scan@example.org", PW).unwrap();
    on_worker(&mut core, |c| c.lock());

    // A session as the app has one: unlock, save, read, reveal, sync.
    on_worker(&mut core, |c| c.unlock(PW).unwrap());
    let id = on_worker(&mut core, |c| {
        let mut d = ItemDraft::new(ItemKind::Login, "Bank");
        d.username = "ann".into();
        d.password = SecretEdit::Set(Zeroizing::new("correct pw".into()));
        c.save_item(&d).unwrap().0
    });
    // And a second vault with an item (M4 WP2).
    let work = on_worker(&mut core, |c| {
        let work = c.create_vault("Work").unwrap();
        let mut d = ItemDraft::new(ItemKind::Login, "Office");
        d.vault = Some(work.clone());
        d.password = SecretEdit::Set(Zeroizing::new("another pw".into()));
        let office = c.save_item(&d).unwrap().0;
        c.reveal_field(&office, Field::Password).unwrap();
        work
    });
    let of_work = format!("vault key 1 of {work}");
    on_worker(&mut core, |c| {
        c.list_items("", false).unwrap();
        c.get_item(&id).unwrap();
        c.reveal_field(&id, Field::Password).unwrap();
        c.sync().unwrap();
    });

    let mut mask = [0u8; 32];
    mask[..16].copy_from_slice(arg_proto::Id::random().unwrap().as_bytes());
    mask[16..].copy_from_slice(arg_proto::Id::random().unwrap().as_bytes());
    let needles: Vec<Needle> = on_worker(&mut core, |c| c.lock_scan_needles(&mask))
        .into_iter()
        .map(needle)
        .collect();
    let names: Vec<&str> = needles.iter().map(|n| n.name.as_str()).collect();
    for want in [
        "account key",
        "AWK",
        "UEK private key",
        "cache key",
        "vault key 1",
        &of_work,
    ] {
        assert!(names.contains(&want), "{want} missing from {names:?}");
    }

    // Positive control: the keys the unlocked core holds are found.
    let before = scan(&needles, &mask).unwrap();
    for held in ["account key", "cache key", "vault key 1", &of_work] {
        assert!(
            before.hits.iter().any(|hit| hit.name == held),
            "the scanner did not find the held {held}: {before:?}"
        );
    }

    on_worker(&mut core, |c| c.lock());
    assert_eq!(core.status().phase, Phase::Locked);
    let after = scan(&needles, &mask).unwrap();
    eprintln!(
        "lock scan: {} regions, {} MiB searched, {} chunks unreadable",
        after.regions,
        after.bytes >> 20,
        after.unreadable
    );
    assert!(
        after.hits.is_empty(),
        "{} copies left after lock:\n{:#?}",
        after.hits.len(),
        after.hits
    );
}

/// DESIGN section 8.4: the same after a local unlock and a quick unlock, with the quick-unlock
/// box held while locked. The box keeps the account key sealed to `BK`, never in the clear
/// (02 sections 3.9 and 3.10).
#[test]
fn local_and_quick_unlock_leave_no_key_in_memory() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "scan-local@example.org", PW).unwrap();
    on_worker(&mut core, |c| c.set_quick_unlock(true).unwrap());
    on_worker(&mut core, |c| c.lock());

    // No answer from the server: the local record opens, and locking seals the box.
    h.set_offline(true);
    on_worker(&mut core, |c| c.unlock(PW).unwrap());
    on_worker(&mut core, |c| {
        c.save_item(&ItemDraft::new(ItemKind::Note, "offline"))
            .unwrap();
        c.list_items("", false).unwrap();
        c.lock();
    });
    assert!(core.status().quick_unlock);
    on_worker(&mut core, |c| c.quick_unlock().unwrap());
    on_worker(&mut core, |c| {
        c.list_items("", false).unwrap();
    });

    let mut mask = [0u8; 32];
    mask[..16].copy_from_slice(arg_proto::Id::random().unwrap().as_bytes());
    mask[16..].copy_from_slice(arg_proto::Id::random().unwrap().as_bytes());
    let needles: Vec<Needle> = on_worker(&mut core, |c| c.lock_scan_needles(&mask))
        .into_iter()
        .map(needle)
        .collect();
    let before = scan(&needles, &mask).unwrap();
    for held in ["account key", "cache key", "vault key 1"] {
        assert!(
            before.hits.iter().any(|hit| hit.name == held),
            "the scanner did not find the held {held}: {before:?}"
        );
    }

    on_worker(&mut core, |c| c.lock());
    let st = core.status();
    assert_eq!(st.phase, Phase::Locked);
    assert!(st.quick_unlock);
    let after = scan(&needles, &mask).unwrap();
    assert!(
        after.hits.is_empty(),
        "{} copies left after lock:\n{:#?}",
        after.hits.len(),
        after.hits
    );
}

/// DESIGN section 8.4: the pending state. A new device waiting for its approval holds `KEK_mp`,
/// and one waiting for a recovery to end holds the kit's keys. Locking ends both (01 section
/// 3.10) and leaves no copy.
#[test]
fn pending_and_recovering_leave_no_key_in_memory() {
    let Some(h) = harness() else { return };
    let email = "scan-pending@example.org";
    let mut a = core_in(&h, "a");
    let kit = sign_up(&h, &mut a, email, PW).unwrap();
    on_worker(&mut a, |c| c.lock());

    let mut n = core_in(&h, "n");
    on_worker(&mut n, |c| c.enroll_begin(email, PW).unwrap());
    assert_eq!(n.status().phase, Phase::Pending);
    held_until_locked(&mut n, &["KEK_mp"]);

    on_worker(&mut n, |c| c.recover_begin(&kit, None).unwrap());
    assert_eq!(n.status().phase, Phase::Recovering);
    held_until_locked(&mut n, &["kit signing key", "kit encryption key"]);
}

/// The scan finds the keys `held` before `core` locks, and none after.
fn held_until_locked(core: &mut Core, held: &[&str]) {
    let mut mask = [0u8; 32];
    mask[..16].copy_from_slice(arg_proto::Id::random().unwrap().as_bytes());
    mask[16..].copy_from_slice(arg_proto::Id::random().unwrap().as_bytes());
    let needles: Vec<Needle> = on_worker(core, |c| c.lock_scan_needles(&mask))
        .into_iter()
        .map(needle)
        .collect();
    let before = scan(&needles, &mask).unwrap();
    for held in held {
        assert!(
            before.hits.iter().any(|hit| hit.name == *held),
            "the scanner did not find the held {held}: {before:?}"
        );
    }
    on_worker(core, |c| c.lock());
    assert_eq!(core.status().phase, Phase::NoAccount);
    let after = scan(&needles, &mask).unwrap();
    assert!(
        after.hits.is_empty(),
        "{} copies left after lock:\n{:#?}",
        after.hits.len(),
        after.hits
    );
}

/// A clipboard that keeps nothing.
struct NoBoard;

impl Clipboard for NoBoard {
    fn write_secret(&mut self, _: &str) -> Result<u64, Error> {
        Ok(1)
    }
    fn holds(&mut self, _: u64) -> bool {
        true
    }
    fn clear(&mut self) {}
}

/// Stores a pairing with a random key, and leaves no copy of that key behind.
#[inline(never)]
fn connect(core: &Core) -> Ticket {
    let mut private = Zeroizing::new([0u8; 32]);
    private[..16].copy_from_slice(Id::random().unwrap().as_bytes());
    private[16..].copy_from_slice(Id::random().unwrap().as_bytes());
    let browser = Browser {
        pairing_id: Id::random().unwrap(),
        extension_id: ExtensionId::new("abcdefghijklmnopabcdefghijklmnop".into()).unwrap(),
        private,
        extension_public: [7; 32],
        program: Program {
            name: "Chrome".into(),
            identity: "com.google.Chrome".into(),
        },
    };
    core.gate().add_browser(&browser).unwrap();
    core.gate().ticket(&browser.pairing_id).unwrap()
}

/// Overwrites the stack that a call of the test itself has used, as `Core` does after its own.
#[inline(never)]
fn scrub() {
    let mut area = [0u8; 128 * 1024];
    std::hint::black_box(&mut area);
}

/// As the app does it: the answer becomes the plaintext of a channel message, and both go.
fn ask(core: &mut Core, t: &Ticket, request: Request) -> Answer {
    let gate = core.gate();
    let answer = on_worker(core, |c| match gate.request(t, request).unwrap() {
        Reply::Answer(a) => a,
        Reply::Change(change) => c.change(change).unwrap(),
    });
    drop(to_secret_bytes(&answer));
    answer
}

/// M3 WP3: a browser was connected, was given passwords and had some made. Once Arg locks,
/// neither its key nor any of these passwords is left.
#[test]
fn a_browser_leaves_nothing_in_memory() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "scan-browser@example.org", PW).unwrap();
    core.set_clipboard(Box::new(NoBoard));
    let t = on_worker(&mut core, |c| {
        let t = connect(c);
        scrub();
        t
    });
    let mut mask = [0u8; 32];
    mask[..16].copy_from_slice(Id::random().unwrap().as_bytes());
    mask[16..].copy_from_slice(Id::random().unwrap().as_bytes());
    let mut needles: Vec<Needle> = on_worker(&mut core, |c| c.lock_scan_needles(&mask))
        .into_iter()
        .map(needle)
        .collect();
    let mut note = |name: &str, p: &Password| {
        let bytes = p.as_str().bytes().zip(mask);
        needles.push(Needle {
            name: name.into(),
            masked: bytes.map(|(b, m)| b ^ m).collect(),
        });
    };

    let page = "https://bank.example";
    let address = || PageAddress::new(Origin::new(page.into()).unwrap(), None).unwrap();
    let text = |s: &str| Text::new(s.into()).unwrap();
    let create = Request::Create {
        address: address(),
        title: text("Bank"),
        username: text("ann"),
        max_length: 0,
    };
    let Answer::Done(Done::Create { login, password }) = ask(&mut core, &t, create) else {
        panic!();
    };
    note("the created password", &password);
    // It is in the history from here on.
    let renew = Request::Renew {
        address: address(),
        login,
        max_length: 0,
    };
    let Answer::Done(Done::Renew { password: renewed }) = ask(&mut core, &t, renew) else {
        panic!();
    };
    note("the renewed password", &renewed);
    // As if the user had typed it into the page.
    let typed = Request::Check {
        address: address(),
        username: text("ann"),
        password: renewed.clone(),
    };
    ask(&mut core, &t, typed);
    // This one still waits for the user when Arg locks.
    let offered = Request::Offer {
        address: address(),
        username: text("eve"),
        old_password: renewed,
        password: password.clone(),
    };
    let a = ask(&mut core, &t, offered);
    assert_eq!(a, Answer::Done(Done::Offer(CheckAnswer::New)));
    use_it(&mut core, &t, login, address);
    let id = login.item_id.to_string();
    on_worker(&mut core, |c| {
        c.sync().unwrap();
        c.item_history(&id).unwrap();
        c.restore_version(&id, 1).unwrap();
    });
    use_it(&mut core, &t, login, address);
    drop(password);

    let wanted = [
        "a browser's channel key",
        "the created password",
        "vault key 1",
    ];
    let before = scan(&needles, &mask).unwrap();
    for held in wanted {
        assert!(
            before.hits.iter().any(|hit| hit.name == held),
            "the scanner did not find the held {held}: {before:?}"
        );
    }
    on_worker(&mut core, |c| c.lock());
    let after = scan(&needles, &mask).unwrap();
    assert!(
        after.hits.is_empty(),
        "{} copies left after lock:\n{:#?}",
        after.hits.len(),
        after.hits
    );
}

fn use_it(core: &mut Core, t: &Ticket, login: LoginRef, address: impl Fn() -> PageAddress) {
    let fields = Set::new(vec![Asked::Username, Asked::Password]).unwrap();
    let requests = [
        Request::Match { address: address() },
        Request::Fill {
            address: address(),
            login,
            fields,
        },
        Request::Copy {
            address: address(),
            login,
            field: Asked::Password,
        },
    ];
    for r in requests {
        let a = ask(core, t, r);
        assert!(matches!(a, Answer::Done(_)), "{a:?}");
    }
}

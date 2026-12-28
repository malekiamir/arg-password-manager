//! M3 WP9 (docs/m3/DESIGN.md section 9.4): once Arg locks, its memory holds no key of the channel
//! and no password that a browser was given or has sent, except what `snow` leaves
//! (docs/spec/08-extension.md section 3.11). What that is, this test finds out and prints.
//!
//! crates/arg-core/tests/lock_scan.rs does the same for the core, and explains the method. Here the
//! real connector serves the real `arg-host`. The browser's end runs in a process of its own,
//! since it holds the same keys.
//!
//! Needs PostgreSQL: run under scripts/ci/with-postgres.sh with `--features lock-scan`.

#![cfg(all(unix, feature = "lock-scan"))]

mod app;
mod browser;
#[path = "../../arg-core/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use app::{App, BANK};
use arg_channel::code::PairingCode;
use arg_channel::extension::Event;
use arg_core::Field;
use arg_host::ids;
use arg_memscan::{Needle, scan};
use arg_proto::extension::{Answer, Done, Password, Request};
use arg_proto::{Id, Text};
use browser::{Browser, at, known};
use zeroize::Zeroizing;

/// So that a copy in freed memory is found too.
#[global_allocator]
static ALLOCATOR: arg_memscan::KeepFreed = arg_memscan::KeepFreed;

const SOCKET: &str = "ARG_SCAN_SOCKET";
/// `snow` keeps these in structures that it does not wipe (TOB-SNOW-8).
const LEFT_BY_SNOW: [&str; 3] = ["a chaining key", "a handshake key", "the pre-shared key"];

/// Overwrites the stack that a call of the test itself has used.
#[inline(never)]
fn scrub() {
    let mut area = [0u8; 256 * 1024];
    std::hint::black_box(&mut area);
}

fn needle(name: impl Into<String>, mask: &[u8; 32], secret: &str) -> Needle {
    let bytes = secret.bytes().zip(mask);
    Needle {
        name: name.into(),
        masked: bytes.map(|(b, m)| b ^ m).collect(),
    }
}

/// How often each name was found.
fn found(needles: &[Needle], mask: &[u8; 32]) -> BTreeMap<String, usize> {
    let mut all = BTreeMap::new();
    for hit in scan(needles, mask).unwrap().hits {
        *all.entry(hit.name).or_default() += 1;
    }
    all
}

#[test]
fn a_lock_leaves_no_key_and_no_password_of_a_browser() {
    let Some(app) = App::new("scan-channel@example.org", known()) else {
        return;
    };
    let mut mask = [0u8; 32];
    mask[..16].copy_from_slice(Id::random().unwrap().as_bytes());
    mask[16..].copy_from_slice(Id::random().unwrap().as_bytes());
    arg_channel::scan::start(mask);

    let mut other = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_browser", "--ignored", "--nocapture"])
        .env(SOCKET, &app.socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(other.stdout.take().unwrap()).lines();
    let mut wait_for = |what: &str| {
        let line = lines.find(|l| l.as_ref().unwrap().ends_with(what));
        assert!(line.is_some(), "the browser ended before {what}");
    };

    let mut needles = Vec::new();
    {
        let code = app.connector.pair_begin().unwrap();
        needles.push(needle("the pairing code", &mask, &code));
        writeln!(other.stdin.as_mut().unwrap(), "{}", *code).unwrap();
    }
    wait_for("served");
    let began = Instant::now();
    while app.core.lock().unwrap().status().queued > 0 {
        assert!(began.elapsed() < Duration::from_secs(10), "not synced");
        std::thread::sleep(Duration::from_millis(20));
    }

    // What the browser was given, and what it has sent.
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut core = app.core.lock().unwrap();
            for item in core.list_items("", false).unwrap() {
                let versions = core.item_history(&item.id).unwrap().len();
                let password = core.reveal_field(&item.id, Field::Password).unwrap();
                if password.len() < 16 {
                    // "Bank", which is there from the start.
                    continue;
                }
                let name = format!("the password of {}, version {versions}", item.title);
                needles.push(needle(name, &mask, &password));
            }
            for (name, masked) in core.lock_scan_needles(&mask) {
                let masked = masked.to_vec();
                needles.push(Needle { name, masked });
            }
            drop(core);
            scrub();
        });
    });
    for (name, masked) in arg_channel::scan::keys() {
        let (name, masked) = (name.into(), masked.to_vec());
        needles.push(Needle { name, masked });
    }
    scrub();

    // Every kind of key has passed through the channel, and the search finds what Arg holds.
    let kinds: Vec<&str> = needles.iter().map(|n| n.name.as_str()).collect();
    for kind in LEFT_BY_SNOW.into_iter().chain([
        "a browser's channel key",
        "a one-time private key",
        "a shared secret",
        "a transport key",
        "the password of Created, version 2",
        "the password of Saved, version 1",
    ]) {
        assert!(kinds.contains(&kind), "no {kind} among {kinds:?}");
    }
    let before = found(&needles, &mask);
    for held in ["a browser's channel key", "a transport key", "account key"] {
        assert!(before.contains_key(held), "no {held} in {before:?}");
    }

    app.lock();
    wait_for("closed");
    assert!(other.wait().unwrap().success());
    // The connection's thread sees the lock within a tenth of a second, and ends.
    std::thread::sleep(Duration::from_millis(500));
    let mut after = found(&needles, &mask);
    eprintln!("channel lock scan: before the lock {before:?}, after it {after:?}");
    after.retain(|name, _| !LEFT_BY_SNOW.contains(&name.as_str()));
    assert!(after.is_empty(), "left after the lock: {after:?}");
}

/// Not a test: the browser of the test above, in a process of its own.
#[test]
#[ignore = "runs inside the test above"]
fn the_browser() {
    let Some(socket) = std::env::var_os(SOCKET) else {
        return;
    };
    let start = || {
        let origin = format!("chrome-extension://{}/", ids::DEV_CHROMIUM);
        Browser::start(Path::new(&socket), &origin)
    };
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    let Event::Paired(record) = start().pair(&PairingCode::parse(line.trim()).unwrap()) else {
        panic!("not paired");
    };
    let mut session = start().connect(&record);
    let text = |s: &str| Text::new(s.into()).unwrap();
    let password = |s: &str| Password::new(Zeroizing::new(s.into())).unwrap();

    let login = session.login(BANK);
    assert_eq!(session.password(BANK, login), "pw-1");
    let site = "https://created.example";
    let create = Request::Create {
        address: at(site),
        title: text("Created"),
        username: text("ann"),
        max_length: 0,
    };
    let Answer::Done(Done::Create { login, .. }) = session.ask(&create) else {
        panic!("not created");
    };
    let renew = Request::Renew {
        address: at(site),
        login,
        max_length: 0,
    };
    let Answer::Done(Done::Renew { password: renewed }) = session.ask(&renew) else {
        panic!("not renewed");
    };
    assert_eq!(session.password(site, login), renewed.as_str());
    // As if typed: saved, checked, and one that waits for the user when Arg locks.
    let typed = format!("typed-{}", Id::random().unwrap());
    let site = "https://saved.example";
    let save = Request::Save {
        address: at(site),
        title: text("Saved"),
        username: text("bob"),
        password: password(&typed),
    };
    let Answer::Done(Done::Save(saved)) = session.ask(&save) else {
        panic!("not saved");
    };
    assert_eq!(session.password(site, saved), typed);
    let check = Request::Check {
        address: at(site),
        username: text("bob"),
        password: password(&typed),
    };
    assert!(matches!(session.ask(&check), Answer::Done(Done::Check(_))));
    let offer = Request::Offer {
        address: at("https://waits.example"),
        username: text("eve"),
        old_password: password(""),
        password: password(&typed),
    };
    assert!(matches!(session.ask(&offer), Answer::Done(Done::Offer(_))));
    println!("\nserved");
    // A lock ends the port.
    assert!(session.0.next().is_none());
    println!("\nclosed");
}

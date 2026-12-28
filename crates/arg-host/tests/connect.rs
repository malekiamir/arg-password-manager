//! M3 WP4 (docs/m3/DESIGN.md section 10): a test browser starts the real `arg-host`, which reaches
//! the app's end through the real socket. It pairs, fetches a login, and is stopped wherever
//! docs/spec/08-extension.md section 3 says so.
//!
//! Needs PostgreSQL: run under scripts/ci/with-postgres.sh.

#![cfg(unix)]

mod app;
mod browser;
#[path = "../../arg-core/tests/common/mod.rs"]
mod common;

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use app::{App, BANK, PW};
use arg_channel::code::PairingCode;
use arg_channel::extension::{Event, Port, Record};
use arg_connect::{Connector, Ended, Pairing};
use arg_core::Error;
use arg_host::{ids, link};
use arg_proto::extension::{
    Answer, Done, FRAME_MAX, Frame, HostHello, Password, Problem, Reason, Request,
};
use arg_proto::{Decode, Encode, Text};
use browser::{Browser, Os, at, known};
use common::{harness, sign_up};
use zeroize::Zeroizing;

/// Waits for `what` to become true.
fn eventually(what: &str, mut is: impl FnMut() -> bool) {
    let began = Instant::now();
    while !is() {
        assert!(began.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

impl App {
    fn code(&self) -> PairingCode {
        PairingCode::parse(&self.connector.pair_begin().unwrap()).unwrap()
    }

    fn browser(&self) -> Browser {
        Browser::start(
            &self.socket,
            &format!("chrome-extension://{}/", ids::DEV_CHROMIUM),
        )
    }

    /// Pairs a browser that Arg knows.
    fn paired(&self) -> Record {
        let code = self.code();
        match self.browser().pair(&code) {
            Event::Paired(record) => record,
            _ => panic!("not paired"),
        }
    }
}

/// The work package's own goal: a test client pairs and fetches one login. Nothing is replaced: the
/// program that starts the helper is this test, which Arg does not know, so it asks.
#[test]
fn a_browser_pairs_and_fetches_a_login() {
    let Some(app) = App::new("pair@example.org", None) else {
        return;
    };
    assert_eq!(app.connector.pairing(), Pairing::None);
    let code = app.code();
    let Pairing::Waiting { seconds, failed: 0 } = app.connector.pairing() else {
        panic!();
    };
    assert!((118..=120).contains(&seconds), "{seconds}");
    let me = std::env::current_exe().unwrap();
    let program = format!("{}, not signed", me.display());

    let record = std::thread::scope(|s| {
        let pairing = s.spawn(|| app.browser().pair(&code));
        let asking = Pairing::Asking {
            program: program.clone(),
        };
        eventually("the question", || app.connector.pairing() == asking);
        assert!(app.gate.browsers().unwrap().is_empty());
        app.connector.pair_answer(true);
        match pairing.join().unwrap() {
            Event::Paired(record) => record,
            _ => panic!("not paired"),
        }
    });
    assert_eq!(
        app.connector.pairing(),
        Pairing::Connected {
            program: program.clone()
        }
    );
    let browsers = app.gate.browsers().unwrap();
    assert_eq!((browsers.len(), &browsers[0].program.name), (1, &program));

    let mut session = app.browser().connect(&record);
    let login = session.login(BANK);
    assert_eq!(session.password(BANK, login), "pw-1");
    assert_eq!(app.gate.fills().unwrap().len(), 1);
    // A second port at the same time, and the code is used up.
    let mut other = app.browser().connect(&record);
    assert_eq!(other.password(BANK, login), "pw-1");
    let (_, first) = Port::pair(ids::DEV_CHROMIUM, &code, &mut Os).unwrap();
    let mut late = app.browser();
    late.send(&first);
    assert_eq!(late.refused(), Reason::NoCode);

    // A lock ends every port by itself, without a message.
    app.lock();
    assert!(session.0.next().is_none() && other.0.next().is_none());
    assert_eq!(app.browser().try_to_connect(&record), Reason::Locked);
    app.unlock();
    let mut session = app.browser().connect(&record);
    assert_eq!(session.password(BANK, login), "pw-1");

    // The user disconnects the browser in Arg.
    app.gate.disconnect_browser(&browsers[0].id).unwrap();
    assert!(session.0.next().is_none());
    assert_eq!(app.browser().try_to_connect(&record), Reason::NotPaired);
}

/// 08 section 3.7: a change is stored before the answer and reaches the server afterwards; and the
/// browser can end the pairing itself.
#[test]
fn a_browser_saves_a_login_and_leaves() {
    let Some(app) = App::new("save@example.org", known()) else {
        return;
    };
    let record = app.paired();
    let mut session = app.browser().connect(&record);
    let save = Request::Save {
        address: at("https://shop.example"),
        title: Text::new("Shop".into()).unwrap(),
        username: Text::new("ann".into()).unwrap(),
        password: Password::new(Zeroizing::new("pw-2".into())).unwrap(),
    };
    // Without the server, the login is saved and waits.
    app.h.set_offline(true);
    let Answer::Done(Done::Save(login)) = session.ask(&save) else {
        panic!();
    };
    assert_eq!(session.password("https://shop.example", login), "pw-2");
    app.h.set_offline(false);
    assert!(matches!(session.ask(&save), Answer::Done(Done::Save(_))));
    eventually("both are on the server", || {
        app.core.lock().unwrap().status().queued == 0
    });
    let gone = Answer::Done(Done::Disconnect);
    assert_eq!(session.ask(&Request::Disconnect), gone);
    assert!(session.0.next().is_none());
    assert!(app.gate.browsers().unwrap().is_empty());
    assert_eq!(app.browser().try_to_connect(&record), Reason::NotPaired);
}

/// 08 section 3.4, step 5, and rule 2: the user's no, and codes that are wrong or have ended.
#[test]
fn pairings_that_do_not_come_about() {
    let Some(app) = App::new("no@example.org", None) else {
        return;
    };
    let ended = |why| Pairing::Ended(why);
    // No.
    let code = app.code();
    std::thread::scope(|s| {
        let pairing = s.spawn(|| app.browser().pair(&code));
        eventually("the question", || {
            matches!(app.connector.pairing(), Pairing::Asking { .. })
        });
        app.connector.pair_answer(false);
        // Too late to change it.
        app.connector.pair_answer(true);
        let event = pairing.join().unwrap();
        assert!(matches!(event, Event::NotPaired(Problem::Declined)));
    });
    eventually("declined", || {
        app.connector.pairing() == ended(Ended::Declined)
    });

    // The question is not answered: the user makes a new code instead, which is not touched.
    let code = app.code();
    let next = std::thread::scope(|s| {
        let pairing = s.spawn(|| app.browser().pair(&code));
        eventually("the question", || {
            matches!(app.connector.pairing(), Pairing::Asking { .. })
        });
        let next = app.code();
        let event = pairing.join().unwrap();
        assert!(matches!(event, Event::NotPaired(Problem::Declined)));
        next
    });
    assert!(matches!(app.connector.pairing(), Pairing::Waiting { .. }));

    // The browser goes away before the answer.
    let mut browser = app.browser();
    let (mut port, first) = Port::pair(ids::DEV_CHROMIUM, &next, &mut Os).unwrap();
    browser.send(&first);
    let Event::Send(third) = port.receive(&browser.next().unwrap()).unwrap() else {
        panic!();
    };
    browser.send(&third);
    eventually("the question", || {
        matches!(app.connector.pairing(), Pairing::Asking { .. })
    });
    drop(browser);
    eventually("interrupted", || {
        app.connector.pairing() == ended(Ended::Interrupted)
    });

    // Five wrong codes.
    let right = app.code();
    let wrong = PairingCode::new(&mut Os).unwrap();
    for n in 1..=5 {
        let mut browser = app.browser();
        let (mut port, first) = Port::pair(ids::DEV_CHROMIUM, &wrong, &mut Os).unwrap();
        browser.send(&first);
        let Event::Send(third) = port.receive(&browser.next().unwrap()).unwrap() else {
            panic!();
        };
        browser.send(&third);
        assert_eq!(browser.refused(), Reason::Failed);
        if n < 5 {
            let p = app.connector.pairing();
            assert!(matches!(p, Pairing::Waiting { failed, .. } if failed == n));
        }
    }
    assert_eq!(app.connector.pairing(), ended(Ended::WrongCodes));
    let try_code = |code: &PairingCode| {
        let mut browser = app.browser();
        browser.send(&Port::pair(ids::DEV_CHROMIUM, code, &mut Os).unwrap().1);
        browser.refused()
    };
    assert_eq!(try_code(&right), Reason::NoCode);

    // A code ends when its screen closes, and when Arg locks, also after the next unlock.
    let code = app.code();
    app.connector.pair_end();
    assert_eq!(app.connector.pairing(), Pairing::None);
    assert_eq!(try_code(&code), Reason::NoCode);
    let code = app.code();
    app.lock();
    assert_eq!(try_code(&code), Reason::Locked);
    assert_eq!(app.connector.pair_begin().err(), Some(Error::Locked));
    app.unlock();
    assert_eq!(try_code(&code), Reason::NoCode);
    assert_eq!(app.connector.pairing(), Pairing::None);
    assert!(app.gate.browsers().unwrap().is_empty());
}

/// 08 section 3.4: the code leaves the clipboard when it ends, and nothing else does.
#[test]
fn a_copied_code_goes_with_the_code() {
    let Some(app) = App::new("copy@example.org", known()) else {
        return;
    };
    let text = || app.board.text();
    assert_eq!(app.connector.pair_copy(), Err(Error::WrongState));
    let code = app.connector.pair_begin().unwrap();
    app.connector.pair_copy().unwrap();
    assert_eq!(text().as_deref(), Some(code.as_str()));
    // Used.
    let code = PairingCode::parse(&code).unwrap();
    assert!(matches!(app.browser().pair(&code), Event::Paired(_)));
    app.connector.tick();
    assert_eq!(text(), None);
    // The user copies something else from Arg meanwhile.
    app.connector.pair_begin().unwrap();
    app.connector.pair_copy().unwrap();
    app.gate.copy("a password").unwrap();
    app.connector.pair_end();
    assert_eq!(text().as_deref(), Some("a password"));
}

/// 08 section 3.2: a pairing belongs to the program that made it, and the helper serves Arg's own
/// extensions only.
#[test]
fn other_programs_and_extensions_are_refused() {
    let caller = Arc::new(Mutex::new(known().unwrap()));
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "other@example.org", PW).unwrap();
    let gate = core.gate();
    let now = caller.clone();
    let name = h.dir.file_name().unwrap().to_str().unwrap();
    let socket = PathBuf::from(format!("/tmp/{name}/s"));
    let core = Arc::new(Mutex::new(core));
    let connector = Connector::with_caller(core, || {}, move |_| now.lock().unwrap().clone());
    let origin = format!("chrome-extension://{}/", ids::DEV_CHROMIUM);
    // Before Arg listens.
    let mut browser = Browser::start(&socket, &origin);
    browser.send(&Frame::Show.to_bytes());
    assert_eq!(browser.refused(), Reason::NotRunning);
    connector.listen(&socket).unwrap();

    let code = PairingCode::parse(&connector.pair_begin().unwrap()).unwrap();
    let Event::Paired(record) = Browser::start(&socket, &origin).pair(&code) else {
        panic!("not paired");
    };
    let connect = || Browser::start(&socket, &origin);
    connect().connect(&record);
    let mine = caller.lock().unwrap().clone();
    for identity in ["signed:4XF3XNRN6Y/com.vivaldi.Vivaldi", ""] {
        caller.lock().unwrap().identity = identity.into();
        assert_eq!(connect().try_to_connect(&record), Reason::NotAllowed);
    }
    // A program that Arg could not recognize again cannot be connected at all.
    let code = PairingCode::parse(&connector.pair_begin().unwrap()).unwrap();
    let event = Browser::start(&socket, &origin).pair(&code);
    assert!(matches!(event, Event::NotPaired(Problem::NotSaved)));
    assert_eq!(connector.pairing(), Pairing::Ended(Ended::NotSaved));
    *caller.lock().unwrap() = mine;
    connect().connect(&record);
    assert_eq!(gate.browsers().unwrap().len(), 1);

    // Another extension: the helper refuses it, and so does the app without the helper.
    let other = format!("chrome-extension://{}/", "a".repeat(32));
    let mut browser = Browser::start(&socket, &other);
    browser.send(&Frame::Show.to_bytes());
    assert_eq!(browser.refused(), Reason::NotAllowed);
    let hello = |id: &str| {
        let extension_id = Text::new(id.into()).unwrap();
        HostHello { extension_id }.to_bytes()
    };
    let mut direct = UnixStream::connect(&socket).unwrap();
    link::write(&mut direct, &hello(&"a".repeat(32))).unwrap();
    link::write(&mut direct, &Frame::Show.to_bytes()).unwrap();
    assert_eq!(
        answer(&mut direct),
        Some(Frame::Refused(Reason::NotAllowed))
    );

    // Bytes that are no protocol end their own connection only.
    for bytes in [&[255u8; 64][..], &[0, 0, 0, 2, 9, 9], &[0, 0, 0, 0]] {
        let mut direct = UnixStream::connect(&socket).unwrap();
        direct.write_all(bytes).unwrap();
        let _ = answer(&mut direct);
        assert_eq!(answer(&mut direct), None);
    }
    connect().connect(&record);
    std::fs::remove_dir_all(socket.parent().unwrap()).unwrap();
}

/// The app's next frame on a connection without the helper.
fn answer(direct: &mut UnixStream) -> Option<Frame> {
    let mut reader = link::Reader::default();
    loop {
        if let Some(f) = reader.read(direct, FRAME_MAX).ok()? {
            return Some(Frame::from_bytes(&f).unwrap());
        }
    }
}

/// 08 section 3.3, items 6 and 7: `show` needs no pairing and no unlocked Arg, and a ninth
/// connection finds no place.
#[test]
fn the_window_comes_forward_and_nine_are_too_many() {
    let Some(app) = App::new("show@example.org", known()) else {
        return;
    };
    let record = app.paired();
    app.lock();
    for _ in 0..3 {
        let mut browser = app.browser();
        browser.send(&Frame::Show.to_bytes());
        let shown = Frame::from_bytes(&browser.next().unwrap()).unwrap();
        assert_eq!(shown, Frame::Shown);
        assert!(browser.next().is_none());
    }
    let times = app.shown.load(Ordering::SeqCst);
    assert!((1..3).contains(&times), "{times}");
    app.unlock();
    eventually("the ports above are closed", || {
        app.gate.is_open() && {
            let open: Vec<_> = (0..8)
                .map(|_| UnixStream::connect(&app.socket).unwrap())
                .collect();
            std::thread::sleep(Duration::from_millis(200));
            let mut ninth = app.browser();
            ninth.send(
                &Port::connect(ids::DEV_CHROMIUM, &record, &mut Os)
                    .unwrap()
                    .1,
            );
            let busy = matches!(
                Frame::from_bytes(&ninth.next().unwrap()),
                Ok(Frame::Refused(Reason::Busy))
            );
            // Nor does a second start of Arg take a place that is not there for an answer.
            let shown = arg_host::show_running(&app.socket);
            drop(open);
            busy && !shown
        }
    });
    eventually("there is room again", || {
        let mut browser = app.browser();
        browser.send(
            &Port::connect(ids::DEV_CHROMIUM, &record, &mut Os)
                .unwrap()
                .1,
        );
        matches!(
            Frame::from_bytes(&browser.next().unwrap()),
            Ok(Frame::Noise(_))
        )
    });
}

/// A second Arg of the same user leaves the first one's connection alone, and brings it forward
/// instead, locked or not.
#[test]
fn a_second_app_does_not_take_over() {
    let Some(app) = App::new("second@example.org", known()) else {
        return;
    };
    let record = app.paired();
    let second = Connector::new(app.core.clone(), || {});
    let e = second.listen(&app.socket).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse);
    app.browser().connect(&record);
    app.lock();
    assert_eq!(app.shown.load(Ordering::SeqCst), 0);
    assert!(arg_host::show_running(&app.socket));
    assert_eq!(app.shown.load(Ordering::SeqCst), 1);
    assert!(!arg_host::show_running(&app.socket.with_extension("none")));
}

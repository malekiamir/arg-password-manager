//! Linux: what Arg hears when the computer locks or sleeps, and when somebody last used it
//! (docs/m1/DESIGN.md sections 4.6 and 4.7).
//!
//! [`every_event_arrives`] plays logind and a screen locker on message buses of its own, and needs
//! `dbus-daemon`. The ignored tests ask the real services: scripts/ci/linux-session.sh.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use arg_platform::system::{since_input, start_lock_events};
use futures_util::StreamExt;
use zbus::{Connection, MessageStream, ObjectPath, Variant, connection};
use zruntime::block_on;

const LOGIN1: &str = "org.freedesktop.login1";
const MANAGER: &str = "/org/freedesktop/login1";
const SESSION: &str = "/org/freedesktop/login1/session/_37";

/// A program that ends with the test, and what it prints.
struct Program(Child, Receiver<String>);

impl Program {
    fn start(command: &mut Command) -> Self {
        let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
        let (tx, rx) = channel();
        let out = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || out.lines().try_for_each(|l| tx.send(l.unwrap())));
        Self(child, rx)
    }

    /// A message bus, and its address.
    fn bus() -> (Self, String) {
        let args = ["--session", "--nofork", "--print-address"];
        let at = "--address=unix:tmpdir=/tmp";
        let bus = Self::start(Command::new("dbus-daemon").args(args).arg(at));
        let address = bus.next();
        (bus, address)
    }

    /// Arg's side: [`prints_what_it_hears`] as a program of its own.
    fn arg(buses: &[(&str, &str)]) -> Self {
        let args = [
            "--ignored",
            "--exact",
            "--nocapture",
            "prints_what_it_hears",
        ];
        let mut arg = Command::new(std::env::current_exe().unwrap());
        Self::start(arg.args(args).envs(buses.iter().copied()))
    }

    fn next(&self) -> String {
        let line = self.1.recv_timeout(Duration::from_secs(20));
        line.expect("the program says something")
    }

    fn hears(&self, event: &str) {
        let heard = std::iter::repeat_with(|| self.next()).find_map(|l| {
            let event = l.strip_prefix("heard ");
            event.map(str::to_owned)
        });
        assert_eq!(heard.as_deref(), Some(event));
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "the other tests run it"]
fn prints_what_it_hears() {
    // The test harness prints on this line too.
    println!();
    let there = start_lock_events(|e| println!("heard {e:?}"));
    println!("heard {there}");
    std::thread::sleep(Duration::from_secs(60));
}

fn connect(address: &str, name: &str) -> Connection {
    block_on(connection::Builder::address(address).name(name).build()).unwrap()
}

/// Answers `GetSession` as logind does.
async fn logind(bus: Connection) {
    let mut calls = MessageStream::from(&bus);
    while let Some(Ok(call)) = calls.next().await {
        let header = call.header();
        if header.member().is_some_and(|m| m == "GetSession") {
            assert_eq!(call.body().deserialize::<&str>().unwrap(), "auto");
            let path = ObjectPath::try_from(SESSION).unwrap();
            bus.reply(&header, &path).await.unwrap();
        }
    }
}

/// Sends a signal whose content is one yes or no.
fn send(bus: &Connection, path: &str, signal: (&str, &str), yes: bool) {
    let (interface, name) = signal;
    block_on(bus.emit_signal(None::<&str>, path, interface, name, &yes)).unwrap();
}

/// The session's properties change.
fn change(bus: &Connection, interface: &str, name: &str, yes: bool) {
    let now = HashMap::from([(name, Variant::Bool(yes))]);
    let content = (interface, now, Vec::<&str>::new());
    let properties = "org.freedesktop.DBus.Properties";
    let sent = bus.emit_signal(
        None::<&str>,
        SESSION,
        properties,
        "PropertiesChanged",
        &content,
    );
    block_on(sent).unwrap();
}

/// The two buses, logind on the first and a screen locker on the second, and Arg.
struct Desktop {
    system: Program,
    session: Program,
    logind: Connection,
    locker: Connection,
    arg: Program,
}

impl Desktop {
    fn start() -> Self {
        let (system, system_at) = Program::bus();
        let (session, session_at) = Program::bus();
        let login = connect(&system_at, LOGIN1);
        let answering = login.clone();
        std::thread::spawn(move || block_on(logind(answering)));
        let locker = connect(&session_at, "org.mate.ScreenSaver");
        let arg = Program::arg(&[
            ("DBUS_SYSTEM_BUS_ADDRESS", &system_at),
            ("DBUS_SESSION_BUS_ADDRESS", &session_at),
        ]);
        arg.hears("true");
        Self {
            system,
            session,
            logind: login,
            locker,
            arg,
        }
    }
}

#[test]
fn every_event_arrives() {
    let Desktop {
        system,
        session,
        logind: manager,
        locker: desktop,
        arg,
    } = Desktop::start();

    let of = "org.freedesktop.login1.Manager";
    // Every signal comes a second time when the thing is over. Arg does not lock then.
    let sleep = |yes| send(&manager, MANAGER, (of, "PrepareForSleep"), yes);
    let of_session = "org.freedesktop.login1.Session";
    let property = |name, yes| change(&manager, of_session, name, yes);
    let locker = |interface, yes| {
        let signal = (interface, "ActiveChanged");
        send(&desktop, "/org/mate/ScreenSaver", signal, yes);
    };
    sleep(true);
    arg.hears("Sleep");
    sleep(false);
    property("LockedHint", true);
    arg.hears("ScreenLock");
    property("LockedHint", false);
    property("Active", true);
    property("Active", false);
    arg.hears("UserSwitch");
    // The same names of something else.
    change(&manager, "org.example.Session", "LockedHint", true);
    locker("org.freedesktop.ConsoleKit.Session", true);
    let wish = manager.emit_signal(None::<&str>, SESSION, of_session, "Lock", &());
    block_on(wish).unwrap();
    arg.hears("ScreenLock");
    locker("org.mate.ScreenSaver", false);
    sleep(true);
    arg.hears("Sleep");
    locker("org.mate.ScreenSaver", true);
    arg.hears("ScreenLock");
    send(&manager, MANAGER, (of, "PrepareForShutdown"), true);
    arg.hears("PowerOff");

    // Without the session's bus Arg goes on with logind alone.
    drop(session);
    arg.hears("Lost");
    arg.hears("Back");
    property("LockedHint", true);
    arg.hears("ScreenLock");
    drop(system);
    arg.hears("Lost");
}

/// The session's bus is still there, and could go on for days.
#[test]
fn the_end_of_the_systems_bus_is_noticed() {
    let desktop = Desktop::start();
    drop(desktop.system);
    desktop.arg.hears("Lost");
}

fn run(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output().unwrap();
    assert!(out.status.success(), "{program} {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().into()
}

/// The desktop asks logind to lock (`loginctl lock-session`), and says that it has locked.
#[test]
#[ignore = "needs a login session: scripts/ci/linux-session.sh"]
fn logind_says_that_the_screen_locks() {
    let user = run("id", &["-un"]);
    let session = ["show-user", &user, "--property=Display", "--value"];
    let session = run("loginctl", &session);
    println!("session {session} of {user}");
    let arg = Program::arg(&[]);
    arg.hears("true");
    run("loginctl", &["lock-session", &session]);
    arg.hears("ScreenLock");
    let path = run(
        "busctl",
        &[
            "call",
            LOGIN1,
            MANAGER,
            "org.freedesktop.login1.Manager",
            "GetSession",
            "s",
            &session,
        ],
    );
    let path = path.trim_start_matches("o ").trim_matches('"');
    for locked in ["true", "false", "true"] {
        run(
            "busctl",
            &[
                "call",
                LOGIN1,
                path,
                "org.freedesktop.login1.Session",
                "SetLockedHint",
                "b",
                locked,
            ],
        );
        if locked == "true" {
            arg.hears("ScreenLock");
        }
    }
}

/// Nobody touches a computer in CI, so the time only grows.
#[test]
#[ignore = "needs GNOME or an X server: scripts/ci/linux-session.sh"]
fn somebody_knows_when_input_came() {
    let first = since_input().expect("a source");
    let wait = Duration::from_millis(1500);
    std::thread::sleep(wait);
    let second = since_input().unwrap();
    println!("{first:?}, then {second:?}");
    let grown = second.checked_sub(first).expect("it grows");
    assert!(grown > wait / 2 && grown < wait * 3, "{grown:?}");
}

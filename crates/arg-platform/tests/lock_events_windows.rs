//! Windows: what Arg hears when the computer locks, sleeps or shuts down, and when somebody last
//! used it (docs/m1/DESIGN.md sections 4.6 and 4.7).

#![cfg(windows)]
#![allow(unsafe_code)]

use std::process::Command;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use arg_platform::system::{LockEvent, since_input, start_lock_events};
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND, SendMessageW, WM_ENDSESSION,
    WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT,
    WTS_SESSION_LOCK, WTS_SESSION_LOGOFF, WTS_SESSION_LOGON, WTS_SESSION_UNLOCK,
};
use windows::core::{PCWSTR, w};

fn start() -> Receiver<LockEvent> {
    let (tx, rx) = channel();
    let started = start_lock_events(move |e| {
        let _ = tx.send(e);
    });
    assert!(started);
    rx
}

/// The messages that Windows sends to every window, sent to Arg's hidden one.
#[test]
fn every_event_arrives() {
    let heard = start();
    // SAFETY: the name of the class is a constant.
    let window = unsafe { FindWindowW(w!("ArgLockEvents"), PCWSTR::null()) }.unwrap();
    for (message, what, event) in [
        (WM_POWERBROADCAST, PBT_APMSUSPEND, Some(LockEvent::Sleep)),
        (WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC, None),
        (
            WM_WTSSESSION_CHANGE,
            WTS_SESSION_LOCK,
            Some(LockEvent::ScreenLock),
        ),
        (WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK, None),
        (
            WM_WTSSESSION_CHANGE,
            WTS_CONSOLE_DISCONNECT,
            Some(LockEvent::UserSwitch),
        ),
        (
            WM_WTSSESSION_CHANGE,
            WTS_REMOTE_DISCONNECT,
            Some(LockEvent::UserSwitch),
        ),
        (WM_WTSSESSION_CHANGE, WTS_SESSION_LOGON, None),
        (
            WM_WTSSESSION_CHANGE,
            WTS_SESSION_LOGOFF,
            Some(LockEvent::PowerOff),
        ),
        (WM_ENDSESSION, 0, None),
        (WM_ENDSESSION, 1, Some(LockEvent::PowerOff)),
    ] {
        // It returns once the window has handled the message.
        // SAFETY: a window of this process, and messages that carry no pointers.
        unsafe {
            SendMessageW(
                window,
                message,
                Some(WPARAM(what as usize)),
                Some(LPARAM(0)),
            )
        };
        assert_eq!(heard.try_recv().ok(), event, "{message:#x} {what}");
    }
}

/// The real thing. Nothing can show a window or press a key after it.
#[test]
#[ignore = "locks the screen: the last step of a job in .github/workflows/ci.yml"]
fn the_screen_locks() {
    let heard = start();
    let lock = Command::new("rundll32.exe")
        .arg("user32.dll,LockWorkStation")
        .status();
    assert!(lock.unwrap().success());
    let event = heard.recv_timeout(Duration::from_secs(30));
    assert_eq!(event, Ok(LockEvent::ScreenLock));
}

/// Nobody touches a computer in CI, so the time only grows.
#[test]
#[ignore = "somebody may use this computer: .github/workflows/ci.yml"]
fn somebody_knows_when_input_came() {
    let first = since_input().expect("a source");
    let wait = Duration::from_millis(1500);
    std::thread::sleep(wait);
    let second = since_input().unwrap();
    println!("{first:?}, then {second:?}");
    let grown = second.checked_sub(first).expect("it grows");
    assert!(grown > wait / 2 && grown < wait * 3, "{grown:?}");
}

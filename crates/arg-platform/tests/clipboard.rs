//! The system clipboard (docs/m1/DESIGN.md sections 4.7 and 8.4), as other applications see it:
//! a write is marked concealed and readable, it stays Arg's until someone else copies, clearing
//! empties the clipboard, and another application's copy is never Arg's, so the clear timer
//! leaves it alone. The 30-second timer and the decision to clear belong to the core and are
//! tested with a fake clipboard (crates/arg-core/tests/vault.rs, `clipboard_clears_and_idle_locks`);
//! this test checks the system half of the same rules.
//!
//! It overwrites the clipboard, so it runs only with ARG_TEST_CLIPBOARD=1 (CI's clipboard job).
//! macOS needs a login session (osascript, pbcopy, pbpaste); Linux needs an X11 display (xvfb-run
//! in CI) and xclip; Windows reads the formats in-process.

#![cfg(any(target_os = "macos", windows, target_os = "linux"))]

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arg_platform::system::SecretClipboard;

fn enabled() -> bool {
    if std::env::var_os("ARG_TEST_CLIPBOARD").is_some_and(|v| v == "1") {
        return true;
    }
    eprintln!("skipped: set ARG_TEST_CLIPBOARD=1 to run (it overwrites the clipboard)");
    false
}

/// The clipboard as another application sees it.
#[derive(Debug)]
struct Seen {
    /// The plain text, if any.
    text: Option<String>,
    /// Whether every marker DESIGN section 4.7 names for this system is there, with its value.
    concealed: bool,
    /// What was found, for failure messages.
    markers: String,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(cmd)
        .args(args)
        .stderr(std::process::Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("{cmd}: {e}"));
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_with_input(cmd: &str, args: &[&str], input: &str) {
    use std::io::Write;
    let mut child = std::process::Command::new(cmd)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("{cmd}: {e}"));
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    // xclip forks into the background to serve the selection; the parent exits.
    assert!(child.wait().unwrap().success(), "{cmd} failed");
}

#[cfg(target_os = "macos")]
fn outside() -> Seen {
    let types = run(
        "osascript",
        &[
            "-l",
            "JavaScript",
            "-e",
            "ObjC.import('AppKit'); \
             (ObjC.deepUnwrap($.NSPasteboard.generalPasteboard.types) || []).join('\\n')",
        ],
    )
    .expect("osascript lists the pasteboard types");
    let has = |t: &str| types.lines().any(|l| l.trim() == t);
    Seen {
        text: run("pbpaste", &[]).filter(|t| !t.is_empty()),
        concealed: has("org.nspasteboard.ConcealedType") && has("org.nspasteboard.TransientType"),
        markers: types.replace('\n', " "),
    }
}

#[cfg(target_os = "macos")]
fn user_copies(text: &str) {
    run_with_input("pbcopy", &[], text);
}

#[cfg(target_os = "linux")]
fn xclip(target: &str) -> Option<String> {
    run("xclip", &["-selection", "clipboard", "-o", "-t", target])
}

#[cfg(target_os = "linux")]
fn outside() -> Seen {
    let targets = xclip("TARGETS").unwrap_or_default();
    let hint = xclip("x-kde-passwordManagerHint");
    Seen {
        text: xclip("UTF8_STRING").filter(|t| !t.is_empty()),
        concealed: targets
            .lines()
            .any(|l| l.trim() == "x-kde-passwordManagerHint")
            && hint.as_deref() == Some("secret"),
        markers: format!(
            "targets: {}; x-kde-passwordManagerHint: {hint:?}",
            targets.replace('\n', " ")
        ),
    }
}

#[cfg(target_os = "linux")]
fn user_copies(text: &str) {
    run_with_input("xclip", &["-selection", "clipboard", "-i"], text);
}

#[cfg(windows)]
fn outside() -> Seen {
    use clipboard_win::{raw, register_format};
    let mut concealed = true;
    let mut markers = String::new();
    {
        let _open = clipboard_win::Clipboard::new_attempts(10).expect("open the clipboard");
        // Any data in the first format; a DWORD 0 in the other two (DESIGN section 4.7).
        for (name, zero) in [
            ("ExcludeClipboardContentFromMonitorProcessing", false),
            ("CanIncludeInClipboardHistory", true),
            ("CanUploadToCloudClipboard", true),
        ] {
            let format = register_format(name).expect("register the format").get();
            let mut data = Vec::new();
            let present = raw::is_format_avail(format) && raw::get_vec(format, &mut data).is_ok();
            markers.push_str(&format!("{name}: {present} {data:?}; "));
            concealed &= present && (!zero || data == 0u32.to_ne_bytes());
        }
    }
    Seen {
        text: clipboard_win::get_clipboard_string()
            .ok()
            .filter(|t| !t.is_empty()),
        concealed,
        markers,
    }
}

#[cfg(windows)]
fn user_copies(text: &str) {
    clipboard_win::set_clipboard_string(text).expect("another program's copy");
}

/// Polls the clipboard until `ok` holds, for up to five seconds (other processes serve or
/// change it asynchronously).
fn wait_for(what: &str, ok: impl Fn(&Seen) -> bool) -> Seen {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        let seen = outside();
        if ok(&seen) {
            return seen;
        }
        assert!(Instant::now() < end, "{what}: {seen:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn secret_clipboard() {
    if !enabled() {
        return;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let secret = format!("arg-clipboard-test-{}-{nanos}", std::process::id());
    let mut c = SecretClipboard::new().expect("the system clipboard");

    // A write is concealed, other applications can paste it, and it stays Arg's.
    let token = c.write(&secret).unwrap();
    let seen = wait_for("the secret on the clipboard", |s| {
        s.text.as_deref() == Some(secret.as_str())
    });
    assert!(
        seen.concealed,
        "concealed markers missing: {}",
        seen.markers
    );
    assert!(c.holds(token));
    std::thread::sleep(Duration::from_secs(2));
    assert!(c.holds(token), "still Arg's when the timer fires");

    // Clearing empties it.
    c.clear();
    wait_for("an empty clipboard", |s| s.text.is_none());
    assert!(!c.holds(token));

    // Another application's copy is not Arg's, so the core's timer leaves it in place.
    let token = c.write(&secret).unwrap();
    wait_for("the secret again", |s| {
        s.text.as_deref() == Some(secret.as_str())
    });
    user_copies("the user's own text");
    let seen = wait_for("the user's copy", |s| {
        s.text.as_deref() == Some("the user's own text")
    });
    assert!(!seen.concealed, "{}", seen.markers);
    assert!(
        !c.holds(token),
        "another application's copy counted as Arg's"
    );
    // What the core does when the timer fires: clear only if the write is still Arg's.
    if c.holds(token) {
        c.clear();
    }
    assert_eq!(outside().text.as_deref(), Some("the user's own text"));

    // Only the newest write is Arg's.
    let first = c.write("first").unwrap();
    let second = c.write("second").unwrap();
    assert!(!c.holds(first));
    assert!(c.holds(second));

    // Leave the clipboard empty. On Linux this also ends xclip, which exits when it loses the
    // selection.
    c.clear();
    wait_for("an empty clipboard at the end", |s| s.text.is_none());
}

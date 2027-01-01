//! M3 WP5 (docs/m3/DESIGN.md sections 9.1 and 10): the built extension in a real browser, with the
//! real helper and the app's end behind it. This side is the app. The tests themselves are in
//! apps/extension/test/browser: a program for Node that starts the browser and asks this one, on
//! its standard output, to do what the user would do in Arg's window.
//!
//! Needs the browsers, Node, the built extension and PostgreSQL: scripts/ci/extension-browser.sh.

mod app;
#[path = "../../arg-core/tests/common/mod.rs"]
mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;

use app::{App, login};
use arg_connect::registration::{Browser, Places};
use arg_core::{Field, TotpEdit, UrlMatch};
use serde_json::{Value, json};

#[test]
#[ignore = "needs Chrome and the built extension: scripts/ci/extension-browser.sh"]
fn the_extension_in_chrome() {
    run("chromium");
}

#[test]
#[ignore = "needs Firefox and the built extension: scripts/ci/extension-browser.sh"]
fn the_extension_in_firefox() {
    run("firefox");
}

fn run(browser: &str) {
    let Some(app) = App::new(&format!("{browser}@example.org"), None) else {
        return;
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut tests = Command::new("node")
        .arg(root.join("apps/extension/test/browser/run.mjs"))
        .arg(browser)
        .env("ARG_HOST_SOCKET", &app.socket)
        .env("ARG_HOST_PROGRAM", env!("CARGO_BIN_EXE_arg-host"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Node");
    let mut to = tests.stdin.take().unwrap();
    for line in BufReader::new(tests.stdout.take().unwrap()).lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        writeln!(to, "{}", answer(&app, &request)).unwrap();
    }
    assert!(tests.wait().unwrap().success(), "a browser test failed");
}

/// Adds to `found` where one of `texts`, pairs of a name and a text, is in a file under `dir`.
fn search(dir: &Path, texts: &[Value], files: &mut u32, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            search(&path, texts, files, found);
        }
        // Windows lets nobody read the empty file that the listening Arg holds locked.
        if !std::fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() > 0) {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        *files += 1;
        for text in texts {
            let (what, text) = (text[0].as_str().unwrap(), text[1].as_str().unwrap());
            let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            for form in [text.as_bytes(), &wide] {
                if bytes.windows(form.len()).any(|w| w == form) {
                    found.push(format!("{what} in {}", path.display()));
                }
            }
        }
    }
}

/// Does what `do` names. The answer is one line of JSON.
fn answer(app: &App, request: &Value) -> Value {
    let text = |name: &str| request[name].as_str().unwrap_or_default();
    let hidden = app.socket.with_extension("hidden");
    match text("do") {
        // The switch for this browser in Arg's settings. The answer is the file that it writes.
        "switch" => {
            let places = Places::new(text("home").into(), text("helper").into(), Vec::new());
            // Browsers look in the registry of the user who runs this, and nowhere else.
            #[cfg(windows)]
            let places = {
                let ci = std::env::var_os("CI").is_some();
                assert!(
                    ci,
                    "this would change what the browsers of this computer start"
                );
                places.in_browsers_registry()
            };
            let browser = Browser::from_code(text("browser")).unwrap();
            places.set(browser, request["on"] == true).unwrap();
            json!(places.file(browser))
        }
        // The pairing screen.
        "code" => json!(app.connector.pair_begin().unwrap().as_str()),
        "pairing" => json!(format!("{:?}", app.connector.pairing())),
        "answer" => json!(app.connector.pair_answer(request["allow"] == true)),
        // The list of browsers and the list of fills.
        "browsers" => {
            let all = app.gate.browsers().unwrap();
            json!(all.iter().map(|b| &b.program.name).collect::<Vec<_>>())
        }
        "disconnect" => {
            for b in app.gate.browsers().unwrap() {
                app.gate.disconnect_browser(&b.id).unwrap();
            }
            Value::Null
        }
        "fills" => {
            let all = app.gate.fills().unwrap();
            json!(
                all.iter()
                    .map(|f| format!("{:?}", f.what))
                    .collect::<Vec<_>>()
            )
        }
        // How often the browsers have connected, which they do for each typed login.
        "calls" => json!(app.calls.load(Ordering::SeqCst)),
        // The user's yes after a limit.
        "allow" => {
            for b in app.gate.browsers().unwrap() {
                app.gate.answer_limit(&b.id, true).unwrap();
            }
            Value::Null
        }
        "lock" => json!(app.lock()),
        "unlock" => json!(app.unlock()),
        // How often the window came forward, and what is on the clipboard.
        "shown" => json!(app.shown.load(Ordering::SeqCst)),
        "clipboard" => json!(app.board.text()),
        "login" => {
            let (user, password, url) = (text("username"), text("password"), text("url"));
            let mut d = login(text("title"), user, password, url, UrlMatch::Origin);
            if request["code"] == true {
                d.totp = TotpEdit::Set("JBSWY3DPEHPK3PXP".to_owned().into());
            }
            app.core.lock().unwrap().save_item(&d).unwrap();
            Value::Null
        }
        // The logins of a host: user name, password, and how many versions there are.
        "saved" => {
            let mut core = app.core.lock().unwrap();
            // A browser gets its answer before the server has the change, and versions count from
            // there on.
            core.sync().unwrap();
            let mut all = Vec::new();
            for item in core.list_items("", false).unwrap() {
                if item.host.as_deref() != Some(text("host")) {
                    continue;
                }
                let password = core.reveal_field(&item.id, Field::Password).unwrap();
                let versions = core.item_history(&item.id).unwrap().len();
                all.push(json!([item.username, password.as_str(), versions]));
            }
            json!(all)
        }
        // Whether any of these is in Arg's own files.
        "disk" => {
            let texts = request["texts"].as_array().unwrap();
            let (mut files, mut found) = (0, Vec::new());
            for dir in [app.h.dir.as_path(), app.socket.parent().unwrap()] {
                search(dir, texts, &mut files, &mut found);
            }
            json!({ "files": files, "found": found })
        }
        // As if Arg had been quit, for new connections.
        "quit" => json!(std::fs::rename(&app.socket, hidden).unwrap()),
        "start" => json!(std::fs::rename(hidden, &app.socket).unwrap()),
        other => panic!("{other}"),
    }
}

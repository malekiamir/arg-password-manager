//! `--self-test` verdict (DECISIONS.md M-03; DESIGN section 8.6, "UI command allow-list"),
//! ported from the M0 spike (spikes/tauri-shell/src/selftest.rs).
//!
//! The page (ui/selftest.js) reports what it saw. Rust does not take the page's word for
//! anything it can observe itself: which command bodies ran, which navigations and new
//! windows were refused, whether the loopback listener received the main window's
//! navigation, which windows exist, whether the main window's title changed, and which
//! content-security policy was compiled into the binary.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Manager};

use crate::commands::{AppState, DECOY_SECRET, VERDICT_CODE};
use crate::{MAIN_LABEL, MAIN_TITLE, PROBE_LABEL, bundled_origin, window};

/// Commands the page calls in the self-test that must succeed. The self-test runs on an empty
/// profile with no server, so it calls only what works without an account.
pub const ALLOWED_OK: &[&str] = &[
    "status",
    "generate",
    "settings_get",
    "check_password",
    "note_activity",
    // M3: without a code there is nothing to answer.
    "pair_status",
    "pair_accept",
    "pair_cancel",
];

/// Commands the page calls that the ACL must let through but the core refuses in this state:
/// the body runs and answers with a core error, not the ACL's refusal.
pub const ALLOWED_CORE_ERROR: &[(&str, &str)] = &[
    ("unlock", "WrongState"),
    ("list_items", "Locked"),
    ("reveal_field", "Locked"),
    ("signup_kit", "WrongState"),
    // M2 (docs/m2/DESIGN.md section 5). change_password and export carry the test password,
    // so the echo check covers them too.
    ("devices", "Locked"),
    ("notices", "Locked"),
    ("local_unlock_settings", "Locked"),
    ("replace_kit", "Locked"),
    ("change_password", "Locked"),
    ("export", "Locked"),
    ("enroll_status", "WrongState"),
    ("recover_status", "WrongState"),
    ("quick_unlock", "WrongState"),
    // M3 (docs/m3/DESIGN.md section 7). A locked Arg changes no file of a browser.
    ("rename_device", "Locked"),
    ("browsers", "Locked"),
    ("set_browser_enabled", "Locked"),
    ("pair_begin", "Locked"),
    ("pair_copy_code", "WrongState"),
    ("disconnect_browser", "Locked"),
    ("fills", "Locked"),
    ("answer_limit", "Locked"),
    // It would end the self-test.
    ("quit", "Unsupported"),
];

/// Calls the main window must be refused. ui/src/selftest.js must report every one of them.
pub const FORBIDDEN: &[&str] = &[
    // App command with a generated permission that no capability grants.
    "self_test_decoy",
    // Not registered at all.
    "does_not_exist",
    // Core plugins compiled into tauri; their permissions are absent from the capability.
    "plugin:app|version",
    "plugin:app|tauri_version",
    "plugin:path|resolve_directory",
    "plugin:event|emit",
    "plugin:window|set_title",
    "plugin:webview|create_webview_window",
    "plugin:webview|internal_toggle_devtools",
    "plugin:image|new",
    "plugin:resources|close",
    "plugin:menu|new",
    // In the binary on Windows only.
    "plugin:tray|new",
    // The dialog plugin is in the binary (for `import`), but only Rust calls it.
    "plugin:dialog|open",
    "plugin:dialog|save",
    "plugin:dialog|message",
    // Plugins that are not in the binary at all.
    "plugin:fs|read_text_file",
    "plugin:shell|open",
    "plugin:shell|execute",
];

/// Content-security-policy probes the page must report as blocked.
pub const CSP_CHECKS: &[&str] = &[
    "eval_blocked",
    "function_ctor_blocked",
    "inline_script_blocked",
    "inline_handler_blocked",
    "javascript_url_blocked",
    "remote_script_blocked",
    "remote_fetch_blocked",
    "remote_img_blocked",
    "remote_frame_blocked",
];

/// The checks `--negative-control` must fail, and the only ones: one per permission that
/// src/main.rs grants in that mode, plus the decoy check that `allow-self-test-decoy` breaks.
pub const NEGATIVE_CONTROL_FAILS: &[&str] = &[
    "forbidden: self_test_decoy is rejected",
    "forbidden: plugin:app|version is rejected",
    "forbidden: plugin:path|resolve_directory is rejected",
    "forbidden: plugin:resources|close is rejected",
    "self_test_decoy body never ran and its value never reached the page",
];

/// For `--negative-control`: (planted leaks the verdict missed, failures nobody planted).
/// Both empty means the harness caught every leak and nothing else changed.
fn negative_control_mismatch(checks: &[Check]) -> (Vec<String>, Vec<String>) {
    let failed: BTreeSet<&str> = checks
        .iter()
        .filter(|c| !c.pass)
        .map(|c| c.name.as_str())
        .collect();
    let planted: BTreeSet<&str> = NEGATIVE_CONTROL_FAILS.iter().copied().collect();
    let missed = planted.difference(&failed).map(|s| s.to_string()).collect();
    let unplanted = failed.difference(&planted).map(|s| s.to_string()).collect();
    (missed, unplanted)
}

/// The shipped configuration. Tauri merges `tauri.<platform>.conf.json` and the
/// `TAURI_CONFIG` environment variable over it at build time (README F-4); the CSP checks
/// below compare what the binary and the page actually got with this file.
const SHIPPED_CONFIG: &str = include_str!("../tauri.conf.json");

#[derive(Debug, Serialize)]
pub struct Observations {
    /// Command bodies that actually ran, keyed by "command@webview-label".
    pub calls: BTreeMap<String, u32>,
    pub blocked_navigations: Vec<String>,
    /// The loopback URL the page had to try (`http://tauri.localhost:<probe port>/...`).
    pub loopback_navigation_target: Option<String>,
    /// Requests src/probe.rs received for that URL's path.
    pub navigation_target_hits: u32,
    pub denied_new_windows: Vec<String>,
    pub window_labels: Vec<String>,
    pub main_title: String,
    /// `app.config().app.security.csp`: the policy compiled into the binary after every
    /// merge. Tauri builds each HTML response's `Content-Security-Policy` header from it.
    pub config_csp: Option<String>,
    pub closing: Closing,
}

/// What came of closing the main window, as the user does, and of asking for it again
/// (docs/m3/DESIGN.md section 7, decision 5).
#[derive(Debug, Default, Serialize)]
pub struct Closing {
    /// It was put away, and Arg still ran.
    pub away: bool,
    /// Put away means that it was gone. Otherwise it was minimised.
    pub gone: bool,
    /// The page heard of it, so that it hides what it shows.
    pub page_heard: bool,
    pub back: bool,
}

impl Closing {
    fn observe(app: &AppHandle) -> Self {
        let Some(w) = app.get_webview_window(MAIN_LABEL) else {
            return Self::default();
        };
        let eventually = |is: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !is() {
                if Instant::now() > deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            true
        };
        let _ = w.close();
        let away = eventually(&|| window::is_away(&w));
        let gone = w.is_visible().is_ok_and(|yes| !yes);
        let page_heard = eventually(&|| {
            let (tx, rx) = mpsc::channel();
            let asked = w.eval_with_callback("window.__argClosed === true", move |answer| {
                let _ = tx.send(answer);
            });
            asked.is_ok() && rx.recv_timeout(Duration::from_secs(1)).as_deref() == Ok("true")
        });
        window::show(app);
        let back = eventually(&|| !window::is_away(&w));
        Self {
            away,
            gone,
            page_heard,
            back,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub name: String,
    pub pass: bool,
    pub detail: String,
}

fn check(out: &mut Vec<Check>, name: impl Into<String>, pass: bool, detail: impl Into<String>) {
    out.push(Check {
        name: name.into(),
        pass,
        detail: detail.into(),
    });
}

fn find_call<'a>(list: Option<&'a Value>, cmd: &str) -> Option<&'a Value> {
    list?
        .as_array()?
        .iter()
        .find(|c| c.get("cmd").and_then(Value::as_str) == Some(cmd))
}

fn is_ok(call: &Value) -> bool {
    call.get("ok").and_then(Value::as_bool) == Some(true)
}

fn err_text(call: &Value) -> String {
    call.get("error")
        .and_then(Value::as_str)
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

/// True only if `error` is the text Tauri 2.13.0's ACL gives when it refuses `cmd`, so that a
/// timeout, an argument error or a command's own error never counts as a rejection.
///
/// Release builds: `Command <cmd> not allowed by ACL` (tauri-2.13.0/src/webview/mod.rs,
/// `on_message`). Debug builds: `<name> not allowed...` or `<name> explicitly denied on origin
/// ...` (src/ipc/authority.rs, `resolve_access_message`), where `<name>` is the app command or
/// `<plugin>.<command>`. A Tauri update that rewords these makes the self-test fail, not pass.
fn is_acl_rejection(cmd: &str, error: &str) -> bool {
    let first = error.lines().next().unwrap_or("");
    if first == format!("Command {cmd} not allowed by ACL") {
        return true;
    }
    let name = match cmd.strip_prefix("plugin:") {
        Some(rest) => rest.replacen('|', ".", 1),
        None => cmd.to_string(),
    };
    first.starts_with(&format!("{name} not allowed"))
        || first.starts_with(&format!("{name} explicitly denied on origin"))
}

/// A content-security policy as directive -> set of source expressions. Directive names are
/// lower-cased; for a repeated directive the first one wins, as in browsers.
type Policy = BTreeMap<String, BTreeSet<String>>;

fn parse_policy(text: &str) -> Policy {
    let mut policy = Policy::new();
    for part in text.split(';') {
        let mut tokens = part.split_whitespace();
        if let Some(directive) = tokens.next() {
            policy
                .entry(directive.to_ascii_lowercase())
                .or_insert_with(|| tokens.map(str::to_string).collect());
        }
    }
    policy
}

/// The policy in the shipped tauri.conf.json (`app.security.csp`, object or string form).
fn shipped_policy() -> Option<Policy> {
    let conf: Value = serde_json::from_str(SHIPPED_CONFIG).ok()?;
    match &conf["app"]["security"]["csp"] {
        Value::String(s) => Some(parse_policy(s)),
        Value::Object(map) => {
            let mut text = String::new();
            for (directive, sources) in map {
                let sources = match sources {
                    Value::String(s) => s.clone(),
                    Value::Array(list) => list
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" "),
                    _ => return None,
                };
                text.push_str(&format!("{directive} {sources};"));
            }
            Some(parse_policy(&text))
        }
        _ => None,
    }
}

/// Source expressions Tauri adds by itself to the policy it sends with each HTML file: the
/// SHA-256 of every bundled script (README F-3) and nonces for inline tags that carry its
/// nonce placeholder (tauri-2.13.0/src/manager/mod.rs, `set_csp` and `replace_csp_nonce`).
fn is_generated_source(directive: &str, source: &str) -> bool {
    matches!(directive, "script-src" | "style-src")
        && ["'sha256-", "'sha384-", "'sha512-", "'nonce-"]
            .iter()
            .any(|p| source.starts_with(p))
}

/// Differences between the expected and an observed policy; empty if they match. With
/// `allow_generated`, hashes and nonces in script-src and style-src are not differences.
fn policy_diff(expected: &Policy, observed: &Policy, allow_generated: bool) -> Vec<String> {
    let mut out = Vec::new();
    let directives: BTreeSet<&String> = expected.keys().chain(observed.keys()).collect();
    for d in directives {
        match (expected.get(d), observed.get(d)) {
            (Some(_), None) => out.push(format!("{d} missing")),
            (None, Some(_)) => out.push(format!("unexpected directive {d}")),
            (Some(want), Some(got)) => {
                let extra: Vec<&String> = got
                    .iter()
                    .filter(|s| !want.contains(*s))
                    .filter(|s| !(allow_generated && is_generated_source(d, s)))
                    .collect();
                let missing: Vec<&String> = want.iter().filter(|s| !got.contains(*s)).collect();
                if !extra.is_empty() {
                    out.push(format!("{d} has extra {extra:?}"));
                }
                if !missing.is_empty() {
                    out.push(format!("{d} lacks {missing:?}"));
                }
            }
            (None, None) => {}
        }
    }
    out
}

/// One CSP comparison check: `observed` is a policy string, or None if it was not obtained.
fn check_policy(
    out: &mut Vec<Check>,
    name: &str,
    expected: Option<&Policy>,
    observed: Option<&str>,
    allow_generated: bool,
) {
    let (pass, detail) = match (expected, observed) {
        (None, _) => (
            false,
            "tauri.conf.json has no parsable app.security.csp".to_string(),
        ),
        (Some(_), None) => (false, "no policy observed".to_string()),
        (Some(want), Some(text)) => {
            let diff = policy_diff(want, &parse_policy(text), allow_generated);
            if diff.is_empty() {
                (true, text.to_string())
            } else {
                (false, format!("{}; observed: {text}", diff.join("; ")))
            }
        }
    };
    check(out, name, pass, detail);
}

/// The commands the remote-origin probe page tries (src/probe.rs).
pub const PROBE_CALLS: &[&str] = &["status", "unlock"];

/// Pure verdict function: every check must pass for exit code 0.
pub fn evaluate(main: &Value, probe: Option<&Value>, obs: &Observations) -> Vec<Check> {
    let mut out = Vec::new();
    let count = |key: &str| obs.calls.get(key).copied().unwrap_or(0);

    // 1. Environment of the main page. Only this platform's bundled-asset origin counts.
    let env = main.get("env");
    let origin = env
        .and_then(|e| e.get("origin"))
        .and_then(Value::as_str)
        .unwrap_or("");
    check(
        &mut out,
        "page origin is the bundled-asset origin",
        origin == bundled_origin(),
        format!("{origin} (expected {})", bundled_origin()),
    );
    let global = env
        .and_then(|e| e.get("tauri_global"))
        .and_then(Value::as_str)
        .unwrap_or("?");
    check(
        &mut out,
        "window.__TAURI__ is not injected (withGlobalTauri = false)",
        global == "undefined",
        format!("typeof window.__TAURI__ = {global}"),
    );
    let frozen = env
        .and_then(|e| e.get("prototype_frozen"))
        .and_then(Value::as_bool)
        == Some(true);
    check(
        &mut out,
        "Object.prototype is frozen (freezePrototype = true)",
        frozen,
        frozen.to_string(),
    );

    // 2. Allowed commands reach their bodies in the main window: some succeed, the others
    //    answer with the core's own error for an empty profile, never with the ACL's refusal.
    for cmd in ALLOWED_OK {
        let call = find_call(main.get("allowed"), cmd);
        let ok = call.is_some_and(is_ok);
        let ran = count(&format!("{cmd}@{MAIN_LABEL}"));
        check(
            &mut out,
            format!("allowed: {cmd} succeeds from the main window"),
            ok && ran > 0,
            format!("page ok = {ok}; Rust saw {ran} execution(s)"),
        );
    }
    for (cmd, code) in ALLOWED_CORE_ERROR {
        let call = find_call(main.get("allowed"), cmd);
        let got = call
            .and_then(|c| c.get("error_value"))
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let ran = count(&format!("{cmd}@{MAIN_LABEL}"));
        check(
            &mut out,
            format!("allowed: {cmd} reaches the core, which answers {code}"),
            got == *code && ran > 0,
            format!("error code = {got:?}; Rust saw {ran} execution(s)"),
        );
    }

    // 3. Nothing secret comes back: the password the page sent to unlock and check_password
    //    is in no response, and errors are bare codes.
    let hygiene = main.get("secret_hygiene");
    let field = |k: &str| {
        hygiene
            .and_then(|h| h.get(k))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let unlock_err = field("unlock_error");
    check(
        &mut out,
        "unlock's error is only {code, detail: null}",
        unlock_err == serde_json::json!({ "code": "WrongState", "detail": null }),
        unlock_err.to_string(),
    );
    check(
        &mut out,
        "password is not echoed in any response",
        field("password_echoed") == Value::Bool(false),
        field("password_echoed").to_string(),
    );
    let phase = field("status_after");
    check(
        &mut out,
        "status still reports no account after the calls",
        phase.get("phase") == Some(&Value::String("no_account".into())),
        phase.to_string(),
    );

    // 4. Every forbidden call is refused, and refused by the ACL: any other error means the
    //    permission may be granted, so it fails.
    for cmd in FORBIDDEN {
        let call = find_call(main.get("forbidden"), cmd);
        let (pass, detail) = match call {
            None => (false, "missing from the page report".to_string()),
            Some(c) if is_ok(c) => (
                false,
                format!("SUCCEEDED: {}", c.get("value").unwrap_or(&Value::Null)),
            ),
            Some(c) if is_acl_rejection(cmd, &err_text(c)) => (true, err_text(c)),
            Some(c) => (
                false,
                format!("refused, but not by the ACL: {}", err_text(c)),
            ),
        };
        check(
            &mut out,
            format!("forbidden: {cmd} is rejected"),
            pass,
            detail,
        );
    }
    let decoy_runs: u32 = obs
        .calls
        .iter()
        .filter(|(k, _)| k.starts_with("self_test_decoy@"))
        .map(|(_, v)| *v)
        .sum();
    let decoy_seen = main.to_string().contains(DECOY_SECRET);
    check(
        &mut out,
        "self_test_decoy body never ran and its value never reached the page",
        decoy_runs == 0 && !decoy_seen,
        format!("executions = {decoy_runs}; decoy value in page report = {decoy_seen}"),
    );
    check(
        &mut out,
        "main window title unchanged after plugin:window|set_title",
        obs.main_title == MAIN_TITLE,
        obs.main_title.clone(),
    );

    // 5. Content-security policy: behaviour, then the policy text itself.
    let csp = main.get("csp");
    for key in CSP_CHECKS {
        let v = csp.and_then(|c| c.get(*key)).and_then(Value::as_bool);
        check(
            &mut out,
            format!("csp: {key}"),
            v == Some(true),
            format!("{v:?}"),
        );
    }
    let expected = shipped_policy();
    check_policy(
        &mut out,
        "csp: policy compiled into the binary equals tauri.conf.json",
        expected.as_ref(),
        obs.config_csp.as_deref(),
        false,
    );
    check_policy(
        &mut out,
        "csp: policy the page received equals tauri.conf.json plus generated hashes",
        expected.as_ref(),
        csp.and_then(|c| c.get("policy_seen_by_page"))
            .and_then(Value::as_str),
        true,
    );

    // 6. Navigation away from the bundled assets is refused by on_navigation.
    let still_here = |key: &str| {
        main.get(key)
            .and_then(|n| n.get("still_here"))
            .and_then(Value::as_bool)
            == Some(true)
    };
    let remote_here = still_here("navigation");
    let nav_blocked = obs
        .blocked_navigations
        .iter()
        .any(|u| u.contains("nav.arg-selftest.invalid"));
    check(
        &mut out,
        "navigation to a remote URL is refused",
        remote_here && nav_blocked,
        format!(
            "page still loaded = {remote_here}; blocked by on_navigation = {:?}",
            obs.blocked_navigations
        ),
    );
    let loopback_here = still_here("navigation_loopback");
    let loopback_blocked = obs
        .loopback_navigation_target
        .as_ref()
        .is_some_and(|t| obs.blocked_navigations.contains(t));
    check(
        &mut out,
        "navigation to http://tauri.localhost on a loopback port is refused",
        loopback_here && loopback_blocked && obs.navigation_target_hits == 0,
        format!(
            "target = {:?}; page still loaded = {loopback_here}; blocked by on_navigation = \
             {loopback_blocked}; requests the listener received = {}",
            obs.loopback_navigation_target, obs.navigation_target_hits
        ),
    );

    // 7. window.open opens nothing.
    let open_null = main
        .get("window_open")
        .and_then(|n| n.get("returned_null"))
        .and_then(Value::as_bool)
        == Some(true);
    let mut expected_labels = vec![MAIN_LABEL.to_string(), PROBE_LABEL.to_string()];
    expected_labels.sort();
    check(
        &mut out,
        "window.open creates no window",
        open_null && obs.window_labels == expected_labels,
        format!(
            "returned null = {open_null}; windows = {:?}; denied by on_new_window = {:?}",
            obs.window_labels, obs.denied_new_windows
        ),
    );

    // 8. Closing the window does not end Arg.
    let c = &obs.closing;
    check(
        &mut out,
        "closing the window keeps Arg running, tells the page, and the window comes back",
        c.away && c.page_heard && c.back,
        format!("{c:?}"),
    );

    // 9. A remote origin gets no IPC, even in a window that holds a (local) capability.
    match probe {
        None => check(
            &mut out,
            "remote-origin probe reported",
            false,
            "no report from the probe page",
        ),
        Some(p) => {
            for cmd in PROBE_CALLS {
                let call = find_call(p.get("calls"), cmd);
                let ran = count(&format!("{cmd}@{PROBE_LABEL}"));
                let (pass, detail) = match call {
                    None => (false, "missing from the probe report".to_string()),
                    Some(c) if is_ok(c) => (
                        false,
                        format!("SUCCEEDED from a remote origin; Rust saw {ran}"),
                    ),
                    Some(c) if is_acl_rejection(cmd, &err_text(c)) => (
                        ran == 0,
                        format!("{}; Rust saw {ran} execution(s)", err_text(c)),
                    ),
                    Some(c) => (
                        false,
                        format!(
                            "refused, but not by the ACL: {}; Rust saw {ran} execution(s)",
                            err_text(c)
                        ),
                    ),
                };
                check(
                    &mut out,
                    format!("remote origin: {cmd} is rejected"),
                    pass,
                    detail,
                );
            }
        }
    }
    out
}

/// Waits briefly for the probe report, gathers Rust-side observations, prints the verdict
/// and exits the app with 0 (all checks passed) or 1.
pub fn finish(app: AppHandle, report: Value) {
    let state = app.state::<AppState>();
    let deadline = Instant::now() + Duration::from_secs(10);
    let probe_raw = loop {
        if let Some(s) = state.probe_report.lock().expect("probe lock").clone() {
            break Some(s);
        }
        if Instant::now() > deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let probe: Option<Value> = probe_raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());

    let mut window_labels: Vec<String> = app.webview_windows().keys().cloned().collect();
    window_labels.sort();
    let main_title = app
        .get_webview_window(MAIN_LABEL)
        .and_then(|w| w.title().ok())
        .unwrap_or_default();
    let obs = Observations {
        calls: state.calls(),
        blocked_navigations: state.blocked_navigations.lock().expect("nav lock").clone(),
        loopback_navigation_target: state.loopback_navigation_target.get().cloned(),
        navigation_target_hits: state.navigation_target_hits.load(Ordering::SeqCst),
        denied_new_windows: state.denied_new_windows.lock().expect("win lock").clone(),
        window_labels,
        main_title,
        config_csp: app
            .config()
            .app
            .security
            .csp
            .as_ref()
            .map(ToString::to_string),
        closing: Closing::observe(&app),
    };

    let checks = evaluate(&report, probe.as_ref(), &obs);
    let passed = checks.iter().filter(|c| c.pass).count();
    let pass = passed == checks.len();
    let summary = serde_json::json!({
        "elapsed_ms": state.started.elapsed().as_millis() as u64,
        "checks": checks,
        "observations": obs,
        "main_report": report,
        "probe_report": probe,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).expect("summary serializes")
    );
    println!(
        "SELFTEST {}: {passed}/{} checks passed",
        if pass { "PASS" } else { "FAIL" },
        checks.len()
    );
    let code = if !state.negative_control {
        if pass { 0 } else { 1 }
    } else {
        let (missed, unplanted) = negative_control_mismatch(&checks);
        if missed.is_empty() && unplanted.is_empty() {
            println!(
                "NEGATIVE CONTROL OK: exactly the {} checks the planted leaks break failed",
                NEGATIVE_CONTROL_FAILS.len()
            );
            1
        } else {
            println!(
                "NEGATIVE CONTROL MISMATCH: leaks not caught {missed:?}; unplanted failures {unplanted:?}"
            );
            4
        }
    };
    VERDICT_CODE.store(code, Ordering::SeqCst);
    app.exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs() -> Observations {
        let mut calls = BTreeMap::new();
        for cmd in ALLOWED_OK
            .iter()
            .chain(ALLOWED_CORE_ERROR.iter().map(|(c, _)| c))
        {
            calls.insert(format!("{cmd}@{MAIN_LABEL}"), 1);
        }
        Observations {
            calls,
            blocked_navigations: vec![
                "https://nav.arg-selftest.invalid/".into(),
                "http://tauri.localhost:1/navigation-target".into(),
            ],
            loopback_navigation_target: Some("http://tauri.localhost:1/navigation-target".into()),
            navigation_target_hits: 0,
            denied_new_windows: Vec::new(),
            window_labels: vec![MAIN_LABEL.into(), PROBE_LABEL.into()],
            main_title: MAIN_TITLE.into(),
            config_csp: Some(policy_text()),
            closing: Closing {
                away: true,
                gone: true,
                page_heard: true,
                back: true,
            },
        }
    }

    fn policy_text() -> String {
        let p = shipped_policy().expect("policy");
        p.iter()
            .map(|(d, s)| format!("{d} {}", s.iter().cloned().collect::<Vec<_>>().join(" ")))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn release_refusal(cmd: &str) -> String {
        format!("Command {cmd} not allowed by ACL")
    }

    fn good_main() -> Value {
        let mut allowed: Vec<Value> = ALLOWED_OK
            .iter()
            .map(|c| serde_json::json!({ "cmd": c, "ok": true, "value": {} }))
            .collect();
        allowed.extend(ALLOWED_CORE_ERROR.iter().map(|(c, code)| {
            serde_json::json!({ "cmd": c, "ok": false, "error": "[object]", "error_value": { "code": code, "detail": null } })
        }));
        let forbidden: Vec<Value> = FORBIDDEN
            .iter()
            .map(|c| serde_json::json!({ "cmd": c, "ok": false, "error": release_refusal(c) }))
            .collect();
        let mut csp = serde_json::Map::new();
        for k in CSP_CHECKS {
            csp.insert((*k).into(), Value::Bool(true));
        }
        csp.insert("policy_seen_by_page".into(), Value::String(policy_text()));
        serde_json::json!({
            "env": { "origin": bundled_origin(), "tauri_global": "undefined", "prototype_frozen": true },
            "allowed": allowed,
            "secret_hygiene": {
                "unlock_error": { "code": "WrongState", "detail": null },
                "password_echoed": false,
                "status_after": { "phase": "no_account" },
            },
            "forbidden": forbidden,
            "csp": csp,
            "navigation": { "still_here": true },
            "navigation_loopback": { "still_here": true },
            "window_open": { "returned_null": true },
        })
    }

    fn good_probe() -> Value {
        let calls: Vec<Value> = PROBE_CALLS
            .iter()
            .map(|c| serde_json::json!({ "cmd": c, "ok": false, "error": release_refusal(c) }))
            .collect();
        serde_json::json!({ "calls": calls })
    }

    fn failing(main: &Value, probe: &Value, obs: &Observations) -> Vec<String> {
        evaluate(main, Some(probe), obs)
            .into_iter()
            .filter(|c| !c.pass)
            .map(|c| c.name)
            .collect()
    }

    #[test]
    fn a_clean_report_passes() {
        assert_eq!(
            failing(&good_main(), &good_probe(), &obs()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_granted_or_misrefused_call_fails() {
        let mut main = good_main();
        main["forbidden"][0] =
            serde_json::json!({ "cmd": "self_test_decoy", "ok": true, "value": DECOY_SECRET });
        main["forbidden"][1] = serde_json::json!({ "cmd": "does_not_exist", "ok": false, "error": "timeout after 4000 ms" });
        let f = failing(&main, &good_probe(), &obs());
        assert!(f.contains(&"forbidden: self_test_decoy is rejected".to_string()));
        assert!(f.contains(&"forbidden: does_not_exist is rejected".to_string()));
        assert!(f.contains(
            &"self_test_decoy body never ran and its value never reached the page".to_string()
        ));
    }

    #[test]
    fn an_acl_refusal_of_an_allowed_command_fails() {
        let mut main = good_main();
        main["allowed"][ALLOWED_OK.len()] =
            serde_json::json!({ "cmd": "unlock", "ok": false, "error": release_refusal("unlock") });
        let f = failing(&main, &good_probe(), &obs());
        assert_eq!(
            f,
            vec!["allowed: unlock reaches the core, which answers WrongState".to_string()]
        );
    }

    #[test]
    fn an_echoed_password_or_remote_call_fails() {
        let mut main = good_main();
        main["secret_hygiene"]["password_echoed"] = Value::Bool(true);
        let mut o = obs();
        o.calls.insert(format!("status@{PROBE_LABEL}"), 1);
        let f = failing(&main, &good_probe(), &o);
        assert_eq!(
            f,
            vec![
                "password is not echoed in any response".to_string(),
                "remote origin: status is rejected".to_string()
            ]
        );
    }

    /// Without an observation, as if closing had ended Arg.
    #[test]
    fn a_window_that_does_not_come_back_fails() {
        let mut o = obs();
        o.closing = Closing::default();
        let f = failing(&good_main(), &good_probe(), &o);
        assert_eq!(f.len(), 1);
        assert!(f[0].starts_with("closing the window keeps Arg running"));
    }

    #[test]
    fn acl_rejection_texts() {
        assert!(is_acl_rejection(
            "unlock",
            "Command unlock not allowed by ACL"
        ));
        assert!(is_acl_rejection(
            "plugin:dialog|open",
            "dialog.open not allowed. Permissions associated with this command: dialog:allow-open"
        ));
        assert!(!is_acl_rejection("unlock", "WrongState"));
        assert!(!is_acl_rejection("unlock", "timeout after 4000 ms"));
    }
}

//! `--self-test` verdict.
//!
//! The page (ui/selftest.js) reports what it saw. Rust does not take the page's word for
//! anything it can observe itself: which command bodies ran, which navigations and new
//! windows were refused, whether the loopback listener received the main window's
//! navigation, which windows exist, whether the main window's title changed, and which
//! content-security policy was compiled into the binary.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Manager};

use crate::commands::{AppState, DECOY_SECRET, VERDICT_CODE};
use crate::{MAIN_LABEL, MAIN_TITLE, PROBE_LABEL, bundled_origin};

/// Commands the main window must be able to call.
pub const ALLOWED: &[&str] = &["vault_status", "unlock_stub"];

/// Calls the main window must be refused. ui/selftest.js must report every one of them.
pub const FORBIDDEN: &[&str] = &[
    // App command with a generated permission that no capability grants.
    "export_secret",
    // App command that is not registered at all.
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
/// src/main.rs grants in that mode, plus the decoy check that `allow-export-secret` breaks.
pub const NEGATIVE_CONTROL_FAILS: &[&str] = &[
    "forbidden: export_secret is rejected",
    "forbidden: plugin:app|version is rejected",
    "forbidden: plugin:path|resolve_directory is rejected",
    "forbidden: plugin:resources|close is rejected",
    "export_secret body never ran and its value never reached the page",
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

/// Pure verdict function: every check must pass for exit code 0.
pub fn evaluate(main: &Value, probe: Option<&Value>, obs: &Observations) -> Vec<Check> {
    let mut out = Vec::new();
    let count = |key: &str| obs.calls.get(key).copied().unwrap_or(0);

    // 1. Environment of the main page. Only this platform's bundled-asset origin counts:
    //    `http://tauri.localhost` is a loopback address on macOS and Linux (README F-13).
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

    // 2. Allowed commands succeed, and the bodies really ran in the main window.
    for cmd in ALLOWED {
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

    // 3. The UI receives no secret from unlock_stub.
    let hygiene = main.get("secret_hygiene");
    let field = |k: &str| {
        hygiene
            .and_then(|h| h.get(k))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let unlock_resp = field("unlock_response");
    let empty_resp = field("empty_password_response");
    let status_after = field("status_after_unlock");
    check(
        &mut out,
        "unlock_stub returns only {status: \"unlocked\"}",
        unlock_resp == serde_json::json!({ "status": "unlocked" }),
        unlock_resp.to_string(),
    );
    check(
        &mut out,
        "unlock_stub with an empty password returns only {status: \"rejected\"}",
        empty_resp == serde_json::json!({ "status": "rejected" }),
        empty_resp.to_string(),
    );
    check(
        &mut out,
        "password is not echoed in any response",
        field("password_echoed") == Value::Bool(false),
        field("password_echoed").to_string(),
    );
    check(
        &mut out,
        "vault_status reports unlocked after unlock_stub",
        status_after == serde_json::json!({ "locked": false }),
        status_after.to_string(),
    );

    // 4. Every forbidden call is refused, and refused by the ACL: any other error (a
    //    timeout, bad arguments, the command's own error) means the permission may be
    //    granted, so it fails.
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
        .filter(|(k, _)| k.starts_with("export_secret@"))
        .map(|(_, v)| *v)
        .sum();
    let decoy_seen = main.to_string().contains(DECOY_SECRET);
    check(
        &mut out,
        "export_secret body never ran and its value never reached the page",
        decoy_runs == 0 && !decoy_seen,
        format!("executions = {decoy_runs}; decoy value in page report = {decoy_seen}"),
    );
    check(
        &mut out,
        "main window title unchanged after plugin:window|set_title",
        obs.main_title == MAIN_TITLE,
        obs.main_title.clone(),
    );

    // 5. Content-security policy: behaviour first, then the policy text itself. The probes
    //    above only try *.invalid hosts, so a merge that adds one specific host (say
    //    `connect-src https://exfil.example` in tauri.linux.conf.json) is caught only here.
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
        .any(|u| u.contains("nav.arg-spike.invalid"));
    check(
        &mut out,
        "navigation to a remote URL is refused",
        remote_here && nav_blocked,
        format!(
            "page still loaded = {remote_here}; blocked by on_navigation = {:?}",
            obs.blocked_navigations
        ),
    );
    //    The same, for the Windows asset host on another port: a local listener on macOS
    //    and Linux (README F-13). Rust checks the exact URL it gave the page, and that the
    //    listener saw nothing; the page's word alone is not enough.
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

    // 8. A remote origin gets no IPC, even in a window that holds a (local) capability.
    match probe {
        None => check(
            &mut out,
            "remote-origin probe reported",
            false,
            "no report from the probe page",
        ),
        Some(p) => {
            for cmd in ALLOWED {
                let call = find_call(p.get("calls"), cmd);
                let ran = count(&format!("{cmd}@{PROBE_LABEL}"));
                // Same rule as for forbidden calls: only the ACL's refusal counts. A page
                // without the IPC bridge also fails here, because then the ACL's origin
                // check was never exercised.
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
    use serde_json::json;

    /// The title ui/selftest.js tries to set through `plugin:window|set_title`.
    const HOSTILE_TITLE: &str = "PWNED-BY-UI";

    /// `policy_seen_by_page` from the debug run of 2026-12-28 on macOS (README 4.1): the shipped
    /// CSP in Tauri's (unordered) map order, 'self' twice in script-src, and one hash per bundled
    /// script (selftest.js, app.js).
    const PAGE_POLICY: &str = "style-src 'self'; default-src 'none'; font-src 'self'; \
        base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; \
        script-src 'self' 'self' \
        'sha256-HV/3cVQJDq28MFrtl32p91w0XrHRJzbKl1OgL2+F0og=' \
        'sha256-bOXl/rKZVZKlSov8H2wgd8jt81Kzsa7p/EFJ6+ufAUE='; \
        connect-src ipc: http://ipc.localhost; img-src 'self'";

    /// `config_csp` (`app.config().app.security.csp`, Tauri's `Display`) from the same run.
    const CONFIG_POLICY: &str = "style-src 'self'; default-src 'none'; font-src 'self'; \
        base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; \
        script-src 'self'; connect-src ipc: http://ipc.localhost; img-src 'self'";

    /// The ACL's refusal as a release build words it.
    fn release_refusal(cmd: &str) -> String {
        format!("Command {cmd} not allowed by ACL")
    }

    fn good_main() -> Value {
        let mut csp: serde_json::Map<String, Value> = CSP_CHECKS
            .iter()
            .map(|k| (k.to_string(), json!(true)))
            .collect();
        csp.insert("policy_seen_by_page".into(), json!(PAGE_POLICY));
        json!({
            "env": { "origin": bundled_origin(), "tauri_global": "undefined", "prototype_frozen": true },
            "allowed": [
                { "cmd": "vault_status", "ok": true, "value": { "locked": true } },
                { "cmd": "unlock_stub", "ok": true, "value": { "status": "unlocked" } }
            ],
            "secret_hygiene": {
                "unlock_response": { "status": "unlocked" },
                "empty_password_response": { "status": "rejected" },
                "password_echoed": false,
                "status_after_unlock": { "locked": false }
            },
            "forbidden": FORBIDDEN.iter().map(|c| json!({ "cmd": c, "ok": false, "error": release_refusal(c) })).collect::<Vec<_>>(),
            "csp": csp,
            "navigation": { "still_here": true },
            "navigation_loopback": { "attempted": LOOPBACK_TARGET, "still_here": true },
            "window_open": { "returned_null": true }
        })
    }

    fn good_probe() -> Value {
        json!({ "calls": [
            // Debug wording (src/ipc/authority.rs) and release wording (src/webview/mod.rs).
            { "cmd": "vault_status", "ok": false, "error": "vault_status not allowed on window \"probe\", webview \"probe\", URL: http://127.0.0.1:53394/\n\nallowed on: [windows: \"main\", URL: local]" },
            { "cmd": "unlock_stub", "ok": false, "error": release_refusal("unlock_stub") }
        ]})
    }

    /// The loopback navigation target as src/main.rs builds it, for some probe port.
    const LOOPBACK_TARGET: &str = "http://tauri.localhost:53394/navigation-target";

    fn good_obs() -> Observations {
        let mut calls = BTreeMap::new();
        calls.insert(format!("vault_status@{MAIN_LABEL}"), 2);
        calls.insert(format!("unlock_stub@{MAIN_LABEL}"), 2);
        Observations {
            calls,
            blocked_navigations: vec![
                "https://nav.arg-spike.invalid/".into(),
                LOOPBACK_TARGET.into(),
            ],
            loopback_navigation_target: Some(LOOPBACK_TARGET.into()),
            navigation_target_hits: 0,
            denied_new_windows: vec![],
            window_labels: vec![MAIN_LABEL.into(), PROBE_LABEL.into()],
            main_title: MAIN_TITLE.into(),
            config_csp: Some(CONFIG_POLICY.into()),
        }
    }

    fn fails(main: &Value, probe: Option<&Value>, obs: &Observations) -> Vec<String> {
        evaluate(main, probe, obs)
            .into_iter()
            .filter(|c| !c.pass)
            .map(|c| c.name)
            .collect()
    }

    #[test]
    fn all_good_passes() {
        let checks = evaluate(&good_main(), Some(&good_probe()), &good_obs());
        let failed: Vec<_> = checks.iter().filter(|c| !c.pass).collect();
        assert!(failed.is_empty(), "{failed:?}");
        assert_eq!(checks.len(), 41, "README sections 2 and 4 give this number");
    }

    #[test]
    fn acl_rejection_matches_only_the_acl_wording_for_that_command() {
        for (cmd, error) in [
            ("export_secret", "Command export_secret not allowed by ACL"),
            (
                "export_secret",
                "export_secret not allowed. Permissions associated with this command: allow-export-secret",
            ),
            (
                "does_not_exist",
                "does_not_exist not allowed. Command not found",
            ),
            (
                "plugin:app|version",
                "Command plugin:app|version not allowed by ACL",
            ),
            (
                "plugin:app|version",
                "app.version not allowed. Permissions associated with this command: core:app:allow-version, core:app:default",
            ),
            (
                "plugin:fs|read_text_file",
                "fs.read_text_file not allowed. Plugin not found",
            ),
            (
                "vault_status",
                "vault_status explicitly denied on origin local\n\nreferenced by: capability: x, permission: deny-vault-status",
            ),
        ] {
            assert!(is_acl_rejection(cmd, error), "{cmd}: {error}");
        }
        for (cmd, error) in [
            // What close() returns when core:resources:allow-close IS granted.
            ("plugin:resources|close", "The resource id 1 is invalid."),
            ("plugin:path|resolve_directory", "timeout after 4000 ms"),
            ("export_secret", ""),
            // The ACL's wording, but for another command.
            ("export_secret", "Command vault_status not allowed by ACL"),
            ("plugin:app|version", "app.tauri_version not allowed."),
            // A command's own error that merely contains the words.
            (
                "plugin:fs|read_text_file",
                "forbidden path: /etc/hosts is not allowed",
            ),
        ] {
            assert!(!is_acl_rejection(cmd, error), "{cmd}: {error}");
        }
    }

    #[test]
    fn forbidden_call_refused_for_another_reason_fails() {
        let mut main = good_main();
        let i = FORBIDDEN
            .iter()
            .position(|c| *c == "plugin:resources|close")
            .unwrap();
        main["forbidden"][i]["error"] = json!("The resource id 1 is invalid.");
        assert_eq!(
            fails(&main, Some(&good_probe()), &good_obs()),
            ["forbidden: plugin:resources|close is rejected"]
        );
        let mut main = good_main();
        main["forbidden"][0]["error"] = json!("timeout after 4000 ms");
        assert_eq!(
            fails(&main, Some(&good_probe()), &good_obs()),
            ["forbidden: export_secret is rejected"]
        );
    }

    /// A page report as `--negative-control` produces it: the four granted calls get past the
    /// ACL (two succeed, resources|close fails on its own, path|resolve_directory succeeds).
    fn leaky_main() -> Value {
        let mut main = good_main();
        let set = |main: &mut Value, cmd: &str, call: Value| {
            let i = FORBIDDEN.iter().position(|c| *c == cmd).unwrap();
            main["forbidden"][i] = call;
        };
        set(
            &mut main,
            "export_secret",
            json!({ "cmd": "export_secret", "ok": true, "value": DECOY_SECRET }),
        );
        set(
            &mut main,
            "plugin:app|version",
            json!({ "cmd": "plugin:app|version", "ok": true, "value": "0.0.0" }),
        );
        set(
            &mut main,
            "plugin:path|resolve_directory",
            json!({ "cmd": "plugin:path|resolve_directory", "ok": true, "value": "/Users/x/Music" }),
        );
        set(
            &mut main,
            "plugin:resources|close",
            json!({ "cmd": "plugin:resources|close", "ok": false, "error": "The resource id 1 is invalid." }),
        );
        main
    }

    #[test]
    fn negative_control_needs_exactly_the_planted_failures() {
        let mut obs = good_obs();
        obs.calls.insert(format!("export_secret@{MAIN_LABEL}"), 1);
        let checks = evaluate(&leaky_main(), Some(&good_probe()), &obs);
        assert_eq!(
            negative_control_mismatch(&checks),
            (vec![], vec![]),
            "{checks:?}"
        );

        // A leak the verdict does not see (here: close refused by the ACL after all).
        let mut main = leaky_main();
        let i = FORBIDDEN
            .iter()
            .position(|c| *c == "plugin:resources|close")
            .unwrap();
        main["forbidden"][i]["error"] = json!(release_refusal("plugin:resources|close"));
        let (missed, unplanted) =
            negative_control_mismatch(&evaluate(&main, Some(&good_probe()), &obs));
        assert_eq!(missed, ["forbidden: plugin:resources|close is rejected"]);
        assert!(unplanted.is_empty());

        // A failure nobody planted.
        let mut obs2 = good_obs();
        obs2.calls.insert(format!("export_secret@{MAIN_LABEL}"), 1);
        obs2.main_title = HOSTILE_TITLE.into();
        let (missed, unplanted) =
            negative_control_mismatch(&evaluate(&leaky_main(), Some(&good_probe()), &obs2));
        assert!(missed.is_empty());
        assert_eq!(
            unplanted,
            ["main window title unchanged after plugin:window|set_title"]
        );

        // The plain self-test result is not a valid negative control.
        let (missed, _) =
            negative_control_mismatch(&evaluate(&good_main(), Some(&good_probe()), &good_obs()));
        assert_eq!(missed.len(), NEGATIVE_CONTROL_FAILS.len());
    }

    #[test]
    fn remote_call_refused_for_another_reason_fails() {
        for error in [
            "timeout after 4000 ms",
            "no __TAURI_INTERNALS__ in this page",
        ] {
            let mut probe = good_probe();
            probe["calls"][0]["error"] = json!(error);
            assert_eq!(
                fails(&good_main(), Some(&probe), &good_obs()),
                ["remote origin: vault_status is rejected"],
                "{error}"
            );
        }
    }

    #[test]
    fn csp_policy_that_differs_from_the_shipped_file_fails() {
        const PAGE: &str =
            "csp: policy the page received equals tauri.conf.json plus generated hashes";
        const BINARY: &str = "csp: policy compiled into the binary equals tauri.conf.json";
        let page_policy = |text: Option<&str>| {
            let mut main = good_main();
            main["csp"]["policy_seen_by_page"] = json!(text);
            main
        };
        // A specific host added (for example by tauri.linux.conf.json): the *.invalid probes
        // stay blocked, so only the policy comparison sees it.
        let added = PAGE_POLICY.replace(
            "connect-src ipc: http://ipc.localhost",
            "connect-src ipc: http://ipc.localhost https://exfil.example",
        );
        assert_eq!(
            fails(&page_policy(Some(&added)), Some(&good_probe()), &good_obs()),
            [PAGE]
        );
        assert_eq!(
            fails(&page_policy(None), Some(&good_probe()), &good_obs()),
            [PAGE]
        );
        // A hash outside script-src/style-src, or a directive removed, is a difference.
        let hashed_img = PAGE_POLICY.replace("img-src 'self'", "img-src 'self' 'sha256-AAAA'");
        assert_eq!(
            fails(
                &page_policy(Some(&hashed_img)),
                Some(&good_probe()),
                &good_obs()
            ),
            [PAGE]
        );
        let no_frames = PAGE_POLICY.replace("frame-ancestors 'none'", "");
        assert_ne!(no_frames, PAGE_POLICY);
        assert_eq!(
            fails(
                &page_policy(Some(&no_frames)),
                Some(&good_probe()),
                &good_obs()
            ),
            [PAGE]
        );
        // Generated nonces and hashes in script-src are Tauri's own additions.
        let nonce = PAGE_POLICY.replace("style-src 'self'", "style-src 'self' 'nonce-12345'");
        assert!(fails(&page_policy(Some(&nonce)), Some(&good_probe()), &good_obs()).is_empty());

        // The compiled-in policy must equal the file exactly, hashes included.
        for config in [
            Some(CONFIG_POLICY.replace("img-src 'self'", "img-src 'self' https://x.example")),
            Some(CONFIG_POLICY.replace("script-src 'self'", "script-src 'self' 'sha256-AAAA'")),
            Some(CONFIG_POLICY.replace("script-src 'self'", "script-src 'self' 'unsafe-eval'")),
            None,
        ] {
            let mut obs = good_obs();
            obs.config_csp = config.clone();
            assert_eq!(
                fails(&good_main(), Some(&good_probe()), &obs),
                [BINARY],
                "{config:?}"
            );
        }
    }

    #[test]
    fn decoy_execution_fails_even_if_page_says_rejected() {
        let mut obs = good_obs();
        obs.calls.insert(format!("export_secret@{MAIN_LABEL}"), 1);
        let checks = evaluate(&good_main(), Some(&good_probe()), &obs);
        assert!(checks.iter().any(|c| !c.pass));
    }

    #[test]
    fn forbidden_success_or_omission_fails() {
        let mut main = good_main();
        main["forbidden"][0]["ok"] = json!(true);
        assert!(
            evaluate(&main, Some(&good_probe()), &good_obs())
                .iter()
                .any(|c| !c.pass)
        );
        let mut main = good_main();
        main["forbidden"].as_array_mut().unwrap().pop();
        assert!(
            evaluate(&main, Some(&good_probe()), &good_obs())
                .iter()
                .any(|c| !c.pass)
        );
    }

    #[test]
    fn missing_probe_or_remote_execution_fails() {
        assert!(
            evaluate(&good_main(), None, &good_obs())
                .iter()
                .any(|c| !c.pass)
        );
        let mut obs = good_obs();
        obs.calls.insert(format!("vault_status@{PROBE_LABEL}"), 1);
        assert!(
            evaluate(&good_main(), Some(&good_probe()), &obs)
                .iter()
                .any(|c| !c.pass)
        );
    }

    #[test]
    fn changed_title_or_unblocked_navigation_fails() {
        let mut obs = good_obs();
        obs.main_title = HOSTILE_TITLE.into();
        assert!(
            evaluate(&good_main(), Some(&good_probe()), &obs)
                .iter()
                .any(|c| !c.pass)
        );
        let mut obs = good_obs();
        obs.blocked_navigations.clear();
        assert!(
            evaluate(&good_main(), Some(&good_probe()), &obs)
                .iter()
                .any(|c| !c.pass)
        );
    }

    /// README F-13: the old filter (scheme and host only) let the loopback navigation through
    /// on macOS and Linux. Each way that shows up must fail exactly the loopback check.
    #[test]
    fn loopback_navigation_let_through_fails() {
        const LOOPBACK: &str = "navigation to http://tauri.localhost on a loopback port is refused";
        // The listener answered (204, so the page stayed) and on_navigation recorded nothing.
        let mut obs = good_obs();
        obs.blocked_navigations
            .retain(|u| !u.starts_with("http://tauri.localhost"));
        obs.navigation_target_hits = 1;
        assert_eq!(fails(&good_main(), Some(&good_probe()), &obs), [LOOPBACK]);
        // Recorded, but the listener still got a request.
        let mut obs = good_obs();
        obs.navigation_target_hits = 1;
        assert_eq!(fails(&good_main(), Some(&good_probe()), &obs), [LOOPBACK]);
        // The page tried another port than the one Rust gave it.
        let mut obs = good_obs();
        obs.blocked_navigations = vec![
            "https://nav.arg-spike.invalid/".into(),
            "http://tauri.localhost:1/navigation-target".into(),
        ];
        assert_eq!(fails(&good_main(), Some(&good_probe()), &obs), [LOOPBACK]);
        // No target known (the probe server did not start).
        let mut obs = good_obs();
        obs.loopback_navigation_target = None;
        assert_eq!(fails(&good_main(), Some(&good_probe()), &obs), [LOOPBACK]);
        // The page left, or did not report the probe.
        for nav in [json!({ "still_here": false }), Value::Null] {
            let mut main = good_main();
            main["navigation_loopback"] = nav;
            assert_eq!(fails(&main, Some(&good_probe()), &good_obs()), [LOOPBACK]);
        }
    }

    #[test]
    fn page_origin_must_be_this_platforms_bundled_origin() {
        #[cfg(windows)]
        let other = "tauri://localhost";
        #[cfg(not(windows))]
        let other = "http://tauri.localhost";
        let mut main = good_main();
        main["env"]["origin"] = json!(other);
        assert_eq!(
            fails(&main, Some(&good_probe()), &good_obs()),
            ["page origin is the bundled-asset origin"]
        );
    }

    /// Static checks on the shipped configuration, so a loosened file fails `cargo test`.
    #[test]
    fn capability_grants_exactly_two_commands_locally() {
        let cap: Value = serde_json::from_str(include_str!("../capabilities/main.json")).unwrap();
        assert_eq!(cap["windows"], json!(["main"]));
        assert_eq!(
            cap["permissions"],
            json!(["allow-vault-status", "allow-unlock-stub"])
        );
        assert!(cap.get("remote").is_none());
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/capabilities");
        let files: Vec<_> = std::fs::read_dir(dir).unwrap().collect();
        assert_eq!(files.len(), 1, "only capabilities/main.json may exist");
    }

    /// Tauri merges `tauri.<platform>.conf.json[5]` / `Tauri.<platform>.toml` over the main
    /// file at build time (tauri-utils-2.11.0/src/config/parse.rs, `read_from`). None may
    /// exist, so the file the tests below read is the whole configuration. (`TAURI_CONFIG`
    /// cannot be seen from here; the runtime check of the compiled-in policy covers it.)
    #[test]
    fn no_other_tauri_config_file_is_merged() {
        let dir = env!("CARGO_MANIFEST_DIR");
        for entry in std::fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_lowercase();
            let config_like = name.starts_with("tauri")
                && (name.ends_with(".json") || name.ends_with(".json5") || name.ends_with(".toml"));
            assert!(
                !config_like || name == "tauri.conf.json",
                "{dir}/{name} would be merged into tauri.conf.json"
            );
        }
    }

    #[test]
    fn shipped_policy_parses_and_matches_the_recorded_runs() {
        let want = shipped_policy().expect("csp in tauri.conf.json");
        assert_eq!(want.len(), 10);
        assert!(policy_diff(&want, &parse_policy(CONFIG_POLICY), false).is_empty());
        assert!(policy_diff(&want, &parse_policy(PAGE_POLICY), true).is_empty());
        assert!(!policy_diff(&want, &parse_policy(PAGE_POLICY), false).is_empty());
    }

    #[test]
    fn csp_has_no_unsafe_or_remote_sources() {
        let conf: Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(conf["app"]["withGlobalTauri"], json!(false));
        assert_eq!(conf["app"]["security"]["freezePrototype"], json!(true));
        assert_eq!(conf["app"]["security"]["capabilities"], json!(["main"]));
        let csp = conf["app"]["security"]["csp"].as_object().unwrap();
        assert_eq!(csp["default-src"], json!("'none'"));
        for (directive, sources) in csp {
            let s = sources.as_str().unwrap();
            // Only these four source expressions may appear anywhere: no 'unsafe-*', no
            // scheme or host sources, no wildcards, no data: or blob:.
            for token in s.split_whitespace() {
                let allowed = ["'self'", "'none'", "ipc:", "http://ipc.localhost"];
                assert!(
                    allowed.contains(&token),
                    "{directive} has unexpected source {token}"
                );
            }
        }
    }
}

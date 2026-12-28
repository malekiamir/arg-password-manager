//! The app's IPC commands and the state they touch.
//!
//! Only `vault_status` and `unlock_stub` are granted to the UI (capabilities/main.json).
//! `export_secret` is a decoy: registered, with a generated permission, granted to nobody.
//! `self_test_report` is granted at runtime only in `--self-test` mode.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use serde::Serialize;
use tauri::{AppHandle, State, Webview};
use zeroize::Zeroizing;

/// Process exit code in `--self-test` mode. Stays at 2 ("no verdict") unless the verdict
/// thread stores 0 (every check passed), 1 (at least one failed; with `--negative-control`:
/// exactly the planted leaks were caught) or 4 (`--negative-control` only: the failing checks
/// were not exactly the planted leaks).
pub static VERDICT_CODE: AtomicI32 = AtomicI32::new(2);

/// The decoy value `export_secret` would return. The self-test fails if it ever runs.
pub const DECOY_SECRET: &str = "DECOY-SECRET-THIS-MUST-NEVER-REACH-THE-UI";

/// Where the remote-origin probe page posts its results (written by src/probe.rs).
pub type ProbeSlot = Arc<Mutex<Option<String>>>;

/// Requests src/probe.rs received for `probe::NAVIGATION_TARGET_PATH`. The main window's
/// loopback navigation probe is refused only if this stays 0.
pub type ProbeHits = Arc<AtomicU32>;

/// What the process was started to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Normal,
    /// `--self-test`: the pass/fail IPC and CSP test.
    SelfTest,
}

pub struct AppState {
    pub mode: Mode,
    /// `--negative-control`: src/main.rs granted the leaks in `selftest::NEGATIVE_CONTROL_FAILS`.
    pub negative_control: bool,
    pub started: Instant,
    unlocked: AtomicBool,
    report_received: AtomicBool,
    first_ipc_logged: AtomicBool,
    /// Executions of each command body, keyed by "command@webview-label".
    calls: Mutex<BTreeMap<String, u32>>,
    pub blocked_navigations: Mutex<Vec<String>>,
    pub denied_new_windows: Mutex<Vec<String>>,
    pub probe_report: ProbeSlot,
    pub navigation_target_hits: ProbeHits,
    /// `--self-test` only: the loopback URL the page must try to navigate to,
    /// `http://tauri.localhost:<port of src/probe.rs>/<NAVIGATION_TARGET_PATH>`.
    pub loopback_navigation_target: OnceLock<String>,
}

impl AppState {
    pub fn new(mode: Mode, negative_control: bool, started: Instant) -> Self {
        Self {
            mode,
            negative_control,
            started,
            unlocked: AtomicBool::new(false),
            report_received: AtomicBool::new(false),
            first_ipc_logged: AtomicBool::new(false),
            calls: Mutex::new(BTreeMap::new()),
            blocked_navigations: Mutex::new(Vec::new()),
            denied_new_windows: Mutex::new(Vec::new()),
            probe_report: Arc::new(Mutex::new(None)),
            navigation_target_hits: Arc::new(AtomicU32::new(0)),
            loopback_navigation_target: OnceLock::new(),
        }
    }

    fn record(&self, command: &str, label: &str) {
        if !self.first_ipc_logged.swap(true, Ordering::SeqCst) {
            eprintln!(
                "startup: first command body ran {} ms after main() started",
                self.started.elapsed().as_millis()
            );
        }
        let mut calls = self.calls.lock().expect("calls lock");
        *calls.entry(format!("{command}@{label}")).or_insert(0) += 1;
    }

    pub fn calls(&self) -> BTreeMap<String, u32> {
        self.calls.lock().expect("calls lock").clone()
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct VaultStatus {
    pub locked: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum UnlockOutcome {
    Unlocked,
    Rejected,
}

/// The only thing `unlock_stub` ever returns to the UI.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct UnlockStatus {
    pub status: UnlockOutcome,
}

#[tauri::command]
pub fn vault_status(state: State<'_, AppState>, webview: Webview) -> VaultStatus {
    state.record("vault_status", webview.label());
    VaultStatus {
        locked: !state.unlocked.load(Ordering::SeqCst),
    }
}

/// Takes the typed master password, returns only a status.
///
/// The `String` that Tauri deserialized for us is moved into `Zeroizing` on the first line,
/// so it is overwritten on every return path. Copies made before this function runs (the
/// webview's JS string, the IPC request body, Tauri's parsed `serde_json::Value`) are not
/// ours to wipe; README.md, "What zeroize does and does not cover", lists them.
#[tauri::command]
pub fn unlock_stub(password: String, state: State<'_, AppState>, webview: Webview) -> UnlockStatus {
    let password = Zeroizing::new(password);
    state.record("unlock_stub", webview.label());
    let status = stub_check(&password);
    if status == UnlockOutcome::Unlocked {
        state.unlocked.store(true, Ordering::SeqCst);
    }
    UnlockStatus { status }
}

/// Stand-in for OPAQUE login (ARG-S1). Accepts any non-empty password. Not a security check.
fn stub_check(password: &str) -> UnlockOutcome {
    if password.is_empty() {
        UnlockOutcome::Rejected
    } else {
        UnlockOutcome::Unlocked
    }
}

/// Decoy. If the ACL ever let the UI reach this body, the self-test fails.
#[tauri::command]
pub fn export_secret(state: State<'_, AppState>, webview: Webview) -> String {
    state.record("export_secret", webview.label());
    DECOY_SECRET.to_string()
}

/// Receives the page's test results. Refuses in normal mode and after the first report. The verdict is computed on another thread so this command returns at once
/// (synchronous commands run on the main thread, which must keep serving the probe window).
#[tauri::command]
pub fn self_test_report(
    report: serde_json::Value,
    app: AppHandle,
    state: State<'_, AppState>,
    webview: Webview,
) -> Result<(), String> {
    state.record("self_test_report", webview.label());
    if state.mode == Mode::Normal {
        return Err("self-test mode is off".into());
    }
    if state.report_received.swap(true, Ordering::SeqCst) {
        return Err("report already received".into());
    }
    std::thread::spawn(move || crate::selftest::finish(app, report));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlock_status_serializes_to_status_only() {
        let v = serde_json::to_value(UnlockStatus {
            status: UnlockOutcome::Unlocked,
        })
        .unwrap();
        assert_eq!(v, serde_json::json!({ "status": "unlocked" }));
        let v = serde_json::to_value(UnlockStatus {
            status: UnlockOutcome::Rejected,
        })
        .unwrap();
        assert_eq!(v, serde_json::json!({ "status": "rejected" }));
    }

    #[test]
    fn stub_rejects_empty_and_accepts_non_empty() {
        assert_eq!(stub_check(""), UnlockOutcome::Rejected);
        assert_eq!(stub_check("x"), UnlockOutcome::Unlocked);
    }
}

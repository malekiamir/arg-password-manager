//! Arg's window, and the one Arg that a user runs (docs/m3/DESIGN.md section 7).
//!
//! Closing the window keeps Arg running, so that browsers can fill (decision 5). Quitting ends it
//! and locks. The user can choose that closing quits, as in M1.
//!
//! | System | A closed window |
//! |---|---|
//! | macOS | Is gone, and Arg stays in the Dock, where a click brings it back |
//! | Windows, Linux | Is minimised. Windows gets an icon in the notification area in M3 WP11 |

use std::io::ErrorKind;
use std::sync::atomic::Ordering;
use std::time::Duration;

use arg_connect::{Connector, Listener};
use tauri::{AppHandle, CloseRequestApi, Manager, Window};

use crate::MAIN_LABEL;
use crate::commands::AppState;

/// What the page hears when its window is closed.
pub const CLOSED: &str = "arg-closed";

/// Makes this the only Arg of this user. If one runs already, that one comes forward and this
/// program ends. Call it before the profile opens, which two must not use at once.
///
/// The result is where browsers reach Arg. Without it Arg works as before, only not in the browser.
pub fn only_one() -> Option<Listener> {
    let bound = arg_host::address()
        .ok_or(ErrorKind::Unsupported.into())
        .and_then(|address| {
            let bound = Listener::bind(&address);
            if matches!(&bound, Err(e) if e.kind() == ErrorKind::AddrInUse) {
                if arg_host::show_running(&address) {
                    std::process::exit(0);
                }
                eprintln!("arg: Arg runs already, but does not answer. Quit it first");
                std::process::exit(75);
            }
            bound
        });
    bound
        .inspect_err(|e| eprintln!("arg: browsers cannot reach the app: {e}"))
        .ok()
}

/// Brings the main window forward, from any thread.
pub fn show(app: &AppHandle) {
    if let Some(state) = app.try_state::<AppState>() {
        state.away_soon.store(false, Ordering::SeqCst);
    }
    if let Some(w) = app.get_webview_window(MAIN_LABEL) {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// The user closes a window.
pub fn on_close(window: &Window, api: &CloseRequestApi) {
    let app = window.app_handle();
    let state = app.state::<AppState>();
    if window.label() != MAIN_LABEL || state.gate.settings().quit_on_close {
        return;
    }
    api.prevent_close();
    // Nobody looks at a code for a browser any more (08 section 3.4), nor at a password that the
    // page shows.
    if let Some(connector) = app.try_state::<Connector>() {
        connector.pair_end();
    }
    if let Some(w) = app.get_webview_window(MAIN_LABEL) {
        let _ = w.eval(format!("dispatchEvent(new Event('{CLOSED}'))"));
    }
    put_away(window, &state);
}

/// Puts the window away a moment later, when the page has drawn itself without what it showed. The
/// last picture of a window can still be seen in previews, and when the window comes back.
fn put_away(window: &Window, state: &AppState) {
    let mut wait = Duration::from_millis(150);
    if cfg!(target_os = "macos") && window.is_fullscreen().unwrap_or(false) {
        // A full-screen window that is hidden leaves an empty screen behind. So it goes back
        // first, which takes macOS 0.55 s. A window that is hidden meanwhile comes back, and Tauri
        // does not say when it is over.
        let _ = window.set_fullscreen(false);
        wait = Duration::from_millis(1200);
    }
    state.away_soon.store(true, Ordering::SeqCst);
    let (window, away_soon) = (window.clone(), state.away_soon.clone());
    std::thread::spawn(move || {
        std::thread::sleep(wait);
        if away_soon.swap(false, Ordering::SeqCst) {
            let _ = if cfg!(target_os = "macos") {
                window.hide()
            } else {
                window.minimize()
            };
        }
    });
}

/// Whether a closed window is as [`on_close`] leaves it.
pub fn is_away(window: &tauri::WebviewWindow) -> bool {
    if cfg!(target_os = "macos") {
        window.is_visible().is_ok_and(|yes| !yes)
    } else {
        window.is_minimized().unwrap_or(false)
    }
}

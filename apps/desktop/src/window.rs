//! Arg's window, and the one Arg that a user runs (docs/m3/DESIGN.md section 7).
//!
//! Closing the window keeps Arg running, so that browsers can fill (decision 5). Quitting ends it
//! and locks. The user can choose that closing quits, as in M1.
//!
//! | System | A closed window |
//! |---|---|
//! | macOS | Is gone, and Arg stays in the Dock, where a click brings it back |
//! | Windows | Is gone, and Arg stays in the notification area, where a click on its icon brings it back |
//! | Linux | Is minimised: not every desktop has a place for icons |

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

/// Arg's icon in the notification area.
#[cfg(windows)]
const ICON: &str = "arg";

/// Puts Arg's icon into the notification area, for as long as Arg runs.
#[cfg(windows)]
pub fn add_icon(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let open = MenuItem::with_id(app, "open", "Open Arg", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Arg", true, None::<&str>)?;
    let mut icon = TrayIconBuilder::with_id(ICON)
        .tooltip(crate::MAIN_TITLE)
        .menu(&Menu::with_items(app, &[&open, &quit])?)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show(app),
            // As the button in the window does: Arg locks before it ends.
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|icon, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show(icon.app_handle());
            }
        });
    if let Some(picture) = app.default_window_icon() {
        icon = icon.icon(picture.clone());
    }
    icon.build(app).map(|_| ())
}

/// Whether a closed window can be gone, because something brings it back.
fn can_hide(app: &AppHandle) -> bool {
    // Windows may have no notification area, for example while its Explorer is not running. It then
    // refuses to change the icon. Where the icon is would be the wrong question: one that Windows
    // keeps among the hidden icons, as it does with new ones, may have no place.
    #[cfg(windows)]
    return app
        .tray_by_id(ICON)
        .is_some_and(|icon| icon.set_tooltip(Some(crate::MAIN_TITLE)).is_ok());
    #[cfg(not(windows))]
    {
        let _ = app;
        cfg!(target_os = "macos")
    }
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
            let _ = if can_hide(window.app_handle()) {
                window.hide()
            } else {
                window.minimize()
            };
        }
    });
}

/// Whether a closed window is as [`on_close`] leaves it.
pub fn is_away(window: &tauri::WebviewWindow) -> bool {
    let gone = window.is_visible().is_ok_and(|yes| !yes);
    gone || !cfg!(target_os = "macos") && window.is_minimized().unwrap_or(false)
}

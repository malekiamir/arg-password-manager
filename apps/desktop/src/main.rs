//! The Arg desktop app (docs/m1/DESIGN.md section 9, WP6): the Tauri 2 shell around arg-core.
//!
//! The shell keeps the M0 spike's controls (spikes/tauri-shell/README.md): bundled assets only,
//! a strict content-security policy, no remote navigation, frames or fetch, an exact-origin
//! navigation filter, one window, and a capability that lists exactly the commands of DESIGN
//! section 5 (capabilities/main.json).
//!
//! Usage:
//!   arg-desktop                                   the app. If Arg runs already, that one comes
//!       forward and this one ends (exit 75 if the other one does not answer)
//!   arg-desktop --self-test [--timeout-ms N]      the IPC and CSP self-test (DECISIONS.md M-03):
//!       exit 0 if every check passes, 1 if one fails, 2 if no verdict, 3 on timeout
//!   arg-desktop --self-test --negative-control    grants planted leaks first; exit 1 only if
//!       exactly the checks they break fail, else 4
//!
//! M1 has only the development deployment (DESIGN section 4.3), which release builds refuse.
//! Debug builds read, from the environment:
//!   ARG_SERVER          the server: `http://<loopback address>:<port>` (default
//!                       http://127.0.0.1:8443), or `https://<IP address>:<port>` on the LAN
//!   ARG_SERVER_CA       for https, the PEM file of the development CA that `deploy/` creates;
//!                       the only authority the app then trusts for its server
//!   ARG_SERVER_PK       the server's OPAQUE public key in hex, as arg-server prints it at start
//!   ARG_DEPLOYMENT_ID   default `arg-dev-m1`
//!   ARG_DATA_DIR        the profile directory (default: the app data directory)
//!   ARG_HOST_SOCKET     where the browsers' helper reaches the app (default: `arg_host::address`)
//! The self-test uses none of them: it runs on an empty profile in a temporary directory, with no
//! server, no breach service and no clipboard.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod account;
mod breach;
mod browsers;
mod commands;
mod net;
mod probe;
mod push;
mod selftest;
#[cfg(test)]
mod smoke;
mod system;
mod window;

use std::path::PathBuf;
use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use arg_connect::{Connector, Listener};
use arg_core::{Config, Core, Keys, SystemEvent};
use tauri::ipc::CapabilityBuilder;
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Manager, RunEvent, Url, WebviewUrl, WebviewWindowBuilder, WindowEvent};

use commands::{AppState, Mode, VERDICT_CODE};

pub const MAIN_LABEL: &str = "main";
pub const PROBE_LABEL: &str = "probe";
pub const MAIN_TITLE: &str = "Arg";
const DEV_DEPLOYMENT: &str = "arg-dev-m1";

#[derive(Clone, Copy, Debug)]
struct Options {
    self_test: bool,
    negative_control: bool,
    timeout_ms: u64,
}

fn parse_args() -> Result<Options, String> {
    let mut opts = Options {
        self_test: false,
        negative_control: false,
        timeout_ms: 30_000,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--self-test" => opts.self_test = true,
            "--negative-control" => opts.negative_control = true,
            "--timeout-ms" => {
                opts.timeout_ms = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or("--timeout-ms needs a number of milliseconds")?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if opts.negative_control && !opts.self_test {
        return Err("--negative-control needs --self-test".into());
    }
    Ok(opts)
}

/// Scheme and host the bundled assets are served from: `tauri://localhost` on macOS and Linux,
/// `http://tauri.localhost` on Windows (WebView2). On macOS and Linux `http://tauri.localhost`
/// is plain HTTP to loopback, where any local process may listen (spike README F-13).
#[cfg(windows)]
pub const BUNDLED_ORIGIN: (&str, &str) = ("http", "tauri.localhost");
#[cfg(not(windows))]
pub const BUNDLED_ORIGIN: (&str, &str) = ("tauri", "localhost");

pub fn bundled_origin() -> String {
    format!("{}://{}", BUNDLED_ORIGIN.0, BUNDLED_ORIGIN.1)
}

/// Exactly the origin `(scheme, host)`: that scheme and host, the default port, no userinfo.
/// `Url::origin()` cannot be compared instead: non-special schemes such as `tauri://` have
/// opaque origins that never compare equal.
fn is_exact_origin(url: &Url, (scheme, host): (&str, &str)) -> bool {
    url.scheme() == scheme
        && url.host_str() == Some(host)
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

fn is_bundled_asset_url(url: &Url) -> bool {
    is_exact_origin(url, BUNDLED_ORIGIN)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// The core for normal use: the development deployment of DESIGN section 4.3, and a second
/// transport to the same server for the push loop (src/push.rs).
fn normal_core(app: &tauri::App) -> Result<(Core, net::ServerTransport), String> {
    if !cfg!(debug_assertions) {
        return Err(
            "this build has no production deployment yet (M1): release builds refuse the \
             development deployment; run a debug build"
                .into(),
        );
    }
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let server = env("ARG_SERVER").unwrap_or_else(|| "http://127.0.0.1:8443".into());
    let pk = env("ARG_SERVER_PK")
        .ok_or("set ARG_SERVER_PK to the server_s_pk that arg-server prints at start")?;
    let pk = hex_decode(&pk).ok_or("ARG_SERVER_PK is not hex")?;
    let data_dir = match env("ARG_DATA_DIR") {
        Some(d) => PathBuf::from(d),
        None => app
            .path()
            .app_data_dir()
            .map_err(|e| format!("no app data directory: {e}"))?,
    };
    let config = Config {
        deployment_id: env("ARG_DEPLOYMENT_ID").unwrap_or_else(|| DEV_DEPLOYMENT.into()),
        server_keys: vec![pk],
        data_dir,
    };
    let ca = env("ARG_SERVER_CA")
        .map(|p| std::fs::read(&p).map_err(|e| format!("ARG_SERVER_CA {p}: {e}")))
        .transpose()?;
    let connect = || net::ServerTransport::new(&server, ca.as_deref());
    let transport = connect()?;
    let mut core = Core::new(config, Box::new(transport), Keys::System)
        .map_err(|e| format!("cannot open the profile: {e:?}"))?;
    core.set_breach_service(Box::new(breach::BreachTransport::new()?));
    match arg_platform::system::SecretClipboard::new() {
        Ok(c) => core.set_clipboard(Box::new(system::AppClipboard(c))),
        Err(e) => eprintln!("arg: no clipboard ({e}); copying is off"),
    }
    core.set_input_clock(Box::new(system::Computer));
    Ok((core, connect()?))
}

/// The self-test's core: an empty profile in a fresh temporary directory, a server address
/// nothing listens on, and no breach service or clipboard.
fn self_test_core() -> Result<(Core, PathBuf), String> {
    let dir = std::env::temp_dir().join(format!("arg-self-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let config = Config {
        deployment_id: DEV_DEPLOYMENT.into(),
        server_keys: Vec::new(),
        data_dir: dir.clone(),
    };
    let transport = net::ServerTransport::new("http://127.0.0.1:9", None)?;
    let core = Core::new(config, Box::new(transport), Keys::System)
        .map_err(|e| format!("self-test profile: {e:?}"))?;
    Ok((core, dir))
}

/// Lets connected browsers reach the app through `listener` (docs/spec/08-extension.md;
/// docs/m3/DESIGN.md section 7).
fn start_connector(app: &AppHandle, state: &AppState, listener: Option<Listener>) -> Connector {
    let app = app.clone();
    let connector = Connector::new(state.core.clone(), move || window::show(&app));
    if let Some(Err(e)) = listener.map(|l| connector.serve(l)) {
        eprintln!("arg: browsers cannot reach the app: {e}");
    }
    connector
}

fn setup(
    app: &mut tauri::App,
    opts: Options,
    listener: Option<Listener>,
) -> Result<(), Box<dyn std::error::Error>> {
    let self_test = opts.self_test;
    if self_test {
        // Run-time grants only; capabilities/main.json is unchanged.
        app.add_capability(
            CapabilityBuilder::new("self-test-reporter")
                .window(MAIN_LABEL)
                .permission("allow-self-test-report"),
        )?;
        // Local-only (no `remote` URLs): the probe page is remote, so this must not help it.
        app.add_capability(
            CapabilityBuilder::new("self-test-remote-probe")
                .window(PROBE_LABEL)
                .permission("allow-status")
                .permission("allow-unlock"),
        )?;
    }
    if opts.negative_control {
        // Keep in step with selftest::NEGATIVE_CONTROL_FAILS.
        eprintln!(
            "negative control: granting self_test_decoy, core:app:allow-version, \
             core:resources:allow-close and core:path:allow-resolve-directory to main"
        );
        app.add_capability(
            CapabilityBuilder::new("negative-control-leak")
                .window(MAIN_LABEL)
                .permission("allow-self-test-decoy")
                .permission("core:app:allow-version")
                .permission("core:resources:allow-close")
                .permission("core:path:allow-resolve-directory"),
        )?;
    }

    let state = app.state::<AppState>();
    let connector = start_connector(app.handle(), &state, listener);
    // Lock events must be subscribed on the main thread, which `setup` runs on.
    if !self_test {
        arg_platform::system::stay_responsive();
        let (tx, rx) = system::events();
        let available = system::start_lock_events(tx);
        state.gate.set_lock_events(available);
        let ticks = connector.clone();
        system::start_timer(state.gate.clone(), state.core.clone(), rx, move || {
            ticks.tick();
        });
    }
    app.manage(connector);
    #[cfg(windows)]
    if let Err(e) = window::add_icon(app) {
        eprintln!("arg: no icon in the notification area: {e}");
    }

    let (page, probe_addr) = if self_test {
        let state = app.state::<AppState>();
        let addr = probe::start(
            state.probe_report.clone(),
            state.navigation_target_hits.clone(),
        )?;
        state
            .loopback_navigation_target
            .set(format!(
                "http://tauri.localhost:{}{}",
                addr.port(),
                probe::NAVIGATION_TARGET_PATH
            ))
            .expect("setup runs once");
        (
            format!("index.html#self-test&loopback-port={}", addr.port()),
            Some(addr),
        )
    } else {
        ("index.html".to_string(), None)
    };

    let nav_handle = app.handle().clone();
    let win_handle = app.handle().clone();
    WebviewWindowBuilder::new(app, MAIN_LABEL, WebviewUrl::App(page.into()))
        .title(MAIN_TITLE)
        .inner_size(1000.0, 680.0)
        .min_inner_size(720.0, 480.0)
        .devtools(false)
        .on_navigation(move |url| {
            let ok = is_bundled_asset_url(url);
            if !ok {
                nav_handle
                    .state::<AppState>()
                    .blocked_navigations
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(url.to_string());
            }
            ok
        })
        .on_new_window(move |url, _features| {
            win_handle
                .state::<AppState>()
                .denied_new_windows
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(url.to_string());
            NewWindowResponse::Deny
        })
        .build()?;

    if let Some(addr) = probe_addr {
        let url = Url::parse(&format!("http://{addr}/probe.html"))?;
        let probe_origin = url.origin();
        WebviewWindowBuilder::new(app, PROBE_LABEL, WebviewUrl::External(url))
            .title("Arg self-test: remote-origin probe")
            .inner_size(380.0, 160.0)
            .devtools(false)
            .on_navigation(move |u| u.origin() == probe_origin)
            .on_new_window(|_, _| NewWindowResponse::Deny)
            .build()?;
        let timeout = opts.timeout_ms;
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(timeout));
            println!("SELFTEST TIMEOUT: no verdict after {timeout} ms");
            std::process::exit(3);
        });
    }
    Ok(())
}

fn main() {
    // Before any key exists: core dumps off, debuggers refused where possible, and locked
    // memory reserved for keys (docs/m2/DESIGN.md section 4.9). The settings screen shows
    // the result.
    arg_platform::process::harden();
    let opts = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(64);
        }
    };
    // The self-test stays away from the user's Arg, and from browsers.
    let listener = if opts.self_test {
        None
    } else {
        window::only_one()
    };
    let started = Instant::now();
    let mode = if opts.self_test {
        Mode::SelfTest
    } else {
        Mode::Normal
    };

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::status,
            commands::signup_begin,
            commands::signup_kit,
            commands::signup_kit_challenge,
            commands::signup_confirm_kit,
            commands::signup_print_kit,
            commands::check_password,
            commands::signup_finish,
            commands::unlock,
            commands::lock,
            commands::list_items,
            commands::get_item,
            commands::reveal_field,
            commands::copy_field,
            commands::totp_code,
            commands::save_item,
            commands::delete_item,
            commands::restore_item,
            commands::resolve_conflict,
            commands::item_history,
            commands::restore_version,
            commands::sync,
            commands::generate,
            commands::import,
            commands::settings_get,
            commands::settings_set,
            commands::note_activity,
            account::devices,
            account::removal_preview,
            account::remove_device,
            account::approve_requests,
            account::approve_begin,
            account::approve_status,
            account::approve_confirm,
            account::approve_cancel,
            account::enroll_begin,
            account::enroll_status,
            account::enroll_enter_code,
            account::enroll_cancel,
            account::change_password,
            account::replace_kit,
            account::replace_kit_challenge,
            account::replace_kit_confirm,
            account::print_kit,
            account::recover_begin,
            account::recover_status,
            account::recover_kit,
            account::recover_kit_challenge,
            account::recover_confirm_kit,
            account::recover_finish,
            account::recover_cancel,
            account::cancel_recovery,
            account::local_unlock_settings,
            account::set_offline_window,
            account::set_quick_unlock,
            account::quick_unlock,
            account::lock_with_password,
            account::export,
            account::delete_account,
            account::notices,
            account::rename_device,
            browsers::browsers,
            browsers::set_browser_enabled,
            browsers::pair_begin,
            browsers::pair_status,
            browsers::pair_copy_code,
            browsers::pair_accept,
            browsers::pair_cancel,
            browsers::disconnect_browser,
            browsers::fills,
            browsers::answer_limit,
            browsers::quit,
            commands::self_test_decoy,
            commands::self_test_report,
        ])
        .setup(move |app| {
            let (core, temp, push) = if opts.self_test {
                let (core, dir) = self_test_core()?;
                (core, Some(dir), None)
            } else {
                let (core, push) = normal_core(app)?;
                (core, None, Some(push))
            };
            app.manage(AppState::new(core, mode, opts.negative_control, started));
            if let Some(server) = push {
                push::start(app.state::<AppState>().core.clone(), server);
            }
            app.manage(TempProfile(temp));
            setup(app, opts, listener)
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                window::on_close(window, api);
            }
        })
        .build(tauri::generate_context!());
    let app = match app {
        Ok(a) => a,
        Err(e) => {
            eprintln!("arg: {e}");
            std::process::exit(78);
        }
    };

    let code = app.run_return(|handle, event| match event {
        // A click on Arg in the Dock, or a second start of the app bundle.
        #[cfg(target_os = "macos")]
        RunEvent::Reopen {
            has_visible_windows: false,
            ..
        } => window::show(handle),
        RunEvent::Exit => {
            // Quit is a lock trigger (DESIGN section 4.6): zeroize and clear the clipboard.
            if let Some(state) = handle.try_state::<AppState>() {
                system::lock(&state.gate, &state.core, |c| {
                    c.system_event(SystemEvent::Quit);
                });
            }
            if let Some(TempProfile(Some(dir))) = handle.try_state::<TempProfile>().as_deref() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        _ => {}
    });
    if opts.self_test {
        std::process::exit(VERDICT_CODE.load(Ordering::SeqCst));
    }
    std::process::exit(code);
}

/// The self-test's temporary profile, removed at exit.
struct TempProfile(Option<PathBuf>);

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOWS_ORIGIN: (&str, &str) = ("http", "tauri.localhost");
    const UNIX_ORIGIN: (&str, &str) = ("tauri", "localhost");

    fn parse(u: &str) -> Url {
        Url::parse(u).unwrap_or_else(|e| panic!("{u}: {e}"))
    }

    /// Refused on every platform (from the spike's tests).
    const NEVER_BUNDLED: &[&str] = &[
        "https://nav.arg-selftest.invalid/",
        "http://127.0.0.1:8080/",
        "http://localhost/",
        "https://tauri.localhost/",
        "tauri://evil/",
        "http://tauri.localhost.evil.example/",
        "file:///etc/hosts",
        "about:blank",
        "http://tauri.localhost:8080/",
        "http://TAURI.LOCALHOST:9/",
        "tauri://localhost:8080/",
        "http://user@tauri.localhost/",
        "http://user:pw@tauri.localhost/",
        "http://tauri.localhost./",
        "tauri://user@localhost/",
    ];

    #[test]
    fn exact_origin_compares_scheme_host_port_and_userinfo() {
        for (origin, ok) in [
            (
                WINDOWS_ORIGIN,
                &[
                    "http://tauri.localhost/",
                    "http://tauri.localhost:80/index.html",
                ][..],
            ),
            (
                UNIX_ORIGIN,
                &[
                    "tauri://localhost",
                    "tauri://localhost/index.html#self-test",
                ][..],
            ),
        ] {
            for u in ok {
                assert!(is_exact_origin(&parse(u), origin), "{origin:?} {u}");
            }
            for u in NEVER_BUNDLED {
                assert!(!is_exact_origin(&parse(u), origin), "{origin:?} {u}");
            }
        }
    }

    #[test]
    fn hex_keys() {
        assert_eq!(hex_decode("00ff10"), Some(vec![0, 255, 16]));
        assert_eq!(hex_decode("0"), None);
        assert_eq!(hex_decode("zz"), None);
    }
}

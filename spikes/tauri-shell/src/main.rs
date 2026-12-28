//! M0 spike: the Tauri 2 shell Arg would ship (plan section 5, exit criterion "Tauri go or no-go").
//!
//! Usage:
//!   arg-spike-tauri-shell                       open the window (stub unlock UI)
//!   arg-spike-tauri-shell --exit-after-ms N     same, exit with 0 after N ms (for measurements)
//!   arg-spike-tauri-shell --self-test [--timeout-ms N]
//!       run the IPC and CSP self-test; exit 0 only if every check passes,
//!       1 if a check fails, 2 if no verdict was reached, 3 on timeout (default 30000 ms)
//!   arg-spike-tauri-shell --self-test --negative-control
//!       same, but first grants the main window export_secret, core:app:allow-version,
//!       core:resources:allow-close and core:path:allow-resolve-directory at runtime. Exit 1
//!       only if exactly the checks those leaks break fail (selftest::NEGATIVE_CONTROL_FAILS),
//!       4 if any of them passes or any other check fails. Proves the harness can see a leak,
//!       including one where the granted command still returns an error (resources|close).

// No console window for release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod probe;
mod selftest;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tauri::ipc::CapabilityBuilder;
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Manager, Url, WebviewUrl, WebviewWindowBuilder};

use commands::{AppState, Mode, VERDICT_CODE};

pub const MAIN_LABEL: &str = "main";
pub const PROBE_LABEL: &str = "probe";
pub const MAIN_TITLE: &str = "Arg Tauri shell spike";

#[derive(Clone, Copy, Debug)]
struct Options {
    self_test: bool,
    negative_control: bool,
    timeout_ms: u64,
    exit_after_ms: Option<u64>,
}

fn parse_args() -> Result<Options, String> {
    let mut opts = Options {
        self_test: false,
        negative_control: false,
        timeout_ms: 30_000,
        exit_after_ms: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut number = |name: &str| -> Result<u64, String> {
            args.next()
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| format!("{name} needs a number of milliseconds"))
        };
        match a.as_str() {
            "--self-test" => opts.self_test = true,
            "--negative-control" => opts.negative_control = true,
            "--timeout-ms" => opts.timeout_ms = number("--timeout-ms")?,
            "--exit-after-ms" => opts.exit_after_ms = Some(number("--exit-after-ms")?),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if opts.negative_control && !opts.self_test {
        return Err("--negative-control needs --self-test".into());
    }
    Ok(opts)
}

/// Scheme and host of the origin the bundled assets are served from on this platform.
///
/// macOS and Linux register the `tauri` scheme with the webview. Windows (WebView2) serves the
/// assets at `http://tauri.localhost` instead (wry's custom-protocol workaround; Tauri's
/// `useHttpsScheme` is off). Neither platform uses the other's form: on macOS and Linux
/// `http://tauri.localhost[:port]` is an ordinary HTTP request to loopback, where any local
/// process may be listening (README F-13).
#[cfg(windows)]
pub const BUNDLED_ORIGIN: (&str, &str) = ("http", "tauri.localhost");
#[cfg(not(windows))]
pub const BUNDLED_ORIGIN: (&str, &str) = ("tauri", "localhost");

/// `BUNDLED_ORIGIN` as the page sees it in `location.origin`.
pub fn bundled_origin() -> String {
    format!("{}://{}", BUNDLED_ORIGIN.0, BUNDLED_ORIGIN.1)
}

/// True only for a URL on exactly the origin `(scheme, host)`: that scheme, that host, the
/// scheme's default port and no user name or password. `host_str()` alone ignores the port,
/// so `http://tauri.localhost:8080/` would pass a scheme-and-host comparison.
///
/// `Url::origin()` equality cannot be used instead: the url crate gives every non-special
/// scheme, `tauri://` included, an opaque origin that never equals another `origin()` value,
/// even one of the same URL.
fn is_exact_origin(url: &Url, (scheme, host): (&str, &str)) -> bool {
    url.scheme() == scheme
        && url.host_str() == Some(host)
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

/// The only URLs the main window may show: the bundled assets of this platform.
fn is_bundled_asset_url(url: &Url) -> bool {
    is_exact_origin(url, BUNDLED_ORIGIN)
}

impl Options {
    fn mode(&self) -> Mode {
        if self.self_test {
            Mode::SelfTest
        } else {
            Mode::Normal
        }
    }
}

fn setup(app: &mut tauri::App, opts: Options) -> Result<(), Box<dyn std::error::Error>> {
    if opts.self_test {
        // Runtime-only grants. The shipped capability (capabilities/main.json) is unchanged.
        app.add_capability(
            CapabilityBuilder::new("self-test-reporter")
                .window(MAIN_LABEL)
                .permission("allow-self-test-report"),
        )?;
        // Local-only (no `remote` URLs): the probe page is remote, so this must not help it.
        app.add_capability(
            CapabilityBuilder::new("self-test-remote-probe")
                .window(PROBE_LABEL)
                .permission("allow-vault-status")
                .permission("allow-unlock-stub"),
        )?;
    }
    if opts.negative_control {
        // Two grants whose calls succeed (export_secret, app|version), one whose call still
        // errors once granted (resources|close with an unknown id: "The resource id 1 is
        // invalid."), and one whose result depends on the system (path|resolve_directory).
        // The verdict must fail every one of them and nothing else (README 4.2); keep this
        // list in step with selftest::NEGATIVE_CONTROL_FAILS.
        eprintln!(
            "negative control: granting export_secret, core:app:allow-version, \
             core:resources:allow-close and core:path:allow-resolve-directory to main"
        );
        app.add_capability(
            CapabilityBuilder::new("negative-control-leak")
                .window(MAIN_LABEL)
                .permission("allow-export-secret")
                .permission("core:app:allow-version")
                .permission("core:resources:allow-close")
                .permission("core:path:allow-resolve-directory"),
        )?;
    }

    // --self-test: the loopback server (src/probe.rs) starts before the main window, because
    // the page needs its port for the loopback navigation probe (README F-13).
    let (page, probe_addr) = match opts.mode() {
        Mode::SelfTest => {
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
            let page = format!("index.html#self-test&loopback-port={}", addr.port());
            (page, Some(addr))
        }
        Mode::Normal => ("index.html".to_string(), None),
    };

    let nav_handle = app.handle().clone();
    let win_handle = app.handle().clone();
    WebviewWindowBuilder::new(app, MAIN_LABEL, WebviewUrl::App(page.into()))
        .title(MAIN_TITLE)
        .inner_size(560.0, 440.0)
        // Debug builds enable the inspector by default; Arg's UI never needs it.
        .devtools(false)
        .on_navigation(move |url| {
            let ok = is_bundled_asset_url(url);
            if !ok {
                let state = nav_handle.state::<AppState>();
                state
                    .blocked_navigations
                    .lock()
                    .expect("nav lock")
                    .push(url.to_string());
            }
            ok
        })
        .on_new_window(move |url, _features| {
            let state = win_handle.state::<AppState>();
            state
                .denied_new_windows
                .lock()
                .expect("win lock")
                .push(url.to_string());
            NewWindowResponse::Deny
        })
        .build()?;

    if let Some(addr) = probe_addr {
        let url = Url::parse(&format!("http://{addr}/probe.html"))?;
        let probe_origin = url.origin();
        WebviewWindowBuilder::new(app, PROBE_LABEL, WebviewUrl::External(url))
            .title("Arg spike: remote-origin probe")
            .inner_size(380.0, 160.0)
            .devtools(false)
            .on_navigation(move |u| u.origin() == probe_origin)
            .on_new_window(|_, _| NewWindowResponse::Deny)
            .build()?;
    }

    if opts.mode() != Mode::Normal {
        let timeout = opts.timeout_ms;
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(timeout));
            println!("SELFTEST TIMEOUT: no verdict after {timeout} ms");
            std::process::exit(3);
        });
    }

    if let Some(ms) = opts.exit_after_ms {
        let handle: AppHandle = app.handle().clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(ms));
            handle.exit(0);
        });
    }
    Ok(())
}

fn main() {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(64);
        }
    };
    let started = Instant::now();

    let app = tauri::Builder::default()
        .manage(AppState::new(opts.mode(), opts.negative_control, started))
        .invoke_handler(tauri::generate_handler![
            commands::vault_status,
            commands::unlock_stub,
            commands::export_secret,
            commands::self_test_report,
        ])
        .setup(move |app| setup(app, opts))
        .build(tauri::generate_context!())
        .expect("failed to build the Tauri application");

    let code = app.run_return(|_handle, _event| {});
    if opts.mode() != Mode::Normal {
        std::process::exit(VERDICT_CODE.load(Ordering::SeqCst));
    }
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Windows form, checked on every host so the Windows arm is tested on macOS and Linux.
    const WINDOWS_ORIGIN: (&str, &str) = ("http", "tauri.localhost");
    /// The macOS and Linux form.
    const UNIX_ORIGIN: (&str, &str) = ("tauri", "localhost");

    fn parse(u: &str) -> Url {
        Url::parse(u).unwrap_or_else(|e| panic!("{u}: {e}"))
    }

    /// Refused on every platform: other hosts and schemes, and every non-default port,
    /// userinfo or trailing-dot form of either bundled origin.
    const NEVER_BUNDLED: &[&str] = &[
        "https://nav.arg-spike.invalid/",
        "http://127.0.0.1:8080/",
        "http://localhost/",
        "https://tauri.localhost/",
        "tauri://evil/",
        "http://tauri.localhost.evil.example/",
        "file:///etc/hosts",
        "about:blank",
        // The loopback-listener case (README F-13): same host, another port.
        "http://tauri.localhost:8080/",
        "http://tauri.localhost:18093/index.html",
        "http://TAURI.LOCALHOST:9/",
        "tauri://localhost:8080/",
        // Userinfo and a trailing dot: not the bundled origin either.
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
                    "http://tauri.localhost/index.html#self-test&loopback-port=1234",
                    // The url crate drops the default port and lower-cases special hosts.
                    "http://tauri.localhost:80/index.html",
                    "http://TAURI.localhost/",
                ][..],
            ),
            (
                UNIX_ORIGIN,
                &[
                    "tauri://localhost",
                    "tauri://localhost/",
                    "tauri://localhost/index.html#self-test&loopback-port=1234",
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
        // Why origin() equality is not used: a tauri:// URL's origin is opaque and never equal.
        let u = parse("tauri://localhost/index.html");
        assert_ne!(u.origin(), u.origin());
        // Each platform's form is refused under the other's.
        assert!(!is_exact_origin(
            &parse("http://tauri.localhost/"),
            UNIX_ORIGIN
        ));
        assert!(!is_exact_origin(
            &parse("tauri://localhost/"),
            WINDOWS_ORIGIN
        ));
    }

    #[test]
    fn only_this_platforms_bundled_asset_urls_are_local() {
        #[cfg(windows)]
        let (origin, mine, other) = (
            "http://tauri.localhost",
            "http://tauri.localhost/index.html",
            "tauri://localhost/",
        );
        #[cfg(not(windows))]
        let (origin, mine, other) = (
            "tauri://localhost",
            "tauri://localhost/index.html",
            "http://tauri.localhost/",
        );
        assert_eq!(bundled_origin(), origin);
        assert!(is_bundled_asset_url(&parse(mine)), "{mine}");
        assert!(!is_bundled_asset_url(&parse(other)), "{other}");
        for u in NEVER_BUNDLED {
            assert!(!is_bundled_asset_url(&parse(u)), "{u}");
        }
    }
}

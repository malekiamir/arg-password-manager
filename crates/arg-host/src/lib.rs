//! The helper between the browser and the Arg app (docs/spec/08-extension.md, "08" in this crate).
//!
//! - [`ids`]: Arg's extensions (08 section 3.2, items 2 and 4).
//! - [`native`]: messages between the browser and the helper (08 section 3.1, item 1).
//! - [`link`]: frames between the helper and the app (item 2), used by both.
//! - [`address`]: where the app listens.
//! - [`show_running`]: what a second start of the app does.
//! - [`run`]: the helper itself.

pub mod ids;
pub mod link;
pub mod native;

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arg_proto::extension::{ExtensionId, FRAME_MAX, Frame, HostHello, Reason};
use arg_proto::{Encode, Text};

#[cfg(windows)]
use socket2::{Domain, SockAddr, Socket, Type};

/// The name of Arg's own folders, which its window library uses too (apps/desktop,
/// `tauri.conf.json`, `identifier`).
pub const FOLDER: &str = "dev.arg.desktop";

/// Where the app listens: a socket in a folder that only this user can enter. `None` if this
/// system has no such place.
///
/// Debug builds of the app and of the helper take `ARG_HOST_SOCKET` instead, so that tests stay
/// away from an Arg that is in use.
pub fn address() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var_os("ARG_HOST_SOCKET").filter(|p| !p.is_empty()) {
        return Some(p.into());
    }
    let place = if cfg!(target_os = "macos") {
        std::env::home_dir().map(|h| h.join("Library/Application Support"))
    } else {
        // Linux: the folder that the session gives each user for sockets, on a file system of its
        // own.
        std::env::var_os(if cfg!(windows) {
            "LOCALAPPDATA"
        } else {
            "XDG_RUNTIME_DIR"
        })
        .map(PathBuf::from)
    };
    let place = place.filter(|p| p.is_absolute())?;
    Some(place.join(FOLDER).join("host.sock"))
}

#[cfg(unix)]
type App = std::os::unix::net::UnixStream;

/// Windows has Unix sockets too, but Rust's standard library does not offer them yet. This type
/// does what is needed here with every kind of connection.
#[cfg(windows)]
type App = std::net::TcpStream;

/// Connects to the app that listens at `address`.
#[doc(hidden)]
pub fn connect(address: &Path) -> io::Result<App> {
    #[cfg(windows)]
    {
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        socket.connect(&SockAddr::unix(address)?)?;
        Ok(socket.into())
    }
    #[cfg(unix)]
    App::connect(address)
}

/// Asks the Arg that listens at `address` to come to the front, and returns whether it does. A
/// second start of Arg calls this and ends, so that only one Arg runs (docs/m3/DESIGN.md section
/// 7).
pub fn show_running(address: &Path) -> bool {
    let ask = || {
        let mut app = connect(address)?;
        app.set_read_timeout(Some(Duration::from_secs(3)))?;
        // No extension: nothing follows (08 section 3.3, item 8).
        let hello = HostHello {
            extension_id: Text::default(),
        };
        link::write(&mut app, &hello.to_bytes())?;
        app.read(&mut [0])
    };
    // It closes without a word. Bytes would be a refusal.
    ask().is_ok_and(|n: usize| n == 0)
}

/// Runs the helper for one port: `args` are the program's, `browser` and `out` its standard input
/// and output. Returns when either side has closed, or when there is nothing to pass on.
pub fn run(
    args: impl Iterator<Item = String>,
    browser: impl Read + Send + 'static,
    out: impl Write,
) {
    // Whatever goes wrong, both sides see the connection close, and that is all they learn.
    let _ = pass_on(args, browser, out);
}

fn pass_on(
    args: impl Iterator<Item = String>,
    mut browser: impl Read + Send + 'static,
    mut out: impl Write,
) -> io::Result<()> {
    // The extension speaks first.
    let first = native::read(&mut browser)?;
    let mut refuse = |r: Reason| native::write(&mut out, &Frame::Refused(r).to_bytes());
    let Some(extension_id) = ids::from_arguments(args) else {
        return refuse(Reason::NotAllowed);
    };
    let Some(app) = address().and_then(|a| connect(&a).ok()) else {
        return refuse(Reason::NotRunning);
    };
    let hello = HostHello { extension_id };
    // Both directions at once, each on a thread of its own.
    let app = Arc::new(app);
    link::write(&mut &*app, &hello.to_bytes())?;
    link::write(&mut &*app, &first)?;
    let to_app = app.clone();
    std::thread::spawn(move || {
        while let Ok(frame) = native::read(&mut browser) {
            if link::write(&mut &*to_app, &frame).is_err() {
                break;
            }
        }
        // The browser has closed the port: so does the app, and then the loop below ends.
        let _ = to_app.shutdown(Shutdown::Both);
    });
    let mut frames = link::Reader::default();
    loop {
        if let Some(frame) = frames.read(&mut &*app, FRAME_MAX)? {
            native::write(&mut out, &frame)?;
        }
    }
}

fn id(text: &str) -> Option<ExtensionId> {
    Text::new(text.into()).ok()
}

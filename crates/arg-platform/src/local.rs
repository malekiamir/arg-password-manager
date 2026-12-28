//! The local connection between the browser's helper and the app, and which program is calling
//! (docs/spec/08-extension.md sections 3.1 and 3.2; docs/m3/DESIGN.md section 7).
//!
//! The connection is a Unix socket that only this user can open, on Windows too.
//!
//! | System | Caller |
//! |---|---|
//! | macOS | The code signature of the running program, also when its files have changed since it started |
//! | Windows | The signature of the program's file, and its name |
//! | Linux | The program's path, and whether only the administrator can change it |

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::path::Path;
use std::time::{Duration, Instant};

/// The program that started the process at the other end of a connection, as the operating system
/// names it. Nothing here comes from that process itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// For the user: `Google Chrome, signed by Google LLC`, and on Linux
    /// `Google Chrome, /opt/google/chrome/chrome`.
    pub name: String,
    /// What Arg recognizes the program by the next time. Empty if there is nothing to recognize it
    /// by: then it never equals a recorded one.
    pub identity: String,
    /// It is one of the browsers that Arg knows.
    pub known: bool,
}

impl Caller {
    /// Whether this is the program that `identity` was recorded for.
    pub fn is(&self, identity: &str) -> bool {
        !self.identity.is_empty() && self.identity == identity
    }

    fn unknown() -> Self {
        Self {
            name: "A program that Arg could not identify".into(),
            identity: String::new(),
            known: false,
        }
    }

    /// A program known only by its path, where the user can put another one.
    fn at(path: &Path) -> Self {
        let path = path.display();
        Self {
            name: format!("{path}, not signed"),
            identity: format!("path:{path}"),
            known: false,
        }
    }
}

/// The app's end: accepts connections from programs of this user only.
pub struct Listener(imp::Listener);

impl Listener {
    /// Listens at `address`. Fails with `AddrInUse` if another program of Arg does already.
    pub fn bind(address: &Path) -> io::Result<Self> {
        imp::Listener::bind(address).map(Self)
    }

    /// Waits for the next connection. One from another user is dropped without a word.
    pub fn accept(&self) -> io::Result<Stream> {
        self.0.accept().map(Stream)
    }
}

/// One connection.
pub struct Stream(imp::Stream);

impl Stream {
    /// Reads and writes give up after this time, reads with `WouldBlock` or `TimedOut`.
    pub fn set_timeouts(&self, read: Duration, write: Duration) -> io::Result<()> {
        self.0.set_read_timeout(Some(read))?;
        self.0.set_write_timeout(Some(write))
    }

    /// The program that started the one at the other end.
    pub fn caller(&self) -> Caller {
        imp::peer(&self.0)
            .and_then(imp::parent)
            .and_then(program)
            .unwrap_or_else(Caller::unknown)
    }

    /// Closes the connection once the other end has, or after `time`. Closed at once, it could
    /// take back what was written last: Windows drops that if something was still unread here, and
    /// on every system an other end that is about to write would fail and never read it.
    pub fn finish(mut self, time: Duration) {
        let began = Instant::now();
        let _ = self.0.shutdown(Shutdown::Write);
        let _ = self.0.set_read_timeout(Some(time));
        let mut rest = [0; 1024];
        while matches!(self.0.read(&mut rest), Ok(1..)) && began.elapsed() < time {}
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Names the running program with this process id. `None` if there is none.
pub fn program(pid: u32) -> Option<Caller> {
    imp::program(pid)
}

#[cfg(unix)]
#[path = "local/unix.rs"]
#[allow(unsafe_code)]
mod imp;

#[cfg(windows)]
#[path = "local/windows.rs"]
#[allow(unsafe_code)]
mod imp;

/// Opens and locks the file next to `address`, so that a second app does not take the socket away.
fn only_one(mut options: OpenOptions, address: &Path) -> io::Result<File> {
    options.create(true).write(true).truncate(false);
    let lock = options.open(address.with_extension("lock"))?;
    lock.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => ErrorKind::AddrInUse.into(),
        TryLockError::Error(e) => e,
    })?;
    Ok(lock)
}

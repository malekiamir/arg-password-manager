//! The local connection between the browser's helper and the app, and which program is calling
//! (docs/spec/08-extension.md sections 3.1 and 3.2; docs/m3/DESIGN.md section 7).
//!
//! | System | Connection | Caller |
//! |---|---|---|
//! | macOS | A Unix socket of this user | The code signature of the running program, also when its files have changed since it started |
//! | Linux | A Unix socket of this user | The program's path |
//! | Windows | Not yet (M3 WP11) | |
//!
//! The Linux part is built and linted here and has not run yet.

use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

/// The program that started the process at the other end of a connection, as the operating system
/// names it. Nothing here comes from that process itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// For the user: `Google Chrome, signed by Google LLC`.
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

    /// A program known only by its file.
    #[cfg_attr(windows, allow(dead_code))]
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
mod imp {
    use std::convert::Infallible;
    use std::io;
    use std::net::TcpStream;
    use std::path::Path;

    use super::Caller;

    /// A named pipe of this user, from M3 WP11 on.
    pub struct Listener(Infallible);
    /// Never made: only its interface is used.
    pub type Stream = TcpStream;

    impl Listener {
        pub fn bind(_: &Path) -> io::Result<Self> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub fn accept(&self) -> io::Result<Stream> {
            match self.0 {}
        }
    }

    pub fn peer(_: &Stream) -> Option<u32> {
        None
    }

    pub fn parent(_: u32) -> Option<u32> {
        None
    }

    pub fn program(_: u32) -> Option<Caller> {
        None
    }
}

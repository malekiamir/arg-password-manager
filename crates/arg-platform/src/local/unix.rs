//! A Unix socket that only this user can open, and the processes behind it.

use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use super::Caller;

pub use std::os::unix::net::UnixStream as Stream;

pub struct Listener {
    socket: UnixListener,
    address: PathBuf,
    /// Held as long as this app listens. The system releases it when the app ends in any way, a
    /// crash included.
    _lock: File,
}

impl Listener {
    pub fn bind(address: &Path) -> io::Result<Self> {
        let folder = address.parent().ok_or(ErrorKind::InvalidInput)?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)?;
        let mut options = OpenOptions::new();
        options.mode(0o600);
        let lock = super::only_one(options, address)?;
        // With the lock held, a socket that is still there belongs to an app that has ended.
        if std::fs::symlink_metadata(address).is_ok_and(|m| m.file_type().is_socket()) {
            std::fs::remove_file(address)?;
        }
        let socket = UnixListener::bind(address)?;
        // To connect one needs to be allowed to write. The usual umask denies others that from the
        // start, and `accept` looks at the user again.
        std::fs::set_permissions(address, Permissions::from_mode(0o600))?;
        Ok(Self {
            socket,
            address: address.into(),
            _lock: lock,
        })
    }

    pub fn accept(&self) -> io::Result<Stream> {
        loop {
            let (stream, _) = self.socket.accept()?;
            // SAFETY: no arguments and no failure.
            if user(&stream) == Some(unsafe { libc::geteuid() }) {
                return Ok(stream);
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.address);
    }
}

/// Reads a socket option of a fixed size.
fn option<T: Copy>(stream: &Stream, level: i32, name: i32, mut value: T) -> Option<T> {
    let mut length = size_of::<T>() as libc::socklen_t;
    // SAFETY: the descriptor is open while `stream` is borrowed; `value` and `length` are valid for
    // writes of the sizes given, and every use below reads a type of plain integers.
    let r = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            level,
            name,
            (&raw mut value).cast(),
            &raw mut length,
        )
    };
    (r == 0 && length as usize == size_of::<T>()).then_some(value)
}

#[cfg(target_os = "macos")]
mod process {
    use std::ffi::OsStr;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    use super::{Caller, Stream, option};

    /// Browsers that Arg knows: identifier, team and name. Chrome's and Vivaldi's were read from the
    /// installed programs on 2026-12-26 and Firefox's on 2026-12-28, Edge's and Brave's from public
    /// listings. A wrong one only means that Arg asks the user. Chromium has none: its builds are
    /// not signed.
    const KNOWN: [(&str, &str, &str); 5] = [
        ("com.google.Chrome", "EQHXZ8M8AV", "Google Chrome"),
        ("com.microsoft.edgemac", "UBF8T346G9", "Microsoft Edge"),
        ("com.brave.Browser", "KL8N8XSYF4", "Brave Browser"),
        ("com.vivaldi.Vivaldi", "4XF3XNRN6Y", "Vivaldi"),
        ("org.mozilla.firefox", "43AQ936H96", "Firefox"),
    ];

    // What the kernel keeps of a running program's signature (XNU, bsd/sys/codesign.h). It is not
    // in Apple's public headers, so it only fills in where the documented interface gives nothing.
    const CS_OPS_IDENTITY: u32 = 11;
    const CS_OPS_TEAMID: u32 = 14;
    const CS_OPS_VALIDATION_CATEGORY: u32 = 17;
    // How the kernel verified it, as EndpointSecurity's ESTypes.h names the numbers.
    const PLATFORM: u32 = 1;
    const APP_STORE: u32 = 4;
    const DEVELOPER_ID: u32 = 6;

    unsafe extern "C" {
        /// swift/ArgPlatform.swift.
        fn arg_program_signature(
            pid: i32,
            out: *mut u8,
            capacity: isize,
            length: *mut isize,
        ) -> i32;
        fn csops(pid: i32, ops: u32, out: *mut libc::c_void, size: usize) -> i32;
    }

    pub fn user(stream: &Stream) -> Option<u32> {
        let (mut user, mut group) = (0, 0);
        // SAFETY: the descriptor is open while `stream` is borrowed, and both are valid for writes.
        let r = unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut user, &raw mut group) };
        (r == 0).then_some(user)
    }

    pub fn peer(stream: &Stream) -> Option<u32> {
        let pid = option(stream, libc::SOL_LOCAL, libc::LOCAL_PEERPID, 0i32)?;
        u32::try_from(pid).ok()
    }

    /// Parent and start time.
    fn about(pid: u32) -> Option<(u32, (u64, u64))> {
        // SAFETY: a struct of integers and arrays of them, for which zero is a value.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = size_of::<libc::proc_bsdinfo>() as i32;
        // SAFETY: `info` is valid for writes of `size` bytes.
        let n = unsafe {
            libc::proc_pidinfo(
                i32::try_from(pid).ok()?,
                libc::PROC_PIDTBSDINFO,
                0,
                (&raw mut info).cast(),
                size,
            )
        };
        let started = (info.pbi_start_tvsec, info.pbi_start_tvusec);
        (n == size).then_some((info.pbi_ppid, started))
    }

    /// The process that started `pid`. `None` if it has ended: its number may belong to a new
    /// process by now, which then is younger than its supposed child.
    pub fn parent(pid: u32) -> Option<u32> {
        let (parent, started) = about(pid)?;
        about(parent).filter(|(_, earlier)| *earlier <= started)?;
        Some(parent)
    }

    fn path(pid: u32) -> Option<PathBuf> {
        let mut buffer = vec![0u8; 4096];
        // SAFETY: `buffer` is valid for writes of its length.
        let n = unsafe {
            libc::proc_pidpath(
                i32::try_from(pid).ok()?,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
            )
        };
        let n = usize::try_from(n).ok().filter(|n| *n > 0)?;
        Some(OsStr::from_bytes(buffer.get(..n)?).into())
    }

    fn ask_kernel<const N: usize>(pid: u32, ops: u32) -> Option<[u8; N]> {
        let mut out = [0u8; N];
        // SAFETY: `out` is valid for writes of its length.
        let r = unsafe { csops(i32::try_from(pid).ok()?, ops, out.as_mut_ptr().cast(), N) };
        (r == 0).then_some(out)
    }

    /// A name that the kernel keeps: a type and a length of four bytes each, then the text and a
    /// zero byte.
    fn kernel_text(pid: u32, ops: u32) -> Option<String> {
        let blob = ask_kernel::<512>(pid, ops)?;
        let text = blob[8..].split(|b| *b == 0).next()?;
        String::from_utf8(text.to_vec())
            .ok()
            .filter(|t| !t.is_empty())
    }

    /// Team and identifier as the kernel verified them when the program started. They hold when
    /// the program's files have changed since, as when a browser has updated itself and waits for
    /// a restart. A program that only claims a name has none of these three categories.
    fn verified_at_start(pid: u32) -> Option<(String, String)> {
        let identifier = kernel_text(pid, CS_OPS_IDENTITY)?;
        let category = ask_kernel::<4>(pid, CS_OPS_VALIDATION_CATEGORY)?;
        match u32::from_ne_bytes(category) {
            PLATFORM => Some((String::new(), identifier)),
            APP_STORE | DEVELOPER_ID => Some((kernel_text(pid, CS_OPS_TEAMID)?, identifier)),
            _ => None,
        }
    }

    /// Team, identifier, signer and name of a program whose signature is valid now.
    fn signature(pid: u32) -> Option<[String; 4]> {
        let mut buffer = vec![0u8; 4096];
        let mut length = 0;
        // SAFETY: `buffer` is valid for writes of its length, `length` for one value.
        let r = unsafe {
            arg_program_signature(
                i32::try_from(pid).ok()?,
                buffer.as_mut_ptr(),
                buffer.len() as isize,
                &raw mut length,
            )
        };
        if r != 0 {
            return None;
        }
        buffer.truncate(usize::try_from(length).ok()?);
        let text = String::from_utf8(buffer).ok()?;
        let lines: Vec<String> = text.split('\n').map(Into::into).collect();
        lines.try_into().ok()
    }

    pub fn program(pid: u32) -> Option<Caller> {
        let path = path(pid)?;
        let known = |identifier: &str, team: &str| {
            let mut all = KNOWN.iter();
            all.find(|(i, t, _)| (*i, *t) == (identifier, team))
        };
        if let Some([team, identifier, signer, name]) = signature(pid) {
            let name = if name.is_empty() {
                path.file_name()?.to_string_lossy().into_owned()
            } else {
                name
            };
            return Some(Caller {
                name: format!("{name}, signed by {signer}"),
                known: known(&identifier, &team).is_some(),
                identity: format!("signed:{team}/{identifier}"),
            });
        }
        let Some((team, identifier)) = verified_at_start(pid) else {
            return Some(Caller::at(&path));
        };
        let known = known(&identifier, &team);
        let name = known.map_or(&*identifier, |(_, _, name)| name);
        let signer = if team.is_empty() { "Apple" } else { &team };
        Some(Caller {
            name: format!("{name}, signed by {signer}"),
            known: known.is_some(),
            identity: format!("signed:{team}/{identifier}"),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The kernel says the same as the documented interface, which gives nothing once a
        /// program's files have changed. For a program without a certificate it says nothing.
        #[test]
        fn the_kernel_knows_who_signed_a_running_program() {
            let mut sleep = std::process::Command::new("/bin/sleep")
                .arg("20")
                .spawn()
                .unwrap();
            let kernel = verified_at_start(sleep.id());
            let documented = signature(sleep.id());
            sleep.kill().unwrap();
            sleep.wait().unwrap();
            assert_eq!(kernel, Some((String::new(), "com.apple.sleep".into())));
            let documented = documented.unwrap();
            assert_eq!(documented[..2], ["", "com.apple.sleep"]);
            assert_eq!(verified_at_start(std::process::id()), None);
            assert!(signature(std::process::id()).is_none());
        }
    }
}

#[cfg(target_os = "linux")]
mod process {
    use std::ffi::OsStr;
    use std::fs::{self, Metadata};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use super::{Caller, Stream, option};

    /// Browsers that Arg knows, where the packages of their makers, Debian, Fedora and Arch put
    /// them (docs/m3/DESIGN.md section 13). One that is elsewhere only means that Arg asks the user.
    const KNOWN: [(&str, &str); 9] = [
        ("/opt/google/chrome/chrome", "Google Chrome"),
        ("/opt/microsoft/msedge/msedge", "Microsoft Edge"),
        ("/opt/brave.com/brave/brave", "Brave Browser"),
        ("/opt/vivaldi/vivaldi-bin", "Vivaldi"),
        ("/usr/lib/firefox/firefox", "Firefox"),
        ("/usr/lib/firefox-esr/firefox-esr", "Firefox"),
        ("/usr/lib64/firefox/firefox", "Firefox"),
        ("/usr/lib/chromium/chromium", "Chromium"),
        ("/usr/lib64/chromium-browser/chromium-browser", "Chromium"),
    ];

    fn credentials(stream: &Stream) -> Option<libc::ucred> {
        let none = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        option(stream, libc::SOL_SOCKET, libc::SO_PEERCRED, none)
    }

    pub fn user(stream: &Stream) -> Option<u32> {
        credentials(stream).map(|c| c.uid)
    }

    pub fn peer(stream: &Stream) -> Option<u32> {
        u32::try_from(credentials(stream)?.pid).ok()
    }

    /// Parent and start time, from /proc/PID/stat: the fields after the program's name, which
    /// stands in parentheses and can hold any character.
    fn about(pid: u32) -> Option<(u32, u64)> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let fields: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
        Some((fields.get(1)?.parse().ok()?, fields.get(19)?.parse().ok()?))
    }

    /// The process that started `pid`, unless it has ended and its number is in use again.
    pub fn parent(pid: u32) -> Option<u32> {
        let (parent, started) = about(pid)?;
        about(parent).filter(|(_, earlier)| *earlier <= started)?;
        Some(parent)
    }

    /// Linux has no signatures. What it has is the path, and who may change the program there: one
    /// that only the administrator can change is the one that was installed.
    pub fn program(pid: u32) -> Option<Caller> {
        let link = format!("/proc/{pid}/exe");
        let path = fs::read_link(&link).ok()?.into_os_string().into_vec();
        // The kernel adds this once the file is gone, as when an update has replaced the program of
        // a running browser.
        let replaced = path.strip_suffix(b" (deleted)");
        let path = Path::new(OsStr::from_bytes(replaced.unwrap_or(&path)));
        let running = fs::metadata(&link).ok()?;
        if !fs::metadata(path).is_ok_and(|here| is_installed(&running, &here, replaced.is_some())) {
            return Some(Caller::at(path));
        }
        let known = KNOWN.iter().find(|(p, _)| Path::new(p) == path);
        let path = path.display();
        Some(Caller {
            name: match known {
                Some((_, name)) => format!("{name}, {path}"),
                None => format!("{path}, not signed"),
            },
            identity: format!("installed:{path}"),
            known: known.is_some(),
        })
    }

    /// Whether the file that runs is the one that Arg sees under its path, or was until an update
    /// `replaced` it. A program can arrange that it sees another one there itself.
    fn is_installed(running: &Metadata, here: &Metadata, replaced: bool) -> bool {
        let of_the_admin = |m: &Metadata| m.uid() == 0 && m.mode() & 0o022 == 0;
        of_the_admin(running)
            && of_the_admin(here)
            && running.dev() == here.dev()
            && (replaced || running.ino() == here.ino())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("Arg supports macOS, Windows and Linux");

use process::user;
pub use process::{parent, peer, program};

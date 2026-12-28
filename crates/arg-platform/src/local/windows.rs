//! A Unix socket on Windows, which has them since version 1803, and the processes behind it.
//!
//! The socket is a file in a folder of this user, and Windows lets a program connect only if it may
//! write to that file. A named pipe would need more care: any user of the computer can take its
//! name first, and other computers can reach it unless it forbids them.

use std::cell::Cell;
use std::ffi::{OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;

use socket2::{Domain, SockAddr, Socket, Type};
use windows::Win32::Foundation::{FILETIME, HANDLE, HWND, INVALID_HANDLE_VALUE};
use windows::Win32::Networking::WinSock::{
    POLLRDNORM, SIO_AF_UNIX_GETPEERPID, SOCKET, WSAIoctl, WSAPOLLFD, WSAPoll,
};
use windows::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::Security::{
    GetLengthSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};

use super::Caller;

/// Browsers that Arg knows: signer, program and name. The first two and Firefox were read from the
/// programs on GitHub's Windows machines, the others from public listings. A wrong one only means
/// that Arg asks the user. Chromium has none: its builds are not signed.
const KNOWN: [(&str, &str, &str); 5] = [
    ("Google LLC", "chrome.exe", "Google Chrome"),
    ("Microsoft Corporation", "msedge.exe", "Microsoft Edge"),
    ("Mozilla Corporation", "firefox.exe", "Firefox"),
    ("Brave Software, Inc.", "brave.exe", "Brave Browser"),
    ("Vivaldi Technologies AS", "vivaldi.exe", "Vivaldi"),
];

/// Its parts end in this order, so that the next app finds no socket when it gets the lock.
pub struct Listener {
    socket: Socket,
    _file: SocketFile,
    /// This user.
    user: Vec<u8>,
    /// Held as long as this app listens. The system releases it when the app ends in any way.
    _lock: File,
}

struct SocketFile(PathBuf);

impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl Listener {
    pub fn bind(address: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(address.parent().ok_or(ErrorKind::InvalidInput)?)?;
        let lock = super::only_one(OpenOptions::new(), address)?;
        // With the lock held, a socket that is still there belongs to an app that has ended. It is
        // a special file like a link, but no link.
        if std::fs::symlink_metadata(address).is_ok_and(|m| {
            m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 && !m.is_symlink()
        }) {
            std::fs::remove_file(address)?;
        }
        let user = Process::open(std::process::id()).and_then(|p| p.user());
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        // The file gets the permissions of its folder: this user, administrators and the system.
        socket.bind(&SockAddr::unix(address)?)?;
        let file = SocketFile(address.into());
        socket.listen(16)?;
        Ok(Self {
            socket,
            _file: file,
            user: user.ok_or(ErrorKind::PermissionDenied)?,
            _lock: lock,
        })
    }

    pub fn accept(&self) -> io::Result<Stream> {
        loop {
            let stream = Stream {
                socket: self.socket.accept()?.0,
                read: Cell::new(None),
            };
            let user = peer(&stream).and_then(Process::open).and_then(|p| p.user());
            if user.as_ref() == Some(&self.user) {
                return Ok(stream);
            }
        }
    }
}

pub struct Stream {
    socket: Socket,
    read: Cell<Option<Duration>>,
}

impl Stream {
    pub fn set_read_timeout(&self, time: Option<Duration>) -> io::Result<()> {
        self.read.set(time);
        Ok(())
    }

    pub fn set_write_timeout(&self, time: Option<Duration>) -> io::Result<()> {
        self.socket.set_write_timeout(time)
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.socket.shutdown(how)
    }

    fn raw(&self) -> SOCKET {
        SOCKET(self.socket.as_raw_socket() as usize)
    }
}

impl Read for Stream {
    /// Waits for data first and then reads. With a time limit on the read itself, Windows can lose
    /// what arrives at that moment.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let time = self.read.get().map(|t| i32::try_from(t.as_millis()));
        let mut wanted = WSAPOLLFD {
            fd: self.raw(),
            events: POLLRDNORM,
            ..Default::default()
        };
        // SAFETY: one entry, for a socket that is open while `self` is borrowed.
        let ready = unsafe { WSAPoll(&raw mut wanted, 1, time.map_or(-1, |t| t.unwrap_or(-1))) };
        match ready {
            0 => Err(ErrorKind::TimedOut.into()),
            1.. => self.socket.read(buf),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn peer(stream: &Stream) -> Option<u32> {
    let (mut pid, mut length) = (0u32, 0);
    // SAFETY: the socket is open while `stream` is borrowed; `pid` is valid for writes of its size.
    let r = unsafe {
        WSAIoctl(
            stream.raw(),
            SIO_AF_UNIX_GETPEERPID,
            None,
            0,
            Some((&raw mut pid).cast()),
            size_of::<u32>() as u32,
            &raw mut length,
            None,
            None,
        )
    };
    (r == 0 && pid != 0).then_some(pid)
}

/// Takes a handle that a call here has just returned, and closes it in the end.
fn own(handle: HANDLE) -> OwnedHandle {
    // SAFETY: a handle that only this module has.
    unsafe { OwnedHandle::from_raw_handle(handle.0) }
}

/// A running process. Its number stays its own as long as this is there.
struct Process(OwnedHandle);

impl Process {
    fn open(pid: u32) -> Option<Self> {
        // SAFETY: plain values.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) };
        handle.ok().map(own).map(Self)
    }

    fn raw(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }

    /// When it started, in Windows' own unit.
    fn started(&self) -> Option<u64> {
        let mut times = [FILETIME::default(); 4];
        let [created, exited, kernel, user] = times.each_mut().map(|t| &raw mut *t);
        // SAFETY: an open process, and four places valid for writes.
        unsafe { GetProcessTimes(self.raw(), created, exited, kernel, user) }.ok()?;
        let [created, ..] = times;
        Some(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
    }

    fn path(&self) -> Option<PathBuf> {
        let mut buffer = vec![0u16; 32 * 1024];
        let mut length = buffer.len() as u32;
        // SAFETY: an open process; `buffer` is valid for writes of `length` units.
        unsafe {
            QueryFullProcessImageNameW(
                self.raw(),
                PROCESS_NAME_WIN32,
                PWSTR(buffer.as_mut_ptr()),
                &raw mut length,
            )
        }
        .ok()?;
        Some(OsString::from_wide(buffer.get(..length as usize)?).into())
    }

    /// The id of the user it runs as, as Windows keeps it.
    fn user(&self) -> Option<Vec<u8>> {
        let mut token = HANDLE::default();
        // SAFETY: an open process; `token` is valid for writes.
        unsafe { OpenProcessToken(self.raw(), TOKEN_QUERY, &raw mut token) }.ok()?;
        let token = own(token);
        // The answer is a pointer into the same place, where the id stands: 68 bytes at most.
        let mut answer = [0u64; 16];
        let mut length = 0;
        // SAFETY: an open token; `answer` is valid for writes of its size and aligned.
        unsafe {
            GetTokenInformation(
                HANDLE(token.as_raw_handle()),
                TokenUser,
                Some(answer.as_mut_ptr().cast()),
                size_of_val(&answer) as u32,
                &raw mut length,
            )
        }
        .ok()?;
        // SAFETY: the call has filled in a `TOKEN_USER`, whose id is valid as long as `answer`.
        unsafe {
            let id = (*answer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            let bytes = std::slice::from_raw_parts(id.0.cast(), GetLengthSid(id) as usize);
            Some(bytes.to_vec())
        }
    }
}

/// The process that started `pid`, unless it has ended and its number is in use again.
fn starter(pid: u32) -> Option<u32> {
    // SAFETY: plain values.
    let list = own(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?);
    let all = HANDLE(list.as_raw_handle());
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: an open list; `entry` is valid for writes and carries its size.
    unsafe { Process32FirstW(all, &raw mut entry) }.ok()?;
    while entry.th32ProcessID != pid {
        // SAFETY: as above.
        unsafe { Process32NextW(all, &raw mut entry) }.ok()?;
    }
    let parent = entry.th32ParentProcessID;
    let started = |pid| Process::open(pid)?.started();
    (started(parent)? <= started(pid)?).then_some(parent)
}

/// The program that started `pid`. Chrome and its relatives start a helper through the command
/// interpreter, so then it is who started that one. A program that only has the interpreter's name
/// wins nothing: everybody can use the real one.
pub fn parent(pid: u32) -> Option<u32> {
    let parent = starter(pid)?;
    let path = Process::open(parent)?.path()?;
    let interpreter = path.file_name()?.eq_ignore_ascii_case("cmd.exe");
    if interpreter {
        starter(parent)
    } else {
        Some(parent)
    }
}

pub fn program(pid: u32) -> Option<Caller> {
    let path = Process::open(pid)?.path()?;
    let Some(signer) = signer(&path) else {
        return Some(Caller::at(&path));
    };
    let file = path.file_name()?.to_string_lossy().to_lowercase();
    let known = KNOWN.iter().find(|(s, f, _)| (*s, *f) == (&signer, &file));
    let name = known.map_or(&*file, |(_, _, name)| name);
    Some(Caller {
        name: format!("{name}, signed by {signer}"),
        known: known.is_some(),
        identity: format!("signed:{signer}/{file}"),
    })
}

/// Who signed this file, if Windows trusts the signature. Windows asks nobody over the network for
/// this: a browser must not wait for that.
fn signer(path: &Path) -> Option<String> {
    let path = HSTRING::from(path.as_os_str());
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path.as_ptr()),
        ..Default::default()
    };
    let mut check = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &raw mut file,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let verify = |check: &mut WINTRUST_DATA| {
        let mut rules = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let nobody = HWND(INVALID_HANDLE_VALUE.0);
        let check: *mut c_void = (&raw mut *check).cast();
        // SAFETY: `check`, and the file and path that it points to, outlive the call.
        unsafe { WinVerifyTrust(nobody, &raw mut rules, check) }
    };
    let name = (verify(&mut check) == 0).then(|| {
        // SAFETY: the state of a check that succeeded. It is there until the call below, and so is
        // everything that these pointers lead to. Each is null if there is nothing.
        unsafe {
            let all = WTHelperProvDataFromStateData(check.hWVTStateData);
            let signer = WTHelperGetProvSignerFromChain(all, 0, false, 0);
            let certificate = WTHelperGetProvCertFromChain(signer, 0).as_ref()?.pCert;
            let mut name = [0u16; 256];
            let length = CertGetNameStringW(
                certificate,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                None,
                Some(&mut name),
            );
            // The length counts the zero at the end.
            String::from_utf16(name.get(..(length as usize).checked_sub(1)?)?).ok()
        }
    });
    check.dwStateAction = WTD_STATEACTION_CLOSE;
    verify(&mut check);
    name.flatten().filter(|n| !n.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The browsers of this computer, which on GitHub's machines are three. Windows' own programs
    /// are signed in another way, which Arg does not look at.
    #[test]
    fn who_signed_a_browser() {
        let folders = ["ProgramFiles", "ProgramFiles(x86)"].map(std::env::var_os);
        let mut found = 0;
        for (signed_by, file, at) in [
            ("Google LLC", "chrome.exe", r"Google\Chrome\Application"),
            (
                "Microsoft Corporation",
                "msedge.exe",
                r"Microsoft\Edge\Application",
            ),
            ("Mozilla Corporation", "firefox.exe", "Mozilla Firefox"),
        ] {
            for folder in folders.iter().flatten() {
                let path = Path::new(folder).join(at).join(file);
                if path.is_file() {
                    let began = std::time::Instant::now();
                    assert_eq!(signer(&path).as_deref(), Some(signed_by));
                    println!("{} in {:?}", path.display(), began.elapsed());
                    assert!(KNOWN.iter().any(|(s, f, _)| (*s, *f) == (signed_by, file)));
                    found += 1;
                }
            }
        }
        assert!(found > 0 || std::env::var_os("CI").is_none());
        assert_eq!(signer(&std::env::current_exe().unwrap()), None);
        assert_eq!(signer(Path::new(r"C:\none.exe")), None);
    }

    /// A browser whose program was changed after it was signed.
    #[test]
    fn a_changed_program_is_not_signed() {
        let edge = Path::new(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe");
        let Ok(mut bytes) = std::fs::read(edge) else {
            eprintln!("skipped: no Edge here");
            return;
        };
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        let copy = std::env::temp_dir().join(format!("arg-changed-{}.exe", std::process::id()));
        std::fs::write(&copy, bytes).unwrap();
        let by = signer(&copy);
        std::fs::remove_file(&copy).unwrap();
        assert_eq!(by, None);
    }
}

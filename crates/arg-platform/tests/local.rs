//! The local connection and the caller check (docs/spec/08-extension.md section 3.2) with real
//! sockets and processes.

#![cfg(unix)]

use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use arg_platform::local::{Listener, program};

/// A folder of its own, deleted at the end.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("arg-local-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("host.sock")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn one_app_listens_and_only_for_this_user() {
    let folder = Folder::new("one");
    let at = folder.socket();
    let first = Listener::bind(&at).unwrap();
    let mode = |p: &PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&at), mode(&folder.0)), (0o600, 0o700));
    assert_eq!(
        Listener::bind(&at).err().map(|e| e.kind()),
        Some(ErrorKind::AddrInUse)
    );

    let mut client = UnixStream::connect(&at).unwrap();
    let mut app = first.accept().unwrap();
    let limit = Duration::from_millis(50);
    app.set_timeouts(limit, limit).unwrap();
    let late = app.read(&mut [0; 4]).unwrap_err().kind();
    assert!(matches!(late, ErrorKind::WouldBlock | ErrorKind::TimedOut));
    client.write_all(b"ping").unwrap();
    let mut got = [0; 4];
    app.read_exact(&mut got).unwrap();
    app.write_all(b"pong").unwrap();
    client.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"pong");
    drop(app);
    assert_eq!(client.read(&mut got).unwrap(), 0, "closed");

    // The socket goes with the app.
    drop(first);
    assert!(!at.exists());
    // One that a crash left behind is replaced, and any other file is left alone.
    drop(std::os::unix::net::UnixListener::bind(&at).unwrap());
    assert!(at.exists() && UnixStream::connect(&at).is_err());
    drop(Listener::bind(&at).unwrap());
    std::fs::write(&at, "something else").unwrap();
    assert!(Listener::bind(&at).is_err());
    assert_eq!(std::fs::read_to_string(&at).unwrap(), "something else");
}

/// The caller is the parent of the program that connects: here this test itself, which starts
/// `nc` for it.
#[test]
fn the_caller_is_who_started_the_helper() {
    let folder = Folder::new("caller");
    let at = folder.socket();
    let listener = Listener::bind(&at).unwrap();
    let mut helper = Command::new("nc")
        .arg("-U")
        .arg(&at)
        .stdin(Stdio::piped())
        .spawn()
        .expect("nc");
    let caller = listener.accept().unwrap().caller();
    helper.kill().unwrap();
    helper.wait().unwrap();
    let me = std::env::current_exe().unwrap();
    assert!(caller.name.starts_with(me.to_str().unwrap()), "{caller:?}");
    assert!(!caller.known);
    assert!(caller.is(&format!("path:{}", me.display())));
    assert!(!caller.is("") && !caller.is("path:/somewhere/else"));
    assert_eq!(program(std::process::id()), Some(caller));
    assert_eq!(program(u32::MAX), None);
}

/// Apple's own programs have a valid signature and no team.
#[test]
#[cfg(target_os = "macos")]
fn a_signed_program_is_named_by_its_signature() {
    let mut sleep = Command::new("/bin/sleep").arg("20").spawn().unwrap();
    let caller = program(sleep.id()).unwrap();
    sleep.kill().unwrap();
    sleep.wait().unwrap();
    assert_eq!(caller.name, "sleep, signed by Apple");
    assert_eq!(caller.identity, "signed:/com.apple.sleep");
    assert!(!caller.known);
}

/// Anybody can give a program Chrome's name and sign it without a certificate: here a copy of this
/// test.
#[test]
#[cfg(target_os = "macos")]
fn a_program_that_claims_a_name_is_not_believed() {
    let folder = Folder::new("claim");
    std::fs::create_dir_all(&folder.0).unwrap();
    let file = folder.0.join("chrome");
    std::fs::copy(std::env::current_exe().unwrap(), &file).unwrap();
    let signed = Command::new("/usr/bin/codesign")
        .args([
            "--force",
            "--sign",
            "-",
            "--identifier",
            "com.google.Chrome",
        ])
        .arg(&file)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(signed.success());
    let mut other = Command::new(&file)
        .args(["--ignored", "--exact", "waits_for_its_end"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let caller = program(other.id()).unwrap();
    other.kill().unwrap();
    other.wait().unwrap();
    assert!(!caller.known);
    assert!(caller.name.ends_with("chrome, not signed"), "{caller:?}");
    assert!(caller.identity.starts_with("path:"));
}

#[test]
#[ignore = "the test above runs it as another program"]
fn waits_for_its_end() {
    std::thread::sleep(Duration::from_secs(20));
}

/// For a browser that runs: `ARG_TEST_PID=1234 cargo test -p arg-platform --test local -- --ignored
/// a_browser --nocapture`. Try it also after the browser's program file was replaced, as an update
/// does.
#[test]
#[ignore = "needs a running browser's process id in ARG_TEST_PID"]
fn a_browser_is_known() {
    let pid = std::env::var("ARG_TEST_PID").unwrap().parse().unwrap();
    for _ in 0..2 {
        let began = std::time::Instant::now();
        let caller = program(pid).unwrap();
        println!("{caller:?} in {:?}", began.elapsed());
        assert!(caller.known);
    }
}

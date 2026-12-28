//! The local connection and the caller check (docs/spec/08-extension.md section 3.2) with real
//! sockets and processes.

use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use arg_platform::local::{Listener, program};

/// A folder of its own, deleted at the end.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        Self::within(&std::env::temp_dir(), name)
    }

    fn within(place: &Path, name: &str) -> Self {
        let dir = place.join(format!("arg-local-{name}-{}", std::process::id()));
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

#[cfg(unix)]
fn connect(at: &Path) -> io::Result<std::os::unix::net::UnixStream> {
    std::os::unix::net::UnixStream::connect(at)
}

#[cfg(windows)]
fn connect(at: &Path) -> io::Result<socket2::Socket> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.connect(&socket2::SockAddr::unix(at)?)?;
    Ok(socket)
}

/// Leaves a socket behind that nobody listens on, as a crash does.
fn abandon(at: &Path) {
    #[cfg(unix)]
    drop(std::os::unix::net::UnixListener::bind(at).unwrap());
    #[cfg(windows)]
    {
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None);
        let socket = socket.unwrap();
        socket.bind(&socket2::SockAddr::unix(at).unwrap()).unwrap();
    }
}

#[test]
fn one_app_listens_and_only_for_this_user() {
    let folder = Folder::new("one");
    let at = folder.socket();
    let first = Listener::bind(&at).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&at), mode(&folder.0)), (0o600, 0o700));
    }
    assert_eq!(
        Listener::bind(&at).err().map(|e| e.kind()),
        Some(ErrorKind::AddrInUse)
    );

    let mut client = connect(&at).unwrap();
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
    assert!(!there(&at));
    // One that a crash left behind is replaced, and any other file is left alone.
    abandon(&at);
    assert!(there(&at) && connect(&at).is_err());
    drop(Listener::bind(&at).unwrap());
    std::fs::write(&at, "something else").unwrap();
    assert!(Listener::bind(&at).is_err());
    assert_eq!(std::fs::read_to_string(&at).unwrap(), "something else");
}

/// What Arg says last arrives, whether the other end's own words came before or come after it.
#[test]
fn the_last_words_arrive() {
    let folder = Folder::new("last");
    let at = folder.socket();
    let listener = Listener::bind(&at).unwrap();
    let (long, short) = (Duration::from_secs(5), Duration::from_millis(100));
    for first in [true, false] {
        let mut client = connect(&at).unwrap();
        if first {
            client.write_all(b"never read").unwrap();
        }
        let mut app = listener.accept().unwrap();
        app.write_all(b"no").unwrap();
        let ending = std::thread::spawn(move || app.finish(long));
        std::thread::sleep(short);
        if !first {
            client.write_all(b"never read").unwrap();
        }
        let mut last = Vec::new();
        client.read_to_end(&mut last).unwrap();
        assert_eq!(last, b"no");
        assert!(!ending.is_finished());
        drop(client);
        ending.join().unwrap();
    }

    // One that does not close is not waited for longer than that.
    let mut client = connect(&at).unwrap();
    let app = listener.accept().unwrap();
    let began = std::time::Instant::now();
    app.finish(short);
    assert!((short..long).contains(&began.elapsed()));
    std::thread::sleep(short);
    assert!(client.write_all(b"late").is_err());
}

fn there(at: &Path) -> bool {
    std::fs::symlink_metadata(at).is_ok()
}

/// Runs one of the ignored tests below as a program of its own.
fn part(name: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    // Everything after this is another name to look for, of which there is no test.
    command.args(["--ignored", "--exact", name]);
    command.stdout(Stdio::null());
    command
}

/// The last argument of a part.
fn argument() -> PathBuf {
    std::env::args_os().next_back().unwrap().into()
}

#[test]
#[ignore = "a part of other tests: connects, and waits for the end of the connection"]
fn a_helper() {
    let mut app = connect(&argument()).unwrap();
    let _ = app.read(&mut [0]);
}

#[test]
#[ignore = "a part of other tests: does nothing"]
fn waits_for_its_end() {
    std::thread::sleep(Duration::from_secs(20));
}

fn end(mut child: Child) {
    let _ = child.kill();
    child.wait().unwrap();
}

/// The caller is the parent of the program that connects: here this test itself.
#[test]
fn the_caller_is_who_started_the_helper() {
    let folder = Folder::new("caller");
    let at = folder.socket();
    let listener = Listener::bind(&at).unwrap();
    let helper = part("a_helper").arg(&at).spawn().unwrap();
    let caller = listener.accept().unwrap().caller();
    end(helper);
    let me = std::env::current_exe().unwrap();
    assert!(caller.name.starts_with(me.to_str().unwrap()), "{caller:?}");
    assert!(!caller.known);
    assert!(caller.is(&format!("path:{}", me.display())));
    assert!(!caller.is("") && !caller.is("path:/somewhere/else"));
    assert_eq!(program(std::process::id()), Some(caller.clone()));
    assert_eq!(program(u32::MAX), None);

    // Chrome on Windows starts a helper through the command interpreter.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let line = format!(
            r#"/d /s /c ""{}" --ignored --exact a_helper "{}"""#,
            me.display(),
            at.display()
        );
        let mut through = Command::new("cmd.exe");
        let through = through.raw_arg(line).stdout(Stdio::null()).spawn().unwrap();
        let app = listener.accept().unwrap();
        assert_eq!(app.caller(), caller);
        // The end of the connection ends the helper, and so the interpreter.
        drop(app);
        end(through);
    }
}

/// Runs a program, and says how Arg names it while it runs.
#[cfg(unix)]
fn named(command: &mut Command) -> arg_platform::local::Caller {
    let child = command.stdin(Stdio::piped()).spawn().unwrap();
    let caller = program(child.id());
    end(child);
    caller.unwrap()
}

/// Apple's own programs have a valid signature and no team.
#[test]
#[cfg(target_os = "macos")]
fn a_signed_program_is_named_by_its_signature() {
    let caller = named(Command::new("/bin/sleep").arg("20"));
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
    let mut other = Command::new(&file);
    let caller = named(
        other
            .args(["--ignored", "--exact", "waits_for_its_end"])
            .stdout(Stdio::null()),
    );
    assert!(!caller.known);
    assert!(caller.name.ends_with("chrome, not signed"), "{caller:?}");
    assert!(caller.identity.starts_with("path:"));
}

/// Linux: a program that only the administrator can change is told from a copy that the user made,
/// and a program whose file is gone keeps its name.
#[test]
#[cfg(target_os = "linux")]
fn an_installed_program_is_told_from_a_copy() {
    let folder = Folder::new("copy");
    std::fs::create_dir_all(&folder.0).unwrap();
    let installed = std::fs::canonicalize("/bin/bash").unwrap();
    let caller = named(Command::new(&installed).args(["-c", "read line"]));
    assert_eq!(
        caller.identity,
        format!("installed:{}", installed.display())
    );
    assert_eq!(caller.name, format!("{}, not signed", installed.display()));
    assert!(!caller.known);

    let copy = folder.0.join("bash");
    std::fs::copy(&installed, &copy).unwrap();
    let mut command = Command::new(&copy);
    let command = command.args(["-c", "read line"]).stdin(Stdio::piped());
    let child = command.spawn().unwrap();
    let before = program(child.id()).unwrap();
    std::fs::remove_file(&copy).unwrap();
    let after = program(child.id()).unwrap();
    end(child);
    assert_eq!(before.identity, format!("path:{}", copy.display()));
    assert_eq!(after, before);
}

/// Linux: the administrator can give a program its own view of the files, and where users may make
/// namespaces, so can they. A program that sees itself under the path of an installed one is not
/// taken for that one.
#[test]
#[ignore = "needs sudo without a password: .github/workflows/ci.yml"]
#[cfg(target_os = "linux")]
fn another_file_under_an_installed_path() {
    use std::io::{BufRead, BufReader};
    let folder = Folder::new("view");
    std::fs::create_dir_all(&folder.0).unwrap();
    let installed = std::fs::canonicalize("/bin/bash").unwrap();
    let copy = folder.0.join("bash");
    std::fs::copy(&installed, &copy).unwrap();
    let id = |what| {
        let out = Command::new("id").arg(what).output().unwrap().stdout;
        String::from_utf8(out).unwrap().trim().to_owned()
    };
    let env = std::fs::canonicalize("/usr/bin/env").unwrap();
    // A copy of the user's instead of the installed one, and an installed one instead of another.
    for (file, at) in [(&copy, &installed), (&installed, &env)] {
        let mut child = Command::new("sudo")
            .args(["-n", "unshare", "-m", "sh", "-c"])
            .arg("mount --bind \"$0\" \"$1\" && exec setpriv --reuid \"$2\" --regid \"$3\" --clear-groups \"$1\" -c 'echo $$; read line'")
            .args([file, at])
            .args([id("-u"), id("-g")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut pid = String::new();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        out.read_line(&mut pid).unwrap();
        let caller = program(pid.trim().parse().unwrap()).unwrap();
        // The end of its input ends it.
        drop(child.stdin.take());
        child.wait().unwrap();
        assert_eq!(caller.identity, format!("path:{}", at.display()));
    }
}

/// Runs a part as another user of this computer, and says whether it passed.
fn as_another_user(program: &Path, name: &str, at: &Path) -> bool {
    let args = ["--ignored", "--exact", name];
    #[cfg(unix)]
    let status = Command::new("sudo")
        .args(["-n", "-u", "nobody"])
        .arg(program)
        .args(args)
        .arg(at)
        .status();
    #[cfg(windows)]
    let status = {
        let script = format!(
            r#"$ErrorActionPreference = 'Stop'
            $password = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid()) -AsPlainText -Force
            New-LocalUser arg-other -Password $password | Out-Null
            try {{
                $user = [pscredential]::new('.\arg-other', $password)
                $child = Start-Process '{}' -ArgumentList '{} "{}"' -Credential $user `
                    -WorkingDirectory C:\ProgramData -WindowStyle Hidden -PassThru
                $null = $child.Handle
                if (-not $child.WaitForExit(60000)) {{ $child.Kill(); exit 99 }}
                exit $child.ExitCode
            }} finally {{ Remove-LocalUser arg-other }}"#,
            program.display(),
            args.join(" "),
            at.display()
        );
        Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()
    };
    status.unwrap().success()
}

#[test]
#[ignore = "a part of the test below"]
fn cannot_connect() {
    let e = connect(&argument()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PermissionDenied);
}

#[test]
#[ignore = "a part of the test below"]
fn connects_and_hears_nothing() {
    let mut app = connect(&argument()).unwrap();
    // It may be closed already.
    let _ = app.write_all(b"other");
    assert!(matches!(app.read(&mut [0; 9]), Ok(0) | Err(_)));
}

/// Another user of the computer cannot reach Arg: the system lets nobody else connect, and Arg
/// drops who comes through nevertheless.
#[test]
#[ignore = "needs a second user: .github/workflows/ci.yml"]
fn another_user_is_turned_away() {
    assert!(std::env::var_os("CI").is_some(), "makes a user on Windows");
    // The part has to be where the other user can start it, and the socket where Arg has it.
    let open = PathBuf::from(if cfg!(windows) {
        r"C:\ProgramData"
    } else {
        "/tmp"
    });
    let tools = Folder::within(&open, "tools");
    std::fs::create_dir_all(&tools.0).unwrap();
    let mine = std::env::current_exe().unwrap();
    let copy = tools.0.join(mine.file_name().unwrap());
    std::fs::copy(&mine, &copy).unwrap();
    let place = std::env::var_os("LOCALAPPDATA").map_or(open, PathBuf::from);
    let folder = Folder::within(&place, "app");
    let at = folder.socket();
    let listener = Listener::bind(&at).unwrap();
    assert!(as_another_user(&copy, "cannot_connect", &at));

    // As if the permissions were not there.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (path, mode) in [(&folder.0, 0o711), (&at, 0o666)] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }
    #[cfg(windows)]
    for path in [&folder.0, &at] {
        // `/L`: the file itself. Windows takes a socket for a kind of link.
        let everyone = ["/grant", "*S-1-1-0:F", "/L"];
        let done = Command::new("icacls").arg(path).args(everyone).status();
        assert!(done.unwrap().success());
    }
    let accepted = std::thread::spawn(move || {
        let mut first = listener.accept().unwrap();
        let mut said = Vec::new();
        first.read_to_end(&mut said).unwrap();
        said
    });
    assert!(as_another_user(&copy, "connects_and_hears_nothing", &at));
    connect(&at).unwrap().write_all(b"me").unwrap();
    assert_eq!(accepted.join().unwrap(), b"me");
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

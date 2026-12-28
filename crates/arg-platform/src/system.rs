//! The system clipboard, the session's lock events and the time of the last input
//! (docs/m1/DESIGN.md sections 4.6 and 4.7).
//!
//! | System | Clipboard | Lock events |
//! |---|---|---|
//! | macOS | `NSPasteboard` with `org.nspasteboard.ConcealedType` and `TransientType`; the change count tells whether the write is still there | `NSWorkspace` sleep, session and power-off notifications and the `com.apple.screenIsLocked` distributed notification |
//! | Windows | `arboard` with the three exclusion formats; a hash of the text tells whether it is still there | A hidden window on its own thread: `WTSRegisterSessionNotification` (lock, disconnect, logoff), `WM_POWERBROADCAST` (suspend) and `WM_ENDSESSION` |
//! | Linux | `arboard` (X11) with `x-kde-passwordManagerHint`; a hash as on Windows | Two message buses. logind's: `PrepareForSleep`, `PrepareForShutdown`, the session's `Lock` signal, and its properties `LockedHint` and `Active`. The session's: `ActiveChanged` of a screen locker. If a connection ends, Arg locks and connects again |
//!
//! On macOS the check uses the change count rather than reading the text back, because a read
//! raises the system's paste-privacy prompt.
//!
//! The time of the last input is `CGEventSource`'s on macOS and `GetLastInputInfo`'s on Windows.
//! On Linux GNOME says it, and otherwise the X server. KDE and other desktops on Wayland do not:
//! X11 programs there learn only of input to X11 windows, and KDE answers zero.

use std::time::Duration;

use crate::Error;

/// A lock trigger from the session (DESIGN section 4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockEvent {
    /// The system is going to sleep.
    Sleep,
    /// The screen was locked.
    ScreenLock,
    /// Another user's session became active.
    UserSwitch,
    /// The system is shutting down or logging out.
    PowerOff,
    /// The system has stopped to report events. Arg may have missed one, so it locks.
    Lost,
    /// The system reports events again.
    Back,
}

/// Writes secrets to the clipboard, marked so history managers and cloud sync skip them.
pub struct SecretClipboard {
    inner: imp::Clipboard,
}

impl SecretClipboard {
    /// Connects to the system clipboard.
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            inner: imp::Clipboard::new()?,
        })
    }

    /// Writes `text`. Returns a token naming this write, for [`SecretClipboard::holds`].
    pub fn write(&mut self, text: &str) -> Result<u64, Error> {
        self.inner.write(text)
    }

    /// Whether the clipboard still holds the write named by `token`.
    pub fn holds(&mut self, token: u64) -> bool {
        self.inner.holds(token)
    }

    /// Empties the clipboard.
    pub fn clear(&mut self) {
        self.inner.clear();
    }
}

/// Subscribes `handler` to the session's lock events. Returns false if this system's events
/// are not available, in which case the caller relies on its idle timer (DESIGN section 4.6) and
/// `handler` is dropped. If they end later, `handler` gets [`LockEvent::Lost`], and
/// [`LockEvent::Back`] once they are there again.
/// Call once, from the main thread of an app with a running event loop.
pub fn start_lock_events(handler: impl Fn(LockEvent) + Send + Sync + 'static) -> bool {
    imp::start_lock_events(Box::new(handler))
}

/// How long ago somebody last used the keyboard, mouse or trackpad, in any program of this login
/// session. `None` if this system does not say. It is a time only: Arg sees no input.
pub fn since_input() -> Option<Duration> {
    imp::since_input()
}

/// Asks the system not to slow this program down while its window cannot be seen, for as long as
/// it runs: it has to lock on time and to answer browsers. Only macOS does that (App Nap).
pub fn stay_responsive() {
    #[cfg(target_os = "macos")]
    imp::stay_responsive();
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod imp {
    use std::sync::OnceLock;
    use std::time::Duration;

    use super::LockEvent;
    use crate::Error;

    unsafe extern "C" {
        fn arg_pb_write_concealed(text: *const u8, length: isize) -> i64;
        fn arg_pb_change_count() -> i64;
        fn arg_pb_clear();
        fn arg_lock_events_start(callback: extern "C" fn(i32)) -> i32;
        fn arg_seconds_since_input() -> f64;
        fn arg_stay_responsive();
    }

    pub fn since_input() -> Option<Duration> {
        // SAFETY: no arguments; reads a time from the window server.
        Duration::try_from_secs_f64(unsafe { arg_seconds_since_input() }).ok()
    }

    pub fn stay_responsive() {
        // SAFETY: no arguments; the shim keeps the only object it makes.
        unsafe { arg_stay_responsive() }
    }

    pub struct Clipboard;

    impl Clipboard {
        pub fn new() -> Result<Self, Error> {
            Ok(Self)
        }

        pub fn write(&mut self, text: &str) -> Result<u64, Error> {
            let length = isize::try_from(text.len()).map_err(|_| Error::ClipboardUnavailable)?;
            // SAFETY: `text` is valid for `length` bytes for the duration of the call; the shim
            // copies them and keeps no pointer.
            let count = unsafe { arg_pb_write_concealed(text.as_ptr(), length) };
            u64::try_from(count).map_err(|_| Error::ClipboardUnavailable)
        }

        pub fn holds(&mut self, token: u64) -> bool {
            // SAFETY: no arguments; reads the general pasteboard's change count.
            let count = unsafe { arg_pb_change_count() };
            u64::try_from(count) == Ok(token)
        }

        pub fn clear(&mut self) {
            // SAFETY: no arguments; empties the general pasteboard.
            unsafe { arg_pb_clear() }
        }
    }

    type Handler = Box<dyn Fn(LockEvent) + Send + Sync>;
    static HANDLER: OnceLock<Handler> = OnceLock::new();

    extern "C" fn on_event(code: i32) {
        let event = match code {
            1 => LockEvent::Sleep,
            2 => LockEvent::ScreenLock,
            3 => LockEvent::UserSwitch,
            4 => LockEvent::PowerOff,
            _ => return,
        };
        if let Some(h) = HANDLER.get() {
            h(event);
        }
    }

    pub fn start_lock_events(handler: Handler) -> bool {
        if HANDLER.set(handler).is_err() {
            return false;
        }
        // SAFETY: `on_event` is a plain `extern "C"` function that lives for the whole program;
        // the shim calls it on the posting thread with an integer code.
        unsafe { arg_lock_events_start(on_event) == 0 }
    }
}

#[cfg(any(windows, target_os = "linux"))]
mod imp {
    use std::time::Duration;

    use arboard::Clipboard as Board;
    #[cfg(target_os = "linux")]
    use arboard::SetExtLinux;
    #[cfg(windows)]
    use arboard::SetExtWindows;

    use super::LockEvent;
    use crate::Error;

    /// Holds the `arboard` handle for as long as the app runs: on X11 the clipboard's content is
    /// served by it and disappears when it is dropped.
    pub struct Clipboard {
        board: Board,
        /// The token and SHA-256 of the last write.
        written: Option<(u64, [u8; 32])>,
        next: u64,
    }

    impl Clipboard {
        pub fn new() -> Result<Self, Error> {
            Ok(Self {
                board: Board::new().map_err(|_| Error::ClipboardUnavailable)?,
                written: None,
                next: 1,
            })
        }

        pub fn write(&mut self, text: &str) -> Result<u64, Error> {
            let set = self.board.set();
            #[cfg(windows)]
            let set = set.exclude_from_monitoring().exclude_from_cloud();
            set.exclude_from_history()
                .text(text)
                .map_err(|_| Error::ClipboardUnavailable)?;
            let token = self.next;
            self.next += 1;
            self.written = Some((token, arg_crypto::hash::h(text.as_bytes())));
            Ok(token)
        }

        pub fn holds(&mut self, token: u64) -> bool {
            let Some((t, hash)) = self.written else {
                return false;
            };
            t == token
                && self
                    .board
                    .get_text()
                    .is_ok_and(|now| arg_crypto::hash::h(now.as_bytes()) == hash)
        }

        pub fn clear(&mut self) {
            let _ = self.board.clear();
            self.written = None;
        }
    }

    pub fn since_input() -> Option<Duration> {
        #[cfg(windows)]
        let time = super::win_events::since_input();
        #[cfg(target_os = "linux")]
        let time = super::linux_input::since_input();
        time
    }

    pub fn start_lock_events(handler: Box<dyn Fn(LockEvent) + Send + Sync>) -> bool {
        #[cfg(windows)]
        let started = super::win_events::start(handler);
        #[cfg(target_os = "linux")]
        let started = super::linux_events::start(handler);
        started
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_events {
    use std::sync::{OnceLock, mpsc};
    use std::time::Duration;

    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::RemoteDesktop::{
        NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification,
    };
    use windows::Win32::System::SystemInformation::GetTickCount;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, PBT_APMSUSPEND,
        RegisterClassW, WINDOW_EX_STYLE, WM_ENDSESSION, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE,
        WNDCLASSW, WS_OVERLAPPED, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
        WTS_SESSION_LOGOFF,
    };
    use windows::core::{PCWSTR, w};

    use super::LockEvent;

    type Handler = Box<dyn Fn(LockEvent) + Send + Sync>;
    static HANDLER: OnceLock<Handler> = OnceLock::new();

    fn event(msg: u32, wparam: WPARAM) -> Option<LockEvent> {
        // The codes are small constants carried in the low 32 bits of `wparam`.
        let code = wparam.0 as u32;
        match msg {
            WM_WTSSESSION_CHANGE => match code {
                WTS_SESSION_LOCK => Some(LockEvent::ScreenLock),
                WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT => Some(LockEvent::UserSwitch),
                WTS_SESSION_LOGOFF => Some(LockEvent::PowerOff),
                _ => None,
            },
            WM_POWERBROADCAST if code == PBT_APMSUSPEND => Some(LockEvent::Sleep),
            WM_ENDSESSION if wparam.0 != 0 => Some(LockEvent::PowerOff),
            _ => None,
        }
    }

    extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if let (Some(e), Some(h)) = (event(msg, wparam), HANDLER.get()) {
            h(e);
        }
        // SAFETY: the message is passed on unchanged to the default procedure.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    /// The last input of this session. Other sessions do not count.
    pub fn since_input() -> Option<Duration> {
        let mut last = LASTINPUTINFO {
            cbSize: size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        // SAFETY: `last` is a valid out-parameter that carries its size.
        if !unsafe { GetLastInputInfo(&mut last) }.as_bool() {
            return None;
        }
        // SAFETY: no arguments.
        let now = unsafe { GetTickCount() };
        // Both count milliseconds in 32 bits and start again together. A program can send input
        // with a time that is still to come, which counts as now.
        let ms = now.wrapping_sub(last.dwTime) as i32;
        Some(Duration::from_millis(u64::try_from(ms).unwrap_or(0)))
    }

    /// Creates the window and registers for session notifications on this thread.
    fn create() -> Option<HWND> {
        // SAFETY: a null name asks for this executable's module handle; nothing to release.
        let instance = unsafe { GetModuleHandleW(PCWSTR::null()) }.ok()?;
        let class = w!("ArgLockEvents");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: instance.into(),
            lpszClassName: class,
            ..Default::default()
        };
        // SAFETY: `wc` and the static class name outlive the call.
        if unsafe { RegisterClassW(&wc) } == 0 {
            return None;
        }
        // A top-level window that is never shown: a message-only window would not receive
        // broadcasts such as WM_POWERBROADCAST.
        // SAFETY: the class registered above; no parent, menu or creation data.
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class,
                w!("Arg"),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                None,
                None,
                Some(instance.into()),
                None,
            )
        }
        .ok()?;
        // SAFETY: `hwnd` is the window just created on this thread.
        unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) }.ok()?;
        Some(hwnd)
    }

    pub fn start(handler: Handler) -> bool {
        if HANDLER.set(handler).is_err() {
            return false;
        }
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("arg-lock-events".into())
            .spawn(move || {
                let ok = create().is_some();
                let _ = tx.send(ok);
                if !ok {
                    return;
                }
                let mut msg = MSG::default();
                // SAFETY: `msg` is a valid out-parameter; no window filter, so every message
                // for this thread's window arrives.
                while unsafe { GetMessageW(&mut msg, None, 0, 0) }.as_bool() {
                    // SAFETY: a message this thread just received.
                    unsafe { DispatchMessageW(&msg) };
                }
            });
        spawned.is_ok() && rx.recv().unwrap_or(false)
    }
}

#[cfg(target_os = "linux")]
mod linux_events {
    use std::collections::HashMap;
    use std::pin::pin;
    use std::sync::mpsc;
    use std::time::Duration;

    use futures_util::StreamExt;
    use futures_util::future::{self, ready};
    use futures_util::stream::{self, select};
    use zbus::{Connection, MatchRule, Message, MessageStream, OwnedObjectPath, Proxy, Variant};

    use super::LockEvent;

    type Handler = Box<dyn Fn(LockEvent) + Send + Sync>;
    const LOGIN1: &str = "org.freedesktop.login1";
    const SESSION: &str = "org.freedesktop.login1.Session";

    /// How long Arg waits before it asks for the events again.
    const AGAIN: Duration = Duration::from_secs(5);

    pub fn start(handler: Handler) -> bool {
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("arg-lock-events".into())
            .spawn(move || {
                // The caller waits for the first answer. The handler gets the later ones.
                let ready = || {
                    let _ = tx.send(true);
                };
                if !zruntime::block_on(listen(&handler, ready)) {
                    let _ = tx.send(false);
                    return;
                }
                loop {
                    handler(LockEvent::Lost);
                    loop {
                        std::thread::sleep(AGAIN);
                        if zruntime::block_on(listen(&handler, || handler(LockEvent::Back))) {
                            break;
                        }
                    }
                }
            });
        spawned.is_ok() && rx.recv().unwrap_or(false)
    }

    /// A signal whose only content is `true`.
    fn yes(m: &Message) -> bool {
        m.body().deserialize::<bool>().unwrap_or(false)
    }

    /// What a change of the session's properties means.
    fn changed(m: &Message) -> Option<LockEvent> {
        let body = m.body();
        let (interface, now, _): (&str, HashMap<&str, Variant<'_>>, Vec<&str>) =
            body.deserialize().ok()?;
        let is = |name, value| now.get(name) == Some(&Variant::Bool(value));
        match interface {
            // GNOME, KDE and Cinnamon say so when they have locked the screen. They do not send
            // the signal `Lock`, which is a wish that they fulfil.
            SESSION if is("LockedHint", true) => Some(LockEvent::ScreenLock),
            SESSION if is("Active", false) => Some(LockEvent::UserSwitch),
            _ => None,
        }
    }

    /// Whether a screen locker says that it covers the screen now. Those of MATE, Xfce and older
    /// Cinnamon tell only the programs of the session, each under a name of its own.
    fn covered(m: &Message) -> Option<LockEvent> {
        let header = m.header();
        let locker = header.interface()?.as_str().ends_with(".ScreenSaver");
        (locker && yes(m)).then_some(LockEvent::ScreenLock)
    }

    /// Subscribes, calls `ready`, and passes the events on until a connection ends, for which
    /// another program can be the reason. Returns false if it could not subscribe.
    async fn listen(handler: &Handler, ready_now: impl FnOnce()) -> bool {
        let logind = async {
            let bus = Connection::system().await?;
            let proxy = async |path, interface| Proxy::new(&bus, LOGIN1, path, interface).await;
            let manager = proxy(
                OwnedObjectPath::try_from("/org/freedesktop/login1")?,
                "org.freedesktop.login1.Manager",
            )
            .await?;
            // The session that this program is in, or else the user's. Desktops start programs
            // through the user's service manager, which is in no session.
            let path: OwnedObjectPath = manager.call("GetSession", &("auto",)).await?;
            let session = proxy(path.clone(), SESSION).await?;
            let properties = proxy(path, "org.freedesktop.DBus.Properties").await?;
            let sleep = manager.receive_signal("PrepareForSleep").await?;
            let shutdown = manager.receive_signal("PrepareForShutdown").await?;
            let lock = session.receive_signal("Lock").await?;
            let changes = properties.receive_signal("PropertiesChanged").await?;
            zbus::Result::Ok((bus, sleep, shutdown, lock, changes))
        };
        let Ok((system, sleep, shutdown, lock, changes)) = logind.await else {
            return false;
        };
        let lockers = async {
            let bus = Connection::session().await?;
            let rule = MatchRule::builder()
                .msg_type(zbus::message::Type::Signal)
                .member("ActiveChanged")
                .build()?;
            let signals = MessageStream::for_match_rule(rule, &bus, None).await?;
            zbus::Result::Ok((bus, signals))
        };
        // Without a bus of the session there is no such locker either.
        let (session, lockers) = lockers.await.ok().unzip();
        ready_now();

        // The first two carry `true` before the event and `false` after it.
        let sleep = sleep.filter_map(|m| ready(yes(&m).then_some(LockEvent::Sleep)));
        let shutdown = shutdown.filter_map(|m| ready(yes(&m).then_some(LockEvent::PowerOff)));
        let lock = lock.map(|_| LockEvent::ScreenLock);
        let changes = changes.filter_map(|m| ready(changed(&m)));
        let lockers = stream::iter(lockers).flatten();
        let lockers = lockers.filter_map(|m| ready(m.ok().and_then(|m| covered(&m))));
        let events = select(
            select(lock, select(sleep, shutdown)),
            select(changes, lockers),
        );
        let events = events.for_each(|e| {
            handler(e);
            ready(())
        });
        let session_ends = async {
            match &session {
                Some(bus) => bus.closed().await,
                None => future::pending().await,
            }
        };
        // The events that came before the end go first.
        future::select(
            pin!(events),
            future::select(pin!(system.closed()), pin!(session_ends)),
        )
        .await;
        true
    }
}

#[cfg(target_os = "linux")]
mod linux_input {
    use std::sync::{Mutex, PoisonError};
    use std::time::Duration;

    use x11rb::connection::Connection as _;
    use x11rb::protocol::screensaver::ConnectionExt as _;
    use x11rb::rust_connection::RustConnection;
    use zbus::Proxy;

    /// How long GNOME has for its answer. The thread that locks waits for it.
    const WAIT: Duration = Duration::from_millis(500);

    enum Source {
        Gnome(Proxy<'static>),
        /// The connection and the root window.
        X11(Box<RustConnection>, u32),
    }

    impl Source {
        /// `None` if this desktop has none.
        fn find() -> Option<Self> {
            Self::gnome().ok().or_else(Self::x11)
        }

        fn gnome() -> zbus::Result<Self> {
            let source = zruntime::block_on(async {
                let bus = zbus::connection::Builder::session()
                    .method_timeout(WAIT)
                    .build()
                    .await?;
                let name = "org.gnome.Mutter.IdleMonitor";
                let proxy = Proxy::new(&bus, name, "/org/gnome/Mutter/IdleMonitor/Core", name);
                proxy.await.map(Self::Gnome)
            })?;
            // Every desktop has a bus, but only GNOME answers.
            source.ask().map(|_| source).ok_or(zbus::Error::Unsupported)
        }

        fn x11() -> Option<Self> {
            let set = |name| std::env::var_os(name).is_some_and(|v| !v.is_empty());
            let kind = std::env::var_os("XDG_SESSION_TYPE");
            if set("WAYLAND_DISPLAY") || kind.is_some_and(|k| k == "wayland") {
                return None;
            }
            let (server, screen) = x11rb::connect(None).ok()?;
            let root = server.setup().roots.get(screen)?.root;
            Some(Self::X11(Box::new(server), root))
        }

        fn ask(&self) -> Option<Duration> {
            let ms = match self {
                Self::Gnome(proxy) => zruntime::block_on(proxy.call("GetIdletime", &())).ok()?,
                Self::X11(server, root) => {
                    let info = server.screensaver_query_info(*root).ok()?.reply().ok()?;
                    info.ms_since_user_input.into()
                }
            };
            Some(Duration::from_millis(ms))
        }
    }

    /// Kept, because Arg asks every second while nobody uses it.
    static SOURCE: Mutex<Option<Source>> = Mutex::new(None);

    pub fn since_input() -> Option<Duration> {
        let mut kept = SOURCE.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(time) = kept.as_ref().and_then(Source::ask) {
            return Some(time);
        }
        // None yet, or its connection has ended.
        *kept = Source::find();
        kept.as_ref()?.ask()
    }
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
mod imp {
    use super::LockEvent;
    use crate::Error;

    pub struct Clipboard;

    impl Clipboard {
        pub fn new() -> Result<Self, Error> {
            Err(Error::ClipboardUnavailable)
        }
        pub fn write(&mut self, _text: &str) -> Result<u64, Error> {
            Err(Error::ClipboardUnavailable)
        }
        pub fn holds(&mut self, _token: u64) -> bool {
            false
        }
        pub fn clear(&mut self) {}
    }

    pub fn start_lock_events(_handler: Box<dyn Fn(LockEvent) + Send + Sync>) -> bool {
        false
    }
}

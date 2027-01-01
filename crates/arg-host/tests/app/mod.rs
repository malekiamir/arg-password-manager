//! Arg without its window: an account on a fresh server, and a listening [`Connector`]. Shared by
//! the tests of the helper (connect.rs) and those of the browser extension (extension.rs).

#![allow(dead_code)] // Each of them uses a part.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use arg_connect::Connector;
use arg_core::{Clipboard, Core, Error, Gate, ItemDraft, ItemKind, SecretEdit, UrlMatch, UrlView};
use arg_platform::local::{Caller, Stream};
use zeroize::Zeroizing;

use crate::common::{Harness, harness, sign_up};

pub const PW: &str = "a fine horse battery staple";
pub const BANK: &str = "https://bank.example";

/// See the module's documentation. `h` keeps the server and its folder alive.
pub struct App {
    pub h: Harness,
    pub core: Arc<Mutex<Core>>,
    pub gate: Gate,
    pub connector: Connector,
    pub socket: PathBuf,
    pub shown: Arc<AtomicU32>,
    /// How many connections have come in.
    pub calls: Arc<AtomicU32>,
    pub board: Board,
}

/// Where a test's Arg listens. The path is short: that of a socket has about 100 bytes at most.
pub fn socket(h: &Harness) -> PathBuf {
    let place = if cfg!(windows) {
        std::env::temp_dir()
    } else {
        "/tmp".into()
    };
    let name = h.dir.file_name().unwrap().to_str().unwrap();
    place.join(format!("{name}-app")).join("s")
}

impl App {
    /// `email` keeps the tests' accounts apart. `caller` replaces the operating system's answer.
    /// The vault holds one login, "Bank", for [`BANK`].
    pub fn new(email: &str, caller: Option<Caller>) -> Option<Self> {
        let h = harness()?;
        let mut core = h.core();
        sign_up(&h, &mut core, email, PW).unwrap();
        let board = Board::default();
        core.set_clipboard(Box::new(board.clone()));
        core.save_item(&login("Bank", "ann", "pw-1", BANK, UrlMatch::Origin))
            .unwrap();
        let gate = core.gate();
        let core = Arc::new(Mutex::new(core));
        let shown = Arc::new(AtomicU32::new(0));
        let count = shown.clone();
        let show = move || {
            count.fetch_add(1, Ordering::SeqCst);
        };
        let calls = Arc::new(AtomicU32::new(0));
        let count = calls.clone();
        let who = move |s: &Stream| {
            count.fetch_add(1, Ordering::SeqCst);
            caller.clone().unwrap_or_else(|| s.caller())
        };
        let connector = Connector::with_caller(core.clone(), show, who);
        let socket = socket(&h);
        connector.listen(&socket).unwrap();
        Some(Self {
            h,
            core,
            gate,
            connector,
            socket,
            shown,
            calls,
            board,
        })
    }

    pub fn lock(&self) {
        self.gate.lock();
        self.core.lock().unwrap().lock();
    }

    pub fn unlock(&self) {
        self.core.lock().unwrap().unlock(PW).unwrap();
    }
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.socket.parent().unwrap());
        let _ = &self.h;
    }
}

/// A new login with one address.
pub fn login(title: &str, user: &str, password: &str, url: &str, matching: UrlMatch) -> ItemDraft {
    let mut d = ItemDraft::new(ItemKind::Login, title);
    d.username = user.into();
    d.password = SecretEdit::Set(Zeroizing::new(password.into()));
    d.urls = vec![UrlView {
        url: url.into(),
        matching,
    }];
    d
}

/// A clipboard of the test's own.
#[derive(Clone, Default)]
pub struct Board(Arc<Mutex<(Option<String>, u64)>>);

impl Board {
    pub fn text(&self) -> Option<String> {
        self.0.lock().unwrap().0.clone()
    }
}

impl Clipboard for Board {
    fn write_secret(&mut self, text: &str) -> Result<u64, Error> {
        let mut b = self.0.lock().unwrap();
        *b = (Some(text.into()), b.1 + 1);
        Ok(b.1)
    }
    fn holds(&mut self, token: u64) -> bool {
        self.0.lock().unwrap().1 == token
    }
    fn clear(&mut self) {
        self.0.lock().unwrap().0 = None;
    }
}

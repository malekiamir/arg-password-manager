//! The app's end of connected browsers (docs/spec/08-extension.md, "08" in this crate): it listens
//! for the helper that a browser starts (`arg-host`), connects new browsers with a one-time code,
//! and answers connected ones from the core's gate.
//!
//! - [`Connector::listen`] starts a thread that accepts connections, and each connection has a
//!   thread of its own ([`connection`]). An app that has to know early whether another Arg runs
//!   makes the [`Listener`] itself and calls [`Connector::serve`] later.
//! - The pairing screen of Arg's window uses the `pair_…` calls ([`pairing`]).
//! - [`registration`]: which browsers may start the helper.
//!
//! What the protocol asks is decided in `arg-channel`, and what a browser gets in `arg-core`. Here
//! they meet the operating system.

mod connection;
mod pairing;
pub mod registration;

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use arg_channel::Random;
use arg_channel::app::{CONNECTIONS_MAX, refusal};
use arg_core::{Core, Error, Gate};
use arg_platform::local::{Caller, Stream};
use arg_proto::extension::Reason;
use zeroize::Zeroizing;

pub use arg_platform::local::Listener;
pub use pairing::{Ended, Pairing};

/// How often a waiting connection looks whether Arg has locked, the user has answered or its time
/// is up.
const LOOK: Duration = Duration::from_millis(100);
/// A helper that takes nothing for this long is dropped.
const WRITE: Duration = Duration::from_secs(5);
/// How long a connection that Arg has ended waits for the helper to end it too.
const CLOSE: Duration = Duration::from_secs(1);
/// 08 section 3.3, item 7: Arg's window comes forward at most this often.
const SHOW: Duration = Duration::from_secs(1);

/// See the crate's documentation. Copies share one state.
#[derive(Clone)]
pub struct Connector(Arc<Shared>);

struct Shared {
    core: Arc<Mutex<Core>>,
    gate: Gate,
    /// Brings Arg's window forward.
    show: Box<dyn Fn() + Send + Sync>,
    shown: Mutex<Option<Instant>>,
    /// Which program started the helper.
    caller: Box<dyn Fn(&Stream) -> Caller + Send + Sync>,
    /// The zero of every time here: a clock that never goes back.
    began: Instant,
    pairing: Mutex<pairing::State>,
    connections: AtomicUsize,
    listening: AtomicBool,
    sync_wanted: AtomicBool,
    syncing: AtomicBool,
}

/// After a panic elsewhere the browsers go on: what a mutex here guards is valid at every step.
fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The system's generator, for the channel.
struct Os;

impl Random for Os {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), arg_channel::Error> {
        arg_crypto::random::fill(out).map_err(|_| arg_channel::Error::Random)
    }
}

/// Counts a connection for as long as it lives.
struct Seat(Arc<Shared>);

impl Seat {
    /// `None` if all are taken (08 section 3.3, item 6).
    fn take(shared: &Arc<Shared>) -> Option<Self> {
        let free = |n| (n < CONNECTIONS_MAX).then_some(n + 1);
        let order = Ordering::SeqCst;
        shared.connections.try_update(order, order, free).ok()?;
        Some(Self(shared.clone()))
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Connector {
    /// For the app's core. `show` brings its window forward.
    pub fn new(core: Arc<Mutex<Core>>, show: impl Fn() + Send + Sync + 'static) -> Self {
        Self::with_caller(core, show, Stream::caller)
    }

    /// [`Connector::new`] with another answer to who is calling, for tests.
    #[doc(hidden)]
    pub fn with_caller(
        core: Arc<Mutex<Core>>,
        show: impl Fn() + Send + Sync + 'static,
        caller: impl Fn(&Stream) -> Caller + Send + Sync + 'static,
    ) -> Self {
        let gate = held(&core).gate();
        Self(Arc::new(Shared {
            core,
            gate,
            show: Box::new(show),
            shown: Mutex::default(),
            caller: Box::new(caller),
            began: Instant::now(),
            pairing: Mutex::default(),
            connections: AtomicUsize::new(0),
            listening: AtomicBool::new(false),
            sync_wanted: AtomicBool::new(false),
            syncing: AtomicBool::new(false),
        }))
    }

    /// Listens at `address` (`arg_host::address`) for the life of the app, on threads of its own.
    /// Fails with `AddrInUse` if another Arg of this user does.
    pub fn listen(&self, address: &Path) -> io::Result<()> {
        self.serve(Listener::bind(address)?)
    }

    /// [`Connector::listen`] with a listener that is there already. What came in the meantime
    /// waits in it.
    pub fn serve(&self, listener: Listener) -> io::Result<()> {
        let shared = self.0.clone();
        self.0.listening.store(true, Ordering::SeqCst);
        std::thread::Builder::new()
            .name("arg-listen".into())
            .spawn(move || {
                loop {
                    match listener.accept() {
                        Ok(stream) => shared.welcome(stream),
                        // Out of file descriptors, for example: later there may be some again.
                        Err(_) => std::thread::sleep(LOOK),
                    }
                }
            })?;
        Ok(())
    }

    /// Whether a browser's helper can reach this app.
    pub fn is_listening(&self) -> bool {
        self.0.listening.load(Ordering::SeqCst)
    }

    /// Makes a pairing code for the user to paste into the extension. Any earlier one ends (08
    /// section 3.4). `Locked` while Arg is locked.
    pub fn pair_begin(&self) -> Result<Zeroizing<String>, Error> {
        let opening = self.0.gate.opening().ok_or(Error::Locked)?;
        let (now, mut p) = (self.0.now(), held(&self.0.pairing));
        p.begin(&self.0.gate, opening, now)
    }

    /// Puts the code on the clipboard, under its rules. It is removed when the code ends.
    pub fn pair_copy(&self) -> Result<(), Error> {
        held(&self.0.pairing).copy(&self.0.gate, self.0.now())
    }

    /// What the pairing screen shows.
    pub fn pairing(&self) -> Pairing {
        let (now, mut p) = (self.0.now(), held(&self.0.pairing));
        p.settle(&self.0.gate, now);
        p.shown(now)
    }

    /// The user's answer to [`Pairing::Asking`].
    pub fn pair_answer(&self, allow: bool) {
        held(&self.0.pairing).answer(allow);
    }

    /// The user leaves the pairing screen: the code ends, and an open question is answered no.
    pub fn pair_end(&self) {
        held(&self.0.pairing).leave(&self.0.gate);
    }

    /// Ends a code whose time is up, or that a lock has ended. The app calls it about once a
    /// second, from the thread that also locks: so it does not wait for a pairing under way.
    pub fn tick(&self) {
        if let Ok(mut p) = self.0.pairing.try_lock() {
            p.settle(&self.0.gate, self.0.now());
        }
    }
}

impl Shared {
    fn now(&self) -> Duration {
        self.began.elapsed()
    }

    fn welcome(self: &Arc<Self>, mut stream: Stream) {
        if stream.set_timeouts(LOOK, WRITE).is_err() {
            return;
        }
        let Some(seat) = Seat::take(self) else {
            let _ = arg_host::link::write(&mut stream, &refusal(Reason::Busy));
            // The next one waits, but there is no place for it either.
            return stream.finish(CLOSE);
        };
        // Without a thread the connection just closes.
        let _ = std::thread::Builder::new()
            .name("arg-browser".into())
            .spawn(move || connection::serve(&seat.0, stream));
    }

    fn show(&self) {
        let now = Instant::now();
        let mut shown = held(&self.shown);
        if shown.is_none_or(|at| now.duration_since(at) >= SHOW) {
            *shown = Some(now);
            drop(shown);
            (self.show)();
        }
    }

    /// Sends the core's queued changes to the server, on a thread, so that a browser does not wait
    /// for it. Changes that come meanwhile are sent too.
    fn sync_soon(self: &Arc<Self>) {
        self.sync_wanted.store(true, Ordering::SeqCst);
        if self.syncing.swap(true, Ordering::SeqCst) {
            return;
        }
        let shared = self.clone();
        let started = std::thread::Builder::new()
            .name("arg-sync".into())
            .spawn(move || {
                loop {
                    while shared.sync_wanted.swap(false, Ordering::SeqCst) {
                        // Whatever fails stays queued, and the core shows it.
                        let _ = held(&shared.core).sync();
                    }
                    shared.syncing.store(false, Ordering::SeqCst);
                    let more = shared.sync_wanted.load(Ordering::SeqCst);
                    if !more || shared.syncing.swap(true, Ordering::SeqCst) {
                        return;
                    }
                }
            });
        if started.is_err() {
            self.syncing.store(false, Ordering::SeqCst);
        }
    }
}

//! The gate: what the fill channel, the timers and a lock use without waiting for the core
//! (docs/m3/DESIGN.md section 6, "Speed").
//!
//! Every command, the push loop and the timers share one [`crate::Core`] behind the app's mutex,
//! and a server that gives no answer can keep it for up to 40 seconds. So the gate, which every
//! part of the app holds a copy of, has:
//! - a read-only view of the logins with its own connection to the cache, from which it answers
//!   a connected browser ([`crate::fill`]);
//! - the clipboard and the idle timer;
//! - the means to lock: [`Gate::lock`] closes the view at once and ends a server request that
//!   still runs two seconds later, so that [`crate::Core::lock`] gets its turn.
//!
//! Its mutexes are held only for work on this device. Whoever holds the core may take them,
//! never the other way round, and the door comes before the guard.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use arg_proto::extension::{Answer, Done, Problem, Request, RequestType};
use arg_proto::types::Id;

use crate::Error;
use crate::browsers::{Browser, BrowserInfo, Fill, FillInfo};
use crate::cache::Row;
use crate::fill::{Reply, View};
use crate::guard::{Guard, Settings};
use crate::vault::Vault;
use arg_secmem::stack as memory;

/// How long a server request may still run after a lock was asked for. An operation that is
/// about to get its answer then ends as usual.
const GRACE: Duration = Duration::from_secs(2);

/// See the module's documentation. Copies share one gate; [`crate::Core::gate`] gives them.
#[derive(Clone)]
pub struct Gate(Arc<Inner>);

struct Inner {
    door: Mutex<Door>,
    guard: Mutex<Guard>,
    /// From when on server requests end, after a lock was asked for.
    cut: Mutex<Option<Instant>>,
}

#[derive(Default)]
struct Door {
    /// While unlocked.
    view: Option<View>,
    /// Rises whenever the view opens or closes and whenever a lock is asked for.
    turn: u64,
    /// The master password is being checked.
    unlocking: bool,
}

/// The right of one connection to ask, for one pairing and until Arg locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub(crate) turn: u64,
    pub(crate) pairing_id: Id,
}

/// An unlock under way.
pub(crate) struct Attempt {
    gate: Gate,
    pub turn: u64,
}

impl Attempt {
    /// Whether a lock was asked for since it began.
    pub fn stopped(&self) -> bool {
        self.gate.turn() != self.turn
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.gate.door().unlocking = false;
    }
}

/// After a panic elsewhere the gate goes on: above all, a lock must still work. At worst one
/// request was counted halfway.
fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Gate {
    pub(crate) fn new(settings: Settings) -> Self {
        Self(Arc::new(Inner {
            door: Mutex::default(),
            guard: Mutex::new(Guard::new(settings)),
            cut: Mutex::default(),
        }))
    }

    fn door(&self) -> MutexGuard<'_, Door> {
        held(&self.0.door)
    }

    pub(crate) fn guard(&self) -> MutexGuard<'_, Guard> {
        held(&self.0.guard)
    }

    /// Whether Arg is unlocked and no lock has been asked for.
    pub fn is_open(&self) -> bool {
        self.door().view.is_some()
    }

    /// While open: a number that changes with every unlock. What ends with a lock, such as a
    /// pairing code (08 section 3.4), keeps it and compares.
    pub fn opening(&self) -> Option<u64> {
        let door = self.door();
        door.view.as_ref().map(|_| door.turn)
    }

    // Unlock and lock.

    /// See [`Door::turn`]. What takes the user's place later, such as the end of a sign-up,
    /// passes it to [`Gate::open`].
    pub(crate) fn turn(&self) -> u64 {
        self.door().turn
    }

    /// An unlock begins. Unlike a sign-up, an enrolment or a recovery, whose requests must not
    /// be left half done, a lock ends it.
    pub(crate) fn begin(&self) -> Attempt {
        self.lift_cut();
        let mut door = self.door();
        door.unlocking = true;
        Attempt {
            gate: self.clone(),
            turn: door.turn,
        }
    }

    /// The account is unlocked. Refused if a lock was asked for since `turn`.
    pub(crate) fn open(&self, turn: u64, view: View) -> bool {
        let mut door = self.door();
        if door.turn != turn {
            return false;
        }
        door.turn += 1;
        door.view = Some(view);
        drop(door);
        self.guard().input(Instant::now());
        true
    }

    /// Closes the view and clears the clipboard if it holds Arg's text. Returns whether there
    /// was something to lock.
    pub(crate) fn close(&self) -> bool {
        let (view, unlocking) = {
            let mut door = self.door();
            door.turn += 1;
            (door.view.take(), door.unlocking)
        };
        let any = view.is_some() || unlocking;
        memory::scrubbed(|| drop(view));
        self.guard().clear_if_ours();
        any
    }

    /// A lock, without waiting for the core: the view is gone when this returns, and a server
    /// request that keeps the core busy ends within two seconds. [`crate::Core::lock`] must
    /// follow; it takes the keys.
    pub fn lock(&self) {
        if self.close() {
            held(&self.0.cut).get_or_insert(Instant::now() + GRACE);
        }
    }

    /// Whether a lock ends server requests now.
    pub(crate) fn is_cut(&self) -> bool {
        held(&self.0.cut).is_some_and(|at| Instant::now() >= at)
    }

    /// The core has locked, or an unlock begins.
    pub(crate) fn lift_cut(&self) {
        *held(&self.0.cut) = None;
    }

    /// The private keys of the pairings, for the lock scan's hook only.
    #[cfg(feature = "lock-scan")]
    pub(crate) fn scan_keys(&self, mut add: impl FnMut(&[u8; 32])) {
        if let Some(v) = &self.door().view {
            v.browsers.scan_keys().for_each(&mut add);
        }
    }

    // The timers.

    /// Runs the timers without waiting for the core; the app calls it about once a second.
    /// Clears the clipboard when its time is up, forgets typed logins that nobody wanted to save
    /// (08 section 3.7, `offer`), and returns whether the idle timer asks for a lock.
    pub fn tick(&self) -> bool {
        self.tick_at(Instant::now())
    }

    pub(crate) fn tick_at(&self, now: Instant) -> bool {
        // Two statements: the guard must be free before the door is taken.
        let idle = self.guard().tick(now);
        let mut door = self.door();
        if let Some(v) = &mut door.view {
            v.tidy(crate::session::now_ms());
        }
        idle && door.view.is_some()
    }

    /// Copies `text`, which is no item's value but must not stay either, such as a pairing code
    /// (08 section 3.4), under the clipboard rules. Returns the copy's number for
    /// [`Gate::clear_copy`].
    pub fn copy(&self, text: &str) -> Result<u64, Error> {
        let mut guard = self.guard();
        guard.input(Instant::now());
        guard.copy(text, Instant::now())
    }

    /// Clears that copy, if the clipboard still holds it.
    pub fn clear_copy(&self, copy: u64) {
        self.guard().clear(copy);
    }

    /// The settings. [`crate::Core::settings_set`] changes them.
    pub fn settings(&self) -> Settings {
        self.guard().settings
    }

    /// Whether the app delivers the system's lock events (DESIGN section 4.6), for the settings.
    pub fn set_lock_events(&self, yes: bool) {
        self.guard().events = yes;
    }

    /// Input to Arg's window: restarts the idle timer.
    pub fn note_activity(&self) {
        self.guard().input(Instant::now());
    }

    // The view.

    /// A vault changed: the view follows, if there is one.
    pub(crate) fn follow(&self, vault: &Vault) {
        if let Some(v) = &mut self.door().view {
            v.follow(vault);
        }
    }

    /// Where new logins go from now on, if anywhere.
    pub(crate) fn save_to(&self, vault: Option<Id>) {
        if let Some(v) = &mut self.door().view {
            v.save_to(vault);
        }
    }

    /// Whether the view shows what the vault does.
    #[cfg(debug_assertions)]
    pub(crate) fn is_in_step(&self, vault: &Vault) -> bool {
        self.door().view.as_ref().is_none_or(|v| v.shows(vault))
    }

    fn with<T>(&self, f: impl FnOnce(&mut View) -> Result<T, Error>) -> Result<T, Error> {
        f(self.door().view.as_mut().ok_or(Error::Locked)?)
    }

    fn with_ticket<T>(
        &self,
        ticket: &Ticket,
        f: impl FnOnce(&mut View) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut door = self.door();
        let turn = door.turn;
        let view = door.view.as_mut().filter(|_| turn == ticket.turn);
        let view = view.ok_or(Error::Locked)?;
        if !view.browsers.has(&ticket.pairing_id) {
            return Err(Error::NotFound);
        }
        f(view)
    }

    // What the app needs for the channel (docs/spec/08-extension.md).

    /// The keys and the program of a pairing (08 section 2.8), or `None` if there is no such
    /// pairing.
    pub fn browser(&self, pairing_id: &Id) -> Result<Option<Browser>, Error> {
        self.with(|v| v.browsers.browser(pairing_id, crate::session::now_ms()))
    }

    /// Stores a new pairing (08 section 3.4, step 5). `InvalidInput` if there are 32 already.
    pub fn add_browser(&self, browser: &Browser) -> Result<(), Error> {
        self.with(|v| v.browsers.add(browser, crate::session::now_ms()))
    }

    /// The right of a new connection to ask, or `None` if Arg is locked or knows no such
    /// pairing.
    pub fn ticket(&self, pairing_id: &Id) -> Option<Ticket> {
        let door = self.door();
        let known = door.view.as_ref()?.browsers.has(pairing_id);
        known.then_some(Ticket {
            turn: door.turn,
            pairing_id: *pairing_id,
        })
    }

    /// Whether the connection may go on. The app asks once more just before it encrypts an
    /// answer (08 section 3.7, step 8), and ends the connection if not.
    pub fn is_valid(&self, ticket: &Ticket) -> bool {
        self.with_ticket(ticket, |_| Ok(())).is_ok()
    }

    /// Answers a request (08 section 3.7), or returns the change that [`crate::Core::change`]
    /// makes for it. An error ends the connection without an answer: `Locked`, or `NotFound` if
    /// the user has disconnected the browser.
    pub fn request(&self, ticket: &Ticket, request: Request) -> Result<Reply, Error> {
        self.request_at(ticket, request, crate::session::now_ms())
    }

    /// [`Gate::request`] at a given time (ms since 1970), for tests.
    #[doc(hidden)]
    pub fn request_at(
        &self,
        ticket: &Ticket,
        request: Request,
        now_ms: u64,
    ) -> Result<Reply, Error> {
        memory::scrubbed(|| {
            self.with_ticket(ticket, |v| {
                v.request(ticket, request, &mut self.guard(), now_ms)
            })
        })
    }

    /// Stores a change with its line in the list of fills, in one step: `store` gets the line's
    /// row and writes both, or neither. `settles`: the offer that the change answers.
    pub(crate) fn change(
        &self,
        ticket: &Ticket,
        line: Fill,
        settles: Option<Id>,
        store: impl FnOnce(&View, Row) -> Result<Done, Problem>,
    ) -> Result<Answer, Error> {
        self.with_ticket(ticket, |v| {
            let what = settles.map_or(line.what, |_| RequestType::Settle);
            let (row, fills) = v.browsers.with_line(line);
            Ok(match store(v, row) {
                Ok(done) => {
                    v.browsers.set_fills(fills);
                    Answer::Done(match settles {
                        Some(offer) => {
                            v.settled(&offer);
                            Done::Settle
                        }
                        None => done,
                    })
                }
                Err(p) => Answer::Not(what, p),
            })
        })
    }

    // What Arg's window shows (docs/m3/DESIGN.md section 7).

    /// The connected browsers.
    pub fn browsers(&self) -> Result<Vec<BrowserInfo>, Error> {
        self.with(|v| v.browsers.info(crate::session::now_ms()))
    }

    /// Ends a pairing. The app then closes its connections, whose tickets are no longer valid.
    pub fn disconnect_browser(&self, id: &str) -> Result<(), Error> {
        let id = crate::items::parse_id(id)?;
        if self.with(|v| v.disconnect(&id))? {
            Ok(())
        } else {
            Err(Error::NotFound)
        }
    }

    /// The user's answer after a limit was reached ([`BrowserInfo::reached`]): `more` lifts the
    /// limits of that browser for an hour.
    pub fn answer_limit(&self, id: &str, more: bool) -> Result<(), Error> {
        let id = crate::items::parse_id(id)?;
        let now = crate::session::now_ms();
        self.with(|v| v.browsers.answer_limit(&id, more, now))
    }

    /// The list of fills, the newest first.
    pub fn fills(&self) -> Result<Vec<FillInfo>, Error> {
        memory::scrubbed(|| self.with(|v| Ok(v.fills())))
    }
}

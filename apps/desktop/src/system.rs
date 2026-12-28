//! The core's clipboard, its lock events and its timer (docs/m1/DESIGN.md sections 4.6, 4.7).
//!
//! A timer thread calls `Gate::tick` every second, which clears the clipboard after its timeout if
//! it still holds Arg's write, and says when the idle timeout has passed. Lock events from the
//! session (arg-platform `system`) arrive on a channel and lock at once. Neither waits for a
//! command that keeps the core busy ([`lock`]). Where a system's events are not
//! available, the idle timer goes on without them, and the settings say so. If they end later, Arg
//! locks. On every system the timer also notices a sleep afterwards, by the wall clock jumping
//! ahead of the monotonic one.

use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use arg_core::{Clipboard, Core, Error, Gate, InputClock, SystemEvent};
use arg_platform::system::{LockEvent, SecretClipboard};

/// arg-platform's clipboard as the core's.
pub struct AppClipboard(pub SecretClipboard);

impl Clipboard for AppClipboard {
    fn write_secret(&mut self, text: &str) -> Result<u64, Error> {
        self.0.write(text).map_err(Error::Platform)
    }

    fn holds(&mut self, token: u64) -> bool {
        self.0.holds(token)
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

/// How long nobody has touched the computer, for the idle lock (DESIGN section 4.6).
pub struct Computer;

impl InputClock for Computer {
    fn since_input(&mut self) -> Option<Duration> {
        arg_platform::system::since_input()
    }
}

/// A wall-clock jump this far ahead of the monotonic clock means the system slept: the
/// monotonic clock stops during sleep on macOS and Linux.
const SLEEP_GAP: Duration = Duration::from_secs(20);

/// How often the timers run.
const TICK: Duration = Duration::from_secs(1);

/// The channel lock events arrive on.
pub fn events() -> (Sender<LockEvent>, Receiver<LockEvent>) {
    channel()
}

/// Subscribes to the session's lock events. Returns whether they are available.
pub fn start_lock_events(tx: Sender<LockEvent>) -> bool {
    arg_platform::system::start_lock_events(move |e| {
        let _ = tx.send(e);
    })
}

/// Locks: first the gate, which closes at once and ends a server request that keeps the core
/// busy, then the core, by `f`.
pub fn lock(gate: &Gate, core: &Mutex<Core>, f: impl FnOnce(&mut Core)) {
    gate.lock();
    f(&mut core.lock().unwrap_or_else(PoisonError::into_inner));
}

fn on_event(gate: &Gate, core: &Mutex<Core>, e: LockEvent) {
    let event = match e {
        LockEvent::Sleep => SystemEvent::Sleep,
        LockEvent::ScreenLock => SystemEvent::ScreenLock,
        LockEvent::UserSwitch => SystemEvent::UserSwitch,
        LockEvent::PowerOff => SystemEvent::Quit,
        LockEvent::Lost => {
            gate.set_lock_events(false);
            return lock(gate, core, Core::lock);
        }
        LockEvent::Back => return gate.set_lock_events(true),
    };
    lock(gate, core, |c| c.system_event(event));
}

/// Starts the timer thread, which runs as long as the app. `each_second` is what else needs one.
pub fn start_timer(
    gate: Gate,
    core: Arc<Mutex<Core>>,
    rx: Receiver<LockEvent>,
    each_second: impl Fn() + Send + 'static,
) {
    std::thread::Builder::new()
        .name("arg-timer".into())
        .spawn(move || {
            let mut wall = SystemTime::now();
            let mut mono = Instant::now();
            loop {
                match rx.recv_timeout(TICK) {
                    Ok(e) => {
                        on_event(&gate, &core, e);
                        continue;
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    // This system reports no events. The timers do not depend on them.
                    Err(RecvTimeoutError::Disconnected) => std::thread::sleep(TICK),
                }
                let (now_wall, now_mono) = (SystemTime::now(), Instant::now());
                let slept = now_wall
                    .duration_since(wall)
                    .is_ok_and(|w| w > (now_mono - mono) + SLEEP_GAP);
                (wall, mono) = (now_wall, now_mono);
                if slept {
                    lock(&gate, &core, |c| c.system_event(SystemEvent::Sleep));
                }
                if gate.tick() {
                    lock(&gate, &core, Core::lock);
                }
                each_second();
            }
        })
        .expect("timer thread");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The idle lock and the clipboard's timeout depend on this thread.
    #[test]
    fn the_timer_goes_on_when_the_lock_events_end() {
        let (core, dir) = crate::self_test_core().unwrap();
        let (tx, rx) = events();
        let (ticked, ticks) = channel();
        let gate = core.gate();
        let core = Arc::new(Mutex::new(core));
        start_timer(gate, core.clone(), rx, move || {
            let _ = ticked.send(());
        });
        let tick = || ticks.recv_timeout(5 * TICK).expect("the timer goes on");
        let known = || core.lock().unwrap().status().lock_events;
        for (event, yes) in [
            (LockEvent::Back, true),
            (LockEvent::ScreenLock, true),
            (LockEvent::Lost, false),
            (LockEvent::Back, true),
        ] {
            tx.send(event).unwrap();
            tick();
            assert_eq!(known(), yes, "{event:?}");
        }
        drop(tx);
        tick();
        tick();
        std::fs::remove_dir_all(dir).unwrap();
    }
}

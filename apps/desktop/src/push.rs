//! The push loop (docs/m2/DESIGN.md section 4.7): while Arg is unlocked online, one stream
//! `GET /v1/push` stays open. Each event's data, and the stream's end, go to `Core::on_push`,
//! which never trusts them: it syncs the vault, verifies this device's own list (and wipes if
//! the list removes it), and answers wrap requests. The page learns of the result through its
//! `status` poll. The loop connects without the core's lock, so that a server that cannot be
//! reached does not keep other commands waiting.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use arg_core::{Core, Phase};

use crate::net::{EventStream, ServerTransport};

/// How often the loop looks for an unlocked core with no stream.
const IDLE: Duration = Duration::from_secs(2);
/// The wait after a stream could not be opened.
const BACKOFF: Duration = Duration::from_secs(10);

fn online_unlocked(c: &Core) -> bool {
    let s = c.status();
    s.phase == Phase::Unlocked && !s.offline
}

fn hold(core: &Mutex<Core>) -> MutexGuard<'_, Core> {
    core.lock().unwrap_or_else(PoisonError::into_inner)
}

enum Opened {
    /// Locked, or without a session.
    NotNow,
    /// The server cannot be reached.
    NoServer,
    /// The server refused the stream, or a lock ended the wait.
    Refused,
    Stream(EventStream),
}

/// Opens a stream. The request itself goes out under the core's lock, so its sequence number
/// arrives before any other command's.
fn open(core: &Mutex<Core>, server: &ServerTransport) -> Opened {
    if !online_unlocked(&hold(core)) {
        return Opened::NotNow;
    }
    let Ok(ready) = server.ready() else {
        return Opened::NoServer;
    };
    let mut c = hold(core);
    if !online_unlocked(&c) {
        return Opened::NotNow;
    }
    match c.open_push(move |req| ready.open_stream(&req)) {
        Ok(s) => Opened::Stream(s),
        Err(_) => Opened::Refused,
    }
}

fn deliver(core: &Mutex<Core>, data: Option<&str>) -> bool {
    let mut c = hold(core);
    // Errors are the core's to act on (a removal wipes); the loop only reconnects.
    let _ = c.on_push(data);
    online_unlocked(&c)
}

/// Starts the loop on its own thread for the life of the app.
pub fn start(core: Arc<Mutex<Core>>, server: ServerTransport) {
    std::thread::Builder::new()
        .name("arg-push".into())
        .spawn(move || {
            loop {
                let began = Instant::now();
                match open(&core, &server) {
                    Opened::NotNow => std::thread::sleep(IDLE),
                    Opened::NoServer => std::thread::sleep(BACKOFF),
                    Opened::Refused => {
                        // A refusal may mean a removal: the core checks its list.
                        deliver(&core, None);
                        std::thread::sleep(BACKOFF);
                    }
                    Opened::Stream(mut stream) => {
                        // First what changed while no stream was open: the server does not
                        // send it again.
                        let mut go_on = deliver(&core, None);
                        while go_on && let Some(data) = stream.next_event() {
                            go_on = deliver(&core, Some(&data));
                        }
                        // The next one at once, unless the server keeps ending them.
                        std::thread::sleep(IDLE.saturating_sub(began.elapsed()));
                    }
                }
            }
        })
        .expect("push thread");
}

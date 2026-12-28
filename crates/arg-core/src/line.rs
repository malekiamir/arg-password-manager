//! Requests to a server that a lock can end (docs/m3/DESIGN.md section 6, "Speed"). The app's
//! [`Transport`] blocks for as long as the server gives no answer, up to 40 seconds. A [`Line`]
//! lets it do so on a thread of its own and stops waiting for it when [`Gate::lock`] says so.
//! What the abandoned request still does on the server is what a lost answer leaves behind, and
//! every operation of the core copes with that already.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::time::Duration;

use crate::Error;
use crate::gate::Gate;
use crate::transport::{Request, Response, Transport};
use arg_secmem::stack as memory;

/// How often a waiting request looks whether a lock ends it.
const LOOK: Duration = Duration::from_millis(50);
/// How long a session's last request may keep its caller waiting.
const FAREWELL: Duration = Duration::from_secs(1);

/// A transport whose requests a lock can end.
pub(crate) struct Line {
    transport: Arc<dyn Transport>,
    gate: Gate,
}

/// Runs `f` on a thread of its own. `None` if there is no room for one.
fn start<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<Receiver<T>> {
    // The channel moves from the stack to the heap with the unused bytes between its fields.
    // Before a request there is often a signature, whose key would go with them (found by the
    // lock scan).
    memory::scrub_stack();
    let (tell, answer) = sync_channel(1);
    std::thread::Builder::new()
        .name("arg-request".into())
        .spawn(move || {
            // Nobody may be waiting any more.
            let _ = tell.send(f());
        })
        .ok()?;
    Some(answer)
}

impl Line {
    pub fn new(transport: Box<dyn Transport>, gate: Gate) -> Self {
        Self {
            transport: transport.into(),
            gate,
        }
    }

    pub fn gate(&self) -> &Gate {
        &self.gate
    }

    /// Runs `f`, which talks to the server, and waits for it unless a lock ends the wait. That
    /// is `Unreachable`, as if no answer had come.
    pub fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        if self.gate.is_cut() {
            return Err(Error::Unreachable);
        }
        let answer = start(f).ok_or(Error::Unreachable)?;
        loop {
            match answer.recv_timeout(LOOK) {
                Ok(r) => return r,
                Err(RecvTimeoutError::Timeout) if !self.gate.is_cut() => {}
                Err(_) => return Err(Error::Unreachable),
            }
        }
    }

    /// Sends requests whose answers do not matter, such as the end of a session. It waits a
    /// moment, so that they are on their way before the app ends, but not for a server that has
    /// just left another request without an answer.
    pub fn farewell(&self, last: Vec<Request>) {
        if last.is_empty() {
            return;
        }
        let transport = self.transport.clone();
        let sent = start(move || {
            for req in last {
                let _ = transport.send(req);
            }
        });
        if let Some(sent) = sent.filter(|_| !self.gate.is_cut()) {
            let _ = sent.recv_timeout(FAREWELL);
        }
    }
}

impl Transport for Line {
    fn send(&self, req: Request) -> Result<Response, Error> {
        let transport = self.transport.clone();
        self.run(move || transport.send(req))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Instant;

    use super::*;
    use crate::guard::Settings;

    /// Notes each request, then waits for the test's leave to answer.
    struct Slow {
        seen: Sender<String>,
        leave: Mutex<Receiver<()>>,
    }

    impl Transport for Slow {
        fn send(&self, req: Request) -> Result<Response, Error> {
            let _ = self.seen.send(req.path);
            let leave = self.leave.lock().map_err(|_| Error::Internal)?;
            leave.recv().map_err(|_| Error::Unreachable)?;
            Ok(Response {
                status: 200,
                body: Vec::new(),
            })
        }
    }

    fn line() -> (Line, Receiver<String>, Sender<()>) {
        let (seen, requests) = channel();
        let (leave, wait) = channel();
        let slow = Slow {
            seen,
            leave: Mutex::new(wait),
        };
        let gate = Gate::new(Settings::default());
        (Line::new(Box::new(slow), gate), requests, leave)
    }

    fn get(path: &str) -> Request {
        Request {
            method: "GET",
            path: path.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn an_answer_comes_back() {
        let (line, _requests, leave) = line();
        leave.send(()).expect("the line waits");
        assert_eq!(line.send(get("/a")).map(|r| r.status), Ok(200));
    }

    #[test]
    fn a_lock_ends_a_request_that_hangs() {
        let (line, requests, _leave) = line();
        // An unlock runs, so there is something to end.
        let attempt = line.gate().begin();
        let began = Instant::now();
        std::thread::scope(|s| {
            let sent = s.spawn(|| line.send(get("/a")).map(|r| r.status));
            assert_eq!(requests.recv().expect("sent"), "/a");
            line.gate().lock();
            assert_eq!(sent.join().expect("no panic"), Err(Error::Unreachable));
        });
        let took = began.elapsed();
        assert!(took >= Duration::from_secs(2), "the grace: {took:?}");
        assert!(took < Duration::from_secs(4), "{took:?}");
        // Nothing more is sent, except the last words, which nobody waits for.
        assert!(attempt.stopped());
        assert!(line.send(get("/b")).is_err());
        let began = Instant::now();
        line.farewell(vec![get("/end")]);
        assert!(began.elapsed() < FAREWELL, "no wait");
        assert!(requests.try_iter().all(|p| p != "/b"));
        // The core has locked: the next unlock may ask again.
        line.gate().lift_cut();
        assert!(!line.gate().is_cut());
    }

    #[test]
    fn last_words_wait_a_moment_only() {
        let (line, requests, _leave) = line();
        let began = Instant::now();
        line.farewell(vec![get("/cancel"), get("/end")]);
        let took = began.elapsed();
        assert!(took >= FAREWELL && took < 3 * FAREWELL, "{took:?}");
        assert_eq!(requests.try_iter().collect::<Vec<_>>(), ["/cancel"]);
        line.farewell(Vec::new());
    }
}

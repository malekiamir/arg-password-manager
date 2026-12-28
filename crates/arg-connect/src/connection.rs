//! One connection of the helper, from its first byte to its end (08 sections 3.3 to 3.7).
//!
//! `arg-channel` checks the frames and says what to do; this file does it. A connection ends as
//! soon as Arg locks or its browser is disconnected: at every look, and once more just before an
//! answer is encrypted.

use std::sync::Arc;
use std::time::Duration;

use arg_channel::app::{self, CodeSlot, HANDSHAKE_TIME, Port, Record, Step};
use arg_core::{Browser, Program, Reply, Ticket};
use arg_host::link;
use arg_platform::local::{Caller, Stream};
use arg_proto::extension::{FRAME_MAX, HostHello, Request};
use arg_proto::{Decode, Id};
use arg_secmem::stack::scrubbed;

use crate::pairing::{self, Ended};
use crate::{CLOSE, LOOK, Os, Shared, held};

/// No `HostHello` is longer: a version, a length and 128 bytes.
const HELLO_MAX: usize = 2 + 4 + 128;

/// What the channel asks the app (08 sections 3.4 and 3.5), for one step of one connection.
struct Host<'a> {
    shared: &'a Shared,
    pairing: &'a mut pairing::State,
    caller: &'a Caller,
    ticket: Option<&'a Ticket>,
    /// The code that this connection used ([`pairing::State::round`]).
    round: u64,
}

impl app::Host for Host<'_> {
    fn is_ours(&self, extension_id: &str) -> bool {
        arg_host::ids::is_ours(extension_id)
    }

    fn is_unlocked(&self) -> bool {
        let gate = &self.shared.gate;
        self.ticket
            .map_or_else(|| gate.is_open(), |t| gate.is_valid(t))
    }

    fn code(&mut self) -> Option<&mut CodeSlot> {
        self.pairing.slot(self.shared.gate.opening())
    }

    fn pairing(&self, pairing_id: &Id) -> Option<Record> {
        let b = self.shared.gate.browser(pairing_id).ok()??;
        Some(Record {
            pairing_id: b.pairing_id,
            extension_id: b.extension_id,
            private: b.private,
            extension_public: b.extension_public,
        })
    }

    fn is_recorded_program(&self, pairing_id: &Id) -> bool {
        let browser = self.shared.gate.browser(pairing_id).ok().flatten();
        browser.is_some_and(|b| self.caller.is(&b.program.identity))
    }

    fn is_known_program(&self) -> bool {
        self.caller.known
    }

    fn store(&mut self, record: Record) -> bool {
        if self.caller.identity.is_empty() {
            // Arg could not recognize it later, so it would refuse every session.
            self.pairing.failed(self.round, Ended::NotSaved);
            return false;
        }
        let stored = self.shared.gate.add_browser(&Browser {
            pairing_id: record.pairing_id,
            extension_id: record.extension_id,
            private: record.private,
            extension_public: record.extension_public,
            program: Program {
                name: self.caller.name.clone(),
                identity: self.caller.identity.clone(),
            },
        });
        match stored {
            Ok(()) => self.pairing.connected(self.round, &self.caller.name),
            Err(_) => self.pairing.failed(self.round, Ended::NotSaved),
        }
        stored.is_ok()
    }
}

/// What came of waiting for the helper.
enum Heard {
    Frame(Vec<u8>),
    /// The time is up.
    Late,
    /// The helper has closed or broken the rules of the link, Arg has locked, or the browser is
    /// disconnected.
    Over,
}

struct Connection<'a> {
    shared: &'a Arc<Shared>,
    stream: Stream,
    reader: link::Reader,
    caller: Caller,
    /// From the first frame on: the unlock during which it came.
    opening: Option<u64>,
    /// In a session.
    ticket: Option<Ticket>,
    /// While the user is asked: which code this connection used.
    round: Option<u64>,
}

/// Serves one connection to its end.
pub(crate) fn serve(shared: &Arc<Shared>, stream: Stream) {
    let opened = shared.now();
    let mut c = Connection {
        shared,
        caller: (shared.caller)(&stream),
        stream,
        reader: link::Reader::default(),
        opening: None,
        ticket: None,
        round: None,
    };
    c.serve(opened);
    // The channel and its keys are gone by now.
    c.stream.finish(CLOSE);
}

impl Connection<'_> {
    fn serve(&mut self, opened: Duration) {
        let Heard::Frame(hello) = self.hear(Some(opened + HANDSHAKE_TIME), HELLO_MAX) else {
            return;
        };
        // Not a browser but a second start of Arg (`arg_host::show_running`), which ends: this Arg
        // comes forward instead, locked or not.
        if HostHello::from_bytes(&hello).is_ok_and(|h| h.extension_id.as_str().is_empty()) {
            return self.shared.show();
        }
        match Port::new(&hello, opened) {
            Ok(mut port) => while self.serve_one(&mut port).is_some() {},
            Err(ended) => self.refuse(&ended),
        }
    }

    /// Whether Arg has locked since this connection's first frame, or the browser it belongs to
    /// was disconnected.
    fn is_over(&self) -> bool {
        let gate = &self.shared.gate;
        match (&self.ticket, self.opening) {
            (Some(ticket), _) => !gate.is_valid(ticket),
            (None, Some(opening)) => gate.opening() != Some(opening),
            (None, None) => false,
        }
    }

    fn hear(&mut self, until: Option<Duration>, max: usize) -> Heard {
        loop {
            if self.is_over() {
                return Heard::Over;
            }
            match self.reader.read(&mut self.stream, max) {
                Ok(Some(frame)) => return Heard::Frame(frame),
                Ok(None) if until.is_some_and(|t| self.shared.now() >= t) => return Heard::Late,
                Ok(None) => {}
                Err(_) => return Heard::Over,
            }
        }
    }

    /// One step of the channel, with the app as it is now. The pairing's state stays locked
    /// meanwhile: a step is a matter of milliseconds.
    fn step(
        &mut self,
        ticket: Option<&Ticket>,
        f: impl FnOnce(&mut Host<'_>, Duration) -> Result<Step, app::Ended>,
    ) -> Result<Step, app::Ended> {
        scrubbed(|| {
            let pairing = &mut *held(&self.shared.pairing);
            let mut host = Host {
                shared: self.shared,
                round: self.round.unwrap_or(pairing.round()),
                pairing,
                caller: &self.caller,
                ticket,
            };
            let step = f(&mut host, self.shared.now());
            if matches!(step, Ok(Step::AskUser)) {
                self.round = Some(host.pairing.ask(&self.caller.name));
            }
            step
        })
    }

    fn send(&mut self, frame: &[u8]) -> Option<()> {
        link::write(&mut self.stream, frame).ok()
    }

    fn refuse(&mut self, ended: &app::Ended) {
        if let Some(refusal) = &ended.refusal {
            let _ = self.send(refusal);
        }
    }

    /// Waits for one frame and answers it. `None` when the connection is over.
    fn serve_one(&mut self, port: &mut Port) -> Option<()> {
        let ticket = self.ticket;
        let heard = self.hear(port.deadline(), FRAME_MAX);
        // Taken before the frame is read: a lock that comes later ends the connection.
        let opening = self.shared.gate.opening();
        let step = match heard {
            Heard::Frame(f) => self.step(ticket.as_ref(), |host, now| {
                port.receive(&f, host, &mut Os, now)
            }),
            Heard::Late => self.step(ticket.as_ref(), |host, _| port.time_out(host)),
            Heard::Over => return None,
        };
        let mut changed = false;
        let step = match step {
            Ok(Step::AskUser) => self.ask(port, opening)?,
            Ok(Step::Request(request)) => self.carry_out(port, request, &mut changed)?,
            step => step,
        };
        let sent = match step {
            Ok(Step::Reply(frame)) => {
                if self.ticket.is_none() {
                    self.opening = opening;
                    if let Some(id) = port.pairing_id() {
                        // From here on this is a session.
                        self.ticket = Some(self.shared.gate.ticket(id)?);
                    }
                }
                self.send(&frame)
            }
            Ok(Step::ReplyAndClose(frame)) => self.send(&frame).and(None),
            Ok(Step::Show(frame)) => {
                self.shared.show();
                self.send(&frame).and(None)
            }
            Ok(Step::AskUser | Step::Request(_)) => None,
            Err(ended) => {
                self.refuse(&ended);
                None
            }
        };
        if changed {
            // After the answer, which must not wait for the server.
            self.shared.sync_soon();
        }
        sent
    }

    /// 08 section 3.4, step 5: the code was right, and the user decides about the program.
    fn ask(&mut self, port: &mut Port, opening: Option<u64>) -> Option<Result<Step, app::Ended>> {
        self.opening = opening;
        let round = self.round?;
        loop {
            let answer = held(&self.shared.pairing).answered(round);
            let late = port.deadline().is_none_or(|t| self.shared.now() >= t);
            if let Some(allow) = answer.or(late.then_some(false)) {
                let step = self.step(None, |host, _| port.decide(allow, host));
                if !allow {
                    held(&self.shared.pairing).failed(round, Ended::Declined);
                }
                return Some(step);
            }
            let look = self.shared.now() + LOOK;
            // The extension has nothing to say before the answer.
            if !matches!(self.hear(Some(look), FRAME_MAX), Heard::Late) {
                held(&self.shared.pairing).failed(round, Ended::Interrupted);
                return None;
            }
        }
    }

    /// 08 section 3.7. `None` ends the connection without an answer: Arg has locked, or the user
    /// has disconnected the browser.
    fn carry_out(
        &mut self,
        port: &mut Port,
        request: Request,
        changed: &mut bool,
    ) -> Option<Result<Step, app::Ended>> {
        let ticket = self.ticket?;
        // After `disconnect` there is no pairing left whose ticket could be valid.
        let last = matches!(request, Request::Disconnect);
        let answer = match self.shared.gate.request(&ticket, request).ok()? {
            Reply::Answer(answer) => answer,
            Reply::Change(change) => {
                *changed = true;
                held(&self.shared.core).change(change).ok()?
            }
        };
        let ticket = (!last).then_some(&ticket);
        Some(self.step(ticket, |host, now| port.answer(&answer, host, now)))
    }
}

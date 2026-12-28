//! The app's end of a port: every check of 08 sections 3.3 to 3.5, in the order of the spec.
//!
//! The caller owns the connection. It passes in the helper's bytes and the time, and acts on the
//! returned [`Step`]. What the checks need to know about the app they ask through [`Host`].

use core::time::Duration;

use arg_proto::extension::{
    Answer, ChannelContext, Done, ExtensionId, Frame, HostHello, Problem, Reason, Request,
    RequestType, to_secret_bytes,
};
use arg_proto::{Decode, Encode, Error as Spec, Id};

use crate::code::PairingCode;
use crate::noise::{Handshake, Role, Transport};
use crate::{Error, Key, Random, context, noise_frame, random_key};

/// Open connections at one time; one more gets `busy` (08 section 3.3, item 6).
pub const CONNECTIONS_MAX: usize = 8;
/// Pairings of one profile (08 section 2.8).
pub const PAIRINGS_MAX: usize = 32;
/// How long a code is valid, and how long the user has to answer in Arg's window.
pub const CODE_TIME: Duration = Duration::from_secs(120);
/// Failed tries that end a code.
pub const CODE_TRIES: u8 = 5;
/// How long a handshake may take, from the connection on (08 section 3.3, item 6).
pub const HANDSHAKE_TIME: Duration = Duration::from_secs(10);
const IDLE_TIME: Duration = Duration::from_secs(5 * 60);
const SESSION_TIME: Duration = Duration::from_secs(60 * 60);

/// The one pairing code that exists at a time (08 section 3.4). Dropping it ends it.
///
/// Every `now` in this module is the reading of one clock that never goes back.
pub struct CodeSlot {
    code: Option<PairingCode>,
    until: Duration,
    failed: u8,
}

impl CodeSlot {
    /// A new code, made at `now`.
    pub fn new(rng: &mut impl Random, now: Duration) -> Result<Self, Error> {
        Ok(Self {
            code: Some(PairingCode::new(rng)?),
            until: now + CODE_TIME,
            failed: 0,
        })
    }

    /// The code, or `None` once it has ended.
    pub fn code(&mut self, now: Duration) -> Option<&PairingCode> {
        if now >= self.until {
            self.code = None;
        }
        self.code.as_ref()
    }

    /// Tries that failed. At [`CODE_TRIES`] the app warns the user (08 section 3.4, rule 2).
    pub fn failed_tries(&self) -> u8 {
        self.failed
    }

    fn fail(&mut self) {
        self.failed += 1;
        if self.failed >= CODE_TRIES {
            self.code = None;
        }
    }
}

/// The part of the app's record that the channel needs (08 section 2.8).
pub struct Record {
    /// Drawn by the extension.
    pub pairing_id: Id,
    /// The extension that paired.
    pub extension_id: ExtensionId,
    /// The app's static private key for this pairing.
    pub private: Key,
    /// The extension's static public key.
    pub extension_public: [u8; 32],
}

/// What the checks ask the app. One value stands for one connection, since the program that
/// started the helper belongs to it.
pub trait Host {
    /// Whether the id is one of Arg's extensions (08 section 3.2, item 4).
    fn is_ours(&self, extension_id: &str) -> bool;
    /// Whether Arg is unlocked now.
    fn is_unlocked(&self) -> bool;
    /// The code that the user asked for, if its screen is still open.
    fn code(&mut self) -> Option<&mut CodeSlot>;
    /// The stored pairing with this id.
    fn pairing(&self, pairing_id: &Id) -> Option<Record>;
    /// Whether the helper's caller is the program recorded for this pairing (08 section 3.2).
    fn is_recorded_program(&self, pairing_id: &Id) -> bool;
    /// Whether the helper's caller is a known browser.
    fn is_known_program(&self) -> bool;
    /// Stores a new pairing with the helper's caller. Returns whether that succeeded.
    fn store(&mut self, record: Record) -> bool;
}

/// What the app does next.
#[derive(Debug)]
pub enum Step {
    /// Send this frame and wait for the next one.
    Reply(Vec<u8>),
    /// Send this frame and close the port.
    ReplyAndClose(Vec<u8>),
    /// The code was right, but the calling program is not a known browser. Name what is known of
    /// it, ask the user, then call [`Port::decide`].
    AskUser,
    /// Carry this out as 08 section 3.7 says, then call [`Port::answer`].
    Request(Request),
    /// Bring Arg's window forward, send this frame and close the port.
    Show(Vec<u8>),
}

/// Why a port ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The app's state did not allow it.
    Refused(Reason),
    /// Something did not decode, verify or belong there. The error stays on this device.
    Failed(Error),
    /// A time limit of 08 section 3.3, item 6.
    TimeOut,
}

/// The port has ended, and everything it held is dropped.
#[derive(Debug)]
pub struct Ended {
    /// The cause.
    pub why: Why,
    /// The refusal to send before closing. After the handshake there is none.
    pub refusal: Option<Vec<u8>>,
}

impl Ended {
    fn new(why: Why, early: bool) -> Self {
        let reason = match why {
            Why::Refused(reason) => reason,
            Why::Failed(Error::Protocol(Spec::UnsupportedVersion)) => Reason::Version,
            Why::Failed(_) | Why::TimeOut => Reason::Failed,
        };
        Self {
            why,
            refusal: early.then(|| refusal(reason)),
        }
    }
}

/// A `refused` frame, for a connection above [`CONNECTIONS_MAX`].
pub fn refusal(reason: Reason) -> Vec<u8> {
    Frame::Refused(reason).to_bytes()
}

impl<E: Into<Error>> From<E> for Why {
    fn from(e: E) -> Self {
        Self::Failed(e.into())
    }
}

enum State {
    Closed,
    /// No frame yet.
    New,
    /// Pairing message 2 is sent.
    Pairing {
        handshake: Handshake,
        ctx: ChannelContext,
        private: Key,
    },
    /// Pairing message 3 was right.
    Deciding {
        transport: Transport,
        record: Record,
    },
    /// Session message 2 is sent. `open` is the request that waits for its answer.
    Session {
        transport: Transport,
        pairing_id: Id,
        open: Option<RequestType>,
    },
}

/// One connection of the helper, seen from the app.
pub struct Port {
    extension_id: ExtensionId,
    opened: Duration,
    deadline: Duration,
    state: State,
}

impl Port {
    /// A connection whose helper sent `hello` first.
    pub fn new(hello: &[u8], now: Duration) -> Result<Self, Ended> {
        let hello = HostHello::from_bytes(hello).map_err(|e| Ended::new(e.into(), true))?;
        Ok(Self {
            extension_id: hello.extension_id,
            opened: now,
            deadline: now + HANDSHAKE_TIME,
            state: State::New,
        })
    }

    /// When [`Port::time_out`] is due. `None` while the app works on a request, and at the end.
    pub fn deadline(&self) -> Option<Duration> {
        match self.state {
            State::Closed | State::Session { open: Some(_), .. } => None,
            _ => Some(self.deadline),
        }
    }

    /// The pairing of an open session.
    pub fn pairing_id(&self) -> Option<&Id> {
        match &self.state {
            State::Session { pairing_id, .. } => Some(pairing_id),
            _ => None,
        }
    }

    /// Reads a frame from the extension.
    pub fn receive(
        &mut self,
        frame: &[u8],
        host: &mut impl Host,
        rng: &mut impl Random,
        now: Duration,
    ) -> Result<Step, Ended> {
        let early = self.is_early();
        if self.deadline().is_some_and(|d| now >= d) {
            return self.time_out(host);
        }
        let state = self.take();
        match self.step(state, frame, host, rng, now) {
            Ok(Step::AskUser) if host.is_known_program() => self.decide(true, host),
            Ok(step) => Ok(step),
            Err(why) => Err(Ended::new(why, early)),
        }
    }

    fn step(
        &mut self,
        state: State,
        frame: &[u8],
        host: &mut impl Host,
        rng: &mut impl Random,
        now: Duration,
    ) -> Result<Step, Why> {
        // The version comes before everything else (2.3).
        let frame = Frame::from_bytes(frame)?;
        if matches!(state, State::New) && !host.is_ours(self.extension_id.as_str()) {
            return Err(Why::Refused(Reason::NotAllowed));
        }
        match (state, frame) {
            (State::New, Frame::Show) => Ok(Step::Show(Frame::Shown.to_bytes())),
            // 3.4, step 3.
            (
                State::New,
                Frame::Pair {
                    pairing_id,
                    message,
                },
            ) => {
                valid_code(host, now)?;
                if host.pairing(&pairing_id).is_some() {
                    return Err(Spec::Duplicate.into());
                }
                let ctx = ChannelContext::new(self.extension_id.clone(), pairing_id);
                let private = random_key(rng)?;
                let mut handshake = Handshake::pairing(
                    Role::App,
                    &context::prologue(context::NOISE_PAIRING, &ctx),
                    &private,
                    random_key(rng)?,
                )?;
                handshake.read::<48>(&message)?;
                let reply = handshake.write::<96>()?;
                self.state = State::Pairing {
                    handshake,
                    ctx,
                    private,
                };
                Ok(Step::Reply(noise_frame(reply.to_vec())?))
            }
            // 3.4, step 5.
            (
                State::Pairing {
                    mut handshake,
                    ctx,
                    private,
                },
                Frame::Noise(message),
            ) => {
                let slot = valid_code(host, now)?;
                if let Some(code) = slot.code(now) {
                    handshake.set_psk(&code.psk(&ctx))?;
                }
                if let Err(e) = handshake.read::<64>(&message) {
                    slot.fail();
                    return Err(e.into());
                }
                slot.code = None;
                let extension_public = handshake.peer()?;
                self.deadline = now + CODE_TIME;
                self.state = State::Deciding {
                    transport: handshake.finish()?,
                    record: Record {
                        pairing_id: ctx.pairing_id,
                        extension_id: ctx.extension_id,
                        private,
                        extension_public,
                    },
                };
                Ok(Step::AskUser)
            }
            // 3.5, step 2.
            (
                State::New,
                Frame::Connect {
                    pairing_id,
                    message,
                },
            ) => {
                if !host.is_unlocked() {
                    return Err(Why::Refused(Reason::Locked));
                }
                let record = host
                    .pairing(&pairing_id)
                    .filter(|r| r.extension_id == self.extension_id)
                    .ok_or(Why::Refused(Reason::NotPaired))?;
                if !host.is_recorded_program(&pairing_id) {
                    return Err(Why::Refused(Reason::NotAllowed));
                }
                let ctx = ChannelContext::new(self.extension_id.clone(), pairing_id);
                let mut handshake = Handshake::session(
                    Role::App,
                    &context::prologue(context::NOISE_SESSION, &ctx),
                    &record.private,
                    &record.extension_public,
                    random_key(rng)?,
                )?;
                handshake.read::<48>(&message)?;
                let reply = handshake.write::<48>()?;
                self.wait_for_request(handshake.finish()?, pairing_id, now);
                Ok(Step::Reply(noise_frame(reply.to_vec())?))
            }
            (
                State::Session {
                    mut transport,
                    pairing_id,
                    open: None,
                },
                Frame::Noise(message),
            ) => {
                let request = Request::from_bytes(&transport.open(&message)?)?;
                self.state = State::Session {
                    transport,
                    pairing_id,
                    open: Some(request.request_type()),
                };
                Ok(Step::Request(request))
            }
            (State::Closed, _) => Err(Error::WrongState.into()),
            _ => Err(Spec::UnexpectedFrame.into()),
        }
    }

    /// Ends a pairing's last step with the user's answer, or with the app's own for a known
    /// browser: stores the record and says so, or says why not (08 section 3.4, step 5).
    pub fn decide(&mut self, allow: bool, host: &mut impl Host) -> Result<Step, Ended> {
        let State::Deciding {
            mut transport,
            record,
        } = self.take()
        else {
            return Err(Ended::new(Error::WrongState.into(), false));
        };
        if !host.is_unlocked() {
            return Err(Ended::new(Why::Refused(Reason::Locked), false));
        }
        let answer = if !allow {
            Answer::Not(RequestType::Pair, Problem::Declined)
        } else if host.store(record) {
            Answer::Done(Done::Pair)
        } else {
            Answer::Not(RequestType::Pair, Problem::NotSaved)
        };
        seal(&mut transport, &answer).map(Step::ReplyAndClose)
    }

    /// Answers the open request. If Arg was locked meanwhile, the port ends without an answer
    /// (08 section 3.7, item 8).
    pub fn answer(
        &mut self,
        answer: &Answer,
        host: &impl Host,
        now: Duration,
    ) -> Result<Step, Ended> {
        let State::Session {
            mut transport,
            pairing_id,
            open: Some(open),
        } = self.take()
        else {
            return Err(Ended::new(Error::WrongState.into(), false));
        };
        if !host.is_unlocked() {
            return Err(Ended::new(Why::Refused(Reason::Locked), false));
        }
        if answer.request_type() != open {
            return Err(Ended::new(Error::WrongState.into(), false));
        }
        let frame = seal(&mut transport, answer)?;
        if open == RequestType::Disconnect {
            return Ok(Step::ReplyAndClose(frame));
        }
        self.wait_for_request(transport, pairing_id, now);
        Ok(Step::Reply(frame))
    }

    /// Ends the port at its [`Port::deadline`]. A user who has not answered has declined.
    pub fn time_out(&mut self, host: &mut impl Host) -> Result<Step, Ended> {
        if matches!(self.state, State::Deciding { .. }) {
            return self.decide(false, host);
        }
        let early = self.is_early();
        self.state = State::Closed;
        Err(Ended::new(Why::TimeOut, early))
    }

    /// Whether the handshake is not complete yet, so that a failure is answered with `refused`.
    fn is_early(&self) -> bool {
        matches!(self.state, State::New | State::Pairing { .. })
    }

    fn wait_for_request(&mut self, transport: Transport, pairing_id: Id, now: Duration) {
        self.deadline = (now + IDLE_TIME).min(self.opened + SESSION_TIME);
        self.state = State::Session {
            transport,
            pairing_id,
            open: None,
        };
    }

    fn take(&mut self) -> State {
        core::mem::replace(&mut self.state, State::Closed)
    }
}

fn seal(transport: &mut Transport, answer: &Answer) -> Result<Vec<u8>, Ended> {
    transport
        .seal(&to_secret_bytes(answer))
        .and_then(noise_frame)
        .map_err(|e| Ended::new(e.into(), false))
}

/// Unlocked, then a valid code: the order of 3.4, steps 3 and 5.
fn valid_code(host: &mut impl Host, now: Duration) -> Result<&mut CodeSlot, Why> {
    if !host.is_unlocked() {
        return Err(Why::Refused(Reason::Locked));
    }
    host.code()
        .filter(|slot| now < slot.until && slot.code.is_some())
        .ok_or(Why::Refused(Reason::NoCode))
}

/// What only a side that breaks the rules sends: bytes that decrypt and then do not decode.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::extension;
    use arg_proto::Text;

    struct Os;

    impl Random for Os {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
            arg_crypto::random::fill(out).map_err(|_| Error::Random)
        }
    }

    /// An unlocked app with one pairing.
    struct Paired(Id, Key, [u8; 32]);

    impl Host for Paired {
        fn is_ours(&self, _: &str) -> bool {
            true
        }
        fn is_unlocked(&self) -> bool {
            true
        }
        fn code(&mut self) -> Option<&mut CodeSlot> {
            None
        }
        fn pairing(&self, id: &Id) -> Option<Record> {
            (*id == self.0).then(|| Record {
                pairing_id: self.0,
                extension_id: Text::new("id".into()).unwrap(),
                private: self.1.clone(),
                extension_public: self.2,
            })
        }
        fn is_recorded_program(&self, _: &Id) -> bool {
            true
        }
        fn is_known_program(&self) -> bool {
            true
        }
        fn store(&mut self, _: Record) -> bool {
            false
        }
    }

    const NOW: Duration = Duration::ZERO;

    /// The app's port, and the bare transport of a side that is not bound to requests or answers.
    fn session(host: &mut Paired, private: &Key) -> (Port, Transport) {
        let id = Text::new("id".into()).unwrap();
        let ctx = ChannelContext::new(id, host.0);
        let app_public = crate::noise::public_key(&host.1);
        let prologue = context::prologue(context::NOISE_SESSION, &ctx);
        let once = random_key(&mut Os).unwrap();
        let mut h =
            Handshake::session(Role::Extension, &prologue, private, &app_public, once).unwrap();
        let first = Frame::Connect {
            pairing_id: host.0,
            message: h.write().unwrap(),
        };
        let hello = HostHello {
            extension_id: ctx.extension_id,
        };
        let mut port = Port::new(&hello.to_bytes(), NOW).unwrap();
        let Ok(Step::Reply(f)) = port.receive(&first.to_bytes(), host, &mut Os, NOW) else {
            panic!("no session");
        };
        let Ok(Frame::Noise(m)) = Frame::from_bytes(&f) else {
            panic!("another frame");
        };
        h.read::<48>(&m).unwrap();
        (port, h.finish().unwrap())
    }

    #[test]
    fn requests_that_do_not_decode_end_the_session() {
        let (app, ext) = (random_key(&mut Os).unwrap(), random_key(&mut Os).unwrap());
        let id = Id::new([9; 16]).unwrap();
        let mut host = Paired(id, app, crate::noise::public_key(&ext));
        // Nothing, half a type, `pair`, `disconnect` with a byte too many.
        for bytes in [&[][..], &[0], &[0, 1], &[0, 11, 0]] {
            let (mut port, mut raw) = session(&mut host, &ext);
            let f = noise_frame(raw.seal(bytes).unwrap()).unwrap();
            let end = port.receive(&f, &mut host, &mut Os, NOW).unwrap_err();
            assert_eq!(end.why, Why::Failed(Spec::Malformed.into()));
            assert!(end.refusal.is_none() && port.deadline().is_none());
        }
        let (mut port, mut raw) = session(&mut host, &ext);
        let f = noise_frame(raw.seal(&[0, 11]).unwrap()).unwrap();
        assert!(matches!(
            port.receive(&f, &mut host, &mut Os, NOW),
            Ok(Step::Request(Request::Disconnect))
        ));
    }

    #[test]
    fn the_longest_message() {
        let (app, ext) = (random_key(&mut Os).unwrap(), random_key(&mut Os).unwrap());
        let mut host = Paired(
            Id::new([9; 16]).unwrap(),
            app,
            crate::noise::public_key(&ext),
        );
        let (_, mut raw) = session(&mut host, &ext);
        let max = arg_proto::extension::PLAINTEXT_MAX;
        let sealed = raw.seal(&vec![0; max]).unwrap();
        assert_eq!(
            noise_frame(sealed).unwrap().len(),
            arg_proto::extension::FRAME_MAX
        );
        assert_eq!(
            raw.seal(&vec![0; max + 1]).unwrap_err(),
            Error::Protocol(Spec::Malformed)
        );
    }

    /// The same towards the extension: an answer to `pair` that says something else.
    #[test]
    fn a_pairing_ends_with_a_yes_only() {
        for (bytes, paired) in [
            (&[0u8, 1, 0, 1][..], true),
            (&[0, 1, 0, 1, 0], false),
            (&[0, 4, 0, 1], false),
            (&[0, 1], false),
        ] {
            let code = PairingCode::new(&mut Os).unwrap();
            let (mut e, first) = extension::Port::pair("id", &code, &mut Os).unwrap();
            let Ok(Frame::Pair {
                pairing_id,
                message,
            }) = Frame::from_bytes(&first)
            else {
                panic!("another frame");
            };
            let ctx = ChannelContext::new(Text::new("id".into()).unwrap(), pairing_id);
            let prologue = context::prologue(context::NOISE_PAIRING, &ctx);
            let (own, once) = (random_key(&mut Os).unwrap(), random_key(&mut Os).unwrap());
            let mut h = Handshake::pairing(Role::App, &prologue, &own, once).unwrap();
            h.set_psk(&code.psk(&ctx)).unwrap();
            h.read::<48>(&message).unwrap();
            let second = noise_frame(h.write::<96>().unwrap().to_vec()).unwrap();
            let Ok(extension::Event::Send(third)) = e.receive(&second) else {
                panic!("no message 3");
            };
            let Ok(Frame::Noise(m)) = Frame::from_bytes(&third) else {
                panic!("another frame");
            };
            h.read::<64>(&m).unwrap();
            let f = noise_frame(h.finish().unwrap().seal(bytes).unwrap()).unwrap();
            match e.receive(&f) {
                Ok(extension::Event::Paired(_)) => assert!(paired),
                Err(e) => assert!(!paired && e == Error::Protocol(Spec::Malformed)),
                _ => panic!("another event"),
            }
        }
    }

    /// The same in a session: an answer that belongs to another request.
    #[test]
    fn an_answer_of_another_type_ends_the_session() {
        let (app, ext) = (random_key(&mut Os).unwrap(), random_key(&mut Os).unwrap());
        let public_key = crate::noise::public_key;
        let record = [&[0, 1][..], &[9; 16], &ext[..], &public_key(&app)].concat();
        let record = extension::Record::from_bytes(&record).unwrap();
        for (bytes, right) in [
            (&[0u8, 11, 0, 1][..], true),
            (&[0, 7, 0, 1], false),
            (&[0, 7, 0, 3], false),
            (&[0, 1, 0, 1], false),
            (&[0, 11], false),
        ] {
            let (mut e, first) = extension::Port::connect("id", &record, &mut Os).unwrap();
            let Ok(Frame::Connect {
                pairing_id,
                message,
            }) = Frame::from_bytes(&first)
            else {
                panic!("another frame");
            };
            let ctx = ChannelContext::new(Text::new("id".into()).unwrap(), pairing_id);
            let prologue = context::prologue(context::NOISE_SESSION, &ctx);
            let once = random_key(&mut Os).unwrap();
            let mut h =
                Handshake::session(Role::App, &prologue, &app, &public_key(&ext), once).unwrap();
            h.read::<48>(&message).unwrap();
            let second = noise_frame(h.write::<48>().unwrap().to_vec()).unwrap();
            assert!(matches!(e.receive(&second), Ok(extension::Event::Ready)));
            e.request(&Request::Disconnect).unwrap();
            let f = noise_frame(h.finish().unwrap().seal(bytes).unwrap()).unwrap();
            match e.receive(&f) {
                Ok(extension::Event::Answer(_)) => assert!(right),
                Err(e) => assert!(!right && e == Error::Protocol(Spec::Malformed)),
                _ => panic!("another event"),
            }
            assert!(e.is_closed());
        }
    }
}

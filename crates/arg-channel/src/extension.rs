//! The extension's end of a port (08 sections 3.3 to 3.5).

use arg_proto::extension::{
    Answer, ChannelContext, Done, ExtensionId, Fields, Frame, Problem, Reason, Request,
    RequestType, to_secret_bytes,
};
use arg_proto::{Decode, Encode, Error as Spec, Id, Reader, Text};
use zeroize::Zeroizing;

use crate::code::PairingCode;
use crate::noise::{Handshake, Role, Transport};
use crate::{Error, Key, Random, context, noise_frame, random_id, random_key};

/// Version of the record's encoding, which is local to the extension (08 section 2.8).
const RECORD_VERSION: u16 = 1;

/// What the extension keeps of its pairing (08 section 2.8).
pub struct Record {
    pairing_id: Id,
    private: Key,
    app_public: [u8; 32],
}

impl Record {
    /// Reads a stored record. Fails with `UnsupportedVersion` or `Malformed`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        if u16::decode(&mut r)? != RECORD_VERSION {
            return Err(Spec::UnsupportedVersion.into());
        }
        let record = Self {
            pairing_id: Id::decode(&mut r)?,
            private: Key::new(r.array()?),
            app_public: r.array()?,
        };
        if r.is_empty() {
            Ok(record)
        } else {
            Err(Spec::Malformed.into())
        }
    }

    /// The record's 82 bytes, for the extension's own storage.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(82));
        RECORD_VERSION.encode(&mut out);
        self.pairing_id.encode(&mut out);
        self.private.encode(&mut out);
        self.app_public.encode(&mut out);
        out
    }

    /// The pairing.
    pub fn pairing_id(&self) -> &Id {
        &self.pairing_id
    }
}

/// What a frame from the app, or from the helper, means.
pub enum Event {
    /// Send this frame: pairing message 3. The app's answer decides about the pairing.
    Send(Vec<u8>),
    /// The app has stored the pairing. Store this record, replacing any other, and close the port.
    Paired(Record),
    /// The app did not store the pairing: the user declined, or the app could not. Close the port.
    NotPaired(Problem),
    /// The session is open.
    Ready,
    /// The answer to the open request. After `disconnect` the port is closed.
    Answer(Answer),
    /// Arg's window is in front. Close the port.
    Shown,
    /// Not authenticated: show it and change nothing (08 section 2.4). Close the port.
    Refused(Reason),
}

/// What an answer must fit.
struct Asked {
    request_type: RequestType,
    fields: Option<Fields>,
}

impl Asked {
    fn of(request: &Request) -> Self {
        Self {
            request_type: request.request_type(),
            fields: match request {
                Request::Fill { fields, .. } => Some(fields.clone()),
                _ => None,
            },
        }
    }

    fn fits(&self, answer: &Answer) -> bool {
        answer.request_type() == self.request_type
            && match (answer, &self.fields) {
                (Answer::Done(Done::Fill(values)), Some(fields)) => {
                    values.iter().map(|v| v.field).eq(fields.iter().copied())
                }
                _ => true,
            }
    }
}

enum State {
    Closed,
    /// `show` is sent.
    Showing,
    /// Pairing message 1 is sent.
    Pairing {
        handshake: Handshake,
        psk: Key,
        pairing_id: Id,
        private: Key,
    },
    /// Pairing message 3 is sent.
    Confirming {
        transport: Transport,
        record: Record,
    },
    /// Session message 1 is sent.
    Connecting(Handshake),
    Ready(Transport),
    /// A request is sent.
    Waiting(Transport, Asked),
}

/// One native-messaging connection, seen from the extension. After any error it is closed, and
/// everything it held is dropped (08 section 3.3, item 3).
pub struct Port(State);

fn context_of(extension_id: &str, pairing_id: Id) -> Result<ChannelContext, Error> {
    let extension_id: ExtensionId = Text::new(extension_id.to_owned())?;
    Ok(ChannelContext::new(extension_id, pairing_id))
}

impl Port {
    /// Starts a pairing (08 section 3.4, step 2). Returns the frame to send.
    pub fn pair(
        extension_id: &str,
        code: &PairingCode,
        rng: &mut impl Random,
    ) -> Result<(Self, Vec<u8>), Error> {
        let pairing_id = random_id(rng)?;
        let private = random_key(rng)?;
        let ctx = context_of(extension_id, pairing_id)?;
        let mut handshake = Handshake::pairing(
            Role::Extension,
            &context::prologue(context::NOISE_PAIRING, &ctx),
            &private,
            random_key(rng)?,
        )?;
        let frame = Frame::Pair {
            pairing_id,
            message: handshake.write()?,
        };
        let state = State::Pairing {
            handshake,
            psk: code.psk(&ctx),
            pairing_id,
            private,
        };
        Ok((Self(state), frame.to_bytes()))
    }

    /// Starts a session (08 section 3.5, step 1). Returns the frame to send.
    pub fn connect(
        extension_id: &str,
        record: &Record,
        rng: &mut impl Random,
    ) -> Result<(Self, Vec<u8>), Error> {
        let ctx = context_of(extension_id, record.pairing_id)?;
        let mut handshake = Handshake::session(
            Role::Extension,
            &context::prologue(context::NOISE_SESSION, &ctx),
            &record.private,
            &record.app_public,
            random_key(rng)?,
        )?;
        let frame = Frame::Connect {
            pairing_id: record.pairing_id,
            message: handshake.write()?,
        };
        Ok((Self(State::Connecting(handshake)), frame.to_bytes()))
    }

    /// Asks the app to bring its window forward. Returns the frame to send.
    pub fn show() -> (Self, Vec<u8>) {
        (Self(State::Showing), Frame::Show.to_bytes())
    }

    /// Encrypts a request. The session must be open, with no answer outstanding.
    pub fn request(&mut self, request: &Request) -> Result<Vec<u8>, Error> {
        let State::Ready(mut transport) = self.take() else {
            return Err(Error::WrongState);
        };
        let frame = noise_frame(transport.seal(&to_secret_bytes(request))?)?;
        self.0 = State::Waiting(transport, Asked::of(request));
        Ok(frame)
    }

    /// Reads a frame from the app.
    pub fn receive(&mut self, frame: &[u8]) -> Result<Event, Error> {
        let state = self.take();
        match (state, Frame::from_bytes(frame)?) {
            (State::Closed, _) => Err(Error::WrongState),
            // Only as the answer to `show` or to a handshake message (3.3, item 3).
            (
                State::Showing
                | State::Pairing { .. }
                | State::Confirming { .. }
                | State::Connecting(_),
                Frame::Refused(reason),
            ) => Ok(Event::Refused(reason)),
            (State::Showing, Frame::Shown) => Ok(Event::Shown),
            (
                State::Pairing {
                    mut handshake,
                    psk,
                    pairing_id,
                    private,
                },
                Frame::Noise(message),
            ) => {
                handshake.read::<96>(&message)?;
                handshake.set_psk(&psk)?;
                let reply = handshake.write::<64>()?;
                let app_public = handshake.peer()?;
                self.0 = State::Confirming {
                    transport: handshake.finish()?,
                    record: Record {
                        pairing_id,
                        private,
                        app_public,
                    },
                };
                Ok(Event::Send(noise_frame(reply.to_vec())?))
            }
            (
                State::Confirming {
                    mut transport,
                    record,
                },
                Frame::Noise(message),
            ) => match Answer::from_bytes(&transport.open(&message)?)? {
                Answer::Done(Done::Pair) => Ok(Event::Paired(record)),
                Answer::Not(RequestType::Pair, problem) => Ok(Event::NotPaired(problem)),
                _ => Err(Spec::Malformed.into()),
            },
            (State::Connecting(mut handshake), Frame::Noise(message)) => {
                handshake.read::<48>(&message)?;
                self.0 = State::Ready(handshake.finish()?);
                Ok(Event::Ready)
            }
            (State::Waiting(mut transport, asked), Frame::Noise(message)) => {
                let answer = Answer::from_bytes(&transport.open(&message)?)?;
                if !asked.fits(&answer) {
                    return Err(Spec::Malformed.into());
                }
                if asked.request_type != RequestType::Disconnect {
                    self.0 = State::Ready(transport);
                }
                Ok(Event::Answer(answer))
            }
            _ => Err(Spec::UnexpectedFrame.into()),
        }
    }

    /// Whether the port has ended. Its browser port must then be closed too.
    pub fn is_closed(&self) -> bool {
        matches!(self.0, State::Closed)
    }

    fn take(&mut self) -> State {
        core::mem::replace(&mut self.0, State::Closed)
    }
}

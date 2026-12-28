//! The channel between the extension and the app (docs/spec/08-extension.md), as a stranger at
//! either end sees it: someone who holds no key and no code.

use core::time::Duration;

use arg_channel::app::{self, CodeSlot, Host, Step};
use arg_channel::code::PairingCode;
use arg_channel::extension::{self, Event};
use arg_channel::{Error, Key, Random};
use arg_proto::extension::{Answer, Done, HostHello, Request, RequestType};
use arg_proto::{Encode, Id, Text};

const ID: &str = "abcdefghijklmnopabcdefghijklmnop";
const NOW: Duration = Duration::from_secs(1_000);

/// Different bytes each time, and the same ones in every run.
struct Counting(u64);

impl Random for Counting {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        for b in out {
            self.0 = self.0.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
            *b = (self.0 >> 56) as u8;
        }
        Ok(())
    }
}

/// An unlocked app with a code on its screen, or with one browser connected.
struct App {
    slot: Option<CodeSlot>,
    stored: Option<(Id, [u8; 32], [u8; 32])>,
}

impl Host for App {
    fn is_ours(&self, extension_id: &str) -> bool {
        extension_id == ID
    }
    fn is_unlocked(&self) -> bool {
        true
    }
    fn code(&mut self) -> Option<&mut CodeSlot> {
        self.slot.as_mut()
    }
    fn pairing(&self, id: &Id) -> Option<app::Record> {
        let (pairing_id, private, extension_public) = self.stored?;
        (pairing_id == *id).then(|| app::Record {
            pairing_id,
            extension_id: Text::new(ID.into()).expect("an id"),
            private: Key::new(private),
            extension_public,
        })
    }
    fn is_recorded_program(&self, _: &Id) -> bool {
        true
    }
    fn is_known_program(&self) -> bool {
        true
    }
    fn store(&mut self, r: app::Record) -> bool {
        self.stored = Some((r.pairing_id, *r.private, r.extension_public));
        true
    }
}

/// Both ends, as far as they have come.
struct Pair {
    host: App,
    rng: Counting,
    app: app::Port,
    extension: extension::Port,
    /// What the extension has sent last.
    sent: Vec<u8>,
}

impl Pair {
    fn port() -> app::Port {
        let extension_id = Text::new(ID.into()).expect("an id");
        app::Port::new(&HostHello { extension_id }.to_bytes(), NOW).expect("a port")
    }

    /// The extension has started to pair.
    fn pairing() -> Self {
        let mut rng = Counting(1);
        let mut slot = CodeSlot::new(&mut rng, NOW).expect("a code");
        let text = slot.code(NOW).expect("a code").text();
        let code = PairingCode::parse(&text).expect("a code");
        let (extension, sent) = extension::Port::pair(ID, &code, &mut rng).expect("a port");
        let (slot, stored) = (Some(slot), None);
        Self {
            host: App { slot, stored },
            rng,
            app: Self::port(),
            extension,
            sent,
        }
    }

    /// The extension is connected and has started a session.
    fn connecting() -> Self {
        let mut p = Self::pairing();
        let answer = p.pass_to_app().expect("message 2");
        let Ok(Event::Send(third)) = p.extension.receive(&answer) else {
            panic!("no message 3");
        };
        p.sent = third;
        let answer = p.pass_to_app().expect("the last message");
        let Ok(Event::Paired(record)) = p.extension.receive(&answer) else {
            panic!("not paired");
        };
        let (extension, sent) =
            extension::Port::connect(ID, &record, &mut p.rng).expect("a session");
        Self {
            app: Self::port(),
            extension,
            sent,
            ..p
        }
    }

    /// The session is open.
    fn session() -> Self {
        let mut p = Self::connecting();
        let answer = p.pass_to_app().expect("message 2");
        assert!(matches!(p.extension.receive(&answer), Ok(Event::Ready)));
        p
    }

    /// The app reads what the extension has sent last, and returns its answer.
    fn pass_to_app(&mut self) -> Option<Vec<u8>> {
        match self
            .app
            .receive(&self.sent, &mut self.host, &mut self.rng, NOW)
        {
            Ok(Step::Reply(f) | Step::ReplyAndClose(f)) => Some(f),
            Ok(Step::Request(r)) => {
                let answer = Answer::Done(Done::Offers(Default::default()));
                assert!(r.request_type() == RequestType::Offers);
                match self.app.answer(&answer, &self.host, NOW) {
                    Ok(Step::Reply(f)) => Some(f),
                    _ => panic!("no answer"),
                }
            }
            _ => None,
        }
    }
}

/// The first byte says who is spoken to, and how far they are. The rest are frames, each with a
/// length of two bytes before it. None of them may count as anything that needs a key or a code.
pub fn stranger(data: &[u8]) {
    let Some((&at, mut rest)) = data.split_first() else {
        return;
    };
    let mut frames = Vec::new();
    while let Some((length, more)) = rest.split_first_chunk::<2>() {
        let (frame, after) = more.split_at(more.len().min(u16::from_be_bytes(*length).into()));
        frames.push(frame);
        rest = after;
    }
    let mut p = match at % 8 {
        0..=2 => Pair::pairing(),
        3..=4 => Pair::connecting(),
        _ => Pair::session(),
    };
    let to_app = match at % 8 {
        // Before the first frame, and after message 2 of a pairing.
        0 => true,
        1 => p.pass_to_app().is_some(),
        3 | 5 => true,
        _ => false,
    };
    if at % 8 == 7 {
        p.extension.request(&Request::Offers).expect("a request");
    }
    let stored = p.host.stored;
    for frame in frames {
        if to_app {
            let step = p.app.receive(frame, &mut p.host, &mut p.rng, NOW);
            let known = matches!(step, Ok(Step::Request(_) | Step::AskUser));
            assert!(
                !known && p.host.stored == stored,
                "the app believes a stranger"
            );
        } else {
            let event = p.extension.receive(frame);
            assert!(
                matches!(
                    event,
                    Err(_) | Ok(Event::Refused(_) | Event::Shown | Event::Send(_))
                ),
                "the extension believes a stranger"
            );
        }
    }
}

/// One byte of a genuine message changes on its way. `data`: which message, where, and what is
/// added to it. Nothing but the unchanged message may be accepted.
pub fn changed(data: &[u8]) {
    let &[which, at, more, xor, ..] = data else {
        return;
    };
    let change = |frame: &mut Vec<u8>| {
        let at = usize::from(u16::from_be_bytes([at, more])) % frame.len();
        frame[at] ^= xor;
    };
    let mut p = if which % 6 < 3 {
        Pair::pairing()
    } else {
        Pair::connecting()
    };
    let accepted = match which % 6 {
        0 => {
            change(&mut p.sent);
            p.pass_to_app()
                .is_some_and(|f| p.extension.receive(&f).is_ok())
        }
        1 => {
            let mut answer = p.pass_to_app().expect("message 2");
            change(&mut answer);
            match p.extension.receive(&answer) {
                Ok(Event::Send(third)) => {
                    p.sent = third;
                    p.pass_to_app().is_some()
                }
                _ => false,
            }
        }
        2 => {
            let answer = p.pass_to_app().expect("message 2");
            let Ok(Event::Send(third)) = p.extension.receive(&answer) else {
                panic!("no message 3");
            };
            p.sent = third;
            change(&mut p.sent);
            p.pass_to_app().is_some() && p.host.stored.is_some()
        }
        3 => {
            change(&mut p.sent);
            p.pass_to_app()
                .is_some_and(|f| p.extension.receive(&f).is_ok())
        }
        4 => {
            let mut answer = p.pass_to_app().expect("message 2");
            change(&mut answer);
            matches!(p.extension.receive(&answer), Ok(Event::Ready))
        }
        _ => {
            let answer = p.pass_to_app().expect("message 2");
            assert!(matches!(p.extension.receive(&answer), Ok(Event::Ready)));
            p.sent = p.extension.request(&Request::Offers).expect("a request");
            // The answer is changed for even numbers, the request for odd ones.
            if at % 2 == 1 {
                change(&mut p.sent);
            }
            p.pass_to_app().is_some_and(|mut answer| {
                if at % 2 == 0 {
                    change(&mut answer);
                }
                matches!(p.extension.receive(&answer), Ok(Event::Answer(_)))
            })
        }
    };
    assert!(accepted == (xor == 0), "a changed message was accepted");
}

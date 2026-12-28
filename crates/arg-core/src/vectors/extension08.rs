//! 08 section 6.3, items 1 to 5: the pairing code, both handshakes, frames and messages.
//! `addresses08` has item 6.
//!
//! A handshake vector that must fail is what one end sees: `side` names it, `received` lists the
//! frames it gets, and the last of them causes the error. The extension's vectors also run
//! against the WebAssembly module (`crates/arg-channel-wasm/tests/vectors.mjs`).

use core::time::Duration;

use arg_channel::app::{self, CodeSlot, Host, Step, Why};
use arg_channel::code::{PairingCode, is_recovery_kit};
use arg_channel::context::{self, NOISE_PAIRING, NOISE_SESSION};
use arg_channel::extension::{self, Event};
use arg_channel::noise::{Handshake, Role, Transport, public_key};
use arg_channel::{Error as Channel, Key, Random};
use arg_proto::extension::{
    Answer, ChannelContext, CheckAnswer, Decision, DomainEntry, Done, FIRST_MESSAGE_LEN, Field,
    FieldValue, Fields, Frame, HostHello, LoginEntry, LoginRef, MatchAnswer, OfferEntry,
    PageAddress, Password, Problem, Reason, Request, RequestType,
};
use arg_proto::{Decode, Encode, Id, List, Text, base32};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{File, V, decode, det, det32, file, flip, hex, id, ok, scripted};

const SPEC: &str = "08-extension.md";
/// It has the form of a Chromium extension's id.
const ID: &str = "abcdefghijklmnopabcdefghijklmnop";
const NOW: Duration = Duration::ZERO;

pub(super) fn files() -> Vec<File> {
    vec![pairing_code(), pairing(), session(), frames(), messages()]
}

/// The channel's `Random`, scripted like the core's.
struct Rng;

impl Random for Rng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Channel> {
        crate::rng::fill(out).map_err(|_| Channel::Random)
    }
}

fn core_error(e: Channel) -> crate::Error {
    match e {
        Channel::Protocol(p) => p.into(),
        Channel::Random => crate::Error::Internal,
        Channel::WrongState => crate::Error::WrongState,
    }
}

fn text<const M: u32>(s: &str) -> Text<M> {
    Text::new(s.into()).expect("within the limit")
}

fn password(s: &str) -> Password {
    Password::new(Zeroizing::new(s.into())).expect("within the limit")
}

fn hexes(frames: &[Vec<u8>]) -> Value {
    Value::Array(frames.iter().map(|f| hex(f)).collect())
}

// 2.1: the pairing code.

fn secret(tag: &str) -> Vec<u8> {
    det(tag, 16)
}

fn code(secret: &[u8]) -> PairingCode {
    scripted(&[secret], || {
        PairingCode::new(&mut Rng).expect("scripted code")
    })
    .0
}

fn code_text(secret: &[u8]) -> String {
    code(secret).text().to_string()
}

fn pairing_code() -> File {
    // One whose text has a 0 and a 1, for the letters that are read as digits.
    let secret = (0..)
        .map(|n| secret(&format!("pairing-code-{n}")))
        .find(|s| {
            let t = code_text(s);
            t.contains('0') && t.contains('1')
        })
        .expect("some code");
    let good = code_text(&secret);
    let hash = context::labelled_hash(context::HASH_CODE_CHECKSUM, &secret);
    let bits = [&secret[..], &[hash[0], hash[1] & 0xF0]].concat();
    let mut v = vec![
        V::new("pairing-code-001", "Checksum and text of a code")
            .r(std::slice::from_ref(&secret))
            .mh("labelled_hash", &hash)
            .mh("code_bits_and_four_zero_bits", &bits)
            .o("text", good.as_str()),
    ];
    // 0x5610... encodes to ARGK1.
    let mut kit_like = base32::decode(b"ARGK1000").expect("symbols").to_vec();
    kit_like.resize(16, 0);
    let (drawn, draws) = scripted(&[&kit_like, &secret], || PairingCode::new(&mut Rng));
    let drawn = drawn.expect("scripted code").text().to_string();
    v.push(
        V::new(
            "pairing-code-drawn-again",
            "The first draw's text would start with ARGK1, like a Recovery Kit",
        )
        .r(&draws)
        .o("text", drawn.as_str()),
    );
    for (name, what, typed) in [
        ("lower-case", "Lower case", good.to_lowercase()),
        ("no-hyphens", "Without hyphens", good.replace('-', "")),
        (
            "spaces",
            "Spaces instead of hyphens, and around the code",
            format!("  {} ", good.replace('-', " ")),
        ),
        (
            "ilo",
            "1 typed as i or L, 0 typed as o",
            good.replacen('1', "i", 1)
                .replace('1', "L")
                .replace('0', "o"),
        ),
    ] {
        let parsed = PairingCode::parse(&typed).map_err(core_error);
        assert_eq!(*ok(name, parsed).text(), good);
        v.push(
            V::new(format!("pairing-code-{name}"), what)
                .i("text", typed)
                .oh("secret", &secret),
        );
    }
    let symbols = good.replace('-', "");
    let swapped = |at: usize| {
        let mut s = symbols.clone();
        let new = if &s[at..=at] == "A" { "B" } else { "A" };
        s.replace_range(at..=at, new);
        s
    };
    let kit = "ARGK1-0000-4000-9000-J000-B000-6000-3G00-2";
    for (name, what, typed, error) in [
        (
            "first-symbol",
            "First symbol changed",
            swapped(0),
            "CodeChecksumFailed",
        ),
        (
            "last-symbol",
            "Last symbol changed",
            swapped(27),
            "CodeChecksumFailed",
        ),
        (
            "27-symbols",
            "One symbol missing",
            symbols[..27].into(),
            "Malformed",
        ),
        (
            "29-symbols",
            "One symbol too many",
            format!("{symbols}0"),
            "Malformed",
        ),
        (
            "u",
            "U is not a Crockford symbol",
            format!("U{}", &symbols[1..]),
            "Malformed",
        ),
        ("empty", "Nothing", String::new(), "Malformed"),
        (
            "recovery-kit",
            "Text that starts like a Recovery Kit: the extension keeps nothing of it and warns",
            kit.into(),
            "Malformed",
        ),
    ] {
        let parsed = PairingCode::parse(&typed).map_err(core_error);
        v.push(
            V::new(format!("pairing-code-{name}"), what)
                .i("text", typed.as_str())
                .m("looks_like_recovery_kit", is_recovery_kit(&typed))
                .reject(error, parsed),
        );
    }
    file("pairing-code", SPEC, "2.1", v)
}

// 3.4 and 3.5: both ends.

/// The app's state for one vector.
struct App {
    slot: Option<CodeSlot>,
    record: Option<(Id, String, Key, [u8; 32])>,
    /// The user's answer about a program that is not known.
    declines: bool,
    stores: bool,
}

impl App {
    fn with_code(secret: &[u8]) -> Self {
        let slot = scripted(&[secret], || CodeSlot::new(&mut Rng, NOW)).0;
        Self {
            slot: Some(slot.expect("scripted code")),
            record: None,
            declines: false,
            stores: true,
        }
    }

    fn with_record(id: Id, extension_id: &str, private: Key, extension_public: [u8; 32]) -> Self {
        Self {
            slot: None,
            record: Some((id, extension_id.into(), private, extension_public)),
            declines: false,
            stores: true,
        }
    }
}

impl Host for App {
    fn is_ours(&self, _: &str) -> bool {
        true
    }
    fn is_unlocked(&self) -> bool {
        true
    }
    fn code(&mut self) -> Option<&mut CodeSlot> {
        self.slot.as_mut()
    }
    fn pairing(&self, id: &Id) -> Option<app::Record> {
        let (known, extension_id, private, extension_public) = self.record.as_ref()?;
        (known == id).then(|| app::Record {
            pairing_id: *id,
            extension_id: text(extension_id),
            private: private.clone(),
            extension_public: *extension_public,
        })
    }
    fn is_recorded_program(&self, _: &Id) -> bool {
        true
    }
    fn is_known_program(&self) -> bool {
        !self.declines
    }
    fn store(&mut self, _: app::Record) -> bool {
        self.stores
    }
}

/// What the app sends for the frames it receives, and how that ends.
fn app_end(
    app: &mut App,
    extension_id: &str,
    received: &[Vec<u8>],
    answers: &[Answer],
) -> (Vec<Vec<u8>>, Result<(), crate::Error>) {
    let hello = HostHello {
        extension_id: text(extension_id),
    };
    let mut port = app::Port::new(&hello.to_bytes(), NOW).expect("a valid hello");
    let (mut sent, mut answers) = (Vec::new(), answers.iter());
    for f in received {
        let mut step = port.receive(f, app, &mut Rng, NOW);
        if let Ok(Step::AskUser) = step {
            step = port.decide(!app.declines, app);
        } else if let Ok(Step::Request(_)) = step {
            step = port.answer(answers.next().expect("an answer"), app, NOW);
        }
        match step {
            Ok(Step::Reply(f) | Step::ReplyAndClose(f)) => sent.push(f),
            Ok(other) => panic!("{other:?}"),
            Err(end) => match end.why {
                Why::Failed(e) => return (sent, Err(core_error(e))),
                other => panic!("{other:?}"),
            },
        }
    }
    (sent, Ok(()))
}

type Started = Result<(extension::Port, Vec<u8>), Channel>;

/// What the extension sends for the frames it receives, and how that ends.
fn extension_end(
    start: Started,
    received: &[Vec<u8>],
    requests: &[Request],
) -> (Vec<Vec<u8>>, Result<Option<Event>, crate::Error>) {
    let (mut port, first) = start.expect("a first frame");
    let (mut sent, mut requests) = (vec![first], requests.iter());
    let mut last = None;
    for f in received {
        match port.receive(f) {
            Ok(Event::Send(f)) => sent.push(f),
            Ok(event) => {
                if let (Event::Ready | Event::Answer(_), Some(r)) = (&event, requests.next()) {
                    sent.push(port.request(r).expect("an open session"));
                }
                last = Some(event);
            }
            Err(e) => return (sent, Err(core_error(e))),
        }
    }
    (sent, Ok(last))
}

/// A frame with one bit of its Noise message changed. `at` counts from the message's start.
fn spoiled(frame: &[u8], at: usize) -> Vec<u8> {
    // Both the header of `pair` and `connect` and that of `noise` are known by the type.
    let header = if frame[3] == 3 { 8 } else { 20 };
    flip(frame, header + at)
}

fn message(frame: &[u8]) -> Vec<u8> {
    match Frame::from_bytes(frame) {
        Ok(Frame::Noise(m)) => m.to_vec(),
        Ok(Frame::Pair { message, .. } | Frame::Connect { message, .. }) => message.to_vec(),
        _ => panic!("no Noise message"),
    }
}

fn noise(message: Vec<u8>) -> Vec<u8> {
    Frame::noise(message).expect("short enough").to_bytes()
}

fn context_of(extension_id: &str, pairing_id: Id) -> ChannelContext {
    ChannelContext::new(text(extension_id), pairing_id)
}

/// Everything two sides draw for a try to pair, named by a tag.
struct Try {
    secret: Vec<u8>,
    pairing_id: Id,
    extension: [Key; 2],
    app: [Key; 2],
}

impl Try {
    fn new(tag: &str) -> Self {
        let key = |what: &str| Key::new(det32(&format!("{tag}-{what}")));
        Self {
            secret: secret(&format!("{tag}-code")),
            pairing_id: id(&format!("{tag}-id")),
            extension: [key("extension-static"), key("extension-one-time")],
            app: [key("app-static"), key("app-one-time")],
        }
    }

    fn extension_draws(&self) -> [&[u8]; 3] {
        let [private, once] = &self.extension;
        [self.pairing_id.as_bytes(), &private[..], &once[..]]
    }

    fn app_draws(&self) -> [&[u8]; 2] {
        self.app.each_ref().map(|k| &k[..])
    }

    fn start(&self) -> Started {
        let code = code(&self.secret);
        scripted(&self.extension_draws(), || {
            extension::Port::pair(ID, &code, &mut Rng)
        })
        .0
    }

    /// The app's end with its scripted draws.
    fn app_end(
        &self,
        app: &mut App,
        extension_id: &str,
        received: &[Vec<u8>],
    ) -> (Vec<Vec<u8>>, Result<(), crate::Error>) {
        scripted(&self.app_draws(), || {
            app_end(app, extension_id, received, &[])
        })
        .0
    }

    /// The four frames of a whole pairing.
    fn frames(&self, app: &mut App) -> Vec<Vec<u8>> {
        let (first, _) = extension_end(self.start(), &[], &[]);
        let f1 = first[0].clone();
        let (f2, _) = self.app_end(app, ID, std::slice::from_ref(&f1));
        let (e, _) = extension_end(self.start(), &f2, &[]);
        let f3 = e[1].clone();
        // The app starts over, since its first run ended with message 2.
        let (a, end) = self.app_end(app, ID, &[f1.clone(), f3.clone()]);
        end.expect("a pairing");
        vec![f1, a[0].clone(), f3, a[1].clone()]
    }

    /// The same messages from the bare handshake, which gives the hash and the keys.
    fn bare(&self, frames: &[Vec<u8>]) -> ([u8; 32], Transport) {
        let ctx = context_of(ID, self.pairing_id);
        let prologue = context::prologue(NOISE_PAIRING, &ctx);
        let secret = self.secret[..].try_into().expect("16 bytes");
        let psk = context::psk(secret, &ctx);
        let mut h = Handshake::pairing(Role::App, &prologue, &self.app[0], self.app[1].clone())
            .expect("a handshake");
        h.set_psk(&psk).expect("a key");
        h.read::<48>(&message(&frames[0])).expect("message 1");
        assert_eq!(h.write::<96>().expect("message 2")[..], message(&frames[1]));
        h.read::<64>(&message(&frames[2])).expect("message 3");
        assert_eq!(
            h.peer().expect("a key"),
            public_key(&self.extension[0]),
            "the extension's key"
        );
        (h.hash(), h.finish().expect("transport keys"))
    }
}

fn pairing() -> File {
    let t = Try::new("pairing");
    let ctx = context_of(ID, t.pairing_id);
    let secret16 = t.secret[..].try_into().expect("16 bytes");
    let mut v = Vec::new();
    for (name, what, declines, stores, answer) in [
        (
            "001",
            "A whole pairing. Frames 1 and 3 come from the extension, 2 and 4 from the app",
            false,
            true,
            Answer::Done(Done::Pair),
        ),
        (
            "declined",
            "The user says no in Arg's window",
            true,
            true,
            Answer::Not(RequestType::Pair, Problem::Declined),
        ),
        (
            "not-saved",
            "The app cannot store its record",
            false,
            false,
            Answer::Not(RequestType::Pair, Problem::NotSaved),
        ),
    ] {
        // A code works once, so each run of the app gets a slot of its own.
        let app = || App {
            declines,
            stores,
            ..App::with_code(&t.secret)
        };
        let frames = t.frames(&mut app());
        let (hash, mut transport) = t.bare(&frames);
        assert_eq!(
            noise(transport.seal(&answer.to_bytes()).expect("short")),
            frames[3]
        );
        let (_, end) = extension_end(t.start(), &[frames[1].clone(), frames[3].clone()], &[]);
        match end {
            Ok(Some(Event::Paired(r))) => {
                assert!(!declines && stores && *r.pairing_id() == t.pairing_id)
            }
            Ok(Some(Event::NotPaired(_))) => assert!(declines || !stores),
            _ => panic!("vector {name}: another end"),
        }
        let draws: Vec<Vec<u8>> = t
            .extension_draws()
            .into_iter()
            .chain(t.app_draws())
            .map(<[u8]>::to_vec)
            .collect();
        v.push(
            V::new(format!("pairing-{name}"), what)
                .i("extension_id", ID)
                .i("code", code_text(&t.secret))
                .r(&draws)
                .mh("context", &ctx.to_bytes())
                .mh("psk", &context::psk(secret16, &ctx)[..])
                .mh("prologue", &context::prologue(NOISE_PAIRING, &ctx))
                .mh("extension_public", &public_key(&t.extension[0]))
                .mh("app_public", &public_key(&t.app[0]))
                .mh("handshake_hash", &hash)
                .mh("answer", &answer.to_bytes())
                .o("frames", hexes(&frames)),
        );
    }

    let frames = t.frames(&mut App::with_code(&t.secret));
    let [f1, f2, f3, f4] = [0, 1, 2, 3].map(|n: usize| frames[n].clone());
    let other = Try::new("pairing-other");
    let other_frames = other.frames(&mut App::with_code(&other.secret));

    // The app's side.
    let bound = |label: &str, version: u16, extension_id: &str| {
        let ctx = ChannelContext {
            version,
            ..context_of(extension_id, t.pairing_id)
        };
        let prologue = context::prologue(label, &ctx);
        let [private, once] = &t.extension;
        let mut h = Handshake::pairing(Role::Extension, &prologue, private, once.clone())
            .expect("a handshake");
        Frame::Pair {
            pairing_id: t.pairing_id,
            message: h.write().expect("message 1"),
        }
        .to_bytes()
    };
    assert_eq!(bound(NOISE_PAIRING, 1, ID), f1);
    let renamed = Frame::Pair {
        pairing_id: other.pairing_id,
        message: message(&f1).try_into().expect("48 bytes"),
    };
    let own = &t.secret[..];
    let app_cases = [
        (
            "other-code",
            "The app shows another code",
            &other.secret[..],
            vec![f1.clone(), f3.clone()],
        ),
        (
            "other-pairing-id",
            "Frame 1 names another pairing than its message",
            own,
            vec![renamed.to_bytes()],
        ),
        (
            "other-extension-id",
            "The message is bound to another extension than the one that the helper names",
            own,
            vec![bound(NOISE_PAIRING, 1, "another-extension")],
        ),
        (
            "other-version",
            "The message is bound to version 2 of the context",
            own,
            vec![bound(NOISE_PAIRING, 2, ID)],
        ),
        (
            "other-label",
            "The message is bound to the session's label",
            own,
            vec![bound(NOISE_SESSION, 1, ID)],
        ),
        (
            "message-1-key",
            "A bit of the one-time key in message 1 changed",
            own,
            vec![spoiled(&f1, 0)],
        ),
        (
            "message-1-tag",
            "A bit of message 1's tag changed",
            own,
            vec![spoiled(&f1, 47)],
        ),
        (
            "message-3-static",
            "A bit of the encrypted static key in message 3 changed",
            own,
            vec![f1.clone(), spoiled(&f3, 0)],
        ),
        (
            "message-3-static-tag",
            "A bit of that key's tag changed",
            own,
            vec![f1.clone(), spoiled(&f3, 47)],
        ),
        (
            "message-3-tag",
            "A bit of message 3's last tag changed",
            own,
            vec![f1.clone(), spoiled(&f3, 63)],
        ),
        (
            "message-3-other-pairing",
            "Message 3 of another pairing",
            own,
            vec![f1.clone(), other_frames[2].clone()],
        ),
        (
            "message-3-short",
            "Message 3 without its last byte",
            own,
            vec![f1.clone(), noise(message(&f3)[..63].to_vec())],
        ),
    ];
    for (name, what, app_secret, received) in app_cases {
        let (_, end) = t.app_end(&mut App::with_code(app_secret), ID, &received);
        v.push(
            V::new(format!("pairing-app-{name}"), what)
                .i("side", "app")
                .i("extension_id", ID)
                .i("code", code_text(app_secret))
                .i("received", hexes(&received))
                .r(&t.app_draws().map(<[u8]>::to_vec))
                .reject("HandshakeFailed", end),
        );
    }

    // The extension's side. A program in the middle has keys of its own and no code: message 2
    // passes, and it has no key for the answer. The best it has is one from another pairing.
    let middle = Try {
        app: other.app.clone(),
        ..Try::new("pairing")
    };
    let (own_second, _) = middle.app_end(
        &mut App::with_code(&t.secret),
        ID,
        std::slice::from_ref(&f1),
    );
    let wrong_type = {
        let (_, mut transport) = t.bare(&frames);
        noise(
            transport
                .seal(&Answer::Done(Done::Copy).to_bytes())
                .expect("short"),
        )
    };
    let (hs, dec) = ("HandshakeFailed", "DecryptFailed");
    for (name, what, received, error) in [
        (
            "message-2-key",
            "A bit of the one-time key in message 2 changed",
            vec![spoiled(&f2, 0)],
            hs,
        ),
        (
            "message-2-static",
            "A bit of the encrypted static key in message 2 changed",
            vec![spoiled(&f2, 32)],
            hs,
        ),
        (
            "message-2-tag",
            "A bit of message 2's last tag changed",
            vec![spoiled(&f2, 95)],
            hs,
        ),
        (
            "message-2-other-pairing",
            "Message 2 of another pairing",
            vec![other_frames[1].clone()],
            hs,
        ),
        (
            "middle",
            "A program in the middle: message 2 with its own keys, then the answer of another pairing",
            vec![own_second[0].clone(), other_frames[3].clone()],
            dec,
        ),
        (
            "answer-bit",
            "A bit of the app's answer changed",
            vec![f2.clone(), spoiled(&f4, 0)],
            dec,
        ),
        (
            "answer-type",
            "An authentic answer that is not about the pairing",
            vec![f2.clone(), wrong_type],
            "Malformed",
        ),
    ] {
        let (_, end) = extension_end(t.start(), &received, &[]);
        v.push(
            V::new(format!("pairing-extension-{name}"), what)
                .i("side", "extension")
                .i("extension_id", ID)
                .i("code", code_text(&t.secret))
                .i("received", hexes(&received))
                .r(&t.extension_draws().map(<[u8]>::to_vec))
                .reject(error, end),
        );
    }
    file("pairing", SPEC, "3.4", v)
}

/// A pairing's keys, and the one-time keys of a session.
struct Session {
    pairing_id: Id,
    extension: Key,
    app: Key,
    once: [Key; 2],
}

impl Session {
    fn new(pairing: &str, once: &str) -> Self {
        let key = |tag: String| Key::new(det32(&tag));
        Self {
            pairing_id: id(&format!("{pairing}-id")),
            extension: key(format!("{pairing}-extension-static")),
            app: key(format!("{pairing}-app-static")),
            once: [
                key(format!("{once}-extension-one-time")),
                key(format!("{once}-app-one-time")),
            ],
        }
    }

    /// The extension's end, whose record says that the app's key is `app_public`.
    fn start(&self, app_public: &[u8; 32]) -> Started {
        // The extension's own encoding (08 section 2.8 leaves it open).
        let mut record = 1u16.to_be_bytes().to_vec();
        record.extend_from_slice(self.pairing_id.as_bytes());
        record.extend_from_slice(&self.extension[..]);
        record.extend_from_slice(app_public);
        let record = extension::Record::from_bytes(&record).expect("a record");
        scripted(&[&self.once[0][..]], || {
            extension::Port::connect(ID, &record, &mut Rng)
        })
        .0
    }

    fn app(&self) -> App {
        App::with_record(
            self.pairing_id,
            ID,
            self.app.clone(),
            public_key(&self.extension),
        )
    }

    fn app_end(
        &self,
        app: &mut App,
        received: &[Vec<u8>],
        answers: &[Answer],
    ) -> (Vec<Vec<u8>>, Result<(), crate::Error>) {
        scripted(&[&self.once[1][..]], || app_end(app, ID, received, answers)).0
    }

    /// All frames of a session: two handshake messages, then requests and answers in turn.
    fn frames(&self, requests: &[Request], answers: &[Answer]) -> Vec<Vec<u8>> {
        let app_public = public_key(&self.app);
        let mut to_app: Vec<Vec<u8>> = Vec::new();
        let mut to_extension: Vec<Vec<u8>> = Vec::new();
        for _ in 0..=requests.len() {
            let (sent, end) = extension_end(self.start(&app_public), &to_extension, requests);
            end.expect("a session");
            to_app = sent;
            let (sent, end) = self.app_end(&mut self.app(), &to_app, answers);
            end.expect("a session");
            to_extension = sent;
        }
        to_app
            .into_iter()
            .zip(to_extension)
            .flat_map(<[Vec<u8>; 2]>::from)
            .collect()
    }

    /// The bare handshake of the app's end: its hash and its keys.
    fn bare(&self, frames: &[Vec<u8>]) -> ([u8; 32], Transport) {
        let ctx = context_of(ID, self.pairing_id);
        let prologue = context::prologue(NOISE_SESSION, &ctx);
        let peer = public_key(&self.extension);
        let mut h =
            Handshake::session(Role::App, &prologue, &self.app, &peer, self.once[1].clone())
                .expect("a handshake");
        h.read::<48>(&message(&frames[0])).expect("message 1");
        assert_eq!(h.write::<48>().expect("message 2")[..], message(&frames[1]));
        (h.hash(), h.finish().expect("transport keys"))
    }
}

fn session() -> File {
    let s = Session::new("pairing", "session");
    let (ext_public, app_public) = (public_key(&s.extension), public_key(&s.app));
    let ctx = context_of(ID, s.pairing_id);
    let address = page("https://login.example", None);
    let requests = [
        Request::Match {
            address: address.clone(),
        },
        Request::Fill {
            address,
            login: login(),
            fields: Fields::new(vec![Field::Username, Field::Password]).expect("two fields"),
        },
    ];
    let answers = [
        Answer::Done(Done::Match(MatchAnswer::logins(
            List::new(vec![entry("Example", "someone@login.example")]).expect("one login"),
            false,
        ))),
        Answer::Done(Done::Fill(values(&[
            (Field::Username, "someone@login.example"),
            (Field::Password, "correct horse battery staple"),
        ]))),
    ];
    let frames = s.frames(&requests, &answers);
    let (hash, mut transport) = s.bare(&frames);
    for (n, (r, a)) in requests.iter().zip(&answers).enumerate() {
        let got = transport.open(&message(&frames[2 + 2 * n]));
        assert_eq!(got.expect("a request")[..], r.to_bytes());
        let sealed = transport.seal(&a.to_bytes()).expect("short");
        assert_eq!(noise(sealed), frames[3 + 2 * n]);
    }
    let requests_hex = hexes(&requests.each_ref().map(Encode::to_bytes));
    let answers_hex = hexes(&answers.each_ref().map(Encode::to_bytes));
    let once = s.once.each_ref().map(|k| k.to_vec());
    let mut v = vec![
        V::new(
            "session-001",
            "A session with two requests. The extension and the app send frames in turn",
        )
        .i("extension_id", ID)
        .ih("pairing_id", s.pairing_id.as_bytes())
        .ih("extension_private", &s.extension[..])
        .ih("app_private", &s.app[..])
        .i("requests", requests_hex.clone())
        .i("answers", answers_hex.clone())
        .r(&once)
        .mh("context", &ctx.to_bytes())
        .mh("prologue", &context::prologue(NOISE_SESSION, &ctx))
        .mh("extension_public", &ext_public)
        .mh("app_public", &app_public)
        .mh("handshake_hash", &hash)
        .o("frames", hexes(&frames)),
    ];

    let [f1, f2, r1, a1, r2, a2] = [0, 1, 2, 3, 4, 5].map(|n: usize| frames[n].clone());
    let again = Session::new("pairing", "session-again").frames(&requests, &answers);
    let stranger = Session::new("pairing-other", "session");
    let stranger_public = public_key(&stranger.extension);
    let bound = |label: &str, version: u16, extension_id: &str, app_public: &[u8; 32]| {
        let ctx = ChannelContext {
            version,
            ..context_of(extension_id, s.pairing_id)
        };
        let prologue = context::prologue(label, &ctx);
        let mut h = Handshake::session(
            Role::Extension,
            &prologue,
            &s.extension,
            app_public,
            s.once[0].clone(),
        )
        .expect("a handshake");
        Frame::Connect {
            pairing_id: s.pairing_id,
            message: h.write().expect("message 1"),
        }
        .to_bytes()
    };
    assert_eq!(bound(NOISE_SESSION, 1, ID, &app_public), f1);
    let renamed = Frame::Connect {
        pairing_id: stranger.pairing_id,
        message: message(&f1).try_into().expect("48 bytes"),
    };
    // Sealed by a side that holds the keys and breaks the rules.
    let extension_keys = || {
        let prologue = context::prologue(NOISE_SESSION, &ctx);
        let mut h = Handshake::session(
            Role::Extension,
            &prologue,
            &s.extension,
            &app_public,
            s.once[0].clone(),
        )
        .expect("a handshake");
        h.write::<FIRST_MESSAGE_LEN>().expect("message 1");
        h.read::<48>(&message(&f2)).expect("message 2");
        h.finish().expect("transport keys")
    };
    let no_request = noise(extension_keys().seal(&[0, 1]).expect("short"));
    let cut = |f: &[u8]| {
        let m = message(f);
        noise(m[..m.len() - 1].to_vec())
    };
    let last = |f: &[u8]| message(f).len() - 1;
    let (hs, dec, bad) = ("HandshakeFailed", "DecryptFailed", "Malformed");

    // The app's side.
    let mine = (s.pairing_id, ext_public);
    for (name, what, (pairing_id, extension_public), received, error) in [
        (
            "other-extension-key",
            "The app has another key for the extension",
            (s.pairing_id, stranger_public),
            vec![f1.clone()],
            hs,
        ),
        (
            "other-app-key",
            "The extension has another key for the app",
            mine,
            vec![bound(NOISE_SESSION, 1, ID, &public_key(&stranger.app))],
            hs,
        ),
        (
            "other-pairing",
            "Frame 1 names another pairing than its message",
            (stranger.pairing_id, ext_public),
            vec![renamed.to_bytes()],
            hs,
        ),
        (
            "other-extension-id",
            "The message is bound to another extension than the one that the helper names",
            mine,
            vec![bound(NOISE_SESSION, 1, "another-extension", &app_public)],
            hs,
        ),
        (
            "other-version",
            "The message is bound to version 2 of the context",
            mine,
            vec![bound(NOISE_SESSION, 2, ID, &app_public)],
            hs,
        ),
        (
            "other-label",
            "The message is bound to the pairing's label",
            mine,
            vec![bound(NOISE_PAIRING, 1, ID, &app_public)],
            hs,
        ),
        (
            "message-1-key",
            "A bit of the one-time key in message 1 changed",
            mine,
            vec![spoiled(&f1, 0)],
            hs,
        ),
        (
            "message-1-tag",
            "A bit of message 1's tag changed",
            mine,
            vec![spoiled(&f1, 47)],
            hs,
        ),
        (
            "request-bit",
            "A bit of the first request changed",
            mine,
            vec![f1.clone(), spoiled(&r1, 0)],
            dec,
        ),
        (
            "request-tag",
            "A bit of its tag changed",
            mine,
            vec![f1.clone(), spoiled(&r1, last(&r1))],
            dec,
        ),
        (
            "request-short",
            "Its last byte is missing",
            mine,
            vec![f1.clone(), cut(&r1)],
            dec,
        ),
        (
            "request-replayed",
            "The first request a second time",
            mine,
            vec![f1.clone(), r1.clone(), r1.clone()],
            dec,
        ),
        (
            "request-reordered",
            "The second request without the first",
            mine,
            vec![f1.clone(), r2.clone()],
            dec,
        ),
        (
            "request-other-session",
            "The first request of another session of the same pairing",
            mine,
            vec![f1.clone(), again[2].clone()],
            dec,
        ),
        (
            "request-reflected",
            "The app's own answer sent back to it",
            mine,
            vec![f1.clone(), r1.clone(), a1.clone()],
            dec,
        ),
        (
            "request-pair",
            "An authentic message that is not a request",
            mine,
            vec![f1.clone(), no_request],
            bad,
        ),
    ] {
        let mut app = App::with_record(pairing_id, ID, s.app.clone(), extension_public);
        let (_, end) = s.app_end(&mut app, &received, &answers);
        v.push(
            V::new(format!("session-app-{name}"), what)
                .i("side", "app")
                .i("extension_id", ID)
                .ih("pairing_id", pairing_id.as_bytes())
                .ih("app_private", &s.app[..])
                .ih("extension_public", &extension_public)
                .i("answers", answers_hex.clone())
                .i("received", hexes(&received))
                .r(&once[1..])
                .reject(error, end),
        );
    }

    // The extension's side.
    let answered = |n: usize, a: &Answer| {
        let (_, mut transport) = s.bare(&frames);
        for (r, a) in [(&r1, &answers[0]), (&r2, &answers[1])].iter().take(n) {
            transport.open(&message(r)).expect("a request");
            transport.seal(&a.to_bytes()).expect("short");
        }
        noise(transport.seal(&a.to_bytes()).expect("short"))
    };
    let swapped = Answer::Done(Done::Fill(values(&[
        (Field::Password, "correct horse battery staple"),
        (Field::Username, "someone@login.example"),
    ])));
    let fewer = Answer::Done(Done::Fill(values(&[(
        Field::Password,
        "correct horse battery staple",
    )])));
    for (name, what, received, error) in [
        (
            "message-2-key",
            "A bit of the one-time key in message 2 changed",
            vec![spoiled(&f2, 0)],
            hs,
        ),
        (
            "message-2-tag",
            "A bit of message 2's tag changed",
            vec![spoiled(&f2, 47)],
            hs,
        ),
        (
            "message-2-other-session",
            "Message 2 of another session of the same pairing",
            vec![again[1].clone()],
            hs,
        ),
        (
            "answer-bit",
            "A bit of the first answer changed",
            vec![f2.clone(), spoiled(&a1, 0)],
            dec,
        ),
        (
            "answer-tag",
            "A bit of its tag changed",
            vec![f2.clone(), spoiled(&a1, last(&a1))],
            dec,
        ),
        (
            "answer-short",
            "Its last byte is missing",
            vec![f2.clone(), cut(&a1)],
            dec,
        ),
        (
            "answer-replayed",
            "The first answer also for the second request",
            vec![f2.clone(), a1.clone(), a1.clone()],
            dec,
        ),
        (
            "answer-reordered",
            "The second answer for the first request",
            vec![f2.clone(), a2.clone()],
            dec,
        ),
        (
            "answer-other-session",
            "The first answer of another session of the same pairing",
            vec![f2.clone(), again[3].clone()],
            dec,
        ),
        (
            "answer-reflected",
            "The extension's own request sent back to it",
            vec![f2.clone(), r1.clone()],
            dec,
        ),
        (
            "answer-type",
            "An authentic answer to another request",
            vec![f2.clone(), answered(0, &answers[1])],
            bad,
        ),
        (
            "answer-fields-order",
            "An authentic answer with the fields in another order",
            vec![f2.clone(), a1.clone(), answered(1, &swapped)],
            bad,
        ),
        (
            "answer-fields-fewer",
            "An authentic answer without a field that was asked for",
            vec![f2.clone(), a1.clone(), answered(1, &fewer)],
            bad,
        ),
    ] {
        let (_, end) = extension_end(s.start(&app_public), &received, &requests);
        v.push(
            V::new(format!("session-extension-{name}"), what)
                .i("side", "extension")
                .i("extension_id", ID)
                .ih("pairing_id", s.pairing_id.as_bytes())
                .ih("extension_private", &s.extension[..])
                .ih("app_public", &app_public)
                .i("requests", requests_hex.clone())
                .i("received", hexes(&received))
                .r(&once[..1])
                .reject(error, end),
        );
    }
    let (_, end) = extension_end(
        s.start(&app_public),
        &[f2.clone(), a1.clone(), a2.clone()],
        &requests,
    );
    assert!(matches!(end, Ok(Some(Event::Answer(_)))));
    file("session", SPEC, "3.5", v)
}

// 2.3 and 2.4: frames.

/// `u32` length, then the bytes: any `text`, `bytes`, `list` or `set`, whatever its limit.
fn prefixed(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[..], b].concat()
}

fn accept<T: Encode + Decode + PartialEq>(
    out: &mut Vec<V>,
    structure: &str,
    (name, what): (&str, &str),
    fields: Value,
    value: T,
) {
    let bytes = value.to_bytes();
    assert!(ok(name, decode::<T>(&bytes)) == value, "{name}");
    out.push(
        V::new(name, what)
            .i("structure", structure)
            .i("fields", fields)
            .oh("encoding", &bytes),
    );
}

fn reject<T: Decode>(
    out: &mut Vec<V>,
    structure: &str,
    (name, what): (&str, &str),
    bytes: &[u8],
    error: &str,
) {
    out.push(
        V::new(name, what)
            .i("structure", structure)
            .ih("encoding", bytes)
            .reject(error, decode::<T>(bytes)),
    );
}

fn frames() -> File {
    let mut v = Vec::new();
    let pairing_id = id("frame-pairing");
    let message: [u8; FIRST_MESSAGE_LEN] = det("frame-message", 48).try_into().expect("48 bytes");
    let first = |frame_type: u16| {
        json!({
            "version": 1,
            "frame_type": frame_type,
            "pairing_id": hex(pairing_id.as_bytes()),
            "message": hex(&message),
        })
    };
    let f = "Frame";
    let pair = Frame::Pair {
        pairing_id,
        message,
    };
    let connect = Frame::Connect {
        pairing_id,
        message,
    };
    let later = det("frame-noise", 96);
    let noise_json = |m: &[u8]| json!({"version": 1, "frame_type": 3, "message": hex(m)});
    accept(&mut v, f, ("frame-pair", "`pair`"), first(1), pair.clone());
    accept(&mut v, f, ("frame-connect", "`connect`"), first(2), connect);
    let one = Frame::noise(later.clone()).expect("short");
    let empty = Frame::noise(vec![]).expect("short");
    accept(
        &mut v,
        f,
        ("frame-noise", "`noise`"),
        noise_json(&later),
        one.clone(),
    );
    accept(
        &mut v,
        f,
        (
            "frame-noise-empty",
            "A `noise` frame may be empty. It never decrypts",
        ),
        noise_json(&[]),
        empty,
    );
    let bare = |frame_type: u16| json!({"version": 1, "frame_type": frame_type});
    accept(&mut v, f, ("frame-show", "`show`"), bare(4), Frame::Show);
    for (n, reason) in [
        Reason::Version,
        Reason::NotRunning,
        Reason::Locked,
        Reason::NotPaired,
        Reason::NoCode,
        Reason::NotAllowed,
        Reason::Busy,
        Reason::Failed,
    ]
    .into_iter()
    .enumerate()
    {
        let (name, what) = (
            format!("frame-refused-{}", n + 1),
            format!("`refused`: {reason:?}"),
        );
        let fields = json!({"version": 1, "frame_type": 5, "reason": n + 1});
        accept(&mut v, f, (&name, &what), fields, Frame::Refused(reason));
    }
    accept(&mut v, f, ("frame-shown", "`shown`"), bare(6), Frame::Shown);
    let hello = |s: &str| HostHello {
        extension_id: text(s),
    };
    let h = "HostHello";
    for (name, what, extension_id) in [
        ("hello-chromium", "From a Chromium browser", ID.to_string()),
        (
            "hello-firefox",
            "From Firefox",
            "arg@vectors.example".into(),
        ),
        ("hello-longest", "The longest id", "x".repeat(128)),
    ] {
        let fields = json!({"version": 1, "extension_id": extension_id});
        accept(&mut v, h, (name, what), fields, hello(&extension_id));
    }

    let pair = pair.to_bytes();
    let one = one.to_bytes();
    let show = Frame::Show.to_bytes();
    let refused = Frame::Refused(Reason::Failed).to_bytes();
    let with = |b: &[u8], at: usize, x: u8| {
        let mut b = b.to_vec();
        b[at] = x;
        b
    };
    let (bad, version) = ("Malformed", "UnsupportedVersion");
    for (name, what, bytes, error) in [
        ("frame-version-0", "Version 0", with(&pair, 1, 0), version),
        ("frame-version-2", "Version 2", with(&pair, 1, 2), version),
        (
            "frame-version-2-other-form",
            "Version 2, whatever follows",
            vec![0, 2, 0xAA, 0xBB, 0xCC],
            version,
        ),
        ("frame-empty", "No bytes", vec![], bad),
        ("frame-one-byte", "Half a version", vec![0], bad),
        ("frame-no-type", "Only a version", vec![0, 1], bad),
        ("frame-type-0", "Type 0", with(&show, 3, 0), bad),
        ("frame-type-7", "Type 7", with(&show, 3, 7), bad),
        (
            "frame-pair-short",
            "A message of 47 bytes",
            pair[..pair.len() - 1].to_vec(),
            bad,
        ),
        (
            "frame-pair-long",
            "A message of 49 bytes",
            [&pair[..], &[0]].concat(),
            bad,
        ),
        (
            "frame-pair-zero-id",
            "A `pairing_id` of zeros",
            [&pair[..4], &[0; 16], &pair[20..]].concat(),
            bad,
        ),
        (
            "frame-noise-short",
            "Fewer bytes than the length says",
            one[..one.len() - 1].to_vec(),
            bad,
        ),
        (
            "frame-noise-long",
            "More bytes than the length says",
            [&one[..], &[0]].concat(),
            bad,
        ),
        (
            "frame-noise-65536",
            "A length above the limit",
            [&[0, 1, 0, 3][..], &65_536u32.to_be_bytes()].concat(),
            bad,
        ),
        (
            "frame-show-long",
            "A byte after `show`",
            [&show[..], &[0]].concat(),
            bad,
        ),
        ("frame-reason-0", "Reason 0", with(&refused, 5, 0), bad),
        ("frame-reason-9", "Reason 9", with(&refused, 5, 9), bad),
    ] {
        reject::<Frame>(&mut v, f, (name, what), &bytes, error);
    }
    let known = hello(ID).to_bytes();
    let raw = |id: &[u8]| [&[0, 1][..], &prefixed(id)].concat();
    for (name, what, bytes, error) in [
        ("hello-version-2", "Version 2", with(&known, 1, 2), version),
        ("hello-129", "An id of 129 bytes", raw(&[b'x'; 129]), bad),
        ("hello-nul", "An id with U+0000", raw(b"a\0b"), bad),
        ("hello-utf-8", "An id that is not UTF-8", raw(&[0xFF]), bad),
        (
            "hello-trailing",
            "A byte after the id",
            [&known[..], &[0]].concat(),
            bad,
        ),
    ] {
        reject::<HostHello>(&mut v, h, (name, what), &bytes, error);
    }
    file("frames", SPEC, "2.3", v)
}

// 2.5 to 2.7: requests and answers.

fn page(page: &str, frame: Option<&str>) -> PageAddress {
    PageAddress::new(text(page), frame.map(text)).expect("two origins")
}

fn login() -> LoginRef {
    LoginRef {
        vault_id: id("login-vault"),
        item_id: id("login-item"),
    }
}

fn entry(title: &str, username: &str) -> LoginEntry {
    LoginEntry {
        login: login(),
        title: text(title),
        username: text(username),
        has_password: true,
        has_code: false,
        may_copy: true,
        may_change: true,
    }
}

fn values(all: &[(Field, &str)]) -> List<FieldValue, 3> {
    let all = all.iter().map(|&(field, value)| FieldValue {
        field,
        value: password(value),
    });
    List::new(all.collect()).expect("at most three")
}

fn address_json(a: &PageAddress) -> Value {
    json!({"page": a.page(), "frame": a.frame()})
}

fn login_json(l: &LoginRef) -> Value {
    json!({"vault_id": hex(l.vault_id.as_bytes()), "item_id": hex(l.item_id.as_bytes())})
}

fn entry_json(e: &LoginEntry) -> Value {
    json!({
        "login": login_json(&e.login),
        "title": e.title.as_str(),
        "username": e.username.as_str(),
        "has_password": e.has_password,
        "has_code": e.has_code,
        "may_copy": e.may_copy,
        "may_change": e.may_change,
    })
}

fn request_json(r: &Request) -> Value {
    let mut o = json!({"request_type": r.request_type().code()});
    if let Some(a) = r.address() {
        o["address"] = address_json(a);
    }
    match r {
        Request::Match { .. } | Request::Disconnect | Request::Offers => {}
        Request::Fill { login, fields, .. } => {
            o["login"] = login_json(login);
            o["fields"] = fields.iter().map(|f| f.code()).collect();
        }
        Request::Copy { login, field, .. } => {
            o["login"] = login_json(login);
            o["field"] = field.code().into();
        }
        Request::Check {
            username, password, ..
        } => {
            o["username"] = username.as_str().into();
            o["password"] = password.as_str().into();
        }
        Request::Save {
            title,
            username,
            password,
            ..
        } => {
            o["title"] = title.as_str().into();
            o["username"] = username.as_str().into();
            o["password"] = password.as_str().into();
        }
        Request::Update {
            login, password, ..
        } => {
            o["login"] = login_json(login);
            o["password"] = password.as_str().into();
        }
        Request::AddAddress { login, .. } => o["login"] = login_json(login),
        Request::Create {
            title,
            username,
            max_length,
            ..
        } => {
            o["title"] = title.as_str().into();
            o["username"] = username.as_str().into();
            o["max_length"] = (*max_length).into();
        }
        Request::Renew {
            login, max_length, ..
        } => {
            o["login"] = login_json(login);
            o["max_length"] = (*max_length).into();
        }
        Request::Offer {
            username,
            old_password,
            password,
            ..
        } => {
            o["username"] = username.as_str().into();
            o["old_password"] = old_password.as_str().into();
            o["password"] = password.as_str().into();
        }
        Request::Settle {
            offer_id,
            decision,
            username,
        } => {
            o["offer_id"] = hex(offer_id.as_bytes());
            o["decision"] = decision.code().into();
            o["username"] = username.as_str().into();
        }
    }
    o
}

fn answer_json(a: &Answer) -> Value {
    let done = match a {
        Answer::Not(t, problem) => {
            return json!({"request_type": t.code(), "outcome": problem.code()});
        }
        Answer::Done(d) => d,
    };
    let mut o = json!({"request_type": done.request_type().code(), "outcome": 1});
    match done {
        Done::Pair
        | Done::Copy
        | Done::Update
        | Done::AddAddress
        | Done::Disconnect
        | Done::Settle => {}
        Done::Match(m) => {
            o["match"] = json!({
                "logins": m.matching().iter().map(entry_json).collect::<Vec<_>>(),
                "more": m.more(),
                "same_domain": m
                    .domain_logins()
                    .iter()
                    .map(|d| json!({"entry": entry_json(&d.entry), "host": d.host.as_str()}))
                    .collect::<Vec<_>>(),
                "look_alike": m.resembles(),
            });
        }
        Done::Fill(all) => {
            o["values"] = all
                .iter()
                .map(|x| json!({"field": x.field.code(), "value": x.value.as_str()}))
                .collect();
        }
        Done::Check(c) | Done::Offer(c) => {
            let (state, login) = match c {
                CheckAnswer::New => (1, Value::Null),
                CheckAnswer::Changed(e) => (2, entry_json(e)),
                CheckAnswer::Known(e) => (3, entry_json(e)),
            };
            o["check"] = json!({"state": state, "login": login});
        }
        Done::Save(l) => o["login"] = login_json(l),
        Done::Create { login, password } => {
            o["login"] = login_json(login);
            o["password"] = password.as_str().into();
        }
        Done::Renew { password } => o["password"] = password.as_str().into(),
        Done::Offers(all) => {
            o["offers"] = all
                .iter()
                .map(|x| {
                    json!({
                        "offer_id": hex(x.offer_id.as_bytes()),
                        "host": x.host.as_str(),
                        "username": x.username.as_str(),
                        "changes": x.changes.as_ref().map(entry_json),
                    })
                })
                .collect();
        }
    }
    o
}

fn messages() -> File {
    let mut v = Vec::new();
    requests(&mut v);
    answers(&mut v);
    file("messages", SPEC, "2.5", v)
}

fn requests(v: &mut Vec<V>) {
    let address = page("https://login.example", None);
    let framed = page("https://shop.example", Some("https://login.example:8443"));
    let long = |c: &str| c.repeat(1024);
    let widest = page(&"a".repeat(300), Some(&"b".repeat(300)));
    let one = |f: &[Field]| Fields::new(f.to_vec()).expect("fields");
    let (user, pw) = ("someone@login.example", "pässword 🔑");
    let all = [
        (
            "match",
            "`match`",
            Request::Match {
                address: address.clone(),
            },
        ),
        (
            "match-frame",
            "The form is in a frame of another origin",
            Request::Match {
                address: framed.clone(),
            },
        ),
        (
            "fill",
            "`fill` for one field",
            Request::Fill {
                address: address.clone(),
                login: login(),
                fields: one(&[Field::Password]),
            },
        ),
        (
            "fill-all",
            "`fill` for every field",
            Request::Fill {
                address: framed,
                login: login(),
                fields: one(&[Field::Username, Field::Password, Field::Code]),
            },
        ),
        (
            "copy",
            "`copy`",
            Request::Copy {
                address: address.clone(),
                login: login(),
                field: Field::Code,
            },
        ),
        (
            "check",
            "`check` without a user name",
            Request::Check {
                address: address.clone(),
                username: text(""),
                password: password(pw),
            },
        ),
        (
            "save",
            "`save`",
            Request::Save {
                address: address.clone(),
                title: text(""),
                username: text(user),
                password: password(pw),
            },
        ),
        (
            "save-longest",
            "Every field of `save` at its limit",
            Request::Save {
                address: widest,
                title: text(&long("t")),
                username: text(&long("u")),
                password: password(&long("p")),
            },
        ),
        (
            "update",
            "`update`",
            Request::Update {
                address: address.clone(),
                login: login(),
                password: password(pw),
            },
        ),
        (
            "add-address",
            "`add_address`",
            Request::AddAddress {
                address: address.clone(),
                login: login(),
            },
        ),
        (
            "create",
            "`create` for a page without a length limit",
            Request::Create {
                address: address.clone(),
                title: text("Example"),
                username: text(user),
                max_length: 0,
            },
        ),
        (
            "renew",
            "`renew`",
            Request::Renew {
                address: address.clone(),
                login: login(),
                max_length: 20,
            },
        ),
        ("disconnect", "`disconnect`", Request::Disconnect),
        (
            "offer",
            "`offer` from a form that changes the password",
            Request::Offer {
                address: address.clone(),
                username: text(""),
                old_password: password("before"),
                password: password(pw),
            },
        ),
        ("offers", "`offers`", Request::Offers),
        (
            "settle-save",
            "`settle`: save it",
            Request::Settle {
                offer_id: id("offer"),
                decision: Decision::Save,
                username: text(user),
            },
        ),
        (
            "settle-update",
            "`settle`: update the login",
            Request::Settle {
                offer_id: id("offer"),
                decision: Decision::Update,
                username: text(""),
            },
        ),
        (
            "settle-drop",
            "`settle`: forget it",
            Request::Settle {
                offer_id: id("offer"),
                decision: Decision::Drop,
                username: text(""),
            },
        ),
    ];
    for (name, what, r) in all {
        let name = format!("request-{name}");
        accept(v, "Request", (&name, what), request_json(&r), r);
    }

    // Built by hand, since the types do not hold them.
    let a = address.to_bytes();
    let l = login().to_bytes();
    let t = |n: u16| n.to_be_bytes().to_vec();
    let origin = |s: &[u8]| prefixed(s);
    let codes = |f: &[u16]| prefixed(&f.iter().flat_map(|f| f.to_be_bytes()).collect::<Vec<_>>());
    let fill = |fields: Vec<u8>| [t(3), a.clone(), l.clone(), fields].concat();
    let typed = |n: u16, texts: &[&[u8]]| {
        let texts = texts.iter().flat_map(|s| prefixed(s));
        t(n).into_iter().chain(a.clone()).chain(texts).collect()
    };
    let over = [b'x'; 1025];
    let same = [
        origin(b"https://a.example"),
        vec![1],
        origin(b"https://a.example"),
    ]
    .concat();
    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        ("pair", "`pair` is only an answer", t(1)),
        ("type-0", "Type 0", t(0)),
        ("type-15", "Type 15", t(15)),
        (
            "trailing",
            "A byte too many",
            [Request::Disconnect.to_bytes(), vec![0]].concat(),
        ),
        (
            "frame-equals-page",
            "`frame` equals `page`",
            [t(2), same].concat(),
        ),
        (
            "optional-2",
            "An `optional` that starts with 2",
            [t(2), origin(b"https://a.example"), vec![2]].concat(),
        ),
        (
            "page-301",
            "A `page` of 301 bytes",
            [t(2), origin(&over[..301]), vec![0]].concat(),
        ),
        (
            "frame-301",
            "A `frame` of 301 bytes",
            [
                t(2),
                origin(b"https://a.example"),
                vec![1],
                origin(&over[..301]),
            ]
            .concat(),
        ),
        (
            "page-nul",
            "U+0000 in a text",
            [t(2), origin(b"https://a\0.example"), vec![0]].concat(),
        ),
        (
            "page-utf-8",
            "A text that is not UTF-8",
            [t(2), origin(b"https://\xFF.example"), vec![0]].concat(),
        ),
        (
            "zero-item-id",
            "An `item_id` of zeros",
            [t(8), a.clone(), l[..16].to_vec(), vec![0; 16]].concat(),
        ),
        ("fill-none", "`fill` for no field", fill(codes(&[]))),
        ("fill-order", "Fields out of order", fill(codes(&[2, 1]))),
        ("fill-twice", "A field twice", fill(codes(&[1, 1]))),
        ("fill-field-4", "Field 4", fill(codes(&[4]))),
        ("fill-four", "Four fields", fill(codes(&[1, 2, 3, 4]))),
        (
            "copy-field-0",
            "Field 0",
            [t(4), a.clone(), l.clone(), t(0)].concat(),
        ),
        (
            "check-empty",
            "An empty password in `check`",
            typed(5, &[b"u", b""]),
        ),
        (
            "save-empty",
            "An empty password in `save`",
            typed(6, &[b"", b"u", b""]),
        ),
        (
            "update-empty",
            "An empty password in `update`",
            [t(7), a.clone(), l.clone(), prefixed(b"")].concat(),
        ),
        (
            "offer-empty",
            "An empty password in `offer`",
            typed(12, &[b"u", b"before", b""]),
        ),
        (
            "settle-decision-0",
            "Decision 0",
            [t(14), id("offer").to_bytes(), t(0), prefixed(b"")].concat(),
        ),
        (
            "settle-decision-4",
            "Decision 4",
            [t(14), id("offer").to_bytes(), t(4), prefixed(b"")].concat(),
        ),
        (
            "settle-update-username",
            "A user name for another decision than `save`",
            [t(14), id("offer").to_bytes(), t(2), prefixed(b"u")].concat(),
        ),
        (
            "username-1025",
            "A `username` of 1,025 bytes",
            typed(5, &[&over, b"p"]),
        ),
        (
            "password-1025",
            "A `password` of 1,025 bytes",
            typed(5, &[b"u", &over]),
        ),
        (
            "title-1025",
            "A `title` of 1,025 bytes",
            typed(6, &[&over, b"u", b"p"]),
        ),
        (
            "text-cut",
            "A text shorter than its length says",
            [t(2), 20u32.to_be_bytes().to_vec(), b"https://".to_vec()].concat(),
        ),
    ];
    for (name, what, bytes) in cases {
        let name = format!("request-{name}");
        reject::<Request>(v, "Request", (&name, what), &bytes, "Malformed");
    }
}

fn answers(v: &mut Vec<V>) {
    let user = "someone@login.example";
    let host = |e: LoginEntry, h: &str| DomainEntry {
        entry: e,
        host: text(h),
    };
    let list = |e: LoginEntry, n: usize| List::new(vec![e; n]).expect("within the limit");
    let waits = |changes| OfferEntry {
        offer_id: id("offer"),
        host: text("login.example"),
        username: text(user),
        changes,
    };
    let fill_only = LoginEntry {
        has_code: true,
        may_copy: false,
        may_change: false,
        ..entry("Shared", user)
    };
    let done = [
        ("pair", "`pair`", Done::Pair),
        (
            "match",
            "Two logins, one of them fill-only",
            Done::Match(MatchAnswer::logins(
                List::new(vec![entry("Example", user), fill_only]).expect("two"),
                false,
            )),
        ),
        (
            "match-most",
            "100 logins, and others left out",
            Done::Match(MatchAnswer::logins(list(entry("", ""), 100), true)),
        ),
        (
            "match-longest-texts",
            "Title and user name of 256 bytes",
            Done::Match(MatchAnswer::logins(
                list(entry(&"t".repeat(256), &"u".repeat(256)), 1),
                false,
            )),
        ),
        (
            "match-none",
            "No login and no hint",
            Done::Match(MatchAnswer::default()),
        ),
        (
            "match-same-domain",
            "The most logins of the same domain",
            Done::Match(MatchAnswer::same_domain(
                List::new(vec![host(entry("Example", user), "www.login.example"); 10])
                    .expect("ten"),
            )),
        ),
        (
            "match-look-alike",
            "The page resembles a saved host",
            Done::Match(MatchAnswer::look_alike(text("login.example"))),
        ),
        (
            "fill",
            "All three fields",
            Done::Fill(values(&[
                (Field::Username, user),
                (Field::Password, "pässword 🔑"),
                (Field::Code, "123456"),
            ])),
        ),
        ("copy", "`copy`", Done::Copy),
        ("check-new", "A new login", Done::Check(CheckAnswer::New)),
        (
            "check-changed",
            "The password differs",
            Done::Check(CheckAnswer::Changed(entry("Example", user))),
        ),
        (
            "check-known",
            "Arg has it",
            Done::Check(CheckAnswer::Known(entry("Example", user))),
        ),
        ("save", "`save`", Done::Save(login())),
        ("update", "`update`", Done::Update),
        ("add-address", "`add_address`", Done::AddAddress),
        (
            "create",
            "`create`, with a password at its limit",
            Done::Create {
                login: login(),
                password: password(&"p".repeat(1024)),
            },
        ),
        (
            "renew",
            "`renew`",
            Done::Renew {
                password: password("made-up-by-arg"),
            },
        ),
        ("disconnect", "`disconnect`", Done::Disconnect),
        (
            "offer-new",
            "The app keeps a new login",
            Done::Offer(CheckAnswer::New),
        ),
        (
            "offer-known",
            "The app has it, and keeps nothing",
            Done::Offer(CheckAnswer::Known(entry("Example", user))),
        ),
        (
            "offers-none",
            "Nothing waits",
            Done::Offers(List::default()),
        ),
        (
            "offers",
            "A new login and another password",
            Done::Offers(
                List::new(vec![waits(None), waits(Some(entry("Example", user)))]).expect("two"),
            ),
        ),
        (
            "offers-most",
            "Five, with every text at its limit",
            Done::Offers(
                List::new(vec![
                    OfferEntry {
                        host: text(&"h".repeat(300)),
                        username: text(&"u".repeat(1024)),
                        ..waits(Some(entry(&"t".repeat(256), &"u".repeat(256))))
                    };
                    5
                ])
                .expect("five"),
            ),
        ),
        ("settle", "`settle`", Done::Settle),
    ];
    for (name, what, d) in done {
        let (name, a) = (format!("answer-{name}"), Answer::Done(d));
        accept(v, "Answer", (&name, what), answer_json(&a), a);
    }
    for (name, what, t, problem) in [
        (
            "bad-address",
            "`bad_address`",
            RequestType::Match,
            Problem::BadAddress,
        ),
        (
            "no-match",
            "`no_match`",
            RequestType::Fill,
            Problem::NoMatch,
        ),
        (
            "not-permitted",
            "`not_permitted`",
            RequestType::Copy,
            Problem::NotPermitted,
        ),
        ("limit", "`limit`", RequestType::Match, Problem::Limit),
        (
            "declined",
            "`declined`",
            RequestType::Pair,
            Problem::Declined,
        ),
        (
            "not-available",
            "`not_available`",
            RequestType::Create,
            Problem::NotAvailable,
        ),
        (
            "not-saved",
            "`not_saved`",
            RequestType::Save,
            Problem::NotSaved,
        ),
    ] {
        let (name, a) = (format!("answer-{name}"), Answer::Not(t, problem));
        accept(v, "Answer", (&name, what), answer_json(&a), a);
    }

    // Built by hand, since the types do not hold them.
    let head = |t: u16, outcome: u16| [t.to_be_bytes(), outcome.to_be_bytes()].concat();
    let e = entry("t", "u").to_bytes();
    let domain = host(entry("t", "u"), "h.example").to_bytes();
    let matched = |logins: usize, more: u8, same: usize, look: Option<&str>| {
        let look = look.map(text::<300>).to_bytes();
        let logins = prefixed(&e.repeat(logins));
        [
            head(2, 1),
            logins,
            vec![more],
            prefixed(&domain.repeat(same)),
            look,
        ]
        .concat()
    };
    let check = |state: u16, login: Option<&[u8]>| {
        let login = login.map_or(vec![0], |l| [&[1], l].concat());
        [head(5, 1), state.to_be_bytes().to_vec(), login].concat()
    };
    let offers = |n: usize| [head(13, 1), prefixed(&waits(None).to_bytes().repeat(n))].concat();
    let value = |field: u16, value: &[u8]| [field.to_be_bytes().to_vec(), prefixed(value)].concat();
    let fill = |all: &[Vec<u8>]| [head(3, 1), prefixed(&all.concat())].concat();
    let titled = |title: usize, flag: u8| {
        let texts = [prefixed(&vec![b't'; title]), prefixed(b"u")].concat();
        let entry = [login().to_bytes(), texts, vec![flag, 0, 1, 1]].concat();
        [
            head(2, 1),
            prefixed(&entry),
            vec![0],
            prefixed(b""),
            vec![0],
        ]
        .concat()
    };
    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        ("type-0", "Type 0", head(0, 1)),
        ("type-15", "Type 15", head(15, 1)),
        ("outcome-0", "Outcome 0", head(4, 0)),
        ("outcome-9", "Outcome 9", head(4, 9)),
        (
            "trailing",
            "A byte after `copy`",
            [head(4, 1), vec![0]].concat(),
        ),
        (
            "not-done-body",
            "A body although nothing was done",
            [head(6, 8), login().to_bytes()].concat(),
        ),
        ("no-body", "`save` without the new login", head(6, 1)),
        ("match-101", "101 logins", matched(101, 0, 0, None)),
        (
            "match-11-domains",
            "11 logins of the same domain",
            matched(0, 0, 11, None),
        ),
        (
            "match-more-of-none",
            "`more` without a login",
            matched(0, 1, 0, None),
        ),
        (
            "match-both",
            "Logins and a login of the same domain",
            matched(1, 0, 1, None),
        ),
        (
            "match-look-alike-and-logins",
            "Logins and a look-alike",
            matched(1, 0, 0, Some("h.example")),
        ),
        (
            "match-look-alike-and-domain",
            "A login of the same domain and a look-alike",
            matched(0, 0, 1, Some("h.example")),
        ),
        ("match-bool-2", "A `bool` of 2", titled(1, 2)),
        ("match-title-257", "A title of 257 bytes", titled(257, 1)),
        ("check-new-login", "`new` with a login", check(1, Some(&e))),
        (
            "check-changed-none",
            "`changed` without a login",
            check(2, None),
        ),
        (
            "check-known-none",
            "`known` without a login",
            check(3, None),
        ),
        ("check-state-0", "State 0", check(0, None)),
        ("check-state-4", "State 4", check(4, Some(&e))),
        ("offers-six", "Six offers", offers(6)),
        (
            "settle-body",
            "A byte after `settle`",
            [head(14, 1), vec![0]].concat(),
        ),
        ("fill-field-4", "Field 4", fill(&[value(4, b"v")])),
        (
            "fill-four",
            "Four values",
            fill(&[value(1, b""), value(1, b""), value(2, b""), value(3, b"")]),
        ),
        (
            "fill-value-1025",
            "A value of 1,025 bytes",
            fill(&[value(1, &[b'v'; 1025])]),
        ),
        (
            "renew-1025",
            "A password of 1,025 bytes",
            [head(10, 1), prefixed(&[b'p'; 1025])].concat(),
        ),
    ];
    for (name, what, bytes) in cases {
        let name = format!("answer-{name}");
        reject::<Answer>(v, "Answer", (&name, what), &bytes, "Malformed");
    }
}

//! Both ends against each other, and against a program in the middle (08 sections 3.3 to 3.5
//! and 5.2).

use core::time::Duration;
use std::collections::HashMap;

use arg_channel::app::{
    self, CODE_TIME, CODE_TRIES, CONNECTIONS_MAX, CodeSlot, Host, PAIRINGS_MAX, Step, Why,
};
use arg_channel::code::PairingCode;
use arg_channel::extension::{self, Event};
use arg_channel::{Error, Key, Random};
use arg_proto::extension::{
    Answer, CheckAnswer, Done, Field, FieldValue, Fields, Frame, HostHello, LoginEntry, LoginRef,
    MatchAnswer, PageAddress, Password, Problem, Reason, Request, RequestType,
};
use arg_proto::{Decode, Encode, Error as Spec, Id, List, Text};
use zeroize::Zeroizing;

const ID: &str = "abcdefghijklmnopabcdefghijklmnop";
const START: Duration = Duration::from_secs(1_000);

struct Os;

impl Random for Os {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        arg_crypto::random::fill(out).map_err(|_| Error::Random)
    }
}

struct Stored {
    extension_id: String,
    private: [u8; 32],
    extension_public: [u8; 32],
}

/// The app's state as the checks see it.
struct App {
    unlocked: bool,
    slot: Option<CodeSlot>,
    stored: HashMap<[u8; 16], Stored>,
    recorded_program: bool,
    known_program: bool,
    storage_works: bool,
}

impl App {
    fn new() -> Self {
        Self {
            unlocked: true,
            slot: None,
            stored: HashMap::new(),
            recorded_program: true,
            known_program: true,
            storage_works: true,
        }
    }

    /// A new code, as the user would read it.
    fn show_code(&mut self, now: Duration) -> PairingCode {
        let slot = self.slot.insert(CodeSlot::new(&mut Os, now).unwrap());
        PairingCode::parse(&slot.code(now).unwrap().text()).unwrap()
    }
}

impl Host for App {
    fn is_ours(&self, extension_id: &str) -> bool {
        extension_id == ID
    }
    fn is_unlocked(&self) -> bool {
        self.unlocked
    }
    fn code(&mut self) -> Option<&mut CodeSlot> {
        self.slot.as_mut()
    }
    fn pairing(&self, id: &Id) -> Option<app::Record> {
        self.stored.get(id.as_bytes()).map(|s| app::Record {
            pairing_id: *id,
            extension_id: Text::new(s.extension_id.clone()).unwrap(),
            private: Key::new(s.private),
            extension_public: s.extension_public,
        })
    }
    fn is_recorded_program(&self, _: &Id) -> bool {
        self.recorded_program
    }
    fn is_known_program(&self) -> bool {
        self.known_program
    }
    fn store(&mut self, r: app::Record) -> bool {
        if self.storage_works {
            let s = Stored {
                extension_id: r.extension_id.as_str().into(),
                private: *r.private,
                extension_public: r.extension_public,
            };
            self.stored.insert(*r.pairing_id.as_bytes(), s);
        }
        self.storage_works
    }
}

fn hello(id: &str) -> Vec<u8> {
    HostHello {
        extension_id: Text::new(id.into()).unwrap(),
    }
    .to_bytes()
}

fn port(now: Duration) -> app::Port {
    app::Port::new(&hello(ID), now).unwrap()
}

fn sent(e: Result<Event, Error>) -> Vec<u8> {
    match e {
        Ok(Event::Send(f)) => f,
        Err(e) => panic!("{e}"),
        _ => panic!("another event"),
    }
}

fn reply(s: Result<Step, app::Ended>) -> Vec<u8> {
    match s {
        Ok(Step::Reply(f) | Step::ReplyAndClose(f)) => f,
        other => panic!("{other:?}"),
    }
}

fn reason(frame: &[u8]) -> Reason {
    match Frame::from_bytes(frame).unwrap() {
        Frame::Refused(r) => r,
        other => panic!("{other:?}"),
    }
}

/// The app refuses with this reason, for this cause, and has nothing left to say.
fn refused(s: Result<Step, app::Ended>, why: Why, r: Reason) {
    let e = s.expect_err("accepted");
    assert_eq!(e.why, why);
    assert_eq!(reason(&e.refusal.expect("no refusal")), r);
}

/// The app closes the port without a word.
fn cut(s: Result<Step, app::Ended>, why: Why) {
    let e = s.expect_err("accepted");
    assert_eq!(e.why, why);
    assert!(e.refusal.is_none());
}

fn failed(e: Spec) -> Why {
    Why::Failed(e.into())
}

fn pair(app: &mut App) -> extension::Record {
    let code = app.show_code(START);
    let (mut e, m1) = extension::Port::pair(ID, &code, &mut Os).unwrap();
    let mut a = port(START);
    let m2 = reply(a.receive(&m1, app, &mut Os, START));
    let m3 = sent(e.receive(&m2));
    let done = reply(a.receive(&m3, app, &mut Os, START));
    match e.receive(&done) {
        Ok(Event::Paired(record)) => record,
        _ => panic!("not paired"),
    }
}

fn connect(app: &mut App, record: &extension::Record) -> (extension::Port, app::Port) {
    let (mut e, m1) = extension::Port::connect(ID, record, &mut Os).unwrap();
    let mut a = port(START);
    let m2 = reply(a.receive(&m1, app, &mut Os, START));
    assert!(matches!(e.receive(&m2), Ok(Event::Ready)));
    (e, a)
}

fn address() -> PageAddress {
    PageAddress::new(Text::new("https://login.example".into()).unwrap(), None).unwrap()
}

fn login() -> LoginRef {
    LoginRef {
        vault_id: Id::new([1; 16]).unwrap(),
        item_id: Id::new([2; 16]).unwrap(),
    }
}

fn password(s: &str) -> Password {
    Password::new(Zeroizing::new(s.into())).unwrap()
}

fn fill() -> Request {
    Request::Fill {
        address: address(),
        login: login(),
        fields: Fields::new(vec![Field::Password, Field::Username]).unwrap(),
    }
}

fn filled(fields: &[Field]) -> Answer {
    let values = fields
        .iter()
        .map(|&field| FieldValue {
            field,
            value: password("correct horse"),
        })
        .collect();
    Answer::Done(Done::Fill(List::new(values).unwrap()))
}

#[test]
fn pairing_then_every_request() {
    let mut app = App::new();
    let record = pair(&mut app);
    // The record survives the extension's storage.
    let bytes = record.to_bytes();
    assert_eq!(bytes.len(), 82);
    let record = extension::Record::from_bytes(&bytes).unwrap();
    assert!(app.stored.contains_key(record.pairing_id().as_bytes()));

    let (mut e, mut a) = connect(&mut app, &record);
    assert_eq!(a.pairing_id(), Some(record.pairing_id()));
    let entry = LoginEntry {
        login: login(),
        title: Text::default(),
        username: Text::default(),
        has_password: true,
        has_code: false,
        may_copy: true,
        may_change: true,
    };
    let (text, address) = (|s: &str| Text::new(s.into()).unwrap(), address());
    let a_login = login();
    let exchanges = [
        (
            Request::Match {
                address: address.clone(),
            },
            Answer::Done(Done::Match(MatchAnswer::logins(
                List::new(vec![entry.clone()]).unwrap(),
                false,
            ))),
        ),
        (fill(), filled(&[Field::Username, Field::Password])),
        (
            Request::Copy {
                address: address.clone(),
                login: a_login,
                field: Field::Code,
            },
            Answer::Not(RequestType::Copy, Problem::NotPermitted),
        ),
        (
            Request::Check {
                address: address.clone(),
                username: text("someone"),
                password: password("typed"),
            },
            Answer::Done(Done::Check(CheckAnswer::Changed(entry))),
        ),
        (
            Request::Save {
                address: address.clone(),
                title: Text::default(),
                username: text("someone"),
                password: password("typed"),
            },
            Answer::Done(Done::Save(a_login)),
        ),
        (
            Request::Update {
                address: address.clone(),
                login: a_login,
                password: password("typed"),
            },
            Answer::Not(RequestType::Update, Problem::NotSaved),
        ),
        (
            Request::AddAddress {
                address: address.clone(),
                login: a_login,
            },
            Answer::Done(Done::AddAddress),
        ),
        (
            Request::Create {
                address: address.clone(),
                title: Text::default(),
                username: text("someone"),
                max_length: 20,
            },
            Answer::Done(Done::Create {
                login: a_login,
                password: password("made up"),
            }),
        ),
        (
            Request::Renew {
                address,
                login: a_login,
                max_length: 0,
            },
            Answer::Done(Done::Renew {
                password: password("made up"),
            }),
        ),
        (Request::Disconnect, Answer::Done(Done::Disconnect)),
    ];
    let last = exchanges.len() - 1;
    for (at, (request, answer)) in exchanges.into_iter().enumerate() {
        let frame = e.request(&request).unwrap();
        match a.receive(&frame, &mut app, &mut Os, START) {
            Ok(Step::Request(got)) => assert!(got == request),
            other => panic!("{other:?}"),
        }
        let step = a.answer(&answer, &app, START);
        assert_eq!(matches!(step, Ok(Step::ReplyAndClose(_))), at == last);
        match e.receive(&reply(step)) {
            Ok(Event::Answer(got)) => assert!(got == answer),
            _ => panic!("no answer"),
        }
        assert_eq!(e.is_closed(), at == last);
    }
}

#[test]
fn show_needs_no_pairing_and_no_unlock() {
    let mut app = App::new();
    app.unlocked = false;
    let (mut e, frame) = extension::Port::show();
    let Ok(Step::Show(shown)) = port(START).receive(&frame, &mut app, &mut Os, START) else {
        panic!("not shown");
    };
    assert!(matches!(e.receive(&shown), Ok(Event::Shown)));
    assert!(e.is_closed());
}

#[test]
fn each_refusal_in_the_order_of_the_checks() {
    let mut app = App::new();
    let record = pair(&mut app);
    let code = app.show_code(START);
    let id = *record.pairing_id().as_bytes();

    // Everything is wrong; then one thing after another is put right.
    let mut pairing = extension::Port::pair(ID, &code, &mut Os).unwrap().1;
    let mut session = extension::Port::connect(ID, &record, &mut Os).unwrap().1;
    for f in [&mut pairing, &mut session] {
        *f.last_mut().unwrap() ^= 1;
        f[1] = 2;
    }
    let kept = app.stored.remove(&id).unwrap();
    app.recorded_program = false;
    app.unlocked = false;
    app.slot = None;
    let run = |app: &mut App, f: &[u8], extension_id: &str| {
        let mut a = app::Port::new(&hello(extension_id), START).unwrap();
        a.receive(f, app, &mut Os, START)
    };
    let not = |r| Why::Refused(r);

    for f in [&mut pairing, &mut session] {
        let r = run(&mut app, f, "another");
        refused(r, failed(Spec::UnsupportedVersion), Reason::Version);
        f[1] = 1;
        let r = run(&mut app, f, "another");
        refused(r, not(Reason::NotAllowed), Reason::NotAllowed);
        refused(run(&mut app, f, ID), not(Reason::Locked), Reason::Locked);
    }
    app.unlocked = true;
    refused(
        run(&mut app, &pairing, ID),
        not(Reason::NoCode),
        Reason::NoCode,
    );
    app.show_code(START);
    let hs = failed(Spec::HandshakeFailed);
    refused(run(&mut app, &pairing, ID), hs, Reason::Failed);

    refused(
        run(&mut app, &session, ID),
        not(Reason::NotPaired),
        Reason::NotPaired,
    );
    app.stored.insert(id, kept);
    refused(
        run(&mut app, &session, ID),
        not(Reason::NotAllowed),
        Reason::NotAllowed,
    );
    app.recorded_program = true;
    refused(run(&mut app, &session, ID), hs, Reason::Failed);
    *session.last_mut().unwrap() ^= 1;
    reply(run(&mut app, &session, ID));

    // A pairing id that the app already has.
    *pairing.last_mut().unwrap() ^= 1;
    pairing[4..20].copy_from_slice(&id);
    let r = run(&mut app, &pairing, ID);
    refused(r, failed(Spec::Duplicate), Reason::Failed);
    // The record of another extension.
    app.stored.get_mut(&id).unwrap().extension_id = "another".into();
    let r = run(&mut app, &session, ID);
    refused(r, not(Reason::NotPaired), Reason::NotPaired);
}

#[test]
fn a_wrong_code_fails_and_five_end_it() {
    let mut app = App::new();
    app.show_code(START);
    let wrong = PairingCode::new(&mut Os).unwrap();
    for n in 1..=CODE_TRIES {
        let (mut e, m1) = extension::Port::pair(ID, &wrong, &mut Os).unwrap();
        let mut a = port(START);
        let m2 = reply(a.receive(&m1, &mut app, &mut Os, START));
        let m3 = sent(e.receive(&m2));
        let end = a.receive(&m3, &mut app, &mut Os, START).unwrap_err();
        assert_eq!(end.why, failed(Spec::HandshakeFailed));
        assert!(matches!(
            e.receive(&end.refusal.unwrap()),
            Ok(Event::Refused(Reason::Failed))
        ));
        assert_eq!(app.slot.as_ref().unwrap().failed_tries(), n);
    }
    assert!(app.slot.as_mut().unwrap().code(START).is_none());
    let (_, m1) = extension::Port::pair(ID, &wrong, &mut Os).unwrap();
    refused(
        port(START).receive(&m1, &mut app, &mut Os, START),
        Why::Refused(Reason::NoCode),
        Reason::NoCode,
    );
    assert!(app.stored.is_empty());
}

/// Two tries run at once. The first to finish uses the code up; the other is too late, even with
/// the right code.
#[test]
fn a_code_works_once() {
    let mut app = App::new();
    let code = app.show_code(START);
    let mut tries: Vec<_> = (0..2)
        .map(|_| {
            let (mut e, m1) = extension::Port::pair(ID, &code, &mut Os).unwrap();
            let mut a = port(START);
            let m2 = reply(a.receive(&m1, &mut app, &mut Os, START));
            (a, sent(e.receive(&m2)))
        })
        .collect();
    let (mut a, m3) = tries.remove(0);
    reply(a.receive(&m3, &mut app, &mut Os, START));
    let (mut a, m3) = tries.remove(0);
    refused(
        a.receive(&m3, &mut app, &mut Os, START),
        Why::Refused(Reason::NoCode),
        Reason::NoCode,
    );
    assert_eq!(app.stored.len(), 1);
}

#[test]
fn a_code_ends_with_time_and_with_a_new_one() {
    let mut app = App::new();
    let code = app.show_code(START);
    let end = START + CODE_TIME;
    let (_, m1) = extension::Port::pair(ID, &code, &mut Os).unwrap();
    refused(
        port(end).receive(&m1, &mut app, &mut Os, end),
        Why::Refused(Reason::NoCode),
        Reason::NoCode,
    );
    // It ends between messages 1 and 3.
    app.show_code(START);
    let code = app.show_code(START);
    let late = end - Duration::from_secs(1);
    let (mut e, m1) = extension::Port::pair(ID, &code, &mut Os).unwrap();
    let mut a = port(late);
    let m2 = reply(a.receive(&m1, &mut app, &mut Os, late));
    let m3 = sent(e.receive(&m2));
    refused(
        a.receive(&m3, &mut app, &mut Os, end),
        Why::Refused(Reason::NoCode),
        Reason::NoCode,
    );
    // The user asks for a new one between messages 1 and 3.
    let code = app.show_code(START);
    let (mut e, m1) = extension::Port::pair(ID, &code, &mut Os).unwrap();
    let mut a = port(START);
    let m2 = reply(a.receive(&m1, &mut app, &mut Os, START));
    let m3 = sent(e.receive(&m2));
    app.show_code(START);
    refused(
        a.receive(&m3, &mut app, &mut Os, START),
        failed(Spec::HandshakeFailed),
        Reason::Failed,
    );
    assert!(app.stored.is_empty());
}

#[test]
fn an_unknown_program_needs_the_users_yes() {
    for (allow, works, lock) in [
        (true, true, false),
        (true, false, false),
        (false, true, false),
        (true, true, true),
    ] {
        let mut app = App::new();
        app.known_program = false;
        app.storage_works = works;
        let code = app.show_code(START);
        let (mut e, m1) = extension::Port::pair(ID, &code, &mut Os).unwrap();
        let mut a = port(START);
        let m2 = reply(a.receive(&m1, &mut app, &mut Os, START));
        let m3 = sent(e.receive(&m2));
        assert!(matches!(
            a.receive(&m3, &mut app, &mut Os, START),
            Ok(Step::AskUser)
        ));
        assert!(app.stored.is_empty());
        app.unlocked = !lock;
        let step = a.decide(allow, &mut app);
        if lock {
            cut(step, Why::Refused(Reason::Locked));
            continue;
        }
        match e.receive(&reply(step)) {
            Ok(Event::Paired(_)) => assert!(allow && works),
            Ok(Event::NotPaired(Problem::Declined)) => assert!(!allow),
            Ok(Event::NotPaired(Problem::NotSaved)) => assert!(!works),
            _ => panic!("another event"),
        }
        assert_eq!(app.stored.len(), usize::from(allow && works));
    }
}

/// A program in the helper's place that talks to both sides with keys of its own. It gets
/// messages 1 and 2 through, and neither side pairs with it.
#[test]
fn a_program_in_the_middle_cannot_pair() {
    let mut app = App::new();
    let code = app.show_code(START);
    let guess = PairingCode::new(&mut Os).unwrap();
    let (mut e, m1) = extension::Port::pair(ID, &code, &mut Os).unwrap();
    let Frame::Pair {
        pairing_id,
        message,
    } = Frame::from_bytes(&m1).unwrap()
    else {
        panic!("another frame");
    };

    // Towards the extension it plays the app, with a code of its own.
    let mut fake = App::new();
    fake.show_code(START);
    let mut fake_port = port(START);
    let m2 = reply(fake_port.receive(&m1, &mut fake, &mut Os, START));
    let m3 = sent(e.receive(&m2));
    // It cannot verify message 3, so it learns neither the extension's key nor the session's.
    let end = fake_port.receive(&m3, &mut fake, &mut Os, START);
    assert_eq!(end.unwrap_err().why, failed(Spec::HandshakeFailed));

    // Towards the app it plays the extension: its own message 3 and the real one both fail.
    let (mut other, other1) = extension::Port::pair(ID, &guess, &mut Os).unwrap();
    let mut a = port(START);
    let other2 = reply(a.receive(&other1, &mut app, &mut Os, START));
    let other3 = sent(other.receive(&other2));
    refused(
        a.receive(&other3, &mut app, &mut Os, START),
        failed(Spec::HandshakeFailed),
        Reason::Failed,
    );
    let mut a = port(START);
    let first = Frame::Pair {
        pairing_id,
        message,
    };
    reply(a.receive(&first.to_bytes(), &mut app, &mut Os, START));
    refused(
        a.receive(&m3, &mut app, &mut Os, START),
        failed(Spec::HandshakeFailed),
        Reason::Failed,
    );
    assert!(app.stored.is_empty());

    // Nothing it can make counts as the app's yes, not even an answer of another pairing.
    let mut elsewhere = App::new();
    let code2 = elsewhere.show_code(START);
    let (mut e2, x1) = extension::Port::pair(ID, &code2, &mut Os).unwrap();
    let mut a2 = port(START);
    let x2 = reply(a2.receive(&x1, &mut elsewhere, &mut Os, START));
    let x3 = sent(e2.receive(&x2));
    let done = reply(a2.receive(&x3, &mut elsewhere, &mut Os, START));
    assert_eq!(
        e.receive(&done).err(),
        Some(Error::Protocol(Spec::DecryptFailed))
    );
    assert!(e.is_closed());
}

/// The pairing's keys are pinned: another key on either side opens nothing.
#[test]
fn a_program_in_the_middle_cannot_enter_a_session() {
    let mut app = App::new();
    let record = pair(&mut app);
    // It copies the pairing id and has its own key pair for each side.
    let mut thief = App::new();
    let stolen = pair(&mut thief);
    let mut bytes = stolen.to_bytes();
    bytes[2..18].copy_from_slice(record.pairing_id().as_bytes());
    let forged = extension::Record::from_bytes(&bytes).unwrap();
    let (_, m1) = extension::Port::connect(ID, &forged, &mut Os).unwrap();
    refused(
        port(START).receive(&m1, &mut app, &mut Os, START),
        failed(Spec::HandshakeFailed),
        Reason::Failed,
    );
    // As the app, towards the real extension.
    let own = thief.stored.remove(stolen.pairing_id().as_bytes()).unwrap();
    thief.stored.insert(*record.pairing_id().as_bytes(), own);
    let (_, m1) = extension::Port::connect(ID, &record, &mut Os).unwrap();
    let end = port(START).receive(&m1, &mut thief, &mut Os, START);
    assert_eq!(end.unwrap_err().why, failed(Spec::HandshakeFailed));
}

#[test]
fn a_changed_bit_in_any_handshake_message() {
    let mut app = App::new();
    let record = pair(&mut app);
    let hs = Some(Error::Protocol(Spec::HandshakeFailed));
    // Each byte of the Noise messages, one bit each.
    for at in 0..96 {
        let bit = 1 << (at % 8);
        let code = app.show_code(START);
        let (mut e, m1) = extension::Port::pair(ID, &code, &mut Os).unwrap();
        let mut a = port(START);
        let mut m2 = reply(a.receive(&m1, &mut app, &mut Os, START));
        if at < 48 {
            let mut bad = m1.clone();
            bad[20 + at] ^= bit;
            refused(
                port(START).receive(&bad, &mut app, &mut Os, START),
                failed(Spec::HandshakeFailed),
                Reason::Failed,
            );
            let (mut es, s1) = extension::Port::connect(ID, &record, &mut Os).unwrap();
            let mut bad = s1.clone();
            bad[20 + at] ^= bit;
            refused(
                port(START).receive(&bad, &mut app, &mut Os, START),
                failed(Spec::HandshakeFailed),
                Reason::Failed,
            );
            let mut s2 = reply(port(START).receive(&s1, &mut app, &mut Os, START));
            s2[8 + at] ^= bit;
            assert_eq!(es.receive(&s2).err(), hs);
            assert!(es.is_closed());
        }
        if at < 64 {
            let mut m3 = sent(e.receive(&m2));
            m3[8 + at] ^= bit;
            refused(
                a.receive(&m3, &mut app, &mut Os, START),
                failed(Spec::HandshakeFailed),
                Reason::Failed,
            );
            let (e2, m1) = extension::Port::pair(ID, &code, &mut Os).unwrap();
            e = e2;
            m2 = reply(port(START).receive(&m1, &mut app, &mut Os, START));
        }
        m2[8 + at] ^= bit;
        assert_eq!(e.receive(&m2).err(), hs, "message 2, byte {at}");
    }
    assert_eq!(app.stored.len(), 1);
}

#[test]
fn transport_messages_replayed_reordered_changed() {
    let mut app = App::new();
    let record = pair(&mut app);
    let decrypt = failed(Spec::DecryptFailed);
    let request = Request::Match { address: address() };
    let answer = filled(&[Field::Username, Field::Password]);

    // Replayed towards the app.
    let (mut e, mut a) = connect(&mut app, &record);
    let first = e.request(&request).unwrap();
    a.receive(&first, &mut app, &mut Os, START).unwrap();
    a.answer(
        &Answer::Not(RequestType::Match, Problem::Limit),
        &app,
        START,
    )
    .unwrap();
    cut(a.receive(&first, &mut app, &mut Os, START), decrypt);
    assert_eq!(a.deadline(), None);
    cut(
        a.receive(&first, &mut app, &mut Os, START),
        Why::Failed(Error::WrongState),
    );

    // On another connection of the same pairing.
    let (_, mut b) = connect(&mut app, &record);
    cut(b.receive(&first, &mut app, &mut Os, START), decrypt);

    // Out of order: the second request without the first.
    let (mut e, mut a) = connect(&mut app, &record);
    let one = e.request(&request).unwrap();
    let mut other = connect(&mut app, &record);
    a.receive(&one, &mut app, &mut Os, START).unwrap();
    let back = reply(a.answer(
        &Answer::Not(RequestType::Match, Problem::Limit),
        &app,
        START,
    ));
    e.receive(&back).unwrap();
    let two = e.request(&request).unwrap();
    cut(other.1.receive(&two, &mut app, &mut Os, START), decrypt);

    // Changed, shortened, lengthened, in both directions.
    let length = |f: &mut Vec<u8>| {
        let n = (f.len() - 8) as u32;
        f[4..8].copy_from_slice(&n.to_be_bytes());
    };
    for change in 0..4 {
        let spoil = |f: &mut Vec<u8>| {
            match change {
                0 => f[8] ^= 1,
                1 => *f.last_mut().unwrap() ^= 0x80,
                2 => f.truncate(f.len() - 1),
                _ => f.push(0),
            }
            length(f);
        };
        let (mut e, mut a) = connect(&mut app, &record);
        let mut f = e.request(&fill()).unwrap();
        spoil(&mut f);
        cut(a.receive(&f, &mut app, &mut Os, START), decrypt);

        let (mut e, mut a) = connect(&mut app, &record);
        let f = e.request(&fill()).unwrap();
        a.receive(&f, &mut app, &mut Os, START).unwrap();
        let mut f = reply(a.answer(&answer, &app, START));
        spoil(&mut f);
        assert_eq!(
            e.receive(&f).err(),
            Some(Error::Protocol(Spec::DecryptFailed))
        );
        assert!(e.is_closed());
        assert_eq!(e.request(&fill()).err(), Some(Error::WrongState));
    }
    // An empty message has not even a tag.
    let (_, mut a) = connect(&mut app, &record);
    let empty = Frame::noise(vec![]).unwrap().to_bytes();
    cut(a.receive(&empty, &mut app, &mut Os, START), decrypt);
}

/// Message 1 of a session can be replayed. The app then answers, and nothing else happens
/// (08 section 3.5, rule 1).
#[test]
fn a_replayed_first_message_leads_nowhere() {
    let mut app = App::new();
    let record = pair(&mut app);
    let (_, m1) = extension::Port::connect(ID, &record, &mut Os).unwrap();
    for _ in 0..2 {
        let mut a = port(START);
        assert!(matches!(
            a.receive(&m1, &mut app, &mut Os, START),
            Ok(Step::Reply(_))
        ));
        let guess = Frame::noise(vec![0; 40]).unwrap().to_bytes();
        cut(
            a.receive(&guess, &mut app, &mut Os, START),
            failed(Spec::DecryptFailed),
        );
    }
}

#[test]
fn frames_out_of_turn() {
    let mut app = App::new();
    let record = pair(&mut app);
    let unexpected = Some(Error::Protocol(Spec::UnexpectedFrame));
    let noise = Frame::noise(vec![0; 48]).unwrap().to_bytes();
    let refusal = app::refusal(Reason::Locked);
    let shown = Frame::Shown.to_bytes();

    // As the first frame.
    for f in [&noise, &refusal, &shown] {
        refused(
            port(START).receive(f, &mut app, &mut Os, START),
            failed(Spec::UnexpectedFrame),
            Reason::Failed,
        );
    }
    // After the first frame, towards the app.
    let (_, m1) = extension::Port::connect(ID, &record, &mut Os).unwrap();
    let show = extension::Port::show().1;
    for f in [&m1, &refusal, &show] {
        let (_, mut a) = connect(&mut app, &record);
        cut(
            a.receive(f, &mut app, &mut Os, START),
            failed(Spec::UnexpectedFrame),
        );
    }
    // A second request while the first is open.
    let (mut e, mut a) = connect(&mut app, &record);
    let f = e.request(&fill()).unwrap();
    a.receive(&f, &mut app, &mut Os, START).unwrap();
    cut(
        a.receive(&f, &mut app, &mut Os, START),
        failed(Spec::UnexpectedFrame),
    );
    // Towards the extension: a refusal counts only before the session is open.
    let (mut e, _) = extension::Port::connect(ID, &record, &mut Os).unwrap();
    assert!(matches!(
        e.receive(&refusal),
        Ok(Event::Refused(Reason::Locked))
    ));
    assert!(e.is_closed());
    for f in [&refusal, &shown, &noise] {
        // Unasked.
        let (mut e, _a) = connect(&mut app, &record);
        assert_eq!(e.receive(f).err(), unexpected);
    }
    for f in [&refusal, &shown] {
        let (mut e, _a) = connect(&mut app, &record);
        e.request(&fill()).unwrap();
        assert_eq!(e.receive(f).err(), unexpected);
        assert!(e.is_closed());
    }
    // The caller's own mistakes also close the port.
    let (mut e, _a) = connect(&mut app, &record);
    e.request(&fill()).unwrap();
    assert_eq!(e.request(&fill()).err(), Some(Error::WrongState));
    assert!(e.is_closed());
}

#[test]
fn an_answer_must_fit_the_request() {
    let mut app = App::new();
    let record = pair(&mut app);
    let ask = |app: &mut App, answer: &Answer| {
        let (mut e, mut a) = connect(app, &record);
        let f = e.request(&fill()).unwrap();
        a.receive(&f, app, &mut Os, START).unwrap();
        a.answer(answer, app, START)
            .map(|s| e.receive(&reply(Ok(s))).err())
    };
    // The app does not send one of another type.
    let other = Answer::Done(Done::Copy);
    let end = ask(&mut app, &other).unwrap_err();
    assert_eq!(end.why, Why::Failed(Error::WrongState));
    // The extension accepts only the fields it asked for, in their order.
    let malformed = Some(Error::Protocol(Spec::Malformed));
    for (fields, error) in [
        (&[Field::Username, Field::Password][..], None),
        (&[Field::Password, Field::Username], malformed),
        (&[Field::Password], malformed),
        (&[Field::Username, Field::Password, Field::Code], malformed),
    ] {
        assert_eq!(ask(&mut app, &filled(fields)).unwrap(), error);
    }
}

#[test]
fn a_lock_ends_the_answer() {
    let mut app = App::new();
    let record = pair(&mut app);
    let (mut e, mut a) = connect(&mut app, &record);
    let f = e.request(&fill()).unwrap();
    a.receive(&f, &mut app, &mut Os, START).unwrap();
    app.unlocked = false;
    let answer = filled(&[Field::Username, Field::Password]);
    cut(a.answer(&answer, &app, START), Why::Refused(Reason::Locked));
    // Also between the messages of a pairing.
    app.unlocked = true;
    let code = app.show_code(START);
    let (mut e, m1) = extension::Port::pair(ID, &code, &mut Os).unwrap();
    let mut a = port(START);
    let m2 = reply(a.receive(&m1, &mut app, &mut Os, START));
    app.unlocked = false;
    refused(
        a.receive(&sent(e.receive(&m2)), &mut app, &mut Os, START),
        Why::Refused(Reason::Locked),
        Reason::Locked,
    );
}

/// 08 sections 2.8, 3.3 (item 6) and 3.4.
#[test]
fn the_numbers_of_the_spec() {
    assert_eq!((CONNECTIONS_MAX, PAIRINGS_MAX, CODE_TRIES), (8, 32, 5));
    assert_eq!(CODE_TIME, Duration::from_secs(120));
}

#[test]
fn time_limits() {
    let secs = Duration::from_secs;
    let mut app = App::new();
    let record = pair(&mut app);
    // 10 seconds for a handshake.
    let mut a = port(START);
    assert_eq!(a.deadline(), Some(START + secs(10)));
    let (_, m1) = extension::Port::connect(ID, &record, &mut Os).unwrap();
    refused(
        a.receive(&m1, &mut app, &mut Os, START + secs(10)),
        Why::TimeOut,
        Reason::Failed,
    );
    // 5 minutes without a request, none while one is worked on, 1 hour in all.
    let (mut e, mut a) = connect(&mut app, &record);
    let mut now = START;
    for minutes in [4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56] {
        assert_eq!(
            a.deadline(),
            Some((now + secs(300)).min(START + secs(3600)))
        );
        now = START + secs(minutes * 60);
        let f = e.request(&Request::Match { address: address() }).unwrap();
        a.receive(&f, &mut app, &mut Os, now).unwrap();
        assert_eq!(a.deadline(), None);
        let answer = Answer::Not(RequestType::Match, Problem::BadAddress);
        e.receive(&reply(a.answer(&answer, &app, now))).unwrap();
    }
    assert_eq!(a.deadline(), Some(START + secs(3600)));
    cut(a.time_out(&mut app), Why::TimeOut);
    // 120 seconds for the user, whose silence is a no.
    app.known_program = false;
    let code = app.show_code(START);
    let (mut e, m1) = extension::Port::pair(ID, &code, &mut Os).unwrap();
    let mut a = port(START);
    let m2 = reply(a.receive(&m1, &mut app, &mut Os, START));
    let m3 = sent(e.receive(&m2));
    a.receive(&m3, &mut app, &mut Os, START).unwrap();
    assert_eq!(a.deadline(), Some(START + secs(120)));
    let no = reply(a.time_out(&mut app));
    assert!(matches!(
        e.receive(&no),
        Ok(Event::NotPaired(Problem::Declined))
    ));
}

#[test]
fn hostile_bytes() {
    let mut app = App::new();
    let record = pair(&mut app);
    // The helper's greeting.
    let early = |r: Result<app::Port, app::Ended>| {
        let e = r.err().expect("accepted");
        (e.why, reason(&e.refusal.unwrap()))
    };
    let mut other = hello(ID);
    other[1] = 2;
    assert_eq!(
        early(app::Port::new(&other, START)),
        (failed(Spec::UnsupportedVersion), Reason::Version)
    );
    assert_eq!(
        early(app::Port::new(&[0, 1, 0], START)),
        (failed(Spec::Malformed), Reason::Failed)
    );
    // Every prefix of a valid frame, and one byte too many.
    let (_, m1) = extension::Port::connect(ID, &record, &mut Os).unwrap();
    for n in 0..m1.len() {
        let end = port(START).receive(&m1[..n], &mut app, &mut Os, START);
        assert_eq!(end.unwrap_err().why, failed(Spec::Malformed), "{n}");
    }
    let long = [&m1[..], &[0]].concat();
    let end = port(START).receive(&long, &mut app, &mut Os, START);
    assert_eq!(end.unwrap_err().why, failed(Spec::Malformed));
    // A stored record that is damaged, or of another version.
    let bytes = record.to_bytes();
    for n in 0..bytes.len() {
        assert!(extension::Record::from_bytes(&bytes[..n]).is_err());
    }
    assert_eq!(
        extension::Record::from_bytes(&[&bytes[..], &[0]].concat()).err(),
        Some(Error::Protocol(Spec::Malformed))
    );
    let mut v2 = bytes.to_vec();
    v2[1] = 2;
    assert_eq!(
        extension::Record::from_bytes(&v2).err(),
        Some(Error::Protocol(Spec::UnsupportedVersion))
    );
}

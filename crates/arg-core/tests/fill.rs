//! M3 WP3 (docs/m3/DESIGN.md section 6): what a connected browser gets through the gate, its
//! limits, the fill-only item, and that neither a fill nor a lock waits for the server.

mod common;

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use arg_core::{
    Browser, Clipboard, Config, Core, Error, Field, Gate, InputClock, ItemDraft, ItemKind, Keys,
    Limit, Phase, Program, Reply, Request as Http, Response, SecretEdit, SyncState, Ticket,
    TotpEdit, Transport, UrlMatch, UrlView,
};
use arg_proto::extension::{
    Answer, CheckAnswer, Decision, Done, ExtensionId, Field as Asked, LoginRef, MatchAnswer,
    OfferEntry, Origin, PageAddress, Password, Problem, Request, RequestType,
};
use arg_proto::{Id, Set, Text};
use common::{Harness, InProcess, core_in, enroll, harness, sign_up};
use zeroize::Zeroizing;

const PW: &str = "a fine horse battery staple";
const BANK: &str = "https://bank.example";

fn z(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_string())
}

fn login(title: &str, user: &str, pw: &str, urls: &[(&str, UrlMatch)]) -> ItemDraft {
    let mut d = ItemDraft::new(ItemKind::Login, title);
    d.username = user.into();
    d.password = SecretEdit::Set(z(pw));
    d.urls = urls
        .iter()
        .map(|(url, matching)| UrlView {
            url: (*url).into(),
            matching: *matching,
        })
        .collect();
    d
}

fn at(page: &str) -> PageAddress {
    PageAddress::new(Origin::new(page.into()).unwrap(), None).unwrap()
}

fn text<const N: u32>(s: &str) -> Text<N> {
    Text::new(s.into()).unwrap()
}

fn password(s: &str) -> Password {
    Password::new(z(s)).unwrap()
}

/// Connects a browser and gives it the right to ask.
fn connect(gate: &Gate, n: u8) -> Ticket {
    let browser = Browser {
        pairing_id: Id::new([n; 16]).unwrap(),
        extension_id: ExtensionId::new("abcdefghijklmnopabcdefghijklmnop".into()).unwrap(),
        private: Zeroizing::new([n; 32]),
        extension_public: [n + 1; 32],
        program: Program {
            name: "Chrome".into(),
            identity: "com.google.Chrome".into(),
        },
    };
    gate.add_browser(&browser).unwrap();
    gate.ticket(&browser.pairing_id).expect("a ticket")
}

/// What the app does with a request: the gate first, then the core for a change.
fn ask(core: &mut Core, t: &Ticket, request: Request) -> Answer {
    let gate = core.gate();
    let answer = match gate.request(t, request).unwrap() {
        Reply::Answer(a) => return a,
        Reply::Change(c) => core.change(c).unwrap(),
    };
    assert!(gate.is_valid(t));
    core.sync().unwrap();
    answer
}

fn matches(core: &mut Core, t: &Ticket, page: &str) -> MatchAnswer {
    match ask(core, t, Request::Match { address: at(page) }) {
        Answer::Done(Done::Match(m)) => m,
        a => panic!("{a:?}"),
    }
}

fn titles(m: &MatchAnswer) -> Vec<&str> {
    m.matching().iter().map(|e| e.title.as_str()).collect()
}

/// The login of the only match.
fn only(core: &mut Core, t: &Ticket, page: &str) -> LoginRef {
    let m = matches(core, t, page);
    assert_eq!(m.matching().len(), 1);
    m.matching()[0].login
}

fn fill(page: &str, login: LoginRef, fields: &[Asked]) -> Request {
    Request::Fill {
        address: at(page),
        login,
        fields: Set::new(fields.to_vec()).unwrap(),
    }
}

fn not(what: RequestType, p: Problem) -> Answer {
    Answer::Not(what, p)
}

/// The password that a browser is given.
fn filled(core: &mut Core, t: &Ticket, page: &str, login: LoginRef) -> String {
    match ask(core, t, fill(page, login, &[Asked::Password])) {
        Answer::Done(Done::Fill(v)) => v[0].value.as_str().to_string(),
        a => panic!("{a:?}"),
    }
}

// The server that gives no answer.

/// While `hang` is set, requests wait until it is cleared, or for 30 seconds, and then fail.
#[derive(Default)]
struct Silence {
    hang: Mutex<bool>,
    change: Condvar,
    /// The paths of the requests that have hung so far.
    hung: Mutex<Vec<String>>,
}

impl Silence {
    fn set(&self, yes: bool) {
        *self.hang.lock().unwrap() = yes;
        self.change.notify_all();
    }

    /// Waits until a request to a path with this start hangs.
    fn wait_for(&self, path: &str) {
        let began = Instant::now();
        while !self
            .hung
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.starts_with(path))
        {
            assert!(began.elapsed() < Duration::from_secs(20), "no request");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

struct MaySilence(InProcess, Arc<Silence>);

impl Transport for MaySilence {
    fn send(&self, req: Http) -> Result<Response, Error> {
        let hang = self.1.hang.lock().unwrap();
        if *hang {
            self.1.hung.lock().unwrap().push(req.path);
            let limit = Duration::from_secs(30);
            let _ended = self.1.change.wait_timeout_while(hang, limit, |h| *h);
            return Err(Error::Unreachable);
        }
        drop(hang);
        self.0.send(req)
    }
}

fn core_with_silence(h: &Harness) -> (Core, Arc<Silence>) {
    let silence = Arc::new(Silence::default());
    let core = Core::new(
        Config { ..h.config() },
        Box::new(MaySilence(h.transport(), silence.clone())),
        Keys::Fixed(h.platform.clone()),
    )
    .unwrap();
    (core, silence)
}

/// DESIGN section 10, WP3: "a fill and a lock both work while a server request hangs".
#[test]
fn a_fill_and_a_lock_do_not_wait_for_the_server() {
    let Some(h) = harness() else { return };
    let (mut core, silence) = core_with_silence(&h);
    sign_up(&h, &mut core, "hang@example.org", PW).unwrap();
    core.save_item(&login("Bank", "ann", "pw-1", &[(BANK, UrlMatch::Origin)]))
        .unwrap();
    let gate = core.gate();
    let t = connect(&gate, 1);
    let bank = only(&mut core, &t, BANK);

    silence.set(true);
    let core = Mutex::new(core);
    std::thread::scope(|s| {
        let sync = s.spawn(|| core.lock().unwrap().sync());
        silence.wait_for("/v1/");
        assert!(core.try_lock().is_err(), "the core is busy");

        let began = Instant::now();
        let reply = gate.request(&t, fill(BANK, bank, &[Asked::Password]));
        let took = began.elapsed();
        assert!(took < Duration::from_millis(500), "the fill took {took:?}");
        let Ok(Reply::Answer(Answer::Done(Done::Fill(v)))) = reply else {
            panic!("{reply:?}");
        };
        assert_eq!(v[0].value.as_str(), "pw-1");
        assert!(core.try_lock().is_err(), "the core is still busy");

        // The first half of the lock is immediate, and the core follows.
        let began = Instant::now();
        gate.lock();
        let took = began.elapsed();
        assert!(took < Duration::from_millis(500), "closing took {took:?}");
        assert!(!gate.is_open() && !gate.is_valid(&t));
        let refused = gate.request(&t, fill(BANK, bank, &[Asked::Password]));
        assert_eq!(refused.err(), Some(Error::Locked));
        core.lock().unwrap().lock();
        let took = began.elapsed();
        assert!(took < Duration::from_secs(4), "the lock took {took:?}");
        assert_eq!(core.lock().unwrap().status().phase, Phase::Locked);
        assert!(sync.join().unwrap().is_err());

        // An unlock that hangs ends in the same way, and does not go on without the server: the
        // user asked for a lock.
        let unlock = s.spawn(|| core.lock().unwrap().unlock(PW));
        silence.wait_for("/v1/login/");
        let began = Instant::now();
        gate.lock();
        assert_eq!(unlock.join().unwrap(), Err(Error::Locked));
        core.lock().unwrap().lock();
        let took = began.elapsed();
        assert!(took < Duration::from_secs(4), "the lock took {took:?}");
        assert_eq!(core.lock().unwrap().status().phase, Phase::Locked);
        silence.set(false);
    });

    // The server answers again, and nothing of the locks is left over.
    let mut core = core.into_inner().unwrap();
    core.unlock(PW).unwrap();
    assert!(!core.status().offline);
    assert!(!gate.is_valid(&t), "an old ticket stays invalid");
    let t = gate.ticket(&Id::new([1; 16]).unwrap()).unwrap();
    assert_eq!(filled(&mut core, &t, BANK, bank), "pw-1");
}

/// A lock during a sign-up does not break it off: the server has the account at its end, and it
/// is locked here.
#[test]
fn a_lock_during_a_sign_up_leaves_a_locked_account() {
    let Some(h) = harness() else { return };
    let (mut core, hooks) = h.hostile_core("a");
    let gate = core.gate();
    hooks.on_request(move |path, _| {
        if path == "/v1/signup/commit" {
            gate.lock();
        }
    });
    sign_up(&h, &mut core, "interrupted@example.org", PW).unwrap();
    hooks.clear();
    assert_eq!(core.status().phase, Phase::Locked);
    assert!(!core.gate().is_open());
    core.unlock(PW).unwrap();
    assert!(core.gate().is_open());
}

// The requests.

#[derive(Clone, Default)]
struct Board(Arc<Mutex<Option<String>>>);

impl Clipboard for Board {
    fn write_secret(&mut self, text: &str) -> Result<u64, Error> {
        *self.0.lock().unwrap() = Some(text.into());
        Ok(1)
    }
    fn holds(&mut self, _: u64) -> bool {
        true
    }
    fn clear(&mut self) {
        *self.0.lock().unwrap() = None;
    }
}

/// 08 section 3.7: `match` in its order, and the hints.
#[test]
fn a_browser_finds_the_logins_of_a_page() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "find@example.org", PW).unwrap();
    let t = connect(&core.gate(), 1);
    let id = |core: &mut Core, d: &ItemDraft| core.save_item(d).unwrap().0;
    let whole = [("https://bank.example/login", UrlMatch::Domain)];
    let exact = [("bank.example", UrlMatch::Origin)];
    id(&mut core, &login("Whole domain", "a", "1", &whole));
    id(&mut core, &login("beta", "b", "2", &exact));
    id(&mut core, &login("Alpha", "c", "", &exact));
    let mut never = whole.to_vec();
    never.push(("https://bank.example", UrlMatch::Never));
    let trashed = id(&mut core, &login("Trashed", "d", "4", &exact));
    core.delete_item(&trashed).unwrap();
    id(&mut core, &login("Never here", "e", "5", &never));
    let mut note = ItemDraft::new(ItemKind::Note, "Note");
    note.notes = "https://bank.example".into();
    id(&mut core, &note);

    let m = matches(&mut core, &t, BANK);
    assert_eq!(titles(&m), ["Alpha", "beta", "Whole domain"]);
    assert!(!m.more() && !m.matching()[0].has_password && m.matching()[1].has_password);
    assert!(
        m.matching()
            .iter()
            .all(|e| e.may_copy && e.may_change && !e.has_code)
    );
    // What was used last comes first, among the exact ones.
    let beta = m.matching()[1].login;
    assert_eq!(filled(&mut core, &t, BANK, beta), "2");
    let m = matches(&mut core, &t, BANK);
    assert_eq!(titles(&m), ["beta", "Alpha", "Whole domain"]);

    // Another host of the domain: the whole-domain ones match, also the one that is barred
    // from the main host only.
    let m = matches(&mut core, &t, "https://www.bank.example");
    assert_eq!(titles(&m), ["Never here", "Whole domain"]);

    // No match: first the same domain, then a name that looks alike, then nothing.
    id(
        &mut core,
        &login(
            "Shop",
            "s",
            "6",
            &[("https://eu.shop.example:8443", UrlMatch::Origin)],
        ),
    );
    let m = matches(&mut core, &t, "https://us.shop.example");
    assert!(m.matching().is_empty() && m.resembles().is_none());
    let hint = &m.domain_logins()[0];
    assert_eq!(hint.entry.title.as_str(), "Shop");
    assert_eq!(hint.host.as_str(), "eu.shop.example:8443");
    let m = matches(&mut core, &t, "https://bank.example.login.test");
    assert!(m.matching().is_empty() && m.domain_logins().is_empty());
    assert_eq!(m.resembles(), Some("bank.example"));
    let m = matches(&mut core, &t, "https://weather.test");
    assert_eq!(m, MatchAnswer::default());

    // A frame's address counts, and the page's must be in order too.
    let framed = |page: &str, frame: &str| Request::Match {
        address: PageAddress::new(text(page), Some(text(frame))).unwrap(),
    };
    let Answer::Done(Done::Match(m)) = ask(&mut core, &t, framed("https://weather.test", BANK))
    else {
        panic!();
    };
    assert_eq!(m.matching().len(), 3);
    let bad = not(RequestType::Match, Problem::BadAddress);
    assert_eq!(ask(&mut core, &t, framed("http://weather.test", BANK)), bad);
    for page in [
        "http://bank.example",
        "https://bank.example/",
        "null",
        "https://Bank.example",
    ] {
        let r = Request::Match { address: at(page) };
        assert_eq!(ask(&mut core, &t, r), bad, "{page}");
    }
}

/// 08 section 2.7: 100 logins and "more".
#[test]
fn a_page_with_many_logins_gets_a_hundred() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "many@example.org", PW).unwrap();
    let mut csv = String::from("title,url,username,password\n");
    for i in 0..101 {
        csv.push_str(&format!("Login {i:03},{BANK},user{i},pw{i}\n"));
    }
    let file = h.dir.join("logins.csv");
    std::fs::write(&file, csv).unwrap();
    let done = core
        .import(arg_core::ImportFormat::GenericCsv, &file)
        .unwrap();
    assert_eq!(done.imported, 101);
    let t = connect(&core.gate(), 1);
    let m = matches(&mut core, &t, BANK);
    assert!(m.more());
    assert_eq!(titles(&m).len(), 100);
    assert_eq!(titles(&m)[99], "Login 099");
}

/// 08 section 3.7: `fill`, `copy` and `check`, with every step that can refuse them.
#[test]
fn a_browser_is_given_one_login() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "give@example.org", PW).unwrap();
    let mut d = login("Bank", "ann", "pw-1", &[(BANK, UrlMatch::Origin)]);
    d.totp = TotpEdit::Set(z("otpauth://totp/X:ann?secret=JBSWY3DPEHPK3PXP&issuer=X"));
    core.save_item(&d).unwrap();
    core.save_item(&login(
        "Shop",
        "ann",
        "",
        &[("https://shop.example", UrlMatch::Origin)],
    ))
    .unwrap();
    let gate = core.gate();
    let t = connect(&gate, 1);
    let bank = only(&mut core, &t, BANK);
    let shop = only(&mut core, &t, "https://shop.example");

    // The fields asked for, in that order, and nothing else.
    let all = [Asked::Username, Asked::Password, Asked::Code];
    let Answer::Done(Done::Fill(v)) = ask(&mut core, &t, fill(BANK, bank, &all)) else {
        panic!();
    };
    assert_eq!(v.iter().map(|v| v.field).collect::<Vec<_>>(), all);
    assert_eq!((v[0].value.as_str(), v[1].value.as_str()), ("ann", "pw-1"));
    assert_eq!(v[2].value.as_str().len(), 6);
    let no = |p| not(RequestType::Fill, p);
    let other = "https://bank.example.test";
    assert_eq!(
        ask(&mut core, &t, fill(other, bank, &all)),
        no(Problem::NoMatch)
    );
    let unknown = LoginRef {
        item_id: Id::new([9; 16]).unwrap(),
        ..bank
    };
    assert_eq!(
        ask(&mut core, &t, fill(BANK, unknown, &all)),
        no(Problem::NoMatch)
    );
    let elsewhere = LoginRef {
        vault_id: Id::new([9; 16]).unwrap(),
        ..bank
    };
    assert_eq!(
        ask(&mut core, &t, fill(BANK, elsewhere, &all)),
        no(Problem::NoMatch)
    );
    for f in [Asked::Password, Asked::Code] {
        let r = fill("https://shop.example", shop, &[Asked::Username, f]);
        assert_eq!(ask(&mut core, &t, r), no(Problem::NotAvailable));
    }

    // The clipboard, under the app's own rules.
    let copy = |field| Request::Copy {
        address: at(BANK),
        login: bank,
        field,
    };
    let no = |p| not(RequestType::Copy, p);
    assert_eq!(
        ask(&mut core, &t, copy(Asked::Password)),
        no(Problem::NotAvailable)
    );
    let board = Board::default();
    core.set_clipboard(Box::new(board.clone()));
    assert_eq!(
        ask(&mut core, &t, copy(Asked::Password)),
        Answer::Done(Done::Copy)
    );
    assert_eq!(board.0.lock().unwrap().as_deref(), Some("pw-1"));
    core.tick_at(Instant::now() + Duration::from_secs(60));
    assert_eq!(*board.0.lock().unwrap(), None);
    assert_eq!(core.status().phase, Phase::Unlocked);

    // A typed login: new, changed or known.
    let mut check = |page: &str, user: &str, pw: &str| {
        let r = Request::Check {
            address: at(page),
            username: text(user),
            password: password(pw),
        };
        match ask(&mut core, &t, r) {
            Answer::Done(Done::Check(c)) => match c {
                CheckAnswer::New => "new",
                CheckAnswer::Changed(l) if l.login == bank => "changed",
                CheckAnswer::Known(l) if l.login == bank => "known",
                _ => "another",
            },
            a => panic!("{a:?}"),
        }
    };
    assert_eq!(check(BANK, "ann", "pw-1"), "known");
    assert_eq!(check(BANK, "ann", "pw-2"), "changed");
    assert_eq!(check(BANK, "Ann", "pw-1"), "new");
    assert_eq!(check(BANK, "", "pw-1"), "known");
    assert_eq!(check(BANK, "", "pw-2"), "changed");
    assert_eq!(check("https://weather.test", "ann", "pw-1"), "new");
    core.save_item(&login("Joint", "ben", "pw-3", &[(BANK, UrlMatch::Origin)]))
        .unwrap();
    let r = Request::Check {
        address: at(BANK),
        username: text(""),
        password: password("pw-2"),
    };
    // Two logins, and nothing says which is meant.
    let new = Answer::Done(Done::Check(CheckAnswer::New));
    assert_eq!(ask(&mut core, &t, r), new);

    // The list names what was handed out, the newest first, and nothing that was refused.
    let list = gate.fills().unwrap();
    let list: Vec<_> = list.iter().map(|f| (f.login, f.what)).collect();
    assert_eq!(list, [(bank, RequestType::Copy), (bank, RequestType::Fill)]);
}

/// 08 section 3.7: the requests that change something, and what they leave in the vault.
#[test]
fn a_browser_saves_and_changes_logins() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "change@example.org", PW).unwrap();
    let gate = core.gate();
    let t = connect(&gate, 1);

    // Save, with the host as title.
    let save = Request::Save {
        address: at("https://bank.example:8443"),
        title: text("  "),
        username: text("ann"),
        password: password("pw-1"),
    };
    let Answer::Done(Done::Save(bank)) = ask(&mut core, &t, save) else {
        panic!();
    };
    assert_eq!(core.status().sync, Some(SyncState::Synced));
    let id = bank.item_id.to_string();
    let view = core.get_item(&id).unwrap();
    assert_eq!(
        (view.title.as_str(), view.username.as_str()),
        ("bank.example", "ann")
    );
    assert_eq!(view.urls.len(), 1);
    assert_eq!(view.urls[0].url, "https://bank.example:8443");
    assert_eq!(view.urls[0].matching, UrlMatch::Origin);
    assert!(matches(&mut core, &t, BANK).matching().is_empty());

    // One more address, on the same domain only, and once only.
    let add = |page: &str| Request::AddAddress {
        address: at(page),
        login: bank,
    };
    let added = Answer::Done(Done::AddAddress);
    let no = not(RequestType::AddAddress, Problem::NoMatch);
    assert_eq!(ask(&mut core, &t, add("https://bank.test")), no);
    assert_eq!(ask(&mut core, &t, add(BANK)), added);
    assert_eq!(ask(&mut core, &t, add(BANK)), added);
    let view = core.get_item(&id).unwrap();
    assert_eq!((view.version, view.urls.len()), (2, 2));
    assert_eq!(only(&mut core, &t, BANK), bank);

    // Another password; the old one is in the history.
    let update = Request::Update {
        address: at(BANK),
        login: bank,
        password: password("pw-2"),
    };
    assert_eq!(ask(&mut core, &t, update), Answer::Done(Done::Update));
    assert_eq!(filled(&mut core, &t, BANK, bank), "pw-2");
    let renew = |max_length| Request::Renew {
        address: at(BANK),
        login: bank,
        max_length,
    };
    let Answer::Done(Done::Renew { password: made }) = ask(&mut core, &t, renew(0)) else {
        panic!();
    };
    assert_eq!(made.as_str().chars().count(), 20);
    assert_eq!(filled(&mut core, &t, BANK, bank), made.as_str());
    assert_eq!(core.item_history(&id).unwrap().len(), 4);
    let Answer::Done(Done::Renew { password: short }) = ask(&mut core, &t, renew(8)) else {
        panic!();
    };
    assert_eq!(short.as_str().chars().count(), 8);
    let no = not(RequestType::Renew, Problem::NotAvailable);
    assert_eq!(ask(&mut core, &t, renew(7)), no);

    // A login with a created password. It is stored before the browser has it.
    let create = |max_length| Request::Create {
        address: at("https://shop.example"),
        title: text("Shop"),
        username: text("ann"),
        max_length,
    };
    let Ok(Reply::Change(c)) = gate.request(&t, create(12)) else {
        panic!();
    };
    assert!(
        matches(&mut core, &t, "https://shop.example")
            .matching()
            .is_empty()
    );
    let Ok(Answer::Done(Done::Create {
        login: shop,
        password: made,
    })) = core.change(c)
    else {
        panic!();
    };
    assert_eq!(made.as_str().chars().count(), 12);
    assert_eq!(core.status().queued, 1, "it does not wait for the server");
    assert_eq!(only(&mut core, &t, "https://shop.example"), shop);
    core.sync().unwrap();
    assert_eq!(core.status().queued, 0);
    let shown = core.reveal_field(&shop.item_id.to_string(), Field::Password);
    assert_eq!(*shown.unwrap(), made.as_str());
    let no = not(RequestType::Create, Problem::NotAvailable);
    assert_eq!(ask(&mut core, &t, create(5)), no);

    let what: Vec<_> = gate.fills().unwrap().iter().map(|f| f.what).collect();
    use RequestType as R;
    #[rustfmt::skip]
    assert_eq!(what, [
        R::Create, R::Renew, R::Fill, R::Renew, R::Fill, R::Update, R::AddAddress, R::AddAddress,
        R::Save,
    ]);

    // The vault may move on between the request and the change.
    let Ok(Reply::Change(c)) = gate.request(&t, renew(0)) else {
        panic!();
    };
    core.delete_item(&id).unwrap();
    assert_eq!(
        core.change(c),
        Ok(not(RequestType::Renew, Problem::NoMatch))
    );
    let Ok(Reply::Change(c)) = gate.request(&t, create(0)) else {
        panic!();
    };
    core.lock();
    assert_eq!(core.change(c), Err(Error::Locked));
}

fn offer(page: &str, user: &str, old: &str, pw: &str) -> Request {
    Request::Offer {
        address: at(page),
        username: text(user),
        old_password: password(old),
        password: password(pw),
    }
}

fn settle(e: &OfferEntry, decision: Decision, username: &str) -> Request {
    Request::Settle {
        offer_id: e.offer_id,
        decision,
        username: text(username),
    }
}

/// How an offer compares: "new", "changed" or "known", with the login's title.
fn offered(core: &mut Core, t: &Ticket, request: Request) -> (&'static str, String) {
    match ask(core, t, request) {
        Answer::Done(Done::Offer(CheckAnswer::New)) => ("new", String::new()),
        Answer::Done(Done::Offer(CheckAnswer::Changed(e))) => ("changed", e.title.as_str().into()),
        Answer::Done(Done::Offer(CheckAnswer::Known(e))) => ("known", e.title.as_str().into()),
        a => panic!("{a:?}"),
    }
}

fn waiting(core: &mut Core, t: &Ticket) -> Vec<OfferEntry> {
    match ask(core, t, Request::Offers) {
        Answer::Done(Done::Offers(all)) => all.to_vec(),
        a => panic!("{a:?}"),
    }
}

/// 08 section 3.7: typed logins wait with the app until the user answers in the popup.
#[test]
fn a_typed_login_waits_for_the_user() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "offer@example.org", PW).unwrap();
    let gate = core.gate();
    let (t, t2) = (connect(&gate, 1), connect(&gate, 2));
    assert_eq!(waiting(&mut core, &t), []);

    // A new login. Nothing is saved, listed or shown to another browser before the user agrees.
    let new = |s: &'static str| (s, String::new());
    let typed = |pw| offer(BANK, "ann", "", pw);
    assert_eq!(offered(&mut core, &t, typed("typo")), new("new"));
    assert_eq!(offered(&mut core, &t, typed("pw-1")), new("new"));
    let all = waiting(&mut core, &t);
    assert_eq!(all.len(), 1, "the second try replaces the first");
    assert_eq!(
        (all[0].host.as_str(), all[0].username.as_str()),
        ("bank.example", "ann")
    );
    assert!(all[0].changes.is_none());
    assert_eq!(waiting(&mut core, &t2), []);
    let no = not(RequestType::Settle, Problem::NoMatch);
    let yes = Answer::Done(Done::Settle);
    let save = settle(&all[0], Decision::Save, "ann@bank.example");
    assert_eq!(ask(&mut core, &t2, save.clone()), no);
    // There is no login that it could update.
    assert_eq!(
        ask(&mut core, &t, settle(&all[0], Decision::Update, "")),
        no
    );
    assert!(matches(&mut core, &t, BANK).matching().is_empty());
    assert!(gate.fills().unwrap().is_empty());

    // The user corrects the user name and saves.
    assert_eq!(ask(&mut core, &t, save.clone()), yes);
    assert_eq!(ask(&mut core, &t, save), no, "only once");
    assert_eq!(waiting(&mut core, &t), []);
    let bank = only(&mut core, &t, BANK);
    assert_eq!(filled(&mut core, &t, BANK, bank), "pw-1");
    let view = core.get_item(&bank.item_id.to_string()).unwrap();
    assert_eq!(view.username, "ann@bank.example");
    assert_eq!(view.title, "bank.example");

    // Another password for it. A wrong one is forgotten once the right one was typed.
    let typed = |pw| offer(BANK, "ann@bank.example", "", pw);
    let changed = |s: &str| ("changed", s.to_string());
    let known = |s: &str| ("known", s.to_string());
    assert_eq!(
        offered(&mut core, &t, typed("typo")),
        changed("bank.example")
    );
    assert_eq!(waiting(&mut core, &t).len(), 1);
    assert_eq!(offered(&mut core, &t, typed("pw-1")), known("bank.example"));
    assert_eq!(waiting(&mut core, &t), []);
    offered(&mut core, &t, typed("pw-2"));
    let all = waiting(&mut core, &t);
    assert_eq!(all[0].changes.as_ref().unwrap().login, bank);
    assert_eq!(
        ask(&mut core, &t, settle(&all[0], Decision::Update, "")),
        yes
    );
    assert_eq!(filled(&mut core, &t, BANK, bank), "pw-2");
    use RequestType as R;
    let what: Vec<_> = gate.fills().unwrap().iter().map(|f| f.what).collect();
    assert_eq!(what, [R::Fill, R::Update, R::Fill, R::Save]);

    // The user corrects the user name to one that a login has: no second login for it.
    let saves = |core: &mut Core, pw, user| {
        offered(core, &t, offer(BANK, "an", "", pw));
        let all = waiting(core, &t);
        ask(core, &t, settle(&all[0], Decision::Save, user))
    };
    assert_eq!(saves(&mut core, "pw-2", "ann@bank.example"), yes, "known");
    assert_eq!(waiting(&mut core, &t), []);
    // It is gone at once, so the same answer again saves nothing.
    offered(&mut core, &t, offer(BANK, "an", "", "pw-2"));
    let again = settle(
        &waiting(&mut core, &t)[0],
        Decision::Save,
        "ann@bank.example",
    );
    assert_eq!(ask(&mut core, &t, again.clone()), yes);
    assert_eq!(ask(&mut core, &t, again), no);
    assert_eq!(only(&mut core, &t, BANK), bank);
    assert_eq!(saves(&mut core, "pw-3", "ann@bank.example"), no);
    let all = waiting(&mut core, &t);
    assert_eq!(all[0].changes.as_ref().unwrap().login, bank);
    assert_eq!(only(&mut core, &t, BANK), bank);
    assert_eq!(ask(&mut core, &t, settle(&all[0], Decision::Drop, "")), yes);

    // A form that changes the password shows no user name: the old password tells which login.
    let d = login("Second", "bob", "pw-b", &[(BANK, UrlMatch::Origin)]);
    core.save_item(&d).unwrap();
    let form = |old, pw| offer(BANK, "", old, pw);
    assert_eq!(
        offered(&mut core, &t, form("pw-b", "pw-c")),
        changed("Second")
    );
    assert_eq!(
        offered(&mut core, &t, form("pw-b", "pw-b")),
        known("Second")
    );
    assert_eq!(offered(&mut core, &t, form("other", "pw-c")), new("new"));
    offered(&mut core, &t, form("pw-b", "pw-c"));
    let all = waiting(&mut core, &t);
    assert_eq!(all.len(), 1);
    // The vault has it meanwhile: there is nothing left to ask.
    let second = all[0].changes.as_ref().unwrap().login;
    let update = Request::Update {
        address: at(BANK),
        login: second,
        password: password("pw-c"),
    };
    assert_eq!(ask(&mut core, &t, update), Answer::Done(Done::Update));
    assert_eq!(waiting(&mut core, &t), []);
    assert_eq!(
        ask(&mut core, &t, settle(&all[0], Decision::Update, "")),
        no
    );

    // At most five wait, the newest first, and the user drops one.
    for i in 0..6 {
        offered(
            &mut core,
            &t,
            offer("https://new.example", &format!("u{i}"), "", "p"),
        );
    }
    let all = waiting(&mut core, &t);
    let users: Vec<_> = all.iter().map(|e| e.username.as_str()).collect();
    assert_eq!(users, ["u5", "u4", "u3", "u2", "u1"]);
    // A page that makes up logins pushes out its own, and one of another page at most.
    for i in 0..9 {
        let made_up = offer("https://flood.example", &format!("f{i}"), "", "p");
        offered(&mut core, &t, made_up);
    }
    let users = waiting(&mut core, &t);
    let users: Vec<_> = users.iter().map(|e| e.username.as_str()).collect();
    assert_eq!(users, ["f8", "u5", "u4", "u3", "u2"]);
    assert_eq!(ask(&mut core, &t, settle(&all[1], Decision::Drop, "")), yes);
    assert_eq!(waiting(&mut core, &t).len(), 4);
    let bad = ask(&mut core, &t, offer("http://new.example", "u", "", "p"));
    assert_eq!(bad, not(RequestType::Offer, Problem::BadAddress));
    // A page that may only pose as the bank.
    let bad = ask(
        &mut core,
        &t,
        offer("https://bank-login.example", "u", "", "p"),
    );
    assert_eq!(bad, not(RequestType::Offer, Problem::NotAvailable));
    assert_eq!(waiting(&mut core, &t).len(), 4);

    // A lock ends them, and so does the end of the pairing.
    core.lock();
    core.unlock(PW).unwrap();
    let gate = core.gate();
    let [t, t2] = [1, 2].map(|n| gate.ticket(&Id::new([n; 16]).unwrap()).unwrap());
    assert_eq!(waiting(&mut core, &t), []);
    offered(&mut core, &t, typed("pw-3"));
    offered(&mut core, &t2, typed("pw-4"));
    gate.disconnect_browser(&Id::new([1; 16]).unwrap().to_string())
        .unwrap();
    let t = connect(&gate, 1);
    assert_eq!(waiting(&mut core, &t), []);
    assert_eq!(waiting(&mut core, &t2).len(), 1);
}

/// An offer waits for five minutes, does not keep Arg unlocked, and counts as a request.
#[test]
fn an_offer_ends_by_itself() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "offer-time@example.org", PW).unwrap();
    let gate = core.gate();
    let t = connect(&gate, 1);
    let start = 1_900_000_000_000;
    let at = |r: Request, now: u64| match gate.request_at(&t, r, now).unwrap() {
        Reply::Answer(a) => a,
        Reply::Change(_) => panic!("a change"),
    };
    let count = |now| match at(Request::Offers, now) {
        Answer::Done(Done::Offers(all)) => all.len(),
        a => panic!("{a:?}"),
    };
    let typed = || offer(BANK, "ann", "", "pw");
    let minutes = |n: u64| start + n * 60_000;
    at(typed(), start);
    assert_eq!(count(minutes(5) - 1), 1);
    assert_eq!(count(minutes(5)), 0);
    assert_eq!(count(minutes(4)), 0, "gone for good");
    at(typed(), minutes(6));
    assert_eq!(count(minutes(5)), 0, "the clock was set back");

    // The timer of the app forgets it without a request: its clock is far from this one.
    at(typed(), minutes(7));
    gate.tick();
    assert_eq!(count(minutes(7)), 0);

    // `offer`, `offers` and `settle` count like every other request.
    let mut asked = 0;
    while !matches!(
        at(Request::Offers, minutes(30)),
        Answer::Not(_, Problem::Limit)
    ) {
        asked += 1;
    }
    assert_eq!(asked, 200);
    let none = Request::Settle {
        offer_id: Id::new([9; 16]).unwrap(),
        decision: Decision::Drop,
        username: text(""),
    };
    for (r, what) in [
        (typed(), RequestType::Offer),
        (none, RequestType::Settle),
        (Request::Disconnect, RequestType::Disconnect),
    ] {
        let end = matches!(r, Request::Disconnect);
        let a = at(r, minutes(30));
        let limit = Answer::Not(what, Problem::Limit);
        assert_eq!(
            a,
            if end {
                Answer::Done(Done::Disconnect)
            } else {
                limit
            }
        );
    }
}

/// How long ago somebody touched the computer, as the test sets it.
#[derive(Clone, Default)]
struct Person(Arc<Mutex<Option<Duration>>>);

impl InputClock for Person {
    fn since_input(&mut self) -> Option<Duration> {
        *self.0.lock().unwrap()
    }
}

/// A fill is use of Arg only while somebody is at the computer. A hijacked extension needs nobody,
/// and could keep Arg unlocked.
#[test]
fn fills_without_a_person_do_not_keep_arg_unlocked() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "nobody@example.org", PW).unwrap();
    let urls = [(BANK, UrlMatch::Origin)];
    core.save_item(&login("Bank", "ann", "pw-1", &urls))
        .unwrap();
    let person = Person::default();
    core.set_input_clock(Box::new(person.clone()));
    connect(&core.gate(), 1);
    let mut locks = |computer: Option<u64>, only_arg_counts: bool| {
        let t = core.gate().ticket(&Id::new([1; 16]).unwrap()).unwrap();
        let mut s = core.settings_get();
        (s.idle_lock_minutes, s.only_arg_counts) = (1, only_arg_counts);
        core.settings_set(s).unwrap();
        let found = only(&mut core, &t, BANK);
        *person.0.lock().unwrap() = computer.map(Duration::from_secs);
        let t0 = Instant::now();
        core.note_activity_at(t0);
        std::thread::sleep(Duration::from_millis(40));
        let filled = ask(&mut core, &t, fill(BANK, found, &[Asked::Password]));
        assert!(matches!(filled, Answer::Done(Done::Fill(_))), "{filled:?}");
        core.tick_at(t0 + Duration::from_millis(60_020));
        let locked = core.status().phase == Phase::Locked;
        if locked {
            core.unlock(PW).unwrap();
        }
        locked
    };
    assert!(!locks(Some(0), false));
    assert!(locks(Some(60), false));
    // Where only use of Arg counts, and where the system does not say who is there.
    assert!(!locks(Some(59), true));
    assert!(locks(Some(60), true));
    assert!(!locks(None, false));
}

/// What another device writes reaches the browser with the next sync, and a deletion too.
#[test]
fn the_view_follows_other_devices() {
    let Some(h) = harness() else { return };
    let email = "follow@example.org";
    let (mut a, mut b) = (core_in(&h, "a"), core_in(&h, "b"));
    sign_up(&h, &mut a, email, PW).unwrap();
    enroll(&mut a, &mut b, email, PW);
    let t = connect(&a.gate(), 1);
    let mut d = login("Bank", "ann", "pw-1", &[(BANK, UrlMatch::Origin)]);
    let (id, version) = b.save_item(&d).unwrap();
    assert!(matches(&mut a, &t, BANK).matching().is_empty());
    a.sync().unwrap();
    let bank = only(&mut a, &t, BANK);
    d.id = Some(id.clone());
    d.base_version = version;
    d.password = SecretEdit::Set(z("pw-2"));
    b.save_item(&d).unwrap();
    assert_eq!(filled(&mut a, &t, BANK, bank), "pw-1");
    a.sync().unwrap();
    assert_eq!(filled(&mut a, &t, BANK, bank), "pw-2");
    b.delete_item(&id).unwrap();
    a.sync().unwrap();
    let r = fill(BANK, bank, &[Asked::Password]);
    assert_eq!(ask(&mut a, &t, r), not(RequestType::Fill, Problem::NoMatch));
}

// The limits, and the end of a pairing.

/// 08 section 3.8 through the gate; the counting itself has unit tests in `browsers`.
#[test]
fn limits_hold_across_a_lock_and_a_restart() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "limit@example.org", PW).unwrap();
    let page = |i: usize| format!("https://site{i:02}.example");
    for i in 0..11 {
        let d = login(
            &format!("Site {i}"),
            "ann",
            "pw",
            &[(&page(i), UrlMatch::Origin)],
        );
        core.save_item(&d).unwrap();
    }
    let gate = core.gate();
    let t = connect(&gate, 1);
    let t2 = connect(&gate, 2);
    let logins: Vec<_> = (0..11).map(|i| only(&mut core, &t2, &page(i))).collect();
    for (i, l) in logins.iter().enumerate().take(10) {
        assert_eq!(filled(&mut core, &t, &page(i), *l), "pw");
    }
    let eleventh = || fill(&page(10), logins[10], &[Asked::Password]);
    let refused = not(RequestType::Fill, Problem::Limit);
    assert_eq!(ask(&mut core, &t, eleventh()), refused);
    let first = gate.browsers().unwrap()[0].clone();
    assert_eq!(first.reached, Some(Limit::Logins));
    assert_eq!(gate.fills().unwrap().len(), 10);
    // A login that is counted already is still given, and the other browser has its own count.
    assert_eq!(filled(&mut core, &t, &page(0), logins[0]), "pw");
    assert_eq!(filled(&mut core, &t2, &page(10), logins[10]), "pw");

    // The count is still there after a lock, and after a restart.
    core.lock();
    core.unlock(PW).unwrap();
    let id = Id::new([1; 16]).unwrap();
    let t = core.gate().ticket(&id).unwrap();
    assert_eq!(ask(&mut core, &t, eleventh()), refused);
    core.lock();
    drop(core);
    let mut core = h.core();
    core.unlock(PW).unwrap();
    let gate = core.gate();
    let t = gate.ticket(&id).unwrap();
    assert_eq!(gate.browsers().unwrap()[0].reached, None);
    assert_eq!(ask(&mut core, &t, eleventh()), refused);
    assert_eq!(gate.fills().unwrap().len(), 12);

    // The user's answers: no, and yes.
    gate.answer_limit(&first.id, false).unwrap();
    assert_eq!(gate.browsers().unwrap()[0].reached, None);
    assert_eq!(ask(&mut core, &t, eleventh()), refused);
    gate.answer_limit(&first.id, true).unwrap();
    assert_eq!(
        ask(&mut core, &t, eleventh()).request_type(),
        RequestType::Fill
    );
    assert_eq!(gate.fills().unwrap().len(), 13);
    assert!(gate.browsers().unwrap()[0].lifted_until.is_some());

    // One login can be changed ten times a day.
    let renew = |login: LoginRef| Request::Renew {
        address: at(&page(3)),
        login,
        max_length: 0,
    };
    let t2 = gate.ticket(&Id::new([2; 16]).unwrap()).unwrap();
    for _ in 0..10 {
        let a = ask(&mut core, &t2, renew(logins[3]));
        assert!(matches!(a, Answer::Done(Done::Renew { .. })), "{a:?}");
    }
    let no = not(RequestType::Renew, Problem::Limit);
    assert_eq!(ask(&mut core, &t2, renew(logins[3])), no);
    assert_eq!(gate.browsers().unwrap()[1].reached, Some(Limit::Changes));
    // So does the update to a typed password, which waits on.
    offered(&mut core, &t2, offer(&page(3), "ann", "", "typed"));
    let typed = waiting(&mut core, &t2);
    let no = not(RequestType::Settle, Problem::Limit);
    let update = settle(&typed[0], Decision::Update, "");
    assert_eq!(ask(&mut core, &t2, update), no);
    assert_eq!(waiting(&mut core, &t2), typed);
    let made = core.item_history(&logins[3].item_id.to_string()).unwrap();
    assert_eq!(made.len(), 11);
}

/// 08 section 3.8, rule 4: the list names the login and the browser, as long as Arg has them.
#[test]
fn the_list_of_fills_names_the_login_and_the_browser() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "list@example.org", PW).unwrap();
    let mut d = login("Bank", "ann", "pw", &[(BANK, UrlMatch::Origin)]);
    let (id, version) = core.save_item(&d).unwrap();
    let gate = core.gate();
    let (t1, t2) = (connect(&gate, 1), connect(&gate, 2));
    let bank = only(&mut core, &t1, BANK);
    filled(&mut core, &t1, BANK, bank);
    let renew = Request::Renew {
        address: at(BANK),
        login: bank,
        max_length: 0,
    };
    ask(&mut core, &t2, renew);
    let lines = |gate: &Gate| {
        let f = gate.fills().unwrap().into_iter();
        f.map(|f| (f.title, f.program, f.what)).collect::<Vec<_>>()
    };
    let line = |title: &str, what| (Some(title.into()), Some("Chrome".into()), what);
    assert_eq!(
        lines(&gate),
        [
            line("Bank", RequestType::Renew),
            line("Bank", RequestType::Fill)
        ]
    );
    // The title is today's.
    d.id = Some(id.clone());
    d.base_version = version;
    d.title = "My bank".into();
    d.password = SecretEdit::Keep;
    core.save_item(&d).unwrap();
    assert_eq!(lines(&gate)[1], line("My bank", RequestType::Fill));
    // What is gone has no name any more, but its lines stay.
    let first = Id::new([1; 16]).unwrap();
    gate.disconnect_browser(&first.to_string()).unwrap();
    core.delete_item(&id).unwrap();
    assert_eq!(
        lines(&gate),
        [
            (None, Some("Chrome".into()), RequestType::Renew),
            (None, None, RequestType::Fill)
        ]
    );
    let f = &gate.fills().unwrap()[1];
    assert_eq!((f.login, f.pairing_id), (bank, first));
    core.lock();
    assert_eq!(gate.fills().err(), Some(Error::Locked));
}

/// 08 section 3.10: a pairing ends from either side, and the other ones stay.
#[test]
fn a_disconnected_browser_gets_nothing() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "end@example.org", PW).unwrap();
    let gate = core.gate();
    let (t1, t2, t3) = (connect(&gate, 1), connect(&gate, 2), connect(&gate, 3));
    let done = Answer::Done(Done::Disconnect);
    assert_eq!(ask_only(&gate, &t1, Request::Disconnect), Ok(done));
    let r = || Request::Match { address: at(BANK) };
    assert_eq!(ask_only(&gate, &t1, r()), Err(Error::NotFound));
    let Ok(Reply::Change(c)) = gate.request(
        &t2,
        Request::Save {
            address: at(BANK),
            title: text(""),
            username: text(""),
            password: password("pw"),
        },
    ) else {
        panic!();
    };
    gate.disconnect_browser(&Id::new([2; 16]).unwrap().to_string())
        .unwrap();
    assert!(!gate.is_valid(&t2) && gate.is_valid(&t3));
    // What it asked for before is not done any more.
    assert_eq!(core.change(c), Err(Error::NotFound));
    assert!(core.list_items("", false).unwrap().is_empty());
    assert_eq!(gate.browsers().unwrap().len(), 1);
    assert_eq!(gate.ticket(&Id::new([2; 16]).unwrap()), None);
    // A pairing that was never used does not outlive ten minutes; this one was used.
    assert!(ask_only(&gate, &t3, r()).is_ok());
    core.lock();
    assert!(gate.ticket(&Id::new([3; 16]).unwrap()).is_none());
    assert_eq!(gate.browsers().err(), Some(Error::Locked));
}

fn ask_only(gate: &Gate, t: &Ticket, r: Request) -> Result<Answer, Error> {
    gate.request(t, r).map(|r| match r {
        Reply::Answer(a) => a,
        Reply::Change(_) => panic!("a change"),
    })
}

/// 08 section 3.7, step 7: what cannot be stored is neither handed out nor changed.
#[test]
fn nothing_is_given_that_cannot_be_noted() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "disk@example.org", PW).unwrap();
    core.save_item(&login("Bank", "ann", "pw-1", &[(BANK, UrlMatch::Origin)]))
        .unwrap();
    let gate = core.gate();
    let t = connect(&gate, 1);
    let bank = only(&mut core, &t, BANK);
    let update = Request::Update {
        address: at(BANK),
        login: bank,
        password: password("pw-2"),
    };
    let Ok(Reply::Change(c)) = gate.request(&t, update) else {
        panic!();
    };

    // Another program keeps the database to itself.
    let other = rusqlite::Connection::open(h.dir.join("cache.sqlite")).unwrap();
    other.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let r = ask_only(&gate, &t, fill(BANK, bank, &[Asked::Password]));
    assert_eq!(r, Ok(not(RequestType::Fill, Problem::NotSaved)));
    assert_eq!(
        core.change(c),
        Ok(not(RequestType::Update, Problem::NotSaved))
    );
    other.execute_batch("ROLLBACK").unwrap();

    assert!(gate.fills().unwrap().is_empty());
    assert_eq!(core.status().queued, 0);
    assert_eq!(filled(&mut core, &t, BANK, bank), "pw-1");
}

// Fill-only.

/// 04 section 3.7 and DESIGN section 10, WP3: "the fill-only test item leaves the core only
/// through the fill channel".
#[test]
fn a_fill_only_login_leaves_only_through_the_channel() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "fillonly@example.org", PW).unwrap();
    let mut d = login("Stream", "kid", "pw-secret", &[(BANK, UrlMatch::Origin)]);
    d.totp = TotpEdit::Set(z("otpauth://totp/X:kid?secret=JBSWY3DPEHPK3PXP&issuer=X"));
    d.fields = vec![arg_core::FieldDraft {
        name: "PIN".into(),
        kind: arg_core::FieldKind::Hidden,
        value: arg_core::FieldValue::Value(z("4321")),
    }];
    let (id, version) = core.save_item(&d).unwrap();
    core.save_item(&login("Mine", "me", "pw-mine", &[]))
        .unwrap();
    let board = Board::default();
    core.set_clipboard(Box::new(board.clone()));
    let gate = core.gate();
    let t = connect(&gate, 1);
    let login = only(&mut core, &t, BANK);
    core.mark_fill_only(&id).unwrap();

    // Every command that names an item: none hands out a value or changes it.
    let no = Error::NotPermitted;
    for f in [
        Field::Username,
        Field::Password,
        Field::TotpCode,
        Field::TotpSecret,
        Field::Custom(0),
    ] {
        assert_eq!(core.reveal_field(&id, f).err(), Some(no), "{f:?}");
        assert_eq!(core.copy_field(&id, f), Err(no), "{f:?}");
    }
    assert_eq!(core.totp_code(&id).err(), Some(no));
    assert_eq!(core.item_history(&id).err(), Some(no));
    assert_eq!(core.restore_version(&id, version), Err(no));
    d.id = Some(id.clone());
    d.base_version = version;
    d.password = SecretEdit::Keep;
    d.urls[0].matching = UrlMatch::Domain;
    assert_eq!(
        core.save_item(&d),
        Err(no),
        "the user may not widen the addresses"
    );
    assert_eq!(core.delete_item(&id), Err(no));
    assert_eq!(core.restore_item(&id), Err(no));
    assert_eq!(core.resolve_conflict(&id, true), Err(no));

    // What may be shown has no secret in it.
    let view = core.get_item(&id).unwrap();
    assert!(view.password_present && view.totp.is_some());
    assert!(view.fields[0].value.is_none());
    assert_eq!(core.list_items("Stream", false).unwrap().len(), 1);
    assert!(core.list_items("pw-secret", false).unwrap().is_empty());

    // An export leaves it out, and says so.
    let file = h.dir.join("export.json");
    let done = core.export(PW, &file).unwrap();
    assert_eq!((done.items, done.fill_only), (1, 1));
    let exported = std::fs::read_to_string(&file).unwrap();
    assert!(exported.contains("pw-mine"));
    for secret in ["pw-secret", "4321", "JBSWY3DPEHPK3PXP", "Stream"] {
        assert!(!exported.contains(secret), "{secret}");
    }

    // The channel fills it, and does nothing else with it.
    let m = matches(&mut core, &t, BANK);
    let entry = &m.matching()[0];
    assert!(!entry.may_copy && !entry.may_change && entry.has_password && entry.has_code);
    // A typed password does not change it either.
    offered(&mut core, &t, offer(BANK, "kid", "", "pw-typed"));
    let [o] = &waiting(&mut core, &t)[..] else {
        panic!();
    };
    assert!(!o.changes.as_ref().unwrap().may_change);
    let refused = not(RequestType::Settle, Problem::NotPermitted);
    assert_eq!(ask(&mut core, &t, settle(o, Decision::Update, "")), refused);
    let all = [Asked::Username, Asked::Password, Asked::Code];
    let Answer::Done(Done::Fill(v)) = ask(&mut core, &t, fill(BANK, login, &all)) else {
        panic!();
    };
    assert_eq!(
        (v[0].value.as_str(), v[1].value.as_str()),
        ("kid", "pw-secret")
    );
    for field in all {
        let address = at(BANK);
        let r = Request::Copy {
            address,
            login,
            field,
        };
        assert_eq!(
            ask(&mut core, &t, r),
            not(RequestType::Copy, Problem::NotPermitted)
        );
    }
    assert_eq!(*board.0.lock().unwrap(), None);
    let address = at(BANK);
    for r in [
        Request::Update {
            address: address.clone(),
            login,
            password: password("x"),
        },
        Request::Renew {
            address: address.clone(),
            login,
            max_length: 0,
        },
        Request::AddAddress {
            address: at("https://www.bank.example"),
            login,
        },
    ] {
        // Refused by the gate, before the core hears of a change.
        let no = not(r.request_type(), Problem::NotPermitted);
        assert_eq!(ask_only(&gate, &t, r), Ok(no));
    }
    assert_eq!(core.get_item(&id).unwrap().version, version);
}

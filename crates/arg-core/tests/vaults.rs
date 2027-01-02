//! M4 WP2 (docs/m4/DESIGN.md sections 6 and 11): an account with several personal vaults (05
//! section 3.16, "Several vaults"). How a device comes by each of them, which one is the first,
//! what happens to them at a removal and a recovery, and that one broken vault leaves the others
//! alone.

mod common;

use std::sync::{Arc, Mutex};

use arg_core::{
    Browser, Core, Error, Field, Gate, ItemDraft, ItemKind, Phase, Program, RemoveReason, Reply,
    Response, SecretEdit, SyncProblem, SyncState, Ticket, UrlMatch, UrlView, VaultAccess,
    VaultInfo,
};
use arg_proto::extension::{
    Answer, Done, ExtensionId, Field as Asked, LoginRef, Origin, PageAddress, Password, Request,
};
use arg_proto::transport::{
    AccountInfo, ErrorCode, ErrorResponse, PushKind, PushMessage, RecoveryCommitted, VaultLog,
};
use arg_proto::{Bytes, Decode, Encode, Id, List, Set, Text};
use common::{Harness, Hooks, confirm_new_kit, core_in, end_waiting, enroll, harness, sign_up};
use zeroize::Zeroizing;

const PW: &str = "a fine horse battery staple";
const NEW_PW: &str = "another fine horse battery";
const BANK: &str = "https://bank.example";

fn proto(e: arg_proto::Error) -> Error {
    Error::Protocol(e)
}

/// A new note for `vault`, or for the first one.
fn note(title: &str, vault: Option<&str>) -> ItemDraft {
    let mut d = ItemDraft::new(ItemKind::Note, title);
    d.vault = vault.map(str::to_string);
    d
}

/// A new login of the bank.
fn login(title: &str, pw: &str, vault: Option<&str>) -> ItemDraft {
    let mut d = ItemDraft::new(ItemKind::Login, title);
    d.vault = vault.map(str::to_string);
    d.username = title.into();
    d.password = SecretEdit::Set(Zeroizing::new(pw.into()));
    d.urls = vec![UrlView {
        url: BANK.into(),
        matching: UrlMatch::Origin,
    }];
    d
}

/// Titles in the local copies of the confirmed vaults, without syncing.
fn titles(core: &mut Core) -> Vec<String> {
    let all = core.list_items("", false).unwrap();
    let mut t: Vec<String> = all.into_iter().map(|s| s.title).collect();
    t.sort();
    t
}

/// The same of one vault.
fn titles_of(core: &mut Core, vault: &str) -> Vec<String> {
    let all = core.list_vault(vault, "", false).unwrap();
    all.into_iter().map(|s| s.title).collect()
}

/// The id of the item with this title.
fn item(core: &mut Core, title: &str) -> String {
    let all = core.list_items("", false).unwrap();
    all.into_iter().find(|s| s.title == title).unwrap().id
}

/// A vault's id as the protocol has it.
fn id(vault: &str) -> Id {
    let byte = |i: usize| u8::from_str_radix(&vault[2 * i..2 * i + 2], 16).unwrap();
    Id::new(std::array::from_fn(byte)).unwrap()
}

/// What the core says about a vault.
fn info(core: &mut Core, vault: &str) -> VaultInfo {
    let all = core.vaults().unwrap();
    all.into_iter().find(|v| v.id == vault).expect("the vault")
}

fn access(core: &mut Core, vault: &str) -> VaultAccess {
    info(core, vault).access
}

/// The names of the vaults, in the order the core gives them.
fn names(core: &mut Core) -> Vec<String> {
    let all = core.vaults().unwrap();
    all.into_iter()
        .map(|v| v.name.unwrap_or_default())
        .collect()
}

/// The id of the first vault, which the core lists first and alone calls so.
fn first(core: &mut Core) -> String {
    let all = core.vaults().unwrap();
    assert!(all[0].first && all[1..].iter().all(|v| !v.first));
    all[0].id.clone()
}

fn own_id(core: &mut Core) -> String {
    let all = core.devices().unwrap();
    all.into_iter().find(|d| d.this_device).unwrap().id
}

/// Removes a device. The new generation ends the sessions of the other ones ([`again`]).
fn remove(core: &mut Core, device: &str) {
    let out = core
        .remove_device(device, RemoveReason::Retired, false, PW, None)
        .unwrap();
    assert!(out.rotated);
}

/// Locks and unlocks.
fn again(core: &mut Core) {
    core.lock();
    core.unlock(PW).unwrap();
}

/// As after a loss of the cache file. The core must be locked.
fn lose_cache(h: &Harness, dir: &str) {
    for f in ["cache.sqlite", "cache.key"] {
        std::fs::remove_file(h.dir.join(dir).join(f)).unwrap();
    }
}

fn count(h: &Harness, sql: &str) -> i64 {
    let sql = sqlx::AssertSqlSafe(sql.to_string());
    h.rt.block_on(async { sqlx::query_scalar(sql).fetch_one(&h.db).await.unwrap() })
}

/// How many entries a vault's log has at the server.
fn log_len(h: &Harness, vault: &str) -> i64 {
    count(
        h,
        &format!("SELECT count(*) FROM log_entries WHERE log_kind = 3 AND log_id = '\\x{vault}'"),
    )
}

/// The entry types of a vault's log at the server, without its items.
fn entries(h: &Harness, vault: &str) -> Vec<arg_proto::vault::VaultEntryType> {
    use arg_proto::vault::VaultEntryType as T;
    let sql = format!(
        "SELECT statement FROM log_entries WHERE log_kind = 3 AND log_id = '\\x{vault}' ORDER BY seq"
    );
    let all: Vec<Vec<u8>> = h.rt.block_on(async {
        let q = sqlx::query_scalar(sqlx::AssertSqlSafe(sql));
        q.fetch_all(&h.db).await.unwrap()
    });
    let types = all.iter().map(|s| {
        let s = arg_proto::envelope::SignedStatement::from_bytes(s).unwrap();
        arg_proto::vault::VaultPayload::from_bytes(&s.tbs.payload)
            .unwrap()
            .entry_type()
    });
    types
        .filter(|t| !matches!(t, T::CreateItem | T::UpdateItem | T::DeleteItem))
        .collect()
}

// What the server does wrong.

fn rewrite<T: Decode + Encode>(body: &mut Vec<u8>, f: impl FnOnce(&mut T)) {
    if let Ok(mut v) = T::from_bytes(body) {
        f(&mut v);
        *body = v.to_bytes();
    }
}

/// The server does not say that the account has this vault.
fn hide(hooks: &Hooks, vault: &str) {
    let vault = vault.to_string();
    let without = move |all: &mut List<Id, 256>| {
        let left = std::mem::take(all).into_vec();
        let left = left.into_iter().filter(|id| id.to_string() != vault);
        *all = List::new(left.collect()).unwrap();
    };
    hooks.on_response(move |path, body| match path {
        "/v1/account" => rewrite::<AccountInfo>(body, |i| without(&mut i.vaults)),
        "/v1/recovery/commit" => rewrite::<RecoveryCommitted>(body, |i| without(&mut i.vaults)),
        _ => {}
    });
}

/// The server gives no other answer than this one about a vault. `method`: only to such requests.
fn refuse(hooks: &Hooks, vault: &str, method: Option<&'static str>, answer: Error) {
    let path = format!("/v1/vaults/{vault}/");
    hooks.refuse(move |m, p| {
        if !p.starts_with(&path) || method.is_some_and(|only| only != m) {
            return None;
        }
        Some(match answer {
            Error::Server(code) => Ok(Response {
                status: 404,
                body: ErrorResponse { code }.to_bytes(),
            }),
            e => Err(e),
        })
    });
}

/// The server changes the last byte of every entry of a vault.
fn corrupt(hooks: &Hooks, vault: &str) {
    let path = format!("/v1/vaults/{vault}/");
    hooks.on_response(move |p, body| {
        if p.starts_with(&path) {
            rewrite::<VaultLog>(body, |l| {
                let all = std::mem::take(&mut l.entries).into_vec();
                let all = all.iter().map(|e| {
                    let mut e = e.to_vec();
                    *e.last_mut().unwrap() ^= 1;
                    Bytes::new(e).unwrap()
                });
                l.entries = List::new(all.collect()).unwrap();
            });
        }
    });
}

// A connected browser.

fn t_id() -> Id {
    Id::new([1; 16]).unwrap()
}

fn connect(gate: &Gate) -> Ticket {
    let browser = Browser {
        pairing_id: t_id(),
        extension_id: ExtensionId::new("abcdefghijklmnopabcdefghijklmnop".into()).unwrap(),
        private: Zeroizing::new([1; 32]),
        extension_public: [2; 32],
        program: Program {
            name: "Chrome".into(),
            identity: "com.google.Chrome".into(),
        },
    };
    gate.add_browser(&browser).unwrap();
    gate.ticket(&browser.pairing_id).expect("a ticket")
}

fn bank() -> PageAddress {
    PageAddress::new(Origin::new(BANK.into()).unwrap(), None).unwrap()
}

fn password(s: &str) -> Password {
    Password::new(Zeroizing::new(s.into())).unwrap()
}

fn text<const N: u32>(s: &str) -> Text<N> {
    Text::new(s.into()).unwrap()
}

fn ask(core: &mut Core, t: &Ticket, request: Request) -> Answer {
    match core.gate().request(t, request).unwrap() {
        Reply::Answer(a) => a,
        Reply::Change(c) => core.change(c).unwrap(),
    }
}

/// The titles and references of the bank's logins.
fn matches(core: &mut Core, t: &Ticket) -> Vec<(String, LoginRef)> {
    let Answer::Done(Done::Match(m)) = ask(core, t, Request::Match { address: bank() }) else {
        panic!("no match");
    };
    let all = m.matching().iter();
    let mut all: Vec<_> = all
        .map(|e| (e.title.as_str().to_string(), e.login))
        .collect();
    all.sort_by(|a, b| a.0.cmp(&b.0));
    all
}

fn matching(core: &mut Core, t: &Ticket) -> Vec<String> {
    matches(core, t)
        .into_iter()
        .map(|(title, _)| title)
        .collect()
}

/// The password that the browser is given for the login with this title.
fn filled(core: &mut Core, t: &Ticket, title: &str) -> String {
    let all = matches(core, t);
    let (_, login) = all.iter().find(|(name, _)| name == title).expect("a match");
    let fill = Request::Fill {
        address: bank(),
        login: *login,
        fields: Set::new(vec![Asked::Password]).unwrap(),
    };
    match ask(core, t, fill) {
        Answer::Done(Done::Fill(v)) => v[0].value.as_str().to_string(),
        a => panic!("{a:?}"),
    }
}

/// An account with a first vault and a second one, "Work", on a device whose files are in `dir`.
fn two_vaults(h: &Harness, dir: &str, email: &str) -> (Core, Hooks, String, String) {
    let (mut core, hooks) = h.hostile_core(dir);
    let kit = sign_up(h, &mut core, email, PW).unwrap();
    let work = core.create_vault("Work").unwrap();
    (core, hooks, work, kit)
}

/// The design's own check (section 11): a second own vault works, with a fill from both.
#[test]
fn a_browser_fills_from_both_vaults() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "both@example.org", PW).unwrap();
    let t = connect(&core.gate());
    let personal = first(&mut core);
    let work = core.create_vault(" Work ").unwrap();
    assert_eq!(names(&mut core), ["Personal", "Work"]);
    assert_eq!(first(&mut core), personal);
    assert_eq!(core.vault_name().unwrap(), "Personal");

    let (at_home, _) = core.save_item(&login("ann", "pw-home", None)).unwrap();
    let (at_work, _) = core
        .save_item(&login("bob", "pw-work", Some(&work)))
        .unwrap();
    // An item of the first vault goes by its own id, as before M4, every other one with its
    // vault's.
    assert!(at_home.len() == 32 && at_work.starts_with(&format!("{work}:")));
    let all = core.list_items("", false).unwrap();
    let of: Vec<_> = all.iter().map(|s| (&s.title[..], &s.vault[..])).collect();
    assert_eq!(of, [("ann", &personal[..]), ("bob", &work[..])]);
    assert_eq!(titles_of(&mut core, &work), ["bob"]);
    assert_eq!(titles_of(&mut core, &personal), ["ann"]);
    assert_eq!(core.list_items("bo", false).unwrap().len(), 1);

    assert_eq!(matching(&mut core, &t), ["ann", "bob"]);
    assert_eq!(filled(&mut core, &t, "ann"), "pw-home");
    assert_eq!(filled(&mut core, &t, "bob"), "pw-work");
    let show = |core: &mut Core, id: &str| core.reveal_field(id, Field::Password).unwrap();
    assert_eq!(*show(&mut core, &at_work), "pw-work");

    // The browser changes a login where it is, and puts a new one into the first vault.
    let bob = matches(&mut core, &t)[1].1;
    assert_eq!(bob.vault_id.to_string(), work);
    let update = Request::Update {
        address: bank(),
        login: bob,
        password: password("pw-work-2"),
    };
    assert_eq!(ask(&mut core, &t, update), Answer::Done(Done::Update));
    assert_eq!(*show(&mut core, &at_work), "pw-work-2");
    core.sync().unwrap();
    assert_eq!(core.item_history(&at_work).unwrap().len(), 2);
    let save = Request::Save {
        address: bank(),
        title: text("cat"),
        username: text("cat"),
        password: password("pw-cat"),
    };
    let Answer::Done(Done::Save(cat)) = ask(&mut core, &t, save) else {
        panic!();
    };
    assert_eq!(cat.vault_id.to_string(), personal);
    assert_eq!(titles_of(&mut core, &personal), ["ann", "cat"]);

    // The same after a restart, whose cache holds both.
    assert_eq!(core.sync(), Ok(SyncState::Synced));
    drop(core);
    let mut core = h.core();
    core.unlock(PW).unwrap();
    let t = core.gate().ticket(&t_id()).unwrap();
    assert_eq!(filled(&mut core, &t, "bob"), "pw-work-2");
    assert_eq!(first(&mut core), personal);
    // Trash, and back.
    core.delete_item(&at_work).unwrap();
    assert_eq!(matching(&mut core, &t), ["ann", "cat"]);
    assert_eq!(core.list_items("", true).unwrap()[0].id, at_work);
    core.restore_item(&at_work).unwrap();
    assert_eq!(titles(&mut core), ["ann", "bob", "cat"]);
}

/// 3.16, case 2, and 08: another device finds a new vault at a sync and at a push. A push about
/// a vault that it knows brings up that one alone.
#[test]
fn another_device_learns_of_a_vault() {
    let Some(h) = harness() else { return };
    let email = "learn@example.org";
    let (mut b, _, work, _) = two_vaults(&h, "b", email);
    let (mut a, hooks) = h.hostile_core("a");
    enroll(&mut b, &mut a, email, PW);
    // Case 1: the handover lists both, whichever id is the lower one.
    assert_eq!(names(&mut a), ["Personal", "Work"]);
    assert_eq!(first(&mut a), first(&mut b));

    b.save_item(&note("later", Some(&work))).unwrap();
    let travel = b.create_vault("Travel").unwrap();
    b.save_item(&note("ticket", Some(&travel))).unwrap();
    a.sync().unwrap();
    assert_eq!(titles(&mut a), ["later", "ticket"]);
    assert_eq!(names(&mut a), ["Personal", "Work", "Travel"]);
    a.save_item(&note("hotel", Some(&travel))).unwrap();

    // Pushes, as the server sends them.
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    hooks.refuse(move |_, path| {
        log.lock().unwrap().push(path.to_string());
        None
    });
    let push = |vault: &str| {
        let m = PushMessage {
            id: 1,
            kind: PushKind::Vault,
            subject: Some(id(vault)),
            seq: 1,
            alert: None,
        };
        let bytes = m.to_bytes();
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    b.save_item(&note("second", Some(&work))).unwrap();
    b.sync().unwrap();
    assert_eq!(titles(&mut b), ["hotel", "later", "second", "ticket"]);
    a.on_push(Some(&push(&work))).unwrap();
    assert_eq!(titles(&mut a), ["hotel", "later", "second", "ticket"]);
    let paths = std::mem::take(&mut *asked.lock().unwrap());
    let (vaults, rest): (Vec<_>, Vec<_>) = paths.iter().partition(|p| p.contains("/vaults/"));
    assert!(!vaults.is_empty() && vaults.iter().all(|p| p.contains(&work)));
    assert!(
        rest.iter().all(|p| p.starts_with("/v1/devices/")),
        "{rest:?}"
    );
    let club = b.create_vault("Club").unwrap();
    a.on_push(Some(&push(&club))).unwrap();
    assert_eq!(names(&mut a), ["Personal", "Work", "Travel", "Club"]);
    // The stream ended: what it missed may be a vault too.
    b.create_vault("Boat").unwrap();
    a.on_push(None).unwrap();
    assert_eq!(names(&mut a).len(), 5);
    // One by a device that A has not heard of.
    let mut c = core_in(&h, "c");
    enroll(&mut b, &mut c, email, PW);
    c.create_vault("Dog").unwrap();
    a.sync().unwrap();
    assert_eq!(names(&mut a).len(), 6, "at a sync");
    b.create_vault("Eel").unwrap();
    again(&mut a);
    assert_eq!(names(&mut a).len(), 7, "at an unlock");
}

/// 06 sections 3.5 and 3.7: a removal fences every vault and rotates its key, and a new password
/// puts every key under the new generation.
#[test]
fn a_removal_and_a_new_password_reach_every_vault() {
    use arg_proto::vault::VaultEntryType as T;
    let Some(h) = harness() else { return };
    let email = "rotate@example.org";
    let (mut a, _, work, _) = two_vaults(&h, "a", email);
    let mut b = core_in(&h, "b");
    enroll(&mut a, &mut b, email, PW);
    a.save_item(&note("home", None)).unwrap();
    let (at_work, _) = a.save_item(&note("work", Some(&work))).unwrap();
    let (personal, b_id) = (first(&mut a), own_id(&mut b));

    let out = a
        .remove_device(&b_id, RemoveReason::Lost, false, PW, None)
        .unwrap();
    assert!(out.rotated);
    let mut exposed = out.exposed;
    exposed.sort();
    let mut want = vec![item(&mut a, "home"), at_work];
    want.sort();
    assert_eq!(exposed, want);
    for vault in [&personal, &work] {
        let all = entries(&h, vault);
        assert_eq!(all, [T::Genesis, T::Notice, T::RotateVaultKey]);
    }

    a.change_password(PW, NEW_PW).unwrap();
    for vault in [&personal, &work] {
        let all = entries(&h, vault);
        assert_eq!((all.len(), all[3]), (4, T::RewrapVaultKey));
    }
    a.save_item(&note("more", Some(&work))).unwrap();
    a.lock();
    lose_cache(&h, "a");
    a.unlock(NEW_PW).unwrap();
    assert_eq!(titles(&mut a), ["home", "more", "work"]);
    assert!(!a.status().clone_alert);
}

/// 3.16: whoever removes the device that made a vault vouches for it, but not the server. Until
/// then, and until the user takes it, it is only looked at.
#[test]
fn a_vault_of_a_removed_device_waits_for_the_user() {
    let Some(h) = harness() else { return };
    let email = "unconfirmed@example.org";
    let (mut b, _) = h.hostile_core("b");
    sign_up(&h, &mut b, email, PW).unwrap();
    let (mut a, hooks_a) = h.hostile_core("a");
    enroll(&mut b, &mut a, email, PW);
    let (mut c, hooks_c) = h.hostile_core("c");
    enroll(&mut b, &mut c, email, PW);
    let work = b.create_vault("Work").unwrap();
    b.save_item(&login("bob", "pw-work", Some(&work))).unwrap();
    b.save_item(&login("ann", "pw-home", None)).unwrap();
    a.sync().unwrap();
    let t = connect(&a.gate());
    assert_eq!(matching(&mut a, &t), ["ann", "bob"]);
    assert_eq!(access(&mut a, &work), VaultAccess::Open);
    let bob = item(&mut a, "bob");

    // The server keeps the vault from C, which removes B. A is away and writes to it meanwhile.
    hide(&hooks_c, &work);
    c.sync().unwrap();
    assert_eq!(names(&mut c), ["Personal"]);
    hooks_a.refuse(|_, _| Some(Err(Error::Unreachable)));
    a.save_item(&note("queued", Some(&work))).unwrap();
    let b_id = own_id(&mut b);
    remove(&mut c, &b_id);
    hooks_a.clear();
    again(&mut a);
    let t = a.gate().ticket(&t_id()).unwrap();

    // Shown, but neither filled from nor written to.
    let before = log_len(&h, &work);
    let shut = Err(Error::VaultUnconfirmed);
    assert_eq!(access(&mut a, &work), VaultAccess::Unconfirmed);
    assert_eq!(info(&mut a, &work).name.as_deref(), Some("Work"));
    assert_eq!(info(&mut a, &work).queued, 1);
    assert_eq!(names(&mut a), ["Personal", "Work"]);
    assert_eq!(titles(&mut a), ["ann"]);
    assert_eq!(titles_of(&mut a, &work), ["bob", "queued"]);
    assert_eq!(matching(&mut a, &t), ["ann"]);
    assert_eq!(a.get_item(&bob).unwrap().title, "bob");
    assert_eq!(a.save_item(&note("no", Some(&work))).map(|_| ()), shut);
    assert_eq!(a.delete_item(&bob).map(|_| ()), shut);
    assert_eq!(a.rename_vault(&work, "No"), shut);
    assert_eq!(a.move_item(&bob, &first(&mut c)).map(|_| ()), shut);
    let ann = item(&mut a, "ann");
    assert_eq!(a.move_item(&ann, &work).map(|_| ()), shut);
    // Nor is it written out, and the summary says so.
    let file = h.dir.join("export.json");
    let out = a.export(PW, &file).unwrap();
    assert_eq!((out.items, out.vaults_left_out), (1, 1));
    assert_eq!(a.sync(), Ok(SyncState::Pending));
    assert_eq!(log_len(&h, &work), before);

    // A new device hears of it from the server alone, and that is not enough.
    let mut e = core_in(&h, "e");
    enroll(&mut a, &mut e, email, PW);
    e.sync().unwrap();
    assert_eq!(names(&mut e), ["Personal"]);

    // The same after a restart, offline, and with a cache built anew: the pin keeps the mark.
    a.lock();
    h.set_offline(true);
    a.unlock(PW).unwrap();
    assert_eq!(access(&mut a, &work), VaultAccess::Unconfirmed);
    assert_eq!(a.confirm_vault(&work), Err(Error::Unreachable));
    assert_eq!(access(&mut a, &work), VaultAccess::Unconfirmed);
    assert_eq!(titles(&mut a), ["ann"]);
    a.lock();
    h.set_offline(false);

    // C never had the vault, so for C it is not the user's: case 4's trust in the server is only
    // for a device that recovered the account.
    hooks_c.clear();
    c.sync().unwrap();
    assert_eq!(names(&mut c), ["Personal"]);

    // The user takes it. What waited goes out.
    a.unlock(PW).unwrap();
    assert_eq!(access(&mut a, &work), VaultAccess::Unconfirmed);
    a.confirm_vault(&work).unwrap();
    assert_eq!(access(&mut a, &work), VaultAccess::Open);
    a.confirm_vault(&work).unwrap();
    assert_eq!(a.sync(), Ok(SyncState::Synced));
    assert_eq!(titles(&mut a), ["ann", "bob", "queued"]);
    let t = a.gate().ticket(&t_id()).unwrap();
    assert_eq!(filled(&mut a, &t, "bob"), "pw-work");
    assert_eq!(a.status().queued, 0);
    // It is confirmed for good, and for every device (case 3). C looks again at an unlock.
    a.lock();
    lose_cache(&h, "a");
    a.unlock(PW).unwrap();
    assert_eq!(access(&mut a, &work), VaultAccess::Open);
    again(&mut c);
    assert_eq!(titles(&mut c), ["ann", "bob", "queued"]);
    assert_eq!(names(&mut c), ["Personal", "Work"]);
    again(&mut e);
    assert_eq!(access(&mut e, &work), VaultAccess::Open);
}

/// 3.16: the device that removes the maker of a vault vouches for it, if it had the vault before.
#[test]
fn the_remover_vouches_for_the_vaults_it_had() {
    let Some(h) = harness() else { return };
    let email = "vouch@example.org";
    let (mut b, _, work, _) = two_vaults(&h, "b", email);
    let (mut a, hooks) = h.hostile_core("a");
    enroll(&mut b, &mut a, email, PW);
    let (mut c, _) = h.hostile_core("c");
    enroll(&mut b, &mut c, email, PW);
    // These two come to the others only through the server.
    let club = b.create_vault("Club").unwrap();
    let boat = b.create_vault("Boat").unwrap();
    for v in [&club, &boat] {
        b.save_item(&note(&format!("in {v}"), Some(v))).unwrap();
    }
    a.sync().unwrap();
    c.sync().unwrap();
    // And this one, which is made after that, to nobody yet: A asks before it removes B.
    let dog = b.create_vault("Dog").unwrap();
    b.save_item(&note("vet", Some(&dog))).unwrap();

    // The fence of one vault does not get through at the removal. For A nothing is open about it.
    refuse(
        &hooks,
        &boat,
        Some("POST"),
        Error::Server(ErrorCode::Conflict),
    );
    let b_id = own_id(&mut b);
    remove(&mut a, &b_id);
    for v in [&work, &club, &boat, &dog] {
        assert_eq!(access(&mut a, v), VaultAccess::Open);
    }
    again(&mut c);
    assert_eq!(
        access(&mut c, &work),
        VaultAccess::Open,
        "the handover listed it"
    );
    assert_eq!(access(&mut c, &club), VaultAccess::Open, "A vouches for it");
    assert_eq!(access(&mut c, &dog), VaultAccess::Open, "case 3");
    assert_eq!(access(&mut c, &boat), VaultAccess::Unconfirmed);
    assert!(titles(&mut c).contains(&"vet".to_string()));
    // The same after a restart of A, and then the fence gets through.
    again(&mut a);
    assert_eq!(access(&mut a, &boat), VaultAccess::Open);
    hooks.clear();
    a.sync().unwrap();
    c.sync().unwrap();
    assert_eq!(access(&mut c, &boat), VaultAccess::Open);
    assert_eq!(titles(&mut c), titles(&mut a));
    c.save_item(&note("more", Some(&boat))).unwrap();
    // C's handover lists them all now.
    let mut d = core_in(&h, "d");
    enroll(&mut c, &mut d, email, PW);
    assert_eq!(titles(&mut d), titles(&mut c));
    // What A vouched for stays confirmed when A goes too.
    let a_id = own_id(&mut a);
    remove(&mut c, &a_id);
    for v in [&club, &boat, &dog] {
        assert_eq!(access(&mut c, v), VaultAccess::Open);
    }
}

/// A device that removes itself vouches for nothing: what only it has is named before.
#[test]
fn a_vault_that_no_other_device_has_is_named_before_a_device_removes_itself() {
    let Some(h) = harness() else { return };
    let email = "only@example.org";
    let (mut b, _, work, _) = two_vaults(&h, "b", email);
    let mut a = core_in(&h, "a");
    enroll(&mut b, &mut a, email, PW);
    let (a_id, b_id) = (own_id(&mut a), own_id(&mut b));
    let only = |c: &mut Core, id: &str| c.removal_preview(id).unwrap().only_here;
    assert!(only(&mut b, &b_id).is_empty(), "A has both by the handover");
    let club = b.create_vault("Club").unwrap();
    b.create_vault("Boat").unwrap();
    assert_eq!(only(&mut b, &b_id).len(), 2);
    assert!(only(&mut b, &a_id).is_empty(), "B stays");
    assert!(only(&mut a, &a_id).is_empty(), "A made none");
    a.sync().unwrap();
    a.save_item(&note("seen", Some(&club))).unwrap();
    b.sync().unwrap();
    assert_eq!(only(&mut b, &b_id), ["Boat"]);

    // B goes. What A knew is there; what came from the server alone waits for the user.
    b.remove_device(&b_id, RemoveReason::Retired, false, PW, None)
        .unwrap();
    a.notices().unwrap();
    assert_eq!(access(&mut a, &work), VaultAccess::Open);
    assert_eq!(access(&mut a, &club), VaultAccess::Unconfirmed);
    again(&mut a);
    a.confirm_vault(&club).unwrap();
    assert_eq!(titles(&mut a), ["seen"]);
}

/// One vault whose data fails a check is closed with its name, and the others go on.
#[test]
fn a_broken_vault_leaves_the_others_alone() {
    let Some(h) = harness() else { return };
    let email = "broken@example.org";
    let (mut b, _, work, _) = two_vaults(&h, "b", email);
    b.save_item(&note("home", None)).unwrap();
    b.save_item(&login("bob", "pw-work", Some(&work))).unwrap();
    let (mut a, hooks) = h.hostile_core("a");
    enroll(&mut b, &mut a, email, PW);
    let t = connect(&a.gate());
    assert_eq!(matching(&mut a, &t), ["bob"]);
    let bob = item(&mut a, "bob");

    // What A wrote there itself has not reached the server yet.
    refuse(&hooks, &work, Some("POST"), Error::Unreachable);
    a.save_item(&note("mine", Some(&work))).unwrap();
    hooks.clear();
    b.save_item(&note("bad", Some(&work))).unwrap();
    b.save_item(&note("good", None)).unwrap();
    corrupt(&hooks, &work);
    // While it is open, it stays as it was, and the sync says what is wrong.
    assert!(matches!(a.sync(), Err(Error::Protocol(_))));
    assert_eq!(titles(&mut a), ["bob", "good", "home", "mine"]);
    assert_eq!(info(&mut a, &work).problem, Some(SyncProblem::Rejected));
    let home = first(&mut a);
    assert_eq!(info(&mut a, &home).problem, None);
    assert_eq!(a.status().sync_problem, Some(SyncProblem::Rejected));

    // At the next unlock it stays closed.
    again(&mut a);
    let closed = info(&mut a, &work);
    assert!(matches!(
        closed.access,
        VaultAccess::Closed(Error::Protocol(_))
    ));
    assert_eq!(closed.name.as_deref(), Some("Work"));
    assert_eq!(closed.problem, Some(SyncProblem::Rejected));
    assert_eq!((closed.queued, a.status().queued), (1, 1));
    assert_eq!(a.status().sync_problem, Some(SyncProblem::Rejected));
    assert_eq!(titles(&mut a), ["good", "home"]);
    let t = a.gate().ticket(&t_id()).unwrap();
    assert!(matching(&mut a, &t).is_empty());
    let shut = Err(Error::VaultClosed);
    assert_eq!(a.save_item(&note("no", Some(&work))).map(|_| ()), shut);
    assert_eq!(a.get_item(&bob).map(|_| ()), shut);
    assert_eq!(a.list_vault(&work, "", false).map(|_| ()), shut);
    assert_eq!(a.rename_vault(&work, "No"), shut);
    assert_eq!(a.confirm_vault(&work), shut);
    a.save_item(&note("more", None)).unwrap();
    assert_eq!(a.sync(), Ok(SyncState::Pending), "the closed one's write");
    let out = a.export(PW, &h.dir.join("export.json")).unwrap();
    assert_eq!((out.items, out.vaults_left_out), (3, 1));
    // A new device gets it all the same: the vault is the user's, and its pin is known.
    let mut c = core_in(&h, "c");
    enroll(&mut a, &mut c, email, PW);
    assert_eq!(titles(&mut c), ["bad", "bob", "good", "home", "more"]);

    // Honest again, it opens at the next unlock, not before.
    hooks.clear();
    a.sync().unwrap();
    assert!(matches!(access(&mut a, &work), VaultAccess::Closed(_)));
    again(&mut a);
    assert_eq!(access(&mut a, &work), VaultAccess::Open);
    let all = ["bad", "bob", "good", "home", "mine", "more"];
    assert_eq!(titles(&mut a), all);
    assert_eq!(a.sync(), Ok(SyncState::Synced));
    assert_eq!(a.status().sync_problem, None);
    again(&mut c);
    assert_eq!(titles(&mut c), all);
}

/// The first vault closed: the others are there, nothing takes its place.
#[test]
fn a_closed_first_vault_stays_the_first() {
    let Some(h) = harness() else { return };
    let email = "first@example.org";
    let (mut b, _, work, _) = two_vaults(&h, "b", email);
    let (mut a, hooks) = h.hostile_core("a");
    enroll(&mut b, &mut a, email, PW);
    let personal = first(&mut a);
    let a_id = own_id(&mut a);
    a.rename_device(&a_id, "Desk").unwrap();
    b.save_item(&login("ann", "pw", None)).unwrap();
    b.save_item(&login("bob", "pw", Some(&work))).unwrap();
    let t = connect(&a.gate());
    corrupt(&hooks, &personal);
    for anew in [false, true] {
        a.lock();
        if anew {
            // Its log cannot be read at all.
            lose_cache(&h, "a");
        }
        a.unlock(PW).unwrap();
        assert_eq!(first(&mut a), personal);
        assert!(matches!(access(&mut a, &personal), VaultAccess::Closed(_)));
        assert_eq!(titles(&mut a), ["bob"]);
        let shut = Err(Error::VaultClosed);
        assert_eq!(a.save_item(&note("no", None)).map(|_| ()), shut);
        assert_eq!(a.vault_name(), Err(Error::VaultClosed));
        // Devices go without their names, and a browser's login is refused.
        let all = a.devices().unwrap();
        assert!(
            all.iter()
                .all(|d| d.name.as_deref().is_none_or(str::is_empty))
        );
        let save = Request::Save {
            address: bank(),
            title: text("cat"),
            username: text("cat"),
            password: password("pw-cat"),
        };
        if let Some(t) = a.gate().ticket(&t_id()) {
            assert!(matches!(ask(&mut a, &t, save), Answer::Not(..)));
        }
    }
    let _ = t;
    hooks.clear();
    again(&mut a);
    assert_eq!(titles(&mut a), ["ann", "bob"]);
    assert_eq!(names(&mut a), ["Personal", "Work"]);
}

/// What the connection closes comes back with it, and a vault that the server denies is withheld.
#[test]
fn a_vault_that_does_not_answer_comes_back() {
    let Some(h) = harness() else { return };
    let email = "silent@example.org";
    let (mut a, hooks, work, _) = two_vaults(&h, "a", email);
    a.save_item(&note("home", None)).unwrap();
    a.save_item(&note("work", Some(&work))).unwrap();
    a.sync().unwrap();

    // With its rows in the cache it opens all the same.
    a.lock();
    refuse(&hooks, &work, None, Error::Unreachable);
    a.unlock(PW).unwrap();
    assert_eq!(titles(&mut a), ["home", "work"]);
    a.save_item(&note("waits", Some(&work))).unwrap();
    assert_eq!(info(&mut a, &work).queued, 1);
    assert_eq!(a.sync(), Err(Error::Unreachable));
    hooks.clear();
    assert_eq!(a.sync(), Ok(SyncState::Synced));

    // Without them it waits for the server.
    a.lock();
    lose_cache(&h, "a");
    refuse(&hooks, &work, None, Error::Unreachable);
    a.unlock(PW).unwrap();
    let closed = info(&mut a, &work);
    assert_eq!(closed.access, VaultAccess::Closed(Error::Unreachable));
    assert_eq!((closed.name, closed.problem), (None, None));
    assert_eq!(titles(&mut a), ["home"]);
    assert_eq!(a.sync(), Err(Error::Unreachable));
    hooks.clear();
    assert_eq!(a.sync(), Ok(SyncState::Synced));
    assert_eq!(titles(&mut a), ["home", "waits", "work"]);
    assert!(!a.status().clone_alert, "its own old entries are no copy's");

    // The server says that it has no such vault.
    a.lock();
    let gone = Error::Server(ErrorCode::NotFound);
    refuse(&hooks, &work, None, gone);
    a.unlock(PW).unwrap();
    let closed = info(&mut a, &work);
    assert_eq!(closed.access, VaultAccess::Closed(gone));
    assert_eq!(closed.name.as_deref(), Some("Work"));
    let withheld = |p| matches!(p, Some(SyncProblem::Withheld { .. }));
    assert!(withheld(closed.problem) && withheld(a.status().sync_problem));
    assert_eq!(titles(&mut a), ["home"]);
    a.sync().unwrap();
    assert!(withheld(a.status().sync_problem));
    hooks.clear();
    a.sync().unwrap();
    assert_eq!(a.status().sync_problem, None);
    assert_eq!(titles(&mut a), ["home", "waits", "work"]);
}

/// 3.16, case 4: a recovery takes the vaults that the server lists then, and rotates them. One
/// that the server brings up later is not the user's until they say so.
#[test]
fn a_recovery_takes_every_vault_the_server_lists() {
    use arg_proto::vault::VaultEntryType as T;
    let Some(h) = harness() else { return };
    let email = "recover@example.org";
    let (mut b, _, work, kit) = two_vaults(&h, "b", email);
    let late = b.create_vault("Late").unwrap();
    b.save_item(&note("home", None)).unwrap();
    b.save_item(&note("work", Some(&work))).unwrap();
    b.save_item(&note("late", Some(&late))).unwrap();
    let personal = first(&mut b);

    let (mut n, hooks) = h.hostile_core("n");
    hide(&hooks, &late);
    n.recover_begin(&kit, None).unwrap();
    end_waiting(&h);
    confirm_new_kit(
        &mut n,
        Core::recover_kit,
        Core::recover_kit_challenge,
        |c, g| c.recover_confirm_kit(g),
    );
    n.recover_finish(PW).unwrap();
    assert_eq!(n.status().phase, Phase::Unlocked);
    assert_eq!(names(&mut n), ["Personal", "Work"]);
    assert_eq!(first(&mut n), personal);
    assert_eq!(titles(&mut n), ["home", "work"]);
    for vault in [&personal, &work] {
        assert!(entries(&h, vault).contains(&T::RotateVaultKey));
        assert_eq!(access(&mut n, vault), VaultAccess::Open);
    }
    n.save_item(&note("new", Some(&work))).unwrap();

    hooks.clear();
    n.sync().unwrap();
    assert_eq!(access(&mut n, &late), VaultAccess::Unconfirmed);
    assert_eq!(titles(&mut n), ["home", "new", "work"]);
    assert_eq!(titles_of(&mut n, &late), ["late"]);
    assert_eq!(entries(&h, &late), [T::Genesis]);
    again(&mut n);
    assert_eq!(access(&mut n, &late), VaultAccess::Unconfirmed);
    n.confirm_vault(&late).unwrap();
    assert_eq!(titles(&mut n), ["home", "late", "new", "work"]);
    let all = entries(&h, &late);
    assert_eq!(all, [T::Genesis, T::Notice, T::RotateVaultKey]);
}

/// Without the server both vaults open, and each keeps its own queue.
#[test]
fn both_vaults_work_offline() {
    let Some(h) = harness() else { return };
    let email = "offline@example.org";
    let (mut a, _, work, _) = two_vaults(&h, "a", email);
    a.save_item(&note("home", None)).unwrap();
    a.save_item(&note("work", Some(&work))).unwrap();
    a.sync().unwrap();
    let mut b = core_in(&h, "b");
    enroll(&mut a, &mut b, email, PW);
    a.lock();
    h.set_offline(true);
    a.unlock(PW).unwrap();
    assert!(a.status().offline);
    assert_eq!(titles(&mut a), ["home", "work"]);
    let personal = first(&mut a);
    a.save_item(&note("one", None)).unwrap();
    a.save_item(&note("two", Some(&work))).unwrap();
    a.save_item(&note("three", Some(&work))).unwrap();
    assert_eq!(a.status().queued, 3);
    assert_eq!(a.status().sync, Some(SyncState::Pending));
    assert_eq!(info(&mut a, &personal).queued, 1);
    assert_eq!(info(&mut a, &work).queued, 2);
    assert_eq!(a.create_vault("No"), Err(Error::Unreachable));
    assert_eq!(a.rename_vault(&work, "No"), Err(Error::Unreachable));
    let all = ["home", "one", "three", "two", "work"];
    again(&mut a);
    assert_eq!(titles(&mut a), all);
    assert_eq!(info(&mut a, &work).queued, 2);
    a.lock();

    h.set_offline(false);
    a.unlock(PW).unwrap();
    assert_eq!(a.sync(), Ok(SyncState::Synced));
    assert_eq!(a.status().queued, 0);
    b.sync().unwrap();
    assert_eq!(titles(&mut b), all);
    let mut in_work = titles_of(&mut b, &work);
    in_work.sort();
    assert_eq!(in_work, ["three", "two", "work"]);
}

/// 3.12: an item moves as a new one, and the old one goes to the trash once the server has it.
#[test]
fn an_item_moves_to_another_vault() {
    let Some(h) = harness() else { return };
    let (mut a, hooks, work, _) = two_vaults(&h, "a", "move@example.org");
    let personal = first(&mut a);
    let t = connect(&a.gate());
    let (old, _) = a.save_item(&login("bob", "pw-1", None)).unwrap();
    let new = a.move_item(&old, &work).unwrap();
    assert!(new.starts_with(&work) && !new.ends_with(&old));
    assert_eq!(titles(&mut a), ["bob"]);
    assert_eq!(titles_of(&mut a, &work), ["bob"]);
    assert_eq!(filled(&mut a, &t, "bob"), "pw-1");
    let trash = a.list_items("", true).unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!((&trash[0].id, &trash[0].vault), (&old, &personal));
    // It is in the trash, in the same vault, or not there.
    let gone = proto(arg_proto::Error::ItemStateInvalid);
    assert_eq!(a.move_item(&old, &work), Err(gone));
    assert_eq!(a.move_item(&new, &work), Err(Error::InvalidInput));
    assert!(a.move_item(&"0".repeat(32), &work).is_err());
    assert_eq!(a.move_item(&new, &"1".repeat(32)), Err(Error::NotFound));

    // The target does not take it: the item stays where it is, and nothing of it waits.
    refuse(&hooks, &personal, Some("POST"), Error::Unreachable);
    assert_eq!(a.move_item(&new, &personal), Err(Error::Unreachable));
    assert_eq!(titles(&mut a), ["bob"]);
    assert_eq!(a.status().queued, 0);
    // The source does not take the deletion: the copy is there, and the deletion waits.
    hooks.clear();
    refuse(&hooks, &work, Some("POST"), Error::Unreachable);
    let back = a.move_item(&new, &personal).unwrap();
    assert_eq!(back.len(), 32);
    assert_eq!(titles(&mut a), ["bob"]);
    assert_eq!(info(&mut a, &work).queued, 1);
    hooks.clear();
    assert_eq!(a.sync(), Ok(SyncState::Synced));
    assert!(titles_of(&mut a, &work).is_empty());
    assert_eq!(filled(&mut a, &t, "bob"), "pw-1");
}

/// 2.6 and 2.7: names of vaults.
#[test]
fn a_vault_gets_another_name() {
    let Some(h) = harness() else { return };
    let email = "rename@example.org";
    let (mut a, _, work, _) = two_vaults(&h, "a", email);
    let mut b = core_in(&h, "b");
    enroll(&mut a, &mut b, email, PW);
    for bad in ["", "   ", "two\nlines", &"x".repeat(65)] {
        assert_eq!(a.create_vault(bad), Err(Error::InvalidInput), "{bad:?}");
        assert_eq!(a.rename_vault(&work, bad), Err(Error::InvalidInput));
    }
    a.rename_vault(&work, " Office ").unwrap();
    let before = log_len(&h, &work);
    a.rename_vault(&work, "Office").unwrap();
    assert_eq!(log_len(&h, &work), before, "nothing to do");
    b.sync().unwrap();
    assert_eq!(names(&mut b), ["Personal", "Office"]);
    let personal = first(&mut b);
    b.rename_vault(&personal, "Office").unwrap();
    a.sync().unwrap();
    assert_eq!(names(&mut a), ["Office", "Office"]);
    assert_eq!(a.vault_name().unwrap(), "Office");
    let nobody = "1".repeat(32);
    assert_eq!(a.rename_vault(&nobody, "No"), Err(Error::NotFound));
    a.lock();
    assert_eq!(a.rename_vault(&work, "No"), Err(Error::Locked));
    assert_eq!(a.create_vault("No"), Err(Error::Locked));
    assert!(a.vaults().is_err());
}

/// A vault whose creation got no answer is there once, and it is this device's own.
#[test]
fn a_vault_whose_creation_got_no_answer_is_found() {
    let Some(h) = harness() else { return };
    let email = "lost@example.org";
    let (mut a, hooks) = h.hostile_core("a");
    sign_up(&h, &mut a, email, PW).unwrap();
    // One lost answer: Arg asks whether the server has it.
    hooks.lose_answer("/log");
    let work = a.create_vault("Work").unwrap();
    assert_eq!(names(&mut a), ["Personal", "Work"]);
    a.save_item(&note("one", Some(&work))).unwrap();
    // The server never got it.
    hooks.refuse(|m, p| (m == "POST" && p.ends_with("/log")).then_some(Err(Error::Unreachable)));
    assert_eq!(a.create_vault("Nothing"), Err(Error::Unreachable));
    assert_eq!(count(&h, "SELECT count(*) FROM vaults"), 2);
    // No answer to either: it shows at the next sync.
    hooks.clear();
    hooks.lose_answer("/log");
    hooks.refuse(|m, p| (m == "GET" && p.ends_with("/log")).then_some(Err(Error::Unreachable)));
    assert_eq!(a.create_vault("Later"), Err(Error::Unreachable));
    assert_eq!(names(&mut a), ["Personal", "Work"]);
    assert_eq!(count(&h, "SELECT count(*) FROM vaults"), 3);
    hooks.clear();
    a.sync().unwrap();
    assert_eq!(names(&mut a), ["Personal", "Work", "Later"]);
    assert!(!a.status().clone_alert);

    // It counts as made here: no mark that would make it unconfirmed for others' removals.
    let later = a.vaults().unwrap()[2].id.clone();
    a.save_item(&note("two", Some(&later))).unwrap();
    assert_eq!(access(&mut a, &later), VaultAccess::Open);
    // Deleting the account leaves nothing of any of them at the server.
    a.delete_account(PW).unwrap();
    for table in ["vaults", "blobs", "log_entries", "accounts"] {
        assert_eq!(
            count(&h, &format!("SELECT count(*) FROM {table}")),
            0,
            "{table}"
        );
    }
}

/// 3.13: a device that lost its cache takes both vaults back, even if the connection ends in
/// between, and its own old entries do not look like a copy's.
#[test]
fn a_new_cache_takes_every_vault_back() {
    let Some(h) = harness() else { return };
    let email = "rebuild@example.org";
    let (mut a, hooks, work, _) = two_vaults(&h, "a", email);
    for i in 0..3 {
        a.save_item(&note(&format!("home {i}"), None)).unwrap();
        a.save_item(&note(&format!("work {i}"), Some(&work)))
            .unwrap();
    }
    a.sync().unwrap();
    let all = titles(&mut a);
    let personal = first(&mut a);
    for cut in [None, Some(&personal), Some(&work)] {
        a.lock();
        lose_cache(&h, "a");
        if let Some(vault) = cut {
            refuse(&hooks, vault, None, Error::Unreachable);
            let opened = a.unlock(PW);
            // Nothing opens if the first request of all gets no answer.
            assert_eq!(opened.is_ok(), *vault == work, "{opened:?}");
            a.lock();
            hooks.clear();
        }
        a.unlock(PW).unwrap();
        assert_eq!(a.sync(), Ok(SyncState::Synced));
        assert_eq!(titles(&mut a), all);
        assert!(!a.status().clone_alert);
        a.save_item(&note("more", Some(&work))).unwrap();
        let more = item(&mut a, "more");
        a.delete_item(&more).unwrap();
        assert_eq!(a.sync(), Ok(SyncState::Synced));
    }
}

/// 2.2, rule 8: the item with the devices' names counts in the first vault only.
#[test]
fn device_names_come_from_the_first_vault() {
    let Some(h) = harness() else { return };
    let email = "devices@example.org";
    let (mut a, _, work, _) = two_vaults(&h, "a", email);
    let id = own_id(&mut a);
    a.rename_device(&id, "Desk").unwrap();
    a.save_item(&note("plain", Some(&work))).unwrap();
    let mut b = core_in(&h, "b");
    enroll(&mut a, &mut b, email, PW);
    let of_a = b.devices().unwrap().into_iter().find(|d| d.id == id);
    assert_eq!(of_a.unwrap().name.as_deref(), Some("Desk"));
    assert_eq!(titles(&mut b), ["plain"], "no list shows that item");
}

/// 3.11: no new vault while a removed device knows the key that would protect it.
#[test]
fn no_vault_is_made_before_a_removal_is_covered() {
    let Some(h) = harness() else { return };
    let email = "covered@example.org";
    let (mut b, _, work, _) = two_vaults(&h, "b", email);
    let mut a = core_in(&h, "a");
    enroll(&mut b, &mut a, email, PW);
    // B set up the kit, so the account key waits for another one.
    let b_id = own_id(&mut b);
    let out = a
        .remove_device(&b_id, RemoveReason::Lost, false, PW, None)
        .unwrap();
    assert!(out.kit_replacement_required);
    let waits = Err(proto(arg_proto::Error::RotationPending));
    assert_eq!(a.create_vault("No"), waits);
    assert_eq!(
        a.save_item(&note("no", Some(&work))).map(|_| ()),
        waits.clone().map(|_| ())
    );
    confirm_new_kit(
        &mut a,
        Core::replace_kit,
        |c| c.replace_kit_challenge(),
        |c, g| c.replace_kit_confirm(g, PW),
    );
    a.create_vault("Yes").unwrap();
    a.save_item(&note("yes", Some(&work))).unwrap();
}

/// The account's limits.
#[test]
fn an_account_has_at_most_256_vaults() {
    let Some(h) = harness() else { return };
    let (mut a, _, _, _) = two_vaults(&h, "a", "many@example.org");
    // The rest as rows alone: the server counts them, and none is ever fetched.
    h.rt.block_on(async {
        sqlx::query(
            "INSERT INTO vaults SELECT decode(lpad(to_hex(i), 32, '0'), 'hex'), \
             (SELECT user_id FROM accounts) FROM generate_series(1, 254) i",
        )
        .execute(&h.db)
        .await
        .unwrap();
    });
    let limit = Error::Server(ErrorCode::RateLimited);
    assert_eq!(a.create_vault("One more"), Err(limit));
    assert_eq!(names(&mut a), ["Personal", "Work"]);
    assert_eq!(count(&h, "SELECT count(*) FROM vaults"), 256);
}

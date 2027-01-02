//! Needs scripted random values, so it is no integration test.

#[path = "../../tests/common/mod.rs"]
mod common;

use arg_proto::extension::{
    Answer, Done, ExtensionId, Field as Asked, Origin, PageAddress, Request,
};
use arg_proto::{Id, Set};
use zeroize::Zeroizing;

use crate::{
    Browser, Core, Error, Field, ItemDraft, ItemKind, Program, Reply, SecretEdit, SyncState,
    UrlMatch, UrlView,
};
use common::{core_in, enroll, harness, sign_up};

const PW: &str = "a fine horse battery staple";
const PAGE: &str = "https://bank.example";

/// What a browser gets for the page: each login's title and password.
fn filled(core: &Core) -> Vec<String> {
    let gate = core.gate();
    let browser = Browser {
        pairing_id: Id::new([1; 16]).unwrap(),
        extension_id: ExtensionId::new("abcdefghijklmnopabcdefghijklmnop".into()).unwrap(),
        private: Zeroizing::new([1; 32]),
        extension_public: [2; 32],
        program: Program {
            name: "Chrome".into(),
            identity: "com.google.Chrome".into(),
        },
    };
    gate.add_browser(&browser).unwrap();
    let t = gate.ticket(&browser.pairing_id).unwrap();
    let address = || PageAddress::new(Origin::new(PAGE.into()).unwrap(), None).unwrap();
    let ask = |request| match gate.request(&t, request).unwrap() {
        Reply::Answer(Answer::Done(done)) => done,
        _ => panic!("no answer"),
    };
    let Done::Match(all) = ask(Request::Match { address: address() }) else {
        panic!("no match");
    };
    let logins = all.matching().iter().map(|e| {
        let fill = Request::Fill {
            address: address(),
            login: e.login,
            fields: Set::new(vec![Asked::Password]).unwrap(),
        };
        let Done::Fill(v) = ask(fill) else {
            panic!("no fill");
        };
        format!("{}: {}", e.title.as_str(), v[0].value.as_str())
    });
    let mut logins: Vec<_> = logins.collect();
    logins.sort();
    logins
}

fn id(s: &str) -> Id {
    crate::items::parse_id(s).unwrap()
}

fn titles(core: &mut Core) -> Vec<String> {
    let all = core.list_items("", false).unwrap();
    all.into_iter().map(|s| s.title).collect()
}

/// A server, or later the member of a shared vault, can give an item the id that one in
/// another vault has. Each stays what it is, in every command.
#[test]
fn equal_item_ids_in_two_vaults_are_two_items() {
    let Some(h) = harness() else { return };
    let mut core = core_in(&h, "a");
    sign_up(&h, &mut core, "equal@example.org", PW).unwrap();
    let work = core.create_vault("Work").unwrap();
    let mut ids = Vec::new();
    for (title, vault) in [("home", None), ("work", Some(work.clone()))] {
        let mut d = ItemDraft::new(ItemKind::Login, title);
        d.password = SecretEdit::Set(Zeroizing::new(format!("pw {title}")));
        d.urls = vec![UrlView {
            url: PAGE.into(),
            matching: UrlMatch::Origin,
        }];
        d.vault = vault;
        crate::rng::script::next(vec![7; 16]);
        ids.push(core.save_item(&d).unwrap().0);
    }
    let plain = "07".repeat(16);
    assert_eq!(ids, [plain.clone(), format!("{work}:{plain}")]);

    let show = |core: &mut Core, id: &str| core.reveal_field(id, Field::Password).unwrap();
    for (id, title) in ids.iter().zip(["home", "work"]) {
        assert_eq!(core.get_item(id).unwrap().title, title);
        assert_eq!(*show(&mut core, id), format!("pw {title}"));
    }
    assert_eq!(filled(&core), ["home: pw home", "work: pw work"]);

    let mut d = ItemDraft::new(ItemKind::Login, "work 2");
    d.id = Some(ids[1].clone());
    d.base_version = core.get_item(&ids[1]).unwrap().version;
    core.save_item(&d).unwrap();
    assert_eq!(titles(&mut core), ["home", "work 2"]);
    core.delete_item(&ids[0]).unwrap();
    assert_eq!(titles(&mut core), ["work 2"]);
    core.restore_item(&ids[0]).unwrap();
    assert_eq!(core.sync(), Ok(SyncState::Synced));
    let mut b = core_in(&h, "b");
    enroll(&mut core, &mut b, "equal@example.org", PW);
    assert_eq!(titles(&mut b), ["home", "work 2"]);
    assert_eq!(*show(&mut b, &ids[0]), "pw home");

    // A name without its vault's is looked for in the first one alone.
    core.delete_item(&ids[1]).unwrap();
    assert_eq!(core.get_item(&ids[0]).unwrap().title, "home");
    assert_eq!(
        core.get_item(&format!("{plain}:{plain}")).map(|_| ()),
        Err(Error::NotFound)
    );
    for bad in [
        "",
        ":",
        &format!(":{plain}"),
        &format!("{work}:"),
        &format!("{work}:{plain}:"),
    ] {
        assert!(core.get_item(bad).is_err(), "{bad:?}");
    }
}

/// 05 section 3.12: the new item says where it came from.
#[test]
fn a_moved_item_names_its_origin() {
    let Some(h) = harness() else { return };
    let mut core = core_in(&h, "a");
    sign_up(&h, &mut core, "origin@example.org", PW).unwrap();
    let work = core.create_vault("Work").unwrap();
    let (old, _) = core
        .save_item(&ItemDraft::new(ItemKind::Note, "home"))
        .unwrap();
    let new = core.move_item(&old, &work).unwrap();
    let u = core.account().unwrap();
    let (personal, item) = u.item_named(&old).unwrap();
    let (vault, moved) = u.item_named(&new).unwrap();
    let r = Core::record(u.vaults.get(&vault).unwrap(), &moved).unwrap();
    let origin = r.moved_from.unwrap();
    assert_eq!((origin.vault_id, origin.item_id), (personal, item));
}

/// 2.2, rule 8: in any other vault than the first, an item like the one with the names of the
/// devices is an item of the user's.
#[test]
fn names_of_devices_in_another_vault_are_an_ordinary_item() {
    let Some(h) = harness() else { return };
    let mut core = core_in(&h, "a");
    sign_up(&h, &mut core, "names@example.org", PW).unwrap();
    let work = core.create_vault("Work").unwrap();
    let me = core.devices().unwrap()[0].id.clone();
    let (vault, device) = (id(&work), id(&me));
    let devices = [(device, true)].into();
    core.write_vault(&vault, |env, v| {
        crate::names::give(env, v, device, "Not this", &devices)
    })
    .unwrap();
    assert_eq!(core.devices().unwrap()[0].name, None);
    assert_eq!(titles(&mut core), ["Device names"]);
    let out = core.export(PW, &h.dir.join("export.json")).unwrap();
    assert_eq!(out.items, 1);
    core.rename_device(&me, "Desk").unwrap();
    assert_eq!(core.devices().unwrap()[0].name.as_deref(), Some("Desk"));
    assert_eq!(
        titles(&mut core),
        ["Device names"],
        "the other one is hidden"
    );
}

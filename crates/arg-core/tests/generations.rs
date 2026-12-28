//! M2 WP4's exit tests (docs/m2/DESIGN.md section 9): password change and same-password
//! re-registration end to end against the server, each committing a new account-key
//! generation (02 sections 3.6, 3.7; 01 section 3.4).

mod common;

use arg_core::{Error, ItemDraft, ItemKind, Phase};
use common::{harness, sign_up};

const PW1: &str = "a fine horse battery staple";
const PW2: &str = "another quite long passphrase here";

fn note(title: &str) -> ItemDraft {
    ItemDraft::new(ItemKind::Note, title)
}

fn titles(core: &mut arg_core::Core) -> Vec<String> {
    let mut t: Vec<String> = core
        .list_items("", false)
        .unwrap()
        .into_iter()
        .map(|s| s.title)
        .collect();
    t.sort();
    t
}

#[test]
fn password_change_commits_generation_2_and_keeps_the_vault() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "pc@example.org", PW1).unwrap();
    core.save_item(&note("before")).unwrap();

    // The policy runs before anything is sent; a wrong current password changes nothing.
    assert_eq!(
        core.change_password(PW1, "short"),
        Err(Error::PasswordPolicy)
    );
    assert_eq!(
        core.change_password("not the password at all", PW2),
        Err(Error::AuthFailed)
    );
    core.change_password(PW1, PW2).unwrap();
    assert_eq!(core.status().phase, Phase::Unlocked);

    // Still writable after the commit: the vault key was re-wrapped under generation 2.
    core.save_item(&note("after")).unwrap();
    assert_eq!(titles(&mut core), ["after", "before"]);
    core.lock();
    drop(core);

    // A restart: the old password is gone, the new one opens generation 2.
    let mut core = h.core();
    assert_eq!(core.unlock(PW1), Err(Error::AuthFailed));
    core.unlock(PW2).unwrap();
    assert_eq!(titles(&mut core), ["after", "before"]);
    core.save_item(&note("third")).unwrap();
}

#[test]
fn reregistration_with_the_same_password_twice_reaches_generation_3() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "rr@example.org", PW1).unwrap();
    core.save_item(&note("one")).unwrap();
    core.reregister(PW1).unwrap();
    core.save_item(&note("two")).unwrap();
    core.reregister(PW1).unwrap();
    core.lock();
    drop(core);
    let mut core = h.core();
    core.unlock(PW1).unwrap();
    assert_eq!(titles(&mut core), ["one", "two"]);
    // And a password change on top: generation 4.
    core.change_password(PW1, PW2).unwrap();
    core.lock();
    core.unlock(PW2).unwrap();
    assert_eq!(titles(&mut core), ["one", "two"]);
}

#[test]
fn password_change_ends_the_other_sessions() {
    let Some(h) = harness() else { return };
    let mut a = h.core();
    sign_up(&h, &mut a, "se@example.org", PW1).unwrap();
    a.save_item(&note("x")).unwrap();
    // A second unlock of the same account, with its own full session.
    let mut b = h.core();
    b.unlock(PW1).unwrap();
    b.sync().unwrap();

    a.change_password(PW1, PW2).unwrap();
    // 02 section 3.4, item 5: the server ended b's session.
    assert!(b.sync().is_err());
    b.lock();
    assert_eq!(b.unlock(PW1), Err(Error::AuthFailed));
    b.unlock(PW2).unwrap();
    assert_eq!(titles(&mut b), ["x"]);
    // a's new session works.
    a.sync().unwrap();
}

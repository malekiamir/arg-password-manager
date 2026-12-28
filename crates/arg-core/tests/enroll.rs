//! M2 WP5's exit test (docs/m2/DESIGN.md section 9): two cores enroll against the server in
//! SAS mode (06 sections 3.4.1 to 3.4.5), with a wrong code, a `conflict` and the SAS budget.

mod common;

use arg_core::{ApproveProgress, Core, EnrollProgress, Error, ItemDraft, ItemKind, Phase};
use arg_proto::transport::ErrorCode;
use common::{Harness, enroll, harness, sign_up};

const PW: &str = "a fine horse battery staple";

fn note(title: &str) -> ItemDraft {
    ItemDraft::new(ItemKind::Note, title)
}

fn titles(core: &mut Core) -> Vec<String> {
    core.sync().unwrap();
    let mut t: Vec<String> = core
        .list_items("", false)
        .unwrap()
        .into_iter()
        .map(|s| s.title)
        .collect();
    t.sort();
    t
}

fn new_core(h: &Harness, name: &str) -> Core {
    let dir = h.dir.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    h.core_at(&dir)
}

/// The only open request.
fn request_id(e: &mut Core) -> String {
    let r = e.approve_requests().unwrap();
    assert_eq!(r.len(), 1);
    r[0].id.clone()
}

/// A run from N's request to E showing the code and N accepting it. Returns the request.
fn to_code(e: &mut Core, n: &mut Core, email: &str, id: Option<String>) -> String {
    if n.status().phase == Phase::NoAccount {
        assert_eq!(
            n.enroll_begin(email, PW).unwrap(),
            EnrollProgress::WaitingForApprover
        );
    }
    assert_eq!(n.status().phase, Phase::Pending);
    assert_eq!(
        n.enroll_status().unwrap(),
        EnrollProgress::WaitingForApprover
    );
    let id = id.unwrap_or_else(|| request_id(e));
    let info = e.approve_begin(&id, PW).unwrap();
    assert!(info.network.ends_with("/24") || info.network.ends_with("/48"));
    assert_eq!(
        e.approve_status(&id).unwrap(),
        ApproveProgress::WaitingForCode
    );
    assert_eq!(n.enroll_status().unwrap(), EnrollProgress::EnterCode);
    let ApproveProgress::ShowCode(code) = e.approve_status(&id).unwrap() else {
        panic!("no code");
    };
    assert_eq!(code.len(), 7);
    assert_eq!(
        n.enroll_enter_code(&code).unwrap(),
        EnrollProgress::WaitingForApproval
    );
    id
}

#[test]
fn a_second_device_enrolls_with_the_code_and_reads_the_vault() {
    let Some(h) = harness() else { return };
    let mut e = h.core();
    sign_up(&h, &mut e, "two@example.org", PW).unwrap();
    e.save_item(&note("from E")).unwrap();

    let mut n = new_core(&h, "n");
    let id = to_code(&mut e, &mut n, "two@example.org", None);
    assert_eq!(e.approve_confirm(&id).unwrap(), ApproveProgress::Done);
    assert!(e.approve_requests().unwrap().is_empty());
    assert_eq!(n.enroll_status().unwrap(), EnrollProgress::Done);
    assert_eq!(n.status().phase, Phase::Unlocked);

    // N reads E's item and writes its own; E sees it.
    assert_eq!(titles(&mut n), ["from E"]);
    n.save_item(&note("from N")).unwrap();
    assert_eq!(titles(&mut e), ["from E", "from N"]);

    // N after a restart: an ordinary online unlock.
    n.lock();
    drop(n);
    let mut n = new_core(&h, "n");
    assert_eq!(n.status().phase, Phase::Locked);
    n.unlock(PW).unwrap();
    assert_eq!(titles(&mut n), ["from E", "from N"]);
}

#[test]
fn a_wrong_code_ends_the_run_on_both_sides() {
    let Some(h) = harness() else { return };
    let mut e = h.core();
    sign_up(&h, &mut e, "wrong@example.org", PW).unwrap();
    let mut n = new_core(&h, "n");
    n.enroll_begin("wrong@example.org", PW).unwrap();
    let id = request_id(&mut e);
    e.approve_begin(&id, PW).unwrap();
    assert_eq!(n.enroll_status().unwrap(), EnrollProgress::EnterCode);
    let ApproveProgress::ShowCode(code) = e.approve_status(&id).unwrap() else {
        panic!("no code");
    };
    let wrong = if code.starts_with('9') {
        code.replacen('9', "1", 1)
    } else {
        format!("9{}", &code[1..])
    };
    assert_eq!(
        n.enroll_enter_code(&wrong),
        Err(Error::Protocol(arg_proto::Error::SasMismatch))
    );
    // The run is over: N holds no account and no key; E's request is gone.
    assert_eq!(n.status().phase, Phase::NoAccount);
    assert_eq!(
        e.approve_confirm(&id),
        Err(Error::Server(ErrorCode::NotFound))
    );
    assert!(e.approve_requests().unwrap().is_empty());

    // A wrong password never reaches a request.
    assert_eq!(
        n.enroll_begin("wrong@example.org", "not the password at all"),
        Err(Error::AuthFailed)
    );
    assert_eq!(n.status().phase, Phase::NoAccount);
}

#[test]
fn a_conflict_brings_a_reoffer_and_the_fourth_run_is_refused() {
    let Some(h) = harness() else { return };
    let email = "four@example.org";
    let mut e = h.core();
    sign_up(&h, &mut e, email, PW).unwrap();
    e.save_item(&note("one")).unwrap();

    // Run 1: E adds N1.
    let mut n1 = new_core(&h, "n1");
    let id1 = to_code(&mut e, &mut n1, email, None);
    assert_eq!(e.approve_confirm(&id1).unwrap(), ApproveProgress::Done);
    assert_eq!(n1.enroll_status().unwrap(), EnrollProgress::Done);

    // Run 2: E offers to N2 at the current head; N2 signs possession there.
    let mut n2 = new_core(&h, "n2");
    let id2 = to_code(&mut e, &mut n2, email, None);

    // Run 3: meanwhile N1 adds N3, so the server's head moves past E's offer.
    let mut n3 = new_core(&h, "n3");
    n3.enroll_begin(email, PW).unwrap();
    let id3 = n1
        .approve_requests()
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .find(|r| *r != id2)
        .unwrap();
    to_code(&mut n1, &mut n3, email, Some(id3.clone()));
    assert_eq!(n1.approve_confirm(&id3).unwrap(), ApproveProgress::Done);
    assert_eq!(n3.enroll_status().unwrap(), EnrollProgress::Done);

    // E's append meets `conflict`: E replays and re-offers; N2 signs the new head; E adds N2.
    assert_eq!(
        e.approve_confirm(&id2).unwrap(),
        ApproveProgress::WaitingForDevice
    );
    assert_eq!(
        n2.enroll_status().unwrap(),
        EnrollProgress::WaitingForApproval
    );
    assert_eq!(e.approve_confirm(&id2).unwrap(), ApproveProgress::Done);
    assert_eq!(n2.enroll_status().unwrap(), EnrollProgress::Done);
    for c in [&mut e, &mut n1, &mut n2, &mut n3] {
        assert_eq!(titles(c), ["one"]);
    }

    // A fourth SAS run within 24 hours is refused (06 section 4.2).
    let mut n4 = new_core(&h, "n4");
    n4.enroll_begin(email, PW).unwrap();
    let id4 = request_id(&mut e);
    assert_eq!(
        e.approve_begin(&id4, PW),
        Err(Error::Server(ErrorCode::RateLimited))
    );
}

/// 05 section 3.13, the own-signature check for the device list (THREAT_MODEL T-DEV-06): a copy
/// of this device, with its files and its chip, adds a device of its own. The entry is valid,
/// so this device accepts it, and says that it did not sign it.
#[test]
fn a_device_added_by_a_copy_of_this_one_raises_the_alert() {
    let Some(h) = harness() else { return };
    let email = "copy@example.test";
    let mut a = new_core(&h, "a");
    sign_up(&h, &mut a, email, PW).unwrap();
    // An ordinary enrollment raises nothing on either side.
    let mut n = new_core(&h, "n");
    enroll(&mut a, &mut n, email, PW);
    assert_eq!(a.devices().unwrap().len(), 2);
    assert_eq!(n.devices().unwrap().len(), 2);
    assert!(!a.status().clone_alert && !n.status().clone_alert);
    a.lock();
    std::fs::create_dir_all(h.dir.join("copy")).unwrap();
    for f in std::fs::read_dir(h.dir.join("a")).unwrap() {
        let f = f.unwrap();
        std::fs::copy(f.path(), h.dir.join("copy").join(f.file_name())).unwrap();
    }
    let mut copy = new_core(&h, "copy");
    copy.unlock(PW).unwrap();

    // While this device is unlocked. A lock, which may come before the user looks, keeps it.
    a.unlock(PW).unwrap();
    let mut x = new_core(&h, "x");
    enroll(&mut copy, &mut x, email, PW);
    assert!(!a.status().clone_alert);
    assert_eq!(a.devices().unwrap().len(), 3);
    assert!(a.status().clone_alert, "not told of the copy");
    a.lock();
    a.unlock(PW).unwrap();
    assert!(a.status().clone_alert, "the lock hid the alert");
    drop(a);

    // While it was off: the next unlock finds the entry.
    let mut y = new_core(&h, "y");
    enroll(&mut copy, &mut y, email, PW);
    let mut a = new_core(&h, "a");
    a.unlock(PW).unwrap();
    assert_eq!(a.devices().unwrap().len(), 4);
    assert!(a.status().clone_alert, "not told at unlock");
    // The copy signed them itself, and for the others they are A's ordinary entries.
    assert_eq!(n.devices().unwrap().len(), 4);
    assert!(!copy.status().clone_alert && !n.status().clone_alert);
}

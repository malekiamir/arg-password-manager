//! M2 WP7's exit tests (docs/m2/DESIGN.md sections 8.3 and 9): the Recovery Kit drill,
//! headless with the software chip, or a real one (`ARG_TEST_CHIP`, tests/common); cancels by a device and by the kit; and kit replacement,
//! alone and covering a removal that the old kit's introducer left uncovered (06 sections 3.5,
//! 3.7, 3.8 and 3.10).

mod common;

use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use arg_core::{Core, Error, ItemDraft, ItemKind, Phase, RecoverState, RemoveReason};
use arg_proto::transport::ErrorCode;
use common::{Harness, confirm_new_kit, core_in, end_waiting, enroll, groups, harness, sign_up};

const PW: &str = "a fine horse battery staple";
const NEW_PW: &str = "another fine horse battery";
const HOUR: u64 = 3600 * 1000;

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

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn count(h: &Harness, sql: &'static str) -> i64 {
    h.rt.block_on(async { sqlx::query_scalar(sql).fetch_one(&h.db).await.unwrap() })
}

fn assert_wiped(dir: &Path) {
    for f in std::fs::read_dir(dir).unwrap() {
        let name = f.unwrap().file_name().into_string().unwrap();
        assert!(
            name == "removed" || name.starts_with("settings"),
            "{name} survived the wipe"
        );
    }
}

/// DESIGN section 8.3: sign up on A and write items; lose A; recover with the kit on N, which
/// has new chip keys; check the items, the single device, the new kit and the new generation;
/// bring A back online and check that it wipes.
#[test]
fn recovery_drill() {
    let Some(h) = harness() else { return };
    let email = "drill@example.test";
    let mut a = core_in(&h, "a");
    let kit = sign_up(&h, &mut a, email, PW).unwrap();
    a.save_item(&note("one")).unwrap();
    a.save_item(&note("two")).unwrap();
    a.sync().unwrap();
    // A is lost, still unlocked with its session.

    let mut n = core_in(&h, "n");
    let p = n.recover_begin(&kit, None).unwrap();
    assert_eq!(n.status().phase, Phase::Recovering);
    assert_eq!(p.state, RecoverState::Waiting);
    // T_kit without a password proof: 48 hours (D-22).
    assert!(p.end_time > now() + 47 * HOUR && p.end_time <= now() + 48 * HOUR);
    // Every device sees the request.
    let seen = a.recovery_requests().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].state, RecoverState::Waiting);

    // The new kit first; the commit waits for the end time.
    let new_kit = confirm_new_kit(
        &mut n,
        Core::recover_kit,
        Core::recover_kit_challenge,
        |c, g| c.recover_confirm_kit(g),
    );
    assert!(matches!(
        n.recover_finish(PW),
        Err(Error::Server(ErrorCode::WaitingPeriod))
    ));
    // A restart forgets the kit; typing it again continues the same request (H4).
    drop(n);
    let mut n = core_in(&h, "n");
    assert_eq!(n.status().phase, Phase::NoAccount);
    let again = n.recover_begin(&kit, None).unwrap();
    assert_eq!(again.end_time, p.end_time);
    assert_eq!(count(&h, "SELECT count(*) FROM recoveries"), 1);
    end_waiting(&h);
    assert_eq!(n.recover_status().unwrap().state, RecoverState::Ready);
    let new_kit2 = confirm_new_kit(
        &mut n,
        Core::recover_kit,
        Core::recover_kit_challenge,
        |c, g| c.recover_confirm_kit(g),
    );
    assert_ne!(new_kit, new_kit2);
    // The old password is allowed (M2-07).
    n.recover_finish(PW).unwrap();
    assert_eq!(n.status().phase, Phase::Unlocked);
    assert_eq!(n.status().email.as_deref(), Some(email));

    // Items, a single device, the new kit and the new generation.
    assert_eq!(titles(&mut n), ["one", "two"]);
    let devices = n.devices().unwrap();
    assert_eq!(devices.len(), 1);
    assert!(devices[0].this_device);
    assert!(!n.status().rotation_pending);
    assert_eq!(count(&h, "SELECT count(*) FROM devices WHERE active"), 1);
    // Generation 2's wrap to N only; every older wrap is gone.
    assert_eq!(count(&h, "SELECT count(*) FROM key_wraps"), 1);
    n.save_item(&note("three")).unwrap();
    n.lock();
    n.unlock(PW).unwrap();
    assert_eq!(titles(&mut n), ["one", "three", "two"]);

    // The old kit no longer opens anything; the new one does.
    let mut m = core_in(&h, "m");
    assert!(m.recover_begin(&kit, None).is_err());
    assert_eq!(
        m.recover_begin(&new_kit2, None).unwrap().state,
        RecoverState::Waiting
    );
    m.recover_cancel().unwrap();
    assert_eq!(m.status().phase, Phase::NoAccount);

    // A comes back online: refused, verifies the reset in its own list, wipes.
    assert!(matches!(a.sync(), Err(Error::DeviceRemoved)));
    let st = a.status();
    assert_eq!(st.phase, Phase::Wiped);
    assert!(st.removal.unwrap().recovery);
    assert_wiped(&h.dir.join("a"));
}

/// The connection drops at each request that follows the commit, in turn. The account belongs to
/// the new device by then, so its next unlock adopts the vault, fences it and rotates its key (06
/// section 3.10, step 8).
#[test]
fn a_recovery_cut_short_after_its_commit_is_finished_at_the_next_unlock() {
    let Some(h) = harness() else { return };
    let mut a = core_in(&h, "a");
    let mut kit = sign_up(&h, &mut a, "short@example.test", PW).unwrap();
    a.save_item(&note("kept")).unwrap();
    for cut in 0.. {
        let (mut n, hooks) = h.hostile_core(&format!("n{cut}"));
        n.recover_begin(&kit, None).unwrap();
        end_waiting(&h);
        // More recoveries than the server allows an account.
        h.rt.block_on(async {
            sqlx::query("DELETE FROM rate_events")
                .execute(&h.db)
                .await
                .unwrap()
        });
        kit = confirm_new_kit(
            &mut n,
            Core::recover_kit,
            Core::recover_kit_challenge,
            |c, g| c.recover_confirm_kit(g),
        );
        let (left, offline) = (Mutex::new(None), h.offline.clone());
        hooks.on_response(move |path, _| {
            let mut left = left.lock().unwrap();
            if path.ends_with("/v1/recovery/commit") {
                *left = Some(cut);
            }
            match *left {
                Some(0) => offline.store(true, Ordering::SeqCst),
                Some(n) => *left = Some(n - 1),
                None => {}
            }
        });
        let finished = n.recover_finish(PW);
        hooks.clear();
        h.set_offline(false);
        if finished.is_ok() {
            // Every request was cut once: the list, the wraps, the vault's log.
            assert!(cut > 5, "{cut}");
            break;
        }
        assert_eq!(finished, Err(Error::Unreachable));
        assert_eq!(n.status().phase, Phase::Locked, "{cut}");
        n.unlock(PW).unwrap();
        assert_eq!(titles(&mut n), ["kept"], "{cut}");
        // Accepted only once the vault key is rotated.
        let (id, _) = n.save_item(&note("new")).unwrap();
        n.delete_item(&id).unwrap();
        assert_eq!(n.status().queued, 0, "{cut}");
    }
}

/// The answer to the commit itself is lost: this device is the account's only one, and does not
/// know it. The new kit, confirmed before the commit, recovers again from the same machine.
#[test]
fn a_recovery_whose_commit_answer_is_lost_can_start_again() {
    let Some(h) = harness() else { return };
    let mut a = core_in(&h, "a");
    let mut kit = sign_up(&h, &mut a, "lost@example.test", PW).unwrap();
    a.save_item(&note("kept")).unwrap();
    let (mut n, hooks) = h.hostile_core("n");
    for lose in [true, false] {
        n.recover_begin(&kit, None).unwrap();
        end_waiting(&h);
        kit = confirm_new_kit(
            &mut n,
            Core::recover_kit,
            Core::recover_kit_challenge,
            |c, g| c.recover_confirm_kit(g),
        );
        if lose {
            hooks.lose_answer("/v1/recovery/commit");
            assert_eq!(n.recover_finish(PW), Err(Error::Unreachable));
        }
    }
    n.recover_finish(PW).unwrap();
    assert_eq!(titles(&mut n), ["kept"]);
    assert_eq!(n.devices().unwrap().len(), 1);
}

/// These tests recover more often than the server allows an account.
fn forget_limits(h: &Harness) {
    h.rt.block_on(async {
        for sql in [
            "DELETE FROM rate_events",
            "UPDATE recoveries SET status = 3 WHERE status = 4",
        ] {
            sqlx::query(sql).execute(&h.db).await.unwrap();
        }
    });
}

/// A new device up to its last step, which is sent and gets no answer. With `arrives` the server
/// has carried it out, otherwise the request was lost on its way. Returns the new kit.
fn send_the_last_step(h: &Harness, name: &str, kit: &str, arrives: bool) -> (Core, String) {
    let (mut n, hooks) = h.hostile_core(name);
    forget_limits(h);
    n.recover_begin(kit, None).unwrap();
    end_waiting(h);
    let kit = confirm_new_kit(
        &mut n,
        Core::recover_kit,
        Core::recover_kit_challenge,
        |c, g| c.recover_confirm_kit(g),
    );
    if arrives {
        hooks.lose_answer("/v1/recovery/commit");
    } else {
        let offline = h.offline.clone();
        hooks.on_response(move |path, _| {
            if path == "/v1/stepup/nonce" {
                offline.store(true, Ordering::SeqCst);
            }
        });
    }
    assert_eq!(n.recover_finish(PW), Err(Error::Unreachable));
    hooks.clear();
    h.set_offline(false);
    unanswered(&mut n);
    let active = count(h, "SELECT count(*) FROM recoveries WHERE status = 4");
    assert_eq!(active, i64::from(arrives));
    (n, kit)
}

fn unanswered(n: &mut Core) {
    assert_eq!(n.status().phase, Phase::Recovering);
    assert_eq!(n.recover_status().unwrap().state, RecoverState::Unanswered);
}

/// The recovery is complete, as at its normal end.
fn recovered(n: &mut Core) {
    assert_eq!(n.status().phase, Phase::Unlocked);
    assert_eq!(n.status().email.as_deref(), Some("silent@example.test"));
    assert_eq!(titles(n), ["kept"]);
    let devices = n.devices().unwrap();
    assert!(devices.len() == 1 && devices[0].this_device);
    // Accepted only once the vault key is rotated.
    let (id, _) = n.save_item(&note("new")).unwrap();
    n.delete_item(&id).unwrap();
    assert_eq!(n.status().queued, 0);
    n.lock();
    assert_eq!(n.status().phase, Phase::Locked);
    n.unlock(PW).unwrap();
}

/// 06 section 3.10, step 7 (M3-21): the answer to the commit is lost, and the password that was
/// chosen is enough to go on: in the same run, after a lock and after a restart.
#[test]
fn a_lost_commit_answer_is_fetched_with_the_password() {
    let Some(h) = harness() else { return };
    let mut a = core_in(&h, "a");
    let mut kit = sign_up(&h, &mut a, "silent@example.test", PW).unwrap();
    a.save_item(&note("kept")).unwrap();
    drop(a);
    for case in ["same run", "lock", "restart"] {
        let (mut n, new_kit) = send_the_last_step(&h, case, &kit, true);
        match case {
            "lock" => n.lock(),
            "restart" => n = core_in(&h, case),
            _ => {}
        }
        unanswered(&mut n);
        assert_eq!(
            n.recover_finish("not that password"),
            Err(Error::AuthFailed)
        );
        unanswered(&mut n);
        n.recover_finish(PW).unwrap();
        recovered(&mut n);
        assert!(!h.dir.join(case).join("recovering.arg").exists());
        kit = new_kit;
    }
}

/// The same, but the server never received the last step. In the same run it is sent again; after
/// a restart the kit continues the request, which needs no second waiting period.
#[test]
fn a_last_step_that_never_arrived_is_sent_again() {
    let Some(h) = harness() else { return };
    let mut a = core_in(&h, "a");
    let kit = sign_up(&h, &mut a, "silent@example.test", PW).unwrap();
    a.save_item(&note("kept")).unwrap();
    drop(a);
    let (n, _) = send_the_last_step(&h, "n", &kit, false);
    drop(n);
    let mut n = core_in(&h, "n");
    unanswered(&mut n);
    assert_eq!(n.recover_finish(PW), Err(Error::NotRecovered));
    assert_eq!(n.status().phase, Phase::NoAccount);
    drop(n);
    let mut n = core_in(&h, "n");
    assert_eq!(n.status().phase, Phase::NoAccount);
    let state = n.recover_begin(&kit, None).unwrap().state;
    assert_eq!(state, RecoverState::Ready);
    assert_eq!(count(&h, "SELECT count(*) FROM recoveries"), 1);
    n.lock();
    assert_eq!(n.status().phase, Phase::NoAccount);
    drop(n);

    // The user may also leave that question open and type the kit.
    let (mut n, _) = send_the_last_step(&h, "n", &kit, false);
    n.recover_cancel().unwrap();
    assert_eq!(n.status().phase, Phase::NoAccount);
    drop(n);
    let (mut n, _) = send_the_last_step(&h, "n", &kit, false);
    n.recover_finish(PW).unwrap();
    recovered(&mut n);
    assert_eq!(count(&h, "SELECT count(*) FROM recoveries"), 1);
}

/// 06 section 2.9: an active device cancels a kit open after a fresh password; the request is
/// closed for N, and the user replaces the kit (3.7), which retires the old one. A password
/// proof shortens the waiting period to 24 hours.
#[test]
fn device_cancel_then_kit_replacement() {
    let Some(h) = harness() else { return };
    let email = "cancel@example.test";
    let mut a = core_in(&h, "a");
    let kit = sign_up(&h, &mut a, email, PW).unwrap();
    a.save_item(&note("kept")).unwrap();
    a.sync().unwrap();

    let mut n = core_in(&h, "n");
    n.recover_begin(&kit, None).unwrap();
    let id = a.recovery_requests().unwrap()[0].id.clone();
    assert!(a.cancel_recovery(&id, "not the password").is_err());
    a.cancel_recovery(&id, PW).unwrap();
    assert_eq!(n.recover_status().unwrap().state, RecoverState::Closed);
    let r = a.recovery_requests().unwrap();
    assert_eq!(r[0].state, RecoverState::Closed);
    assert!(!r[0].cancelled_by_kit);
    end_waiting(&h);
    confirm_new_kit(
        &mut n,
        Core::recover_kit,
        Core::recover_kit_challenge,
        |c, g| c.recover_confirm_kit(g),
    );
    assert!(matches!(
        n.recover_finish(PW),
        Err(Error::Server(ErrorCode::RequestClosed))
    ));
    // After a restart the kit starts a new request, not the closed one.
    drop(n);
    let mut n = core_in(&h, "n");
    assert_eq!(
        n.recover_begin(&kit, None).unwrap().state,
        RecoverState::Waiting
    );
    n.recover_cancel().unwrap();

    // Kit replacement: a wrong group is refused; the right ones commit generation 2.
    let shown = a.replace_kit().unwrap().to_string();
    assert!(
        !a.replace_kit_confirm(&["0000", "0000", "0000"], PW)
            .unwrap()
    );
    let typed = groups(&shown, a.replace_kit_challenge().unwrap());
    let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
    assert!(a.replace_kit_confirm(&typed, PW).unwrap());
    assert_eq!(titles(&mut a), ["kept"]);
    a.lock();
    a.unlock(PW).unwrap();
    assert_eq!(titles(&mut a), ["kept"]);

    // The old kit fails the hello; the new one opens, with a password proof: 24 hours.
    let mut m = core_in(&h, "m");
    assert!(m.recover_begin(&kit, None).is_err());
    let p = m.recover_begin(&shown, Some(PW)).unwrap();
    assert!(p.end_time > now() + 23 * HOUR && p.end_time <= now() + 24 * HOUR);
    // The kit cancels its own open; devices see it cancelled by the kit.
    m.recover_cancel().unwrap();
    let r = a.recovery_requests().unwrap();
    assert!(r.iter().any(|r| r.cancelled_by_kit));
}

/// 06 section 3.5, step 3, and 3.7: removing the lost first device, which introduced the kit,
/// leaves the removal uncovered until the kit is replaced; the replacement (reason
/// `device_removed`) covers it and rotates the vault key.
#[test]
fn kit_replacement_covers_removal() {
    let Some(h) = harness() else { return };
    let email = "cover@example.test";
    let mut a = core_in(&h, "a");
    sign_up(&h, &mut a, email, PW).unwrap();
    a.save_item(&note("item")).unwrap();
    a.sync().unwrap();
    let mut b = core_in(&h, "b");
    enroll(&mut a, &mut b, email, PW);

    let a_id = a
        .devices()
        .unwrap()
        .into_iter()
        .find(|d| d.this_device)
        .unwrap()
        .id;
    let out = b
        .remove_device(&a_id, RemoveReason::Lost, false, PW, None)
        .unwrap();
    assert!(out.kit_replacement_required);
    assert!(!out.rotated);
    assert!(b.status().rotation_pending);

    let shown = b.replace_kit().unwrap().to_string();
    let typed = groups(&shown, b.replace_kit_challenge().unwrap());
    let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
    assert!(b.replace_kit_confirm(&typed, PW).unwrap());
    assert!(!b.status().rotation_pending);
    assert_eq!(titles(&mut b), ["item"]);
    b.save_item(&note("after")).unwrap();
    b.change_password(PW, NEW_PW).unwrap();
    b.lock();
    b.unlock(NEW_PW).unwrap();
    assert_eq!(titles(&mut b), ["after", "item"]);
}

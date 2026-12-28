//! M2 WP8 (docs/m2/DESIGN.md section 4.6): local unlock from the record after the server gave
//! no answer, its failure counter, the window setting and the password change; the TPM sealed
//! protector with its DA guard, on the software TPM; and quick unlock (02 sections 3.8 to 3.10;
//! 07 section 3.5).

mod common;

use std::sync::Arc;

use arg_core::{
    Config, Core, Error, GuessLimit, ItemDraft, ItemKind, Keys, Phase, SyncState, SystemEvent,
};
use arg_platform::{DaSettings, KeyStorage, Platform};
use arg_proto::unlock::PERMANENT_LOCKOUT_AUTH_SET;
use common::{Harness, harness, sign_up};

const PW: &str = "a fine horse battery staple";
const NEW_PW: &str = "another fine horse battery";
const WRONG: &str = "not the password at all";

fn local_err(e: arg_proto::Error) -> Error {
    Error::Protocol(e)
}

fn titles(core: &mut Core) -> Vec<String> {
    let mut t: Vec<String> = core
        .list_items("", false)
        .unwrap()
        .into_iter()
        .map(|s| s.title)
        .collect();
    t.sort();
    t
}

fn core_with(h: &Harness, name: &str, platform: Arc<Platform>) -> Core {
    let dir = h.dir.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    Core::new(
        Config {
            data_dir: dir,
            ..h.config()
        },
        Box::new(h.transport()),
        Keys::Fixed(platform),
    )
    .unwrap()
}

#[test]
fn local_unlock_offline_and_back() {
    let Some(h) = harness() else { return };
    let mut a = h.core();
    sign_up(&h, &mut a, "local@example.com", PW).unwrap();
    a.save_item(&ItemDraft::new(ItemKind::Note, "one")).unwrap();
    let info = a.local_unlock_settings().unwrap();
    assert!(info.record);
    assert_eq!(info.window_days, 14);
    assert_eq!(info.guess_limit, GuessLimit::PresenceThenOffline);
    assert!(!info.tier_c);
    a.lock();

    // No answer from the server: the record opens (02 section 3.9).
    h.set_offline(true);
    assert_eq!(
        a.unlock(WRONG),
        Err(local_err(arg_proto::Error::LocalUnlockFailed))
    );
    a.unlock(PW).unwrap();
    let st = a.status();
    assert_eq!(st.phase, Phase::Unlocked);
    assert!(st.offline);
    assert_eq!(titles(&mut a), ["one"]);
    // Edits queue; syncing waits for an online unlock.
    a.save_item(&ItemDraft::new(ItemKind::Note, "two")).unwrap();
    assert_eq!(a.status().queued, 1);
    assert_eq!(a.sync(), Err(Error::Unreachable));
    a.lock();

    // Online again: a definitive answer never falls back to the record.
    h.set_offline(false);
    assert_eq!(a.unlock(WRONG), Err(Error::AuthFailed));
    a.unlock(PW).unwrap();
    assert!(!a.status().offline);
    assert_eq!(a.sync(), Ok(SyncState::Synced));
    assert_eq!(a.status().queued, 0);
    assert_eq!(titles(&mut a), ["one", "two"]);

    // A restart keeps the record; it still opens offline.
    drop(a);
    let mut a = h.core();
    h.set_offline(true);
    a.unlock(PW).unwrap();
    assert_eq!(titles(&mut a), ["one", "two"]);
}

#[test]
fn failures_password_change_and_window() {
    let Some(h) = harness() else { return };
    let mut a = h.core();
    sign_up(&h, &mut a, "fails@example.com", PW).unwrap();

    // A password change makes a new record under the new password.
    a.change_password(PW, NEW_PW).unwrap();
    a.lock();
    h.set_offline(true);
    assert_eq!(
        a.unlock(PW),
        Err(local_err(arg_proto::Error::LocalUnlockFailed))
    );
    a.unlock(NEW_PW).unwrap();
    a.lock();

    // Five consecutive failures destroy the record (02 section 3.9, step 3); a success
    // between them resets the count.
    for _ in 0..5 {
        assert_eq!(
            a.unlock(WRONG),
            Err(local_err(arg_proto::Error::LocalUnlockFailed))
        );
    }
    assert_eq!(a.unlock(NEW_PW), Err(Error::Unreachable));

    // Online, a new record; switching the window off destroys it.
    h.set_offline(false);
    a.unlock(NEW_PW).unwrap();
    assert!(a.local_unlock_settings().unwrap().record);
    assert_eq!(a.set_offline_window(31), Err(Error::InvalidInput));
    a.set_offline_window(0).unwrap();
    let info = a.local_unlock_settings().unwrap();
    assert!(!info.record);
    assert_eq!(info.guess_limit, GuessLimit::NoRecord);
    a.lock();
    h.set_offline(true);
    assert_eq!(a.unlock(NEW_PW), Err(Error::Unreachable));
}

/// 02 section 3.9, step 6: a record older than the cache opens nothing. Without a cache, only
/// the server can help (05 section 3.13).
#[test]
fn a_record_older_than_the_cache() {
    let Some(h) = harness() else { return };
    // A sealed object lives in the record, so an old copy of the file still opens.
    let mut a = core_with(
        &h,
        "old-record",
        Arc::new(Platform::software(KeyStorage::Esapi)),
    );
    sign_up(&h, &mut a, "old-record@example.com", PW).unwrap();
    let file = h.dir.join("old-record").join("local-unlock.arg");
    let old = std::fs::read(&file).unwrap();
    // The password change seals the cache under generation 2.
    a.change_password(PW, NEW_PW).unwrap();
    a.lock();
    let current = std::fs::read(&file).unwrap();

    h.set_offline(true);
    std::fs::write(&file, &old).unwrap();
    assert_eq!(
        a.unlock(PW),
        Err(local_err(arg_proto::Error::LocalRecordInvalid))
    );
    std::fs::write(&file, &current).unwrap();
    a.unlock(NEW_PW).unwrap();
    a.lock();

    std::fs::remove_file(h.dir.join("old-record").join("cache.sqlite")).unwrap();
    assert_eq!(a.unlock(NEW_PW), Err(Error::Unreachable));
    h.set_offline(false);
    a.unlock(NEW_PW).unwrap();
}

#[test]
fn tpm_sealed_protector_and_da_guard() {
    let Some(h) = harness() else { return };
    let tpm = Arc::new(Platform::software(KeyStorage::Esapi));
    let mut a = core_with(&h, "tpm", tpm.clone());
    sign_up(&h, &mut a, "tpm@example.com", PW).unwrap();
    let info = a.local_unlock_settings().unwrap();
    assert_eq!(
        info.guess_limit,
        GuessLimit::TpmLockout {
            max_auth_fail: 32,
            lockout_interval: 600
        }
    );
    assert!(!info.tier_c);
    let strong = tpm.da_settings().unwrap();
    // An empty lockoutAuth lets anyone reset the counter: tier C (07 section 3.10).
    tpm.set_software_da(DaSettings {
        permanent: 0,
        ..strong
    });
    let info = a.local_unlock_settings().unwrap();
    assert_eq!((info.guess_limit, info.tier_c), (GuessLimit::None, true));
    tpm.set_software_da(strong);
    a.lock();

    h.set_offline(true);
    // A wrong password counts in the TPM and in the record's counter.
    assert_eq!(
        a.unlock(WRONG),
        Err(local_err(arg_proto::Error::LocalUnlockFailed))
    );
    assert_eq!(tpm.da_settings().unwrap().lockout_counter, 1);
    // One failure short of lockout, the guard sends nothing (07 section 3.5).
    tpm.set_software_da(DaSettings {
        lockout_counter: 31,
        ..strong
    });
    assert_eq!(
        a.unlock(PW),
        Err(local_err(arg_proto::Error::ChipLockedOut))
    );
    assert_eq!(tpm.da_settings().unwrap().lockout_counter, 31);
    tpm.set_software_da(DaSettings {
        permanent: PERMANENT_LOCKOUT_AUTH_SET,
        lockout_counter: 0,
        ..strong
    });
    a.unlock(PW).unwrap();
    assert!(a.status().offline);
}

#[test]
fn quick_unlock_round_trip() {
    let Some(h) = harness() else { return };
    let mut a = h.core();
    sign_up(&h, &mut a, "quick@example.com", PW).unwrap();
    a.save_item(&ItemDraft::new(ItemKind::Note, "one")).unwrap();
    // Off by default: locking seals no box.
    a.lock();
    assert!(!a.status().quick_unlock);
    assert_eq!(
        a.quick_unlock(),
        Err(local_err(arg_proto::Error::QuickUnlockUnavailable))
    );
    a.unlock(PW).unwrap();
    a.set_quick_unlock(true).unwrap();
    a.lock();
    assert!(a.status().quick_unlock);
    a.quick_unlock().unwrap();
    let st = a.status();
    assert_eq!(st.phase, Phase::Unlocked);
    assert!(st.offline);
    assert_eq!(titles(&mut a), ["one"]);
    // The box is used up; locking seals a new one while N has not passed.
    a.lock();
    assert!(a.status().quick_unlock);
    // "Lock with password" discards it.
    a.unlock(PW).unwrap();
    a.lock_with_password();
    assert!(!a.status().quick_unlock);
    assert_eq!(
        a.quick_unlock(),
        Err(local_err(arg_proto::Error::QuickUnlockUnavailable))
    );
    // Quitting discards it.
    a.unlock(PW).unwrap();
    a.system_event(SystemEvent::Quit);
    assert!(!a.status().quick_unlock);
    // A restart loses it too: it lives only in memory.
    a.unlock(PW).unwrap();
    a.lock();
    assert!(a.status().quick_unlock);
    drop(a);
    let a = h.core();
    assert!(!a.status().quick_unlock);
}

#[test]
fn quick_unlock_needs_a_chip_presence_key() {
    let Some(h) = harness() else { return };
    let tpm = Arc::new(Platform::software(KeyStorage::Esapi));
    let mut a = core_with(&h, "no-bk", tpm);
    sign_up(&h, &mut a, "nobk@example.com", PW).unwrap();
    assert!(!a.local_unlock_settings().unwrap().quick_available);
    assert_eq!(a.set_quick_unlock(true), Err(Error::Unsupported));
}

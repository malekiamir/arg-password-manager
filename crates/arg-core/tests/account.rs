//! WP4's exit test (DESIGN section 9): sign-up and unlock end to end against the server.

mod common;

use arg_core::{Config, Core, Error, Keys, Phase};
use arg_proto::transport::ErrorCode;
use common::{groups, harness, sign_up};

const PW: &str = "a fine horse battery staple";

#[test]
fn sign_up_lock_and_unlock_after_restart() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    assert_eq!(core.status().phase, Phase::NoAccount);
    let kit = sign_up(&h, &mut core, "a@example.org", PW).unwrap();
    assert!(arg_proto::lifecycle::RecoveryKit::parse(&kit).is_ok());
    let st = core.status();
    assert_eq!(st.phase, Phase::Unlocked);
    assert_eq!(st.email.as_deref(), Some("a@example.org"));
    core.lock();
    assert_eq!(core.status().phase, Phase::Locked);
    drop(core);

    // A restart: a new core on the same data directory and chip.
    let mut core = h.core();
    assert_eq!(core.status().phase, Phase::Locked);
    assert_eq!(core.unlock("wrong password, long"), Err(Error::AuthFailed));
    core.unlock(PW).unwrap();
    assert_eq!(core.status().phase, Phase::Unlocked);
    core.lock();
    // NFKD: the ligature "ﬁ" normalizes to "fi", so either spelling unlocks.
    assert_eq!(core.unlock("a \u{FB01}ne horse battery staple"), Ok(()));
}

#[test]
fn kit_must_be_confirmed_and_password_long_enough() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    core.signup_begin("b@example.org").unwrap();
    let code = h.last_code("b@example.org");
    // Before the kit is shown or confirmed.
    assert_eq!(core.signup_kit_challenge(), Err(Error::WrongState));
    let kit = core.signup_kit().unwrap().to_string();
    assert_eq!(core.signup_kit(), Err(Error::WrongState), "shown once");
    assert_eq!(core.signup_finish(&code, PW), Err(Error::KitNotConfirmed));
    // signup_finish consumed the draft; begin again.
    core.signup_begin("b@example.org").unwrap();
    let code = h.last_code("b@example.org");
    let kit2 = core.signup_kit().unwrap().to_string();
    assert_ne!(kit, kit2, "a new attempt draws a new kit");
    // Three wrong confirmations allow the kit to be shown again, with new positions.
    for _ in 0..3 {
        assert!(!core.signup_confirm_kit(&["0000", "0000", "0000"]).unwrap());
    }
    let again = core.signup_kit().unwrap().to_string();
    assert_eq!(again, kit2);
    let typed = groups(&kit2, core.signup_kit_challenge().unwrap());
    let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
    assert!(core.signup_confirm_kit(&typed).unwrap());
    assert_eq!(
        core.signup_finish(&code, "short pw"),
        Err(Error::PasswordPolicy)
    );
    // The policy runs before the draft is used: the user may pick another password.
    assert_eq!(core.status().phase, Phase::SigningUp);
    assert_eq!(
        core.signup_finish(&code, "passwordpassword"),
        Err(Error::PasswordPolicy),
        "long enough, but zxcvbn score below 2"
    );
    core.signup_finish(&code, PW).unwrap();
    assert_eq!(core.status().phase, Phase::Unlocked);
}

#[test]
fn unpinned_server_key_stops_sign_up_and_leaves_nothing() {
    let Some(h) = harness() else { return };
    let mut core = Core::new(
        Config {
            server_keys: vec![vec![2; 33]],
            ..h.config()
        },
        Box::new(h.transport()),
        Keys::Fixed(h.platform.clone()),
    )
    .unwrap();
    assert_eq!(
        sign_up(&h, &mut core, "c@example.org", PW),
        Err(Error::ServerKeyMismatch)
    );
    assert_eq!(core.status().phase, Phase::NoAccount);
    let left: Vec<_> = std::fs::read_dir(&h.dir).unwrap().collect();
    assert!(left.is_empty(), "nothing stored: {left:?}");
}

#[test]
fn served_device_list_must_match_the_pinned_anchor() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "d@example.org", PW).unwrap();
    core.lock();
    drop(core);

    // A server that changes one byte of the genesis' signed content: the anchor no longer
    // matches (a substituted list).
    let t = h.transport();
    *t.tamper.lock().unwrap() = Some(Box::new(|path, body| {
        if path.starts_with("/v1/devices/") {
            // LogEntries: u32 list length, u32 entry length, then the statement; byte 8 is
            // the statement's first byte (the suite).
            body[8 + 40] ^= 1;
        }
    }));
    let mut core = Core::new(h.config(), Box::new(t), Keys::Fixed(h.platform.clone())).unwrap();
    assert_eq!(
        core.unlock(PW),
        Err(Error::Protocol(arg_proto::Error::Fork))
    );
    assert_eq!(core.status().phase, Phase::Locked);

    // One byte of the signature only: the anchor matches, the signature does not.
    let t = h.transport();
    *t.tamper.lock().unwrap() = Some(Box::new(|path, body| {
        if path.starts_with("/v1/devices/") {
            let n = body.len();
            body[n - 1] ^= 1;
        }
    }));
    let mut core = Core::new(h.config(), Box::new(t), Keys::Fixed(h.platform.clone())).unwrap();
    assert_eq!(
        core.unlock(PW),
        Err(Error::Protocol(arg_proto::Error::BadSignature))
    );
}

#[test]
fn lost_cache_key_is_rebuilt_from_the_server() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "e@example.org", PW).unwrap();
    core.lock();
    std::fs::remove_file(h.dir.join("cache.key")).unwrap();
    core.unlock(PW).unwrap();
    assert_eq!(core.status().phase, Phase::Unlocked);
    core.lock();
    core.unlock(PW).unwrap();
}

#[test]
fn a_second_sign_up_with_the_same_email_is_refused() {
    let Some(h) = harness() else { return };
    let mut core = h.core();
    sign_up(&h, &mut core, "f@example.org", PW).unwrap();
    // Another device and data directory, same address: the server mails no code to a
    // registered address (02 section 4.4), so no code arrives for this attempt.
    let mut other = Core::new(
        Config {
            data_dir: h.dir.join("other"),
            ..h.config()
        },
        Box::new(h.transport()),
        Keys::Fixed(h.platform.clone()),
    )
    .unwrap();
    let before = h.mail.0.lock().unwrap().len();
    other.signup_begin("f@example.org").unwrap();
    assert_eq!(h.mail.0.lock().unwrap().len(), before);
    // Using the first code again fails: it was single use.
    let kit = other.signup_kit().unwrap().to_string();
    let typed = groups(&kit, other.signup_kit_challenge().unwrap());
    let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
    assert!(other.signup_confirm_kit(&typed).unwrap());
    assert!(matches!(
        other.signup_finish(&h.last_code("f@example.org"), PW),
        Err(Error::Server(
            ErrorCode::AuthFailed
                | ErrorCode::Unauthorized
                | ErrorCode::Expired
                | ErrorCode::Duplicate
        ))
    ));
}

/// The same flow with the real chip: run with `ARG_TEST_SE=1` on a Mac with a Secure Enclave.
#[test]
#[cfg(target_os = "macos")]
fn secure_enclave_sign_up_and_unlock() {
    if std::env::var("ARG_TEST_SE").is_err() {
        eprintln!("skipped: set ARG_TEST_SE=1 on a Mac with a Secure Enclave");
        return;
    }
    let Some(h) = harness() else { return };
    let system = || Core::new(h.config(), Box::new(h.transport()), Keys::System).unwrap();
    let mut core = system();
    sign_up(&h, &mut core, "se@example.org", PW).unwrap();
    assert_eq!(
        core.status().key_storage,
        Some(arg_proto::registry::KeyStorage::SecureEnclave)
    );
    core.lock();
    drop(core);
    let mut core = system();
    assert_eq!(core.unlock("wrong password, long"), Err(Error::AuthFailed));
    core.unlock(PW).unwrap();
    assert_eq!(core.status().phase, Phase::Unlocked);
}

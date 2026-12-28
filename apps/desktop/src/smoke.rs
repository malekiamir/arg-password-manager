//! End-to-end smoke test of the app's own transports (src/net.rs) against a running arg-server:
//! sign-up, an item, sync, lock, unlock, a restart on the same profile, and the breach check
//! over TLS; then (M2) the push stream, devices, notices, offline-unlock settings, a password
//! change, export and account deletion; and (M3) a browser that pairs through `arg-host` and
//! fetches a login. Ignored by default; `scripts/dev-desktop.sh --smoke` starts a server and runs it.
//! It uses this Mac's Secure Enclave, as the app does, and never the Keychain.

use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use arg_core::{
    Breach, Config, Core, ItemDraft, ItemKind, Keys, Phase, SecretEdit, UrlMatch, UrlView,
};
use arg_platform::{KeyStorage, Platform};
use zeroize::Zeroizing;

use crate::breach::BreachTransport;
use crate::net::ServerTransport;

const PW: &str = "smoke test violin harbour lantern";
const PW2: &str = "smoke test second cobalt meadow orchard";

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("set {k} (scripts/dev-desktop.sh --smoke)"))
}

/// The newest sign-up code the server wrote to its log for `email`.
fn code_for(log: &str, email: &str) -> String {
    let text = std::fs::read_to_string(log).expect("server log");
    let prefix = format!("arg-server: sign-up code for {email}: ");
    text.lines()
        .rev()
        .find_map(|l| l.strip_prefix(&prefix))
        .expect("no sign-up code in the server log")
        .trim()
        .to_string()
}

/// The kit groups at the 1-based `positions`.
fn groups(kit: &str, positions: [usize; 3]) -> Vec<String> {
    let all: Vec<&str> = kit.trim_start_matches("ARGK1-").split('-').collect();
    positions.iter().map(|p| all[p - 1].to_string()).collect()
}

#[test]
#[ignore = "needs a running arg-server: scripts/dev-desktop.sh --smoke"]
fn sign_up_save_sync_restart_unlock_over_http() {
    let server = std::env::var("ARG_SERVER").unwrap_or_else(|_| "http://127.0.0.1:8443".into());
    let pk = crate::hex_decode(&env("ARG_SMOKE_PK")).expect("ARG_SMOKE_PK is hex");
    let log = env("ARG_SMOKE_LOG");
    let dir = std::env::temp_dir().join(format!("arg-smoke-{}", std::process::id()));
    let config = Config {
        deployment_id: crate::DEV_DEPLOYMENT.into(),
        server_keys: vec![pk],
        data_dir: dir.clone(),
    };
    let platform =
        Arc::new(Platform::for_storage(KeyStorage::SecureEnclave).expect("a Secure Enclave"));
    let core = || {
        let transport = ServerTransport::new(&server, None).expect("server URL");
        Core::new(
            config.clone(),
            Box::new(transport),
            Keys::Fixed(platform.clone()),
        )
        .expect("core")
    };

    // The breach check over TLS: found or not found, but answered.
    let mut c = core();
    c.set_breach_service(Box::new(BreachTransport::new().expect("TLS config")));
    let check = c.check_password(PW);
    assert!(
        matches!(check.breach, Breach::Found(_) | Breach::NotFound),
        "breach check unavailable"
    );

    let email = format!("smoke-{}@example.org", std::process::id());
    c.signup_begin(&email).expect("signup_begin");
    let kit = c.signup_kit().expect("kit").to_string();
    let typed = groups(&kit, c.signup_kit_challenge().expect("challenge"));
    let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
    assert!(c.signup_confirm_kit(&typed).expect("confirm"));
    c.signup_finish(&code_for(&log, &email), PW)
        .expect("signup_finish");
    assert_eq!(c.status().phase, Phase::Unlocked);

    let mut d = ItemDraft::new(ItemKind::Login, "Smoke item");
    d.username = "smoke-user".into();
    d.password = SecretEdit::Set(Zeroizing::new("smoke-password".into()));
    d.urls = vec![UrlView {
        url: "https://smoke.example/login".into(),
        matching: UrlMatch::Origin,
    }];
    let (id, _) = c.save_item(&d).expect("save_item");
    c.sync().expect("sync");
    c.lock();
    assert_eq!(c.status().phase, Phase::Locked);
    c.unlock(PW).expect("unlock");
    drop(c);

    // A restart on the same profile: locked, then unlock pulls and opens the cache.
    let mut c = core();
    assert_eq!(c.status().phase, Phase::Locked);
    assert!(c.unlock("wrong password, long enough").is_err());
    c.unlock(PW).expect("unlock after restart");
    let items = c.list_items("smoke", false).expect("list_items");
    assert!(items.iter().any(|i| i.id == id), "the item came back");
    let core = Arc::new(Mutex::new(c));
    let socket = dir.join("s");
    fill_through_the_helper(&core, &socket);
    let mut c = core.lock().expect("core");

    // M2 (WP11): the push stream over the app's transport (src/net.rs, src/push.rs).
    let server_t = ServerTransport::new(&server, None).expect("server URL");
    let req = c.push_request().expect("push_request");
    let mut stream = server_t.open_stream(&req).expect("push stream");
    let mut d = ItemDraft::new(ItemKind::Note, "Smoke push");
    d.notes = "pushed".into();
    c.save_item(&d).expect("save_item");
    c.sync().expect("sync");
    let event = stream.next_event().expect("a push event");
    c.on_push(Some(&event)).expect("on_push");

    // Devices, notices and offline-unlock settings.
    let devices = c.devices().expect("devices");
    assert_eq!(devices.len(), 1);
    assert!(devices[0].this_device);
    let notices = c.notices().expect("notices");
    assert!(notices.iter().all(|n| !n.prominent));
    let local = c.local_unlock_settings().expect("local_unlock_settings");
    assert!(local.record && local.window_days > 0);

    // Password change, export, deletion.
    c.change_password(PW, PW2).expect("change_password");
    c.lock();
    assert!(c.unlock(PW).is_err());
    c.unlock(PW2).expect("unlock with the new password");
    let file = dir.join("export.json");
    let summary = c.export(PW2, &file).expect("export");
    assert_eq!(summary.items, 2);
    std::fs::remove_file(&file).ok();
    c.delete_account(PW2).expect("delete_account");
    assert_eq!(c.status().phase, Phase::NoAccount);
    drop(c);
    std::fs::remove_dir_all(&dir).ok();
}

/// M3 (WP4): the app's end of connected browsers on this Mac's own profile. The test plays the
/// extension and starts the real helper; Arg does not know this program, so it asks.
fn fill_through_the_helper(core: &Arc<Mutex<Core>>, socket: &std::path::Path) {
    use arg_channel::Random;
    use arg_channel::code::PairingCode;
    use arg_channel::extension::{Event, Port};
    use arg_connect::{Connector, Pairing};
    use arg_host::{ids, native};
    use arg_proto::Set;
    use arg_proto::extension::{Answer, Done, Field, Origin, PageAddress, Request};

    struct Os;
    impl Random for Os {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), arg_channel::Error> {
            arg_crypto::random::fill(out).map_err(|_| arg_channel::Error::Random)
        }
    }
    let connector = Connector::new(core.clone(), || {});
    connector.listen(socket).expect("listen");
    let start = || {
        let mut helper = Command::new(env("ARG_SMOKE_HOST"))
            .arg(format!("chrome-extension://{}/", ids::DEV_CHROMIUM))
            .env("ARG_HOST_SOCKET", socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("arg-host");
        let pipes = (helper.stdin.take().unwrap(), helper.stdout.take().unwrap());
        (helper, pipes)
    };

    let code = PairingCode::parse(&connector.pair_begin().expect("a code")).unwrap();
    let (mut helper, (mut to, mut from)) = start();
    let (mut port, first) = Port::pair(ids::DEV_CHROMIUM, &code, &mut Os).unwrap();
    native::write(&mut to, &first).unwrap();
    let Ok(Event::Send(third)) = port.receive(&native::read(&mut from).unwrap()) else {
        panic!("no message 3");
    };
    native::write(&mut to, &third).unwrap();
    while !matches!(connector.pairing(), Pairing::Asking { .. }) {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    connector.pair_answer(true);
    let Ok(Event::Paired(record)) = port.receive(&native::read(&mut from).unwrap()) else {
        panic!("not paired");
    };
    drop(to);
    helper.wait().unwrap();

    let (mut helper, (mut to, mut from)) = start();
    let (mut port, first) = Port::connect(ids::DEV_CHROMIUM, &record, &mut Os).unwrap();
    native::write(&mut to, &first).unwrap();
    let ready = port.receive(&native::read(&mut from).unwrap());
    assert!(matches!(ready, Ok(Event::Ready)));
    let mut ask = |request: &Request| {
        native::write(&mut to, &port.request(request).unwrap()).unwrap();
        match port.receive(&native::read(&mut from).unwrap()) {
            Ok(Event::Answer(Answer::Done(done))) => done,
            _ => panic!("no answer"),
        }
    };
    let page = Origin::new("https://smoke.example".into()).unwrap();
    let address = PageAddress::new(page, None).unwrap();
    let Done::Match(found) = ask(&Request::Match {
        address: address.clone(),
    }) else {
        panic!();
    };
    let Done::Fill(values) = ask(&Request::Fill {
        address,
        login: found.matching()[0].login,
        fields: Set::new(vec![Field::Username, Field::Password]).unwrap(),
    }) else {
        panic!();
    };
    assert_eq!(values[0].value.as_str(), "smoke-user");
    assert_eq!(values[1].value.as_str(), "smoke-password");
    drop(to);
    helper.wait().unwrap();
}

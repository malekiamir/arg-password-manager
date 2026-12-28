//! The cross-machine drills of docs/m2/DESIGN.md sections 7 and 8.3, on two real machines with
//! their own chips against one arg-server on the LAN (guide: docs/m2/cross-machine.md):
//!
//! 1. the second machine enrolls from the first with the six-digit code;
//! 2. the first removes it, and it wipes itself within 5 seconds (exit criterion);
//! 3. it recovers the account with the Recovery Kit, and the first machine wipes itself (exit
//!    criterion);
//! 4. with its network off, it unlocks locally.
//!
//! It drives arg-core through the app's own transport (apps/desktop/src/net.rs), so it needs no
//! window and no Tauri build. It works on a throwaway account in a temporary profile, uses the
//! real chip, and deletes both at the end. The account's password derives from the configuration
//! file: nothing here is a real secret.
//!
//! Usage: lan_drill <first|second|rehearse> --conf FILE [options]
//!   first      the machine that runs the server: signs up, approves, removes
//!   second     the other machine: enrolls, is removed, recovers, goes offline
//!   rehearse   both on this machine, with no questions: the first with its chip, the second
//!              with software keys, its network cut inside this program
//!   --server URL        the server's address, if it changed since the file was written
//!   --server-log FILE   (first, rehearse) arg-server's JSON log, for the revocation time
//!   --mail FILE         (first, rehearse) the development mail file, for the sign-up code
//!   --out FILE          also writes the results there
//!   --run N             a fresh account per attempt; the same N on both machines (default 1)
//!   --any-keystore      accepts a machine without a chip (tier C)
//!   --software-keys     keys in memory, to try the drill itself; the results say so

// The app's transport; the drill needs only a part of it.
#[allow(dead_code)]
#[path = "../../../apps/desktop/src/net.rs"]
mod net;

use std::collections::HashMap;
use std::fmt::Display;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arg_core::{
    ApproveProgress, Config, Core, EnrollProgress, Error, Field, ItemDraft, ItemKind, Keys,
    NoticeKind, Phase, RecoverState, RemoveReason, Request, Response, SecretEdit, SyncState,
    Transport,
};
use arg_platform::{KeyStorage, Platform};
use arg_proto::transport::ErrorCode;
use zeroize::Zeroizing;

type Res<T = ()> = Result<T, String>;

/// The exit criterion of docs/m2/DESIGN.md section 1.
const REVOCATION_LIMIT_MS: u64 = 5_000;
/// How long a step waits for the other machine.
const PATIENCE: Duration = Duration::from_secs(25 * 60);
/// The other machine may still have to build the drill.
const FIRST_CONTACT: Duration = Duration::from_secs(3 * 3600);
const POLL: Duration = Duration::from_secs(1);

const LOGIN: &str = "Drill login";
const KIT_NOTE: &str = "Drill recovery kit";
const READY: &str = "The second device is ready";
const AFTER: &str = "Written after the removal";
const OFFLINE: &str = "Written offline";

/// The configuration file `deploy/lan.sh` writes: `key=value` lines.
struct Conf {
    server: String,
    ca: Vec<u8>,
    server_pk: Vec<u8>,
    deployment: String,
    id: String,
    run: u32,
}

impl Conf {
    fn read(path: &Path, run: u32, server: Option<String>) -> Res<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let map: HashMap<&str, &str> = text
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.trim(), v.trim()))
            .collect();
        let get = |k: &str| {
            map.get(k)
                .map(|v| v.to_string())
                .ok_or(format!("{} has no {k}", path.display()))
        };
        // Relative to the configuration file, so the folder can move between machines.
        let ca = path.parent().unwrap_or(Path::new(".")).join(get("ca")?);
        Ok(Self {
            server: server.map_or_else(|| get("server"), Ok)?,
            ca: std::fs::read(&ca).map_err(|e| format!("{}: {e}", ca.display()))?,
            server_pk: unhex(&get("server_pk")?).ok_or("server_pk is not hex")?,
            deployment: get("deployment")?,
            id: get("id")?,
            run,
        })
    }

    fn email(&self) -> String {
        // The server stores addresses in lower case.
        format!("drill-{}-{}@example.org", self.id.to_lowercase(), self.run)
    }

    fn password(&self) -> String {
        format!("drill {} violin harbour lantern", self.id)
    }

    fn new_password(&self) -> String {
        format!("recovered {} cobalt meadow orchard", self.id)
    }

    /// The secret in the login item, which must reach the second machine and never its disk.
    fn canary(&self) -> String {
        format!("QX{}CANARYZK", self.id)
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// The app's transport with a switch, which only the rehearsal uses.
struct Net {
    server: net::ServerTransport,
    cut: Arc<AtomicBool>,
}

impl Transport for Net {
    fn send(&self, req: Request) -> Result<Response, Error> {
        if self.cut.load(Ordering::SeqCst) {
            return Err(Error::Unreachable);
        }
        self.server.send(req)
    }
}

/// What a person does between the machines, or the rehearsal in their place.
enum Hands {
    People,
    ShowsCode(mpsc::Sender<String>),
    TypesCode(mpsc::Receiver<String>),
}

struct Drill<'a> {
    conf: &'a Conf,
    who: &'static str,
    hands: Hands,
    cut: Arc<AtomicBool>,
    results: &'a Mutex<Vec<String>>,
    dir: PathBuf,
    platform: Arc<Platform>,
}

fn ask(question: &str) -> Res<String> {
    print!("\n>>> {question} ");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(n) if n > 0 => Ok(line.trim().to_string()),
        _ => Err("no input: run this in a terminal".into()),
    }
}

fn describe(step: &str, e: &Error) -> String {
    let hint = match e {
        // On a Mac the keys work only while the screen is unlocked (07 section 3.1).
        Error::Platform(arg_platform::Error::ChipUnavailable) => {
            " (is this computer's screen locked? keep it unlocked during the drill)"
        }
        _ => "",
    };
    format!("{step}: {e:?}{hint}")
}

/// An error with the step it broke.
trait Step<T> {
    fn at(self, step: &str) -> Res<T>;
}

impl<T> Step<T> for Result<T, Error> {
    fn at(self, step: &str) -> Res<T> {
        self.map_err(|e| describe(step, &e))
    }
}

/// One side of the rehearsal failed, so the other need not wait.
static FAILED: AtomicBool = AtomicBool::new(false);

fn wait_for<T>(what: &str, f: impl FnMut() -> Res<Option<T>>) -> Res<T> {
    wait_up_to(PATIENCE, what, f)
}

fn wait_up_to<T>(patience: Duration, what: &str, mut f: impl FnMut() -> Res<Option<T>>) -> Res<T> {
    let start = Instant::now();
    while start.elapsed() < patience && !FAILED.load(Ordering::SeqCst) {
        if let Some(t) = f()? {
            return Ok(t);
        }
        std::thread::sleep(POLL);
    }
    Err(format!("gave up waiting for {what}"))
}

/// The kit's groups at the 1-based `positions`.
fn groups(kit: &str, positions: [usize; 3]) -> Vec<String> {
    let all: Vec<&str> = kit.trim_start_matches("ARGK1-").split('-').collect();
    positions.iter().map(|p| all[p - 1].to_string()).collect()
}

impl Drill<'_> {
    fn say(&self, text: impl Display) {
        println!("[{}] {text}", self.who);
    }

    /// Records a fact for the report.
    fn note(&self, text: impl Display) {
        self.say(&text);
        self.results
            .lock()
            .unwrap()
            .push(format!("{} {text}", self.who));
    }

    /// Records a check; a failed one ends the drill.
    fn check(&self, ok: bool, what: impl Display) -> Res {
        self.note(format!("{} {what}", if ok { "ok  " } else { "FAIL" }));
        if ok { Ok(()) } else { Err(what.to_string()) }
    }

    fn transport(&self) -> Res<net::ServerTransport> {
        net::ServerTransport::new(&self.conf.server, Some(&self.conf.ca))
    }

    fn core(&self) -> Res<Core> {
        let net = Net {
            server: self.transport()?,
            cut: self.cut.clone(),
        };
        let config = Config {
            deployment_id: self.conf.deployment.clone(),
            server_keys: vec![self.conf.server_pk.clone()],
            data_dir: self.dir.clone(),
        };
        Core::new(config, Box::new(net), Keys::Fixed(self.platform.clone())).at("open the profile")
    }

    /// `GET /healthz`: whether the server answers. The first machine also reads these from the
    /// server's log, as the second one's "I have wiped".
    fn reachable(&self) -> Res<bool> {
        let net = Net {
            server: self.transport()?,
            cut: self.cut.clone(),
        };
        let r = net.send(Request {
            method: "GET",
            path: "/healthz".into(),
            headers: Vec::new(),
            body: Vec::new(),
        });
        Ok(r.is_ok_and(|r| r.status == 204))
    }

    fn network(&self, on: bool) -> Res {
        match self.hands {
            Hands::People => loop {
                ask(if on {
                    "Turn this computer's network back on, wait until it is connected, then press Enter."
                } else {
                    "Turn this computer's network OFF now (Wi-Fi off, cable out), then press Enter."
                })?;
                // Joining a network can take a few seconds.
                for _ in 0..if on { 15 } else { 1 } {
                    if self.reachable()? == on {
                        return Ok(());
                    }
                    std::thread::sleep(POLL);
                }
                self.say(if on {
                    "The server does not answer yet. Is it still running on the first computer?"
                } else {
                    "The server still answers, so the network is not off."
                });
            },
            _ => {
                self.cut.store(!on, Ordering::SeqCst);
                Ok(())
            }
        }
    }

    fn titles(&self, c: &mut Core) -> Res<Vec<String>> {
        let list = c.list_items("", false).at("list the items")?;
        Ok(list.into_iter().map(|i| i.title).collect())
    }

    fn id_of(&self, c: &mut Core, title: &str) -> Res<String> {
        let list = c.list_items("", false).at("list the items")?;
        list.into_iter()
            .find(|i| i.title == title)
            .map(|i| i.id)
            .ok_or(format!("the item \"{title}\" is missing"))
    }

    fn write_note(&self, c: &mut Core, title: &str, text: &str) -> Res {
        let mut d = ItemDraft::new(ItemKind::Note, title);
        d.notes = text.into();
        c.save_item(&d).at("save a note").map(|_| ())
    }

    /// The login item's password, compared with what the first machine stored.
    fn canary_opens(&self, c: &mut Core) -> Res<bool> {
        let id = self.id_of(c, LOGIN)?;
        let got = c.reveal_field(&id, Field::Password).at("reveal")?;
        Ok(got.as_str() == self.conf.canary())
    }

    fn storage(&self, c: &Core) -> String {
        match c.status().key_storage {
            Some(s) => format!("{s:?} ({:?})", arg_core::tier_of(s)),
            None => "none".into(),
        }
    }

    /// After a wipe the profile keeps the removal notice and the app's settings only.
    fn wiped_clean(&self) -> Res<bool> {
        let rd = std::fs::read_dir(&self.dir).map_err(|e| e.to_string())?;
        for f in rd.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if name != "removed" && !name.starts_with("settings") {
                self.say(format!("left after the wipe: {name}"));
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Files of the profile that hold `needle` as UTF-8 or UTF-16.
    fn leaks(&self, needle: &str) -> Res<Vec<String>> {
        let wide: Vec<u8> = needle.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut found = Vec::new();
        let mut dirs = vec![self.dir.clone()];
        while let Some(d) = dirs.pop() {
            for f in std::fs::read_dir(&d).map_err(|e| e.to_string())?.flatten() {
                let p = f.path();
                if p.is_dir() {
                    dirs.push(p);
                    continue;
                }
                let data = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
                let has = |n: &[u8]| data.windows(n.len()).any(|w| w == n);
                if has(needle.as_bytes()) || has(&wide) {
                    found.push(p.display().to_string());
                }
            }
        }
        Ok(found)
    }

    // The first machine.

    fn first(&self, mail: &Path, server_log: &Path) -> Res {
        let (email, pw) = (self.conf.email(), self.conf.password());
        let mut c = self.core()?;
        c.signup_begin(&email).map_err(|e| match e {
            Error::Server(ErrorCode::RateLimited) => {
                "the server allows only a few sign-ups an hour: wait an hour, or start over with \
                 deploy/lan.sh --reset --kit and copy the new kit"
                    .into()
            }
            e => format!("start the sign-up: {e:?}"),
        })?;
        let kit = c.signup_kit().at("make the kit")?;
        let typed = groups(&kit, c.signup_kit_challenge().at("kit challenge")?);
        let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
        c.signup_confirm_kit(&typed).at("confirm the kit")?;
        let code = self.signup_code(mail, &email)?;
        c.signup_finish(&code, &pw).map_err(|e| match e {
            Error::Server(ErrorCode::Unauthorized) => format!(
                "attempt {0} was used before: start both machines again with --run {1}",
                self.conf.run,
                self.conf.run + 1
            ),
            e => describe("sign up", &e),
        })?;
        self.note(format!(
            "signed up; keys in {}; {}",
            self.storage(&c),
            std::env::consts::OS
        ));
        let mut d = ItemDraft::new(ItemKind::Login, LOGIN);
        d.username = "drill".into();
        d.password = SecretEdit::Set(Zeroizing::new(self.conf.canary()));
        c.save_item(&d).at("save the login")?;
        // The kit travels to the second machine inside the vault, so nobody types it.
        self.write_note(&mut c, KIT_NOTE, &kit)?;
        c.sync().at("sync")?;

        // 1. Enrollment.
        match &self.hands {
            Hands::ShowsCode(tx) => tx
                .send(String::new())
                .map_err(|_| "the other side is gone")?,
            _ => println!(
                "\n>>> Run {}. Now start the drill on the other computer. Waiting for it ...",
                self.conf.run
            ),
        }
        let request = wait_up_to(FIRST_CONTACT, "the other machine's request", || {
            let r = c.approve_requests().at("list requests")?;
            Ok(r.into_iter().next())
        })?;
        self.say(format!("request from a {:?} device", request.key_storage));
        c.approve_begin(&request.id, &pw).at("approve")?;
        let code = wait_for("the code", || {
            Ok(match c.approve_status(&request.id).at("approve")? {
                ApproveProgress::ShowCode(code) => Some(code),
                _ => None,
            })
        })?;
        match &self.hands {
            Hands::ShowsCode(tx) => tx.send(code).map_err(|_| "the other side is gone")?,
            _ => {
                println!("\n    Type this code on the other computer:   {code}\n");
                ask("When the other computer says \"Code accepted\", press Enter here.")?;
            }
        }
        wait_for("the enrollment", || {
            match c.approve_confirm(&request.id) {
                Ok(ApproveProgress::Done) => return Ok(Some(())),
                Ok(_) => {}
                Err(e) => return Err(format!("confirm: {e:?}")),
            }
            Ok(None)
        })?;
        let ready = wait_for("the other machine to be ready", || {
            c.sync().at("sync")?;
            Ok(self
                .titles(&mut c)?
                .iter()
                .any(|t| t == READY)
                .then_some(()))
        });
        ready?;
        let devices = c.devices().at("list the devices")?;
        self.check(devices.len() == 2, "enrolled: the account has two devices")?;
        let other = devices
            .iter()
            .find(|d| !d.this_device)
            .ok_or("no other device")?;
        self.note(format!(
            "the second device: {:?}, tier {:?}",
            other.key_storage, other.tier
        ));

        // 2. Removal. The server's log and this machine share a clock.
        let start = now_ms();
        let out = c
            .remove_device(&other.id, RemoveReason::Retired, false, &pw, None)
            .at("remove the device")?;
        let took = now_ms() - start;
        self.check(
            out.rotated && c.devices().at("list the devices")?.len() == 1,
            format!("removed the second device and rotated the keys in {took} ms"),
        )?;
        let wiped = wait_for("the other machine's wipe", || {
            logged(server_log, "/healthz", start)
        })? - start;
        self.check(
            wiped <= REVOCATION_LIMIT_MS,
            format!(
                "the second device reported its wipe {wiped} ms after the removal began \
                 (limit {REVOCATION_LIMIT_MS})"
            ),
        )?;
        self.write_note(&mut c, AFTER, "after")?;
        c.sync().at("sync")?;

        // 3. The other machine recovers; this one is told, does not object, and is removed.
        self.say("waiting for the other machine to recover the account");
        wait_for("the recovery request", || {
            let n = c.notices().at("list the notices")?;
            Ok(n.iter()
                .any(|n| n.kind == NoticeKind::RecoveryRequest && n.prominent)
                .then_some(()))
        })?;
        self.note("ok   the recovery request shows as a prominent notice");
        wait_for("the recovery to finish", || match c.sync() {
            Err(Error::DeviceRemoved) => Ok(Some(())),
            Ok(_) | Err(Error::Unreachable) => Ok(None),
            Err(e) => Err(format!("sync: {e:?}")),
        })?;
        let st = c.status();
        self.check(
            st.phase == Phase::Wiped && st.removal.is_some_and(|r| r.recovery),
            "the recovery removed this device, and it wiped itself",
        )?;
        self.check(self.wiped_clean()?, "nothing of the account is left here")?;

        // The server runs on this machine, and the other one still needs it.
        if matches!(self.hands, Hands::People) {
            println!("\n>>> Follow the other computer now. Leave this running until it is done.");
        }
        wait_for("the other machine to delete the account", || {
            logged(server_log, "/v1/account/delete", start)
        })?;
        self.note("ok   the second device deleted the drill's account");

        // The server's log of all this (docs/m2/DESIGN.md section 6, "Operations").
        let text = std::fs::read_to_string(server_log).map_err(|e| format!("server log: {e}"))?;
        let mut lines = 0;
        for l in text.lines() {
            let v: serde_json::Value =
                serde_json::from_str(l).map_err(|_| "a server log line is not JSON")?;
            let keys = v.as_object().ok_or("a server log line is not an object")?;
            if let Some(k) = keys
                .keys()
                .find(|k| !arg_server::LOG_KEYS.contains(&k.as_str()))
            {
                return Err(format!("the server logged the field {k}"));
            }
            lines += 1;
        }
        let kit_groups: Vec<&str> = kit.split('-').skip(1).collect();
        let clean = ![email.as_str(), &pw, &self.conf.canary(), &other.id, LOGIN]
            .iter()
            .chain(&kit_groups)
            .any(|n| text.contains(n));
        self.check(
            clean,
            format!("the server's log ({lines} lines) holds only allowed fields, and no address, id or secret"),
        )
    }

    fn signup_code(&self, mail: &Path, email: &str) -> Res<String> {
        let text = std::fs::read_to_string(mail).map_err(|e| format!("mail file: {e}"))?;
        let prefix = format!("arg-server: sign-up code for {email}: ");
        text.lines()
            .rev()
            .find_map(|l| l.strip_prefix(&prefix))
            .map(|c| c.trim().to_string())
            .ok_or("no sign-up code in the mail file".into())
    }

    // The second machine.

    fn second(&self) -> Res {
        let (email, pw, new_pw) = (
            self.conf.email(),
            self.conf.password(),
            self.conf.new_password(),
        );
        if !self.reachable()? {
            return Err(format!(
                "{} does not answer: both computers must be on the same network, and the Mac's \
                 firewall must allow arg-server",
                self.conf.server
            ));
        }
        if let Hands::TypesCode(rx) = &self.hands {
            // The rehearsal's first side has signed up.
            rx.recv().map_err(|_| "the other side is gone")?;
        }
        let mut c = self.core()?;

        // 1. Enrollment.
        c.enroll_begin(&email, &pw).at("ask to enroll")?;
        self.note(format!(
            "asked to enroll; keys in {}; {}",
            self.storage(&c),
            std::env::consts::OS
        ));
        wait_for("the approval", || {
            let p = c.enroll_status().at("enroll")?;
            Ok((p == EnrollProgress::EnterCode).then_some(()))
        })?;
        let code = match &self.hands {
            Hands::TypesCode(rx) => rx.recv().map_err(|_| "the other side is gone")?,
            _ => loop {
                let typed = ask("Type the six digits the first computer shows:")?;
                let digits: String = typed.chars().filter(char::is_ascii_digit).collect();
                // One wrong code ends the run, so a typing slip is caught here.
                if digits.len() == 6
                    && ask(&format!(
                        "{} {} - correct? (y/n)",
                        &digits[..3],
                        &digits[3..]
                    ))? == "y"
                {
                    break digits;
                }
            },
        };
        c.enroll_enter_code(&code).at("the code")?;
        self.say("Code accepted");
        wait_for("the first machine to add this one", || {
            let p = c.enroll_status().at("enroll")?;
            Ok((p == EnrollProgress::Done).then_some(()))
        })?;
        self.check(
            c.status().phase == Phase::Unlocked,
            "enrolled with the code and unlocked",
        )?;
        self.check(self.canary_opens(&mut c)?, "the first device's item opens")?;
        let kit = {
            let id = self.id_of(&mut c, KIT_NOTE)?;
            Zeroizing::new(c.get_item(&id).at("read the kit")?.notes)
        };

        // 2. Removal, with the push stream open as in the app.
        let req = c.push_request().at("push request")?;
        let mut stream = self.transport()?.open_stream(&req).at("push stream")?;
        self.write_note(&mut c, READY, "ready")?;
        c.sync().at("sync")?;
        self.say("waiting to be removed");
        let (heard, result) = loop {
            let event = stream.next_event();
            let heard = Instant::now();
            let r = c.on_push(event.as_deref());
            if c.status().phase == Phase::Wiped {
                break (heard, r);
            }
            if event.is_none() {
                return Err(format!("the push stream ended without a removal: {r:?}"));
            }
        };
        let took = heard.elapsed().as_millis();
        // Tells the first machine, through the server's log, that the wipe is done.
        self.reachable()?;
        self.check(
            result == Err(Error::DeviceRemoved) && self.wiped_clean()?,
            format!("removed: verified and wiped {took} ms after the push"),
        )?;

        // 3. Recovery with the kit, on new keys.
        let p = c.recover_begin(&kit, None).at("open a recovery")?;
        self.check(
            p.state == RecoverState::Waiting,
            format!(
                "recovery opened; the drill server waits {} s, not 48 hours",
                p.end_time.saturating_sub(now_ms()) / 1000
            ),
        )?;
        let new_kit = c.recover_kit().at("new kit")?;
        let typed = groups(&new_kit, c.recover_kit_challenge().at("kit challenge")?);
        let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
        c.recover_confirm_kit(&typed).at("confirm the new kit")?;
        wait_for("the waiting period", || {
            if c.recover_status().at("recovery")?.state == RecoverState::Closed {
                return Err("the recovery was cancelled".into());
            }
            // The server's clock decides, not this machine's.
            match c.recover_finish(&new_pw) {
                Ok(()) => Ok(Some(())),
                Err(Error::Server(ErrorCode::WaitingPeriod)) => Ok(None),
                Err(e) => Err(format!("finish the recovery: {e:?}")),
            }
        })?;
        let devices = c.devices().at("list the devices")?;
        self.check(
            devices.len() == 1 && devices[0].this_device,
            format!(
                "recovered; this is the only device; keys in {}",
                self.storage(&c)
            ),
        )?;
        self.check(
            self.canary_opens(&mut c)? && self.titles(&mut c)?.iter().any(|t| t == AFTER),
            "every item is back, with the one written after the removal",
        )?;
        drop(c);
        let mut c = self.core()?;
        c.unlock(&new_pw).at("unlock after a restart")?;
        self.check(self.canary_opens(&mut c)?, "unlocks after a restart")?;

        // 4. Local unlock with the network off, from a fresh start.
        drop(c);
        self.network(false)?;
        let mut c = self.core()?;
        c.unlock(&new_pw).at("unlock offline")?;
        self.check(
            c.status().offline && self.canary_opens(&mut c)?,
            "unlocks and reads with the network off",
        )?;
        self.write_note(&mut c, OFFLINE, "offline")?;
        c.lock();
        self.network(true)?;
        c.unlock(&new_pw).at("unlock online")?;
        let synced = c.sync().at("sync")?;
        self.check(
            !c.status().offline
                && synced == SyncState::Synced
                && self.titles(&mut c)?.iter().any(|t| t == OFFLINE),
            "back online, the offline edit is synced",
        )?;

        // The profile on this machine's disk.
        c.lock();
        for (what, needle) in [
            ("the item's password", self.conf.canary()),
            ("an item title", LOGIN.to_string()),
            ("the master password", new_pw.clone()),
        ] {
            let found = self.leaks(&needle)?;
            self.check(
                found.is_empty(),
                if found.is_empty() {
                    format!("{what} is not on disk")
                } else {
                    format!("{what} is on disk: {}", found.join(", "))
                },
            )?;
        }
        c.unlock(&new_pw).at("unlock")?;
        c.delete_account(&new_pw).at("delete the account")?;
        self.check(
            c.status().phase == Phase::NoAccount,
            "deleted the drill's account",
        )
    }
}

/// When the server first answered a request for `route` with success, at or after `since`.
fn logged(log: &Path, route: &str, since: u64) -> Res<Option<u64>> {
    let text = std::fs::read_to_string(log).map_err(|e| format!("server log: {e}"))?;
    Ok(text
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["route"] == route && v["status"] == 204)
        .filter_map(|v| v["ts"].as_u64())
        .find(|ts| *ts >= since))
}

/// This machine's chip; with `--any-keystore` whatever keystore it has.
fn keys(a: &Args, results: &Mutex<Vec<String>>) -> Res<Arc<Platform>> {
    if a.software_keys {
        results.lock().unwrap().push(
            "NOT A HARDWARE RESULT: software keys that report themselves as SecureEnclave".into(),
        );
        return Ok(Arc::new(Platform::software(KeyStorage::SecureEnclave)));
    }
    let p = Platform::detect().map_err(|e| format!("no key storage: {e:?}"))?;
    if !p.storage().is_hardware() && !a.any_keystore {
        return Err(format!(
            "this machine's keys would live in {:?}, not in a chip; pass --any-keystore to drill \
             anyway",
            p.storage()
        ));
    }
    Ok(Arc::new(p))
}

struct Args {
    role: String,
    conf: PathBuf,
    server: Option<String>,
    server_log: Option<PathBuf>,
    mail: Option<PathBuf>,
    out: Option<PathBuf>,
    run: u32,
    any_keystore: bool,
    software_keys: bool,
}

fn args() -> Res<Args> {
    let mut it = std::env::args().skip(1);
    let role = it.next().unwrap_or_default();
    if !["first", "second", "rehearse"].contains(&role.as_str()) {
        return Err("usage: lan_drill <first|second|rehearse> --conf FILE [options]".into());
    }
    let mut a = Args {
        role,
        conf: PathBuf::new(),
        server: None,
        server_log: None,
        mail: None,
        out: None,
        run: 1,
        any_keystore: false,
        software_keys: false,
    };
    while let Some(k) = it.next() {
        let mut value = || it.next().ok_or(format!("{k} needs a value"));
        match k.as_str() {
            "--conf" => a.conf = value()?.into(),
            "--server" => a.server = Some(value()?),
            "--server-log" => a.server_log = Some(value()?.into()),
            "--mail" => a.mail = Some(value()?.into()),
            "--out" => a.out = Some(value()?.into()),
            "--run" => a.run = value()?.parse().map_err(|_| "--run needs a number")?,
            "--any-keystore" => a.any_keystore = true,
            "--software-keys" => a.software_keys = true,
            _ => return Err(format!("unknown argument: {k}")),
        }
    }
    if a.conf.as_os_str().is_empty() {
        return Err("--conf is missing".into());
    }
    Ok(a)
}

fn drill(a: &Args, results: &Mutex<Vec<String>>) -> Res {
    let conf = Conf::read(&a.conf, a.run, a.server.clone())?;
    let hardening = arg_platform::process::harden();
    results.lock().unwrap().push(format!(
        "machine: {} {}; {hardening:?}; keys locked in memory: {}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        arg_platform::process::memory_locked()
    ));
    let base = std::env::temp_dir().join(format!("arg-lan-drill-{}", std::process::id()));
    let make = |who, hands, platform| -> Res<Drill<'_>> {
        let dir = base.join(who);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Drill {
            conf: &conf,
            who,
            hands,
            cut: Arc::default(),
            results,
            dir,
            platform,
        })
    };
    let files = || {
        let mail = a.mail.as_deref().ok_or("--mail is missing")?;
        let log = a.server_log.as_deref().ok_or("--server-log is missing")?;
        Ok::<_, String>((mail, log))
    };
    let result = match a.role.as_str() {
        "first" => {
            let (mail, log) = files()?;
            make("first", Hands::People, keys(a, results)?)?.first(mail, log)
        }
        "second" => make("second", Hands::People, keys(a, results)?)?.second(),
        _ => {
            let (mail, log) = files()?;
            let (tx, rx) = mpsc::channel();
            let first = make("first", Hands::ShowsCode(tx), keys(a, results)?)?;
            // Software keys: the Secure Enclave would ask for Touch ID at the local unlock.
            results.lock().unwrap().push(
                "rehearsal: the second side's keys are software ones that report themselves as \
                 SecureEnclave"
                    .into(),
            );
            let software = Arc::new(Platform::software(KeyStorage::SecureEnclave));
            let second = make("second", Hands::TypesCode(rx), software)?;
            std::thread::scope(|s| {
                let f = s.spawn(move || {
                    let r = first.first(mail, log);
                    FAILED.fetch_or(r.is_err(), Ordering::SeqCst);
                    // Drops the channel, which ends a second side waiting for the code.
                    drop(first);
                    r
                });
                let r = second.second();
                FAILED.fetch_or(r.is_err(), Ordering::SeqCst);
                let f = f.join().unwrap_or(Err("the first side panicked".into()));
                let failed: Vec<String> = [("first", f), ("second", r)]
                    .into_iter()
                    .filter_map(|(who, r)| Some(format!("{who}: {}", r.err()?)))
                    .collect();
                if failed.is_empty() {
                    Ok(())
                } else {
                    Err(failed.join("; "))
                }
            })
        }
    };
    std::fs::remove_dir_all(&base).ok();
    result
}

fn main() {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(64);
        }
    };
    let results = Mutex::new(vec![format!("arg M2 cross-machine drill: {}", a.role)]);
    let outcome = drill(&a, &results);
    let mut lines = results.into_inner().unwrap();
    lines.push(match &outcome {
        Ok(()) => "result: PASS".into(),
        Err(e) => format!("result: FAIL {e}"),
    });
    println!("\n{}", lines.join("\n"));
    if let Some(p) = &a.out
        && let Err(e) = std::fs::write(p, lines.join("\n") + "\n")
    {
        eprintln!("{}: {e}", p.display());
    }
    std::process::exit(i32::from(outcome.is_err()));
}

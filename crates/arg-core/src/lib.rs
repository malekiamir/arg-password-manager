//! The Arg client core (docs/m1/DESIGN.md section 4): sign-up, unlock, lock and the encrypted
//! local cache, behind the commands of DESIGN section 5. It holds every key; the UI receives
//! only what a command returns.
//!
//! The app supplies the network ([`Transport`], and a second one for the breach check), the
//! system clipboard ([`Clipboard`]) and the system's lock events ([`SystemEvent`]), and calls
//! [`Core::tick`] about once a second.
//!
//! Deviations from the design and spec in M1:
//! - The cache is plain SQLite with Arg's AEAD on every value, not SQLCipher (DECISIONS.md
//!   M-08; [`cache`]).
//! - The core does not open network connections: the app supplies a [`Transport`].
//! - Sign-up creates the chip keys when the password is submitted (06 section 3.1, step 6),
//!   not at step 3, so that an abandoned sign-up leaves no keys in the chip.
//! - A sign-up whose commit fails is discarded locally even when the failure was a lost
//!   response and the server did commit; the account can then only be recovered with the
//!   Recovery Kit (M2).
//! - Every vault write takes a fresh item key ([`vault`]).

mod account;
mod address;
mod browsers;
mod cache;
mod chain;
mod deletion;
mod devlist;
mod enroll;
mod error;
mod export;
mod fill;
mod gate;
mod generation;
mod generator;
mod guard;
mod held;
mod import;
mod items;
mod keys;
mod kit;
mod line;
mod local;
mod names;
mod notices;
mod password;
mod policy;
mod profile;
mod recover;
mod revoke;
mod rng;
mod session;
mod signup;
mod totp;
mod transport;
mod unlock;
mod vault;
mod vaults;

// The unit tests of `vaults` use the harness of the integration tests.
#[cfg(test)]
extern crate self as arg_core;
#[cfg(any(test, feature = "vectors"))]
pub mod vectors;

/// Entry points for the fuzz targets (crates/arg-fuzz, DESIGN section 8.4): the importers, the
/// `otpauth://` parser and the address rules, which are private to the core. Not part of the API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    /// Parses and maps an export file in `format`, as `import` does after reading it, and
    /// panics if a record is one the vault would refuse: too large, or not decoding back to
    /// itself.
    pub fn import(bytes: &[u8], format: crate::ImportFormat) -> Result<usize, crate::Error> {
        use arg_proto::{Decode, Encode};
        let (records, _) = crate::import::parse(bytes, format)?;
        for r in &records {
            let b = r.to_bytes();
            assert!(
                b.len() <= arg_proto::vault::RECORD_MAX as usize,
                "record too large"
            );
            let back = arg_proto::vault::ItemRecordV1::from_bytes(&b).expect("record decodes");
            assert!(back.to_bytes() == b, "record round trip");
        }
        Ok(records.len())
    }

    /// Parses a TOTP secret or `otpauth://` URI, as `save_item` does.
    pub fn otpauth(s: &str) -> Result<(), crate::Error> {
        crate::totp::parse_any(s).map(|_| ())
    }

    /// Reads a push event's `data` (hex of a `PushMessage`), as `on_push` does.
    pub fn push(data: &str) -> bool {
        use arg_proto::Decode;
        crate::transport::unhex(data)
            .and_then(|b| arg_proto::transport::PushMessage::from_bytes(&b).ok())
            .is_some()
    }

    pub use crate::address::fuzz as address;
}

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use arg_platform::Platform;
use arg_proto::Decode;
use arg_proto::envelope::MemoryState;
use arg_proto::extension::Answer;
use arg_proto::logs::DeviceList;
use arg_proto::registry::KeyStorage;
use arg_proto::transport::{ErrorCode, PushKind, PushMessage, SignupCodeRequest};
use arg_proto::types::{Id, Text};
use arg_proto::vault::{ItemOrigin, ItemRecordV1, VaultEntryType};
use zeroize::Zeroizing;

pub use arg_proto::redacted_debug;
pub use browsers::{Browser, BrowserInfo, FillInfo, Limit, Program};
pub use enroll::{ApproveProgress, EnrollProgress, EnrollmentRequestInfo, Tier, tier_of};
pub use error::Error;
pub use export::ExportSummary;
pub use fill::{Change, Reply};
pub use gate::{Gate, Ticket};
pub use generator::GeneratorOptions;
pub use guard::{Clipboard, InputClock, Settings, SystemEvent};
pub use held::SyncProblem;
pub use import::{ImportFormat, ImportSummary};
pub use items::{
    Field, FieldDraft, FieldKind, FieldValue, FieldView, HistoryEntry, ItemDraft, ItemKind,
    ItemSummary, ItemView, SecretEdit, TotpEdit, TotpView, UrlMatch, UrlView,
};
pub use notices::{Notice, NoticeKind};
pub use password::MIN_CHARS as PASSWORD_MIN_CHARS;
pub use policy::{BREACH_SERVICE, Breach, PasswordCheck};
pub use recover::{RecoverProgress, RecoverState, RecoveryRequestInfo};
pub use revoke::{DeviceInfo, Removal, RemovalOutcome, RemovalPreview, RemoveReason};
pub use transport::{Request, Response, Transport};
pub use vault::SyncState;
pub use vaults::{VaultAccess, VaultInfo};

use arg_secmem::stack as memory;

use crate::browsers::Browsers;
use crate::cache::Cache;
use crate::fill::{Permission, View};
use crate::held::HeldLogs;
use crate::keys::{AccountKey, Device};
use crate::line::Line;
use crate::profile::Profile;
use crate::session::Session;
use crate::signup::Draft;
use crate::transport::Api;
use crate::vault::{Env, Vault};
use crate::vaults::{Failed, Vaults};

/// What the core is built with.
#[derive(Clone, Debug)]
pub struct Config {
    /// `DEPLOYMENT_ID` (00 section 3.2): the OPAQUE server identity.
    pub deployment_id: String,
    /// `OPAQUE_SERVER_KEYS[DEPLOYMENT_ID]` (02 section 2.4): the pinned OPAQUE server public
    /// keys, as `opaque-ke` serializes them.
    pub server_keys: Vec<Vec<u8>>,
    /// Where the profile and the cache live. One account per directory.
    pub data_dir: PathBuf,
}

/// Where device keys live.
pub enum Keys {
    /// The chip, or the OS keystore if there is none (07 sections 3.1 and 3.11).
    System,
    /// A given store, for tests with the software backend.
    Fixed(Arc<Platform>),
}

/// The core's state (DESIGN section 4.1, with sign-up before the first lock).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// No account in this data directory.
    NoAccount,
    /// Sign-up has started.
    SigningUp,
    /// An account exists; no key is held.
    Locked,
    /// A new device waiting for its handover (DESIGN section 4.1): it holds `KEK_mp` for at
    /// most the 30-minute pending session.
    Pending,
    /// Unlocked, with a session.
    Unlocked,
    /// Removed in its own verified device list and wiped (06 section 3.14): `Status.removal`
    /// says who removed it and when. Sign up or enroll again.
    Wiped,
    /// Recovering with the Recovery Kit (DESIGN section 4.1): a request is open and its
    /// waiting period runs. The kit is held in memory only; after a restart or a lock the
    /// user types it again and the same request continues.
    Recovering,
}

/// What `status` returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// The phase.
    pub phase: Phase,
    /// The account's email, once known.
    pub email: Option<String>,
    /// Where this device's keys live, once created.
    pub key_storage: Option<KeyStorage>,
    /// Whether every write has reached the server (while unlocked).
    pub sync: Option<SyncState>,
    /// While unlocked: why this device may not show the newest state (03 section 3.4), from
    /// the server's last answers.
    pub sync_problem: Option<SyncProblem>,
    /// Writes waiting for the server or for the user.
    pub queued: usize,
    /// A statement under this device's key arrived that this copy did not sign (05 section
    /// 3.13): a cloned or restored profile. The user may remove the device.
    pub clone_alert: bool,
    /// Whether the app delivers the system's lock events; otherwise only the idle timer
    /// locks (DESIGN section 4.6).
    pub lock_events: bool,
    /// Whether the app can tell when the computer was last used; otherwise only use of Arg
    /// counts for the idle lock, whatever the settings say.
    pub sees_input: bool,
    /// While wiped: who removed this device and when.
    pub removal: Option<Removal>,
    /// While unlocked: a device removal that no account-key generation covers yet (01 section
    /// 3.5, rule 3). Content writes wait for it; the next password entry covers it unless
    /// the Recovery Kit must be replaced first.
    pub rotation_pending: bool,
    /// While unlocked: unlocked from the local-unlock record or the quick-unlock box, with no
    /// session (02 section 3.9, step 8). Edits queue; syncing waits for an online unlock.
    pub offline: bool,
    /// While locked: a quick-unlock box is held, so `quick_unlock()` can be offered (02 section
    /// 3.10).
    pub quick_unlock: bool,
}

/// How many guesses at the master password the local-unlock record allows (02 section 2.7; 07
/// section 3.5's table), for `local_unlock_settings`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuessLimit {
    /// No record: local unlock is off, or this device has no protector.
    NoRecord,
    /// The TPM's lockout, which Arg stops one failure short of.
    TpmLockout {
        /// `TPM_PT_MAX_AUTH_FAIL`.
        max_auth_fail: u32,
        /// `TPM_PT_LOCKOUT_INTERVAL`, seconds.
        lockout_interval: u32,
    },
    /// One user-presence check (Touch ID or the login password), then offline Argon2id.
    PresenceThenOffline,
    /// None after one use of `LK` by any process of the user, then offline Argon2id (Windows
    /// PCP, P-03 (a)).
    ChipThenOffline,
    /// None against anyone who reads the keystore, or a TPM whose DA settings are weak.
    None,
}

/// What `local_unlock_settings()` returns (DESIGN section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalUnlockInfo {
    /// `W` in days; 0 is off.
    pub window_days: u32,
    /// A record exists.
    pub record: bool,
    /// The record is labelled tier C: a keystore protector, or a TPM with weak DA settings
    /// (02 section 3.8, step 4).
    pub tier_c: bool,
    /// The guess limit for this device.
    pub guess_limit: GuessLimit,
    /// Quick unlock is switched on.
    pub quick_unlock: bool,
    /// Quick unlock can be switched on here (a Secure Enclave).
    pub quick_available: bool,
}

/// An unlocked account. Dropping it zeroizes the account key, the cache key and the session
/// keys (01 section 3.10).
pub(crate) struct Unlocked {
    pub profile: Profile,
    pub device: Device,
    pub ak: AccountKey,
    pub session: Session,
    pub cache: Cache,
    pub state: MemoryState,
    /// The replayed device list (03 section 3.1).
    pub list: DeviceList,
    /// What the list names by hash: the links down to older account keys (01 section 3.3).
    pub chain: chain::KeyChain,
    /// How the server's last answers left the logs (03 section 3.4).
    pub held: HeldLogs,
    /// The vaults whose logs a rebuilt cache has not fetched to their ends yet (05 section 3.13,
    /// "Opening", step 2).
    pub unfetched: BTreeSet<Id>,
    /// A copy of this device signed an entry of the device list, a wrap or a handover (05
    /// section 3.13). Each open vault keeps its own flag for its log.
    pub clone_alert: bool,
    /// The user's vaults, opened after the account ([`vaults`]).
    pub vaults: Vaults,
    /// The vaults that the server listed in its answer to a recovery, until they are adopted.
    pub listed: Vec<Id>,
    /// The data directory, for the profile.
    pub dir: PathBuf,
    /// Enrollment requests this device is approving (06 section 3.4).
    pub approvals: Vec<enroll::Approval>,
}

enum State {
    NoAccount,
    SigningUp(Box<Draft>),
    Locked(Box<Profile>),
    Pending(Box<enroll::Pending>),
    Unlocked(Box<Unlocked>),
    Wiped(Removal),
    Recovering(Box<recover::Recovering>),
    /// The last step of a recovery was sent in an earlier run, or before a lock, and not
    /// answered.
    Unanswered(Box<recover::Unanswered>),
}

impl State {
    /// Without an account and without a key.
    fn idle(dir: &Path) -> Self {
        recover::Unanswered::load(dir).map_or(Self::NoAccount, |u| Self::Unanswered(Box::new(u)))
    }
}

/// The client core.
pub struct Core {
    config: Config,
    line: Line,
    breach: Option<Box<dyn Transport>>,
    keys: Keys,
    state: State,
    gate: Gate,
    /// A new Recovery Kit being shown and confirmed for replacement (06 section 3.7).
    new_kit: Option<kit::NewKit>,
    /// The quick-unlock box, while locked (02 section 3.10).
    quick: Option<local::QuickBox>,
    /// When the master password last unlocked, online or locally (02 section 3.10).
    last_password_unlock: Option<u64>,
    /// The clone alert of an earlier unlock in this run of the app. The statement that raised it
    /// is stored by now and raises it only once, so a lock must not drop it.
    clone_alert: bool,
}

impl Core {
    /// Opens the data directory: locked if it holds an account, otherwise ready for sign-up.
    pub fn new(config: Config, transport: Box<dyn Transport>, keys: Keys) -> Result<Self, Error> {
        std::fs::create_dir_all(&config.data_dir)?;
        let state = match Profile::load(&config.data_dir)? {
            Some(p) if p.deployment_id.as_str() == config.deployment_id => {
                State::Locked(Box::new(p))
            }
            Some(_) => return Err(Error::WrongState),
            None => match revoke::load_removal(&config.data_dir) {
                Some(r) => State::Wiped(r),
                None => State::idle(&config.data_dir),
            },
        };
        let gate = Gate::new(Settings::load(&config.data_dir));
        Ok(Self {
            config,
            line: Line::new(transport, gate.clone()),
            breach: None,
            keys,
            state,
            gate,
            new_kit: None,
            quick: None,
            last_password_unlock: None,
            clone_alert: false,
        })
    }

    /// The breach-check service's transport (02 section 3.1, step 1), bound to
    /// [`BREACH_SERVICE`]'s host and separate from Arg's. Without one, the check reports
    /// [`Breach::NotChecked`].
    pub fn set_breach_service(&mut self, t: Box<dyn Transport>) {
        self.breach = Some(Box::new(Line::new(t, self.gate.clone())));
    }

    /// What the app uses without waiting for the core: connected browsers, the timers and the
    /// first half of a lock ([`Gate`]).
    pub fn gate(&self) -> Gate {
        self.gate.clone()
    }

    /// The system clipboard. Without one, `copy_field` is `Unsupported`.
    pub fn set_clipboard(&mut self, c: Box<dyn Clipboard>) {
        self.gate.guard().clipboard = Some(c);
    }

    /// How long nobody has touched the computer. Without it, only use of Arg counts for the idle
    /// lock (DESIGN section 4.6).
    pub fn set_input_clock(&mut self, c: Box<dyn InputClock>) {
        self.gate.guard().input_clock = Some(c);
    }

    fn api(&self) -> Api<'_> {
        Api(&self.line)
    }

    /// The account is unlocked, and connected browsers may ask from here on. If a lock was
    /// asked for since `turn`, it locks instead: `Locked`.
    fn opened(&mut self, turn: u64, u: Unlocked) -> Result<(), Error> {
        let view = self.view(&u);
        self.state = State::Unlocked(Box::new(u));
        let opened = view.and_then(|v| {
            let open = self.gate.open(turn, v);
            open.then_some(()).ok_or(Error::Locked)
        });
        if opened.is_err() {
            self.lock();
        }
        opened
    }

    fn view(&self, u: &Unlocked) -> Result<View, Error> {
        let cache = u.cache.again(&self.config.data_dir)?;
        let browsers = Browsers::load(cache, session::now_ms())?;
        let vaults = u.vaults.open().map(|(_, v)| v);
        Ok(View::new(vaults, u.new_logins(), browsers))
    }

    fn platform_for(&self, storage: Option<KeyStorage>) -> Result<Arc<Platform>, Error> {
        match (&self.keys, storage) {
            (Keys::Fixed(p), _) => Ok(p.clone()),
            (Keys::System, None) => Ok(Arc::new(Platform::detect()?)),
            (Keys::System, Some(s)) => Ok(Arc::new(Platform::for_storage(s)?)),
        }
    }

    /// `status`.
    pub fn status(&self) -> Status {
        let (phase, email, key_storage) = match &self.state {
            State::NoAccount => (Phase::NoAccount, None, None),
            State::Wiped(_) => (Phase::Wiped, None, None),
            State::Recovering(r) => (Phase::Recovering, None, Some(r.key_storage())),
            State::Unanswered(u) => (Phase::Recovering, None, Some(u.key_storage())),
            State::SigningUp(d) => (Phase::SigningUp, Some(d.email().to_string()), None),
            State::Pending(p) => (
                Phase::Pending,
                Some(p.email().to_string()),
                Some(p.key_storage()),
            ),
            State::Locked(p) => (
                Phase::Locked,
                Some(p.email.as_str().to_string()),
                Some(p.key_storage),
            ),
            State::Unlocked(u) => (
                Phase::Unlocked,
                Some(u.profile.email.as_str().to_string()),
                Some(u.profile.key_storage),
            ),
        };
        let unlocked = match &self.state {
            State::Unlocked(u) => Some(u),
            _ => None,
        };
        // Taken once: a second lock within the expression below would wait for the first.
        let (lock_events, sees_input) = {
            let mut g = self.gate.guard();
            (g.events, g.since_input().is_some())
        };
        Status {
            phase,
            email,
            key_storage,
            sync: unlocked.map(|u| u.vaults.sync()),
            sync_problem: unlocked.and_then(|u| u.problem()),
            queued: unlocked.map_or(0, |u| u.vaults.queued()),
            clone_alert: self.clone_alert(),
            lock_events,
            sees_input,
            removal: match &self.state {
                State::Wiped(r) => Some(r.clone()),
                _ => None,
            },
            rotation_pending: match &self.state {
                State::Unlocked(u) => revoke::removal_uncovered(&u.list),
                _ => false,
            },
            offline: matches!(&self.state, State::Unlocked(u) if u.session.is_offline()),
            quick_unlock: matches!(self.state, State::Locked(_))
                && self
                    .quick
                    .as_ref()
                    .is_some_and(|q| session::now_ms() < q.expires_at()),
        }
    }

    /// Whether a copy of this device has shown itself (05 section 3.13), at this unlock or at an
    /// earlier one of this run.
    fn clone_alert(&self) -> bool {
        match &self.state {
            State::Unlocked(u) => self.clone_alert || u.clone_alert || u.vaults.clone_alert(),
            State::Locked(_) => self.clone_alert,
            _ => false,
        }
    }

    /// The user starts an account here again: the record of an earlier wipe goes, and the alert
    /// that belonged to the account that was here.
    fn start_afresh(&mut self) {
        revoke::clear_removal(&self.config.data_dir);
        self.clone_alert = false;
    }

    /// `signup_begin(email)`: asks the server to mail a sign-up code (06 section 3.1, step 2)
    /// and draws the account's identifiers and Recovery Kit (steps 3 and 4). Starting again
    /// discards an earlier attempt and its kit.
    pub fn signup_begin(&mut self, email: &str) -> Result<(), Error> {
        if !matches!(
            self.state,
            State::NoAccount | State::SigningUp(_) | State::Wiped(_)
        ) {
            return Err(Error::WrongState);
        }
        self.start_afresh();
        let email = email.trim();
        if email.is_empty() || !email.contains('@') {
            return Err(Error::InvalidInput);
        }
        let email = Text::<320>::new(email.to_string()).map_err(|_| Error::InvalidInput)?;
        self.api().post(
            "/v1/signup/code",
            &SignupCodeRequest {
                email: email.clone(),
            },
        )?;
        self.state = State::SigningUp(Box::new(Draft::new(email)?));
        Ok(())
    }

    /// `signup_kit()`: the Recovery Kit's text, for display and printing. Given once, and again
    /// after three failed confirmations.
    pub fn signup_kit(&mut self) -> Result<Zeroizing<String>, Error> {
        memory::scrubbed(|| match &mut self.state {
            State::SigningUp(d) => d.kit_text(),
            _ => Err(Error::WrongState),
        })
    }

    /// The positions (from 1) of the three kit groups `signup_confirm_kit` asks for.
    pub fn signup_kit_challenge(&self) -> Result<[usize; 3], Error> {
        match &self.state {
            State::SigningUp(d) => d.challenge(),
            _ => Err(Error::WrongState),
        }
    }

    /// `signup_confirm_kit(groups)`: the three groups typed from the user's copy.
    pub fn signup_confirm_kit(&mut self, groups: &[&str]) -> Result<bool, Error> {
        memory::scrubbed(|| match &mut self.state {
            State::SigningUp(d) => d.confirm(groups),
            _ => Err(Error::WrongState),
        })
    }

    /// `signup_finish(code, pw)`: registers, commits the account and unlocks it.
    pub fn signup_finish(&mut self, code: &str, pw: &str) -> Result<(), Error> {
        memory::scrubbed(|| {
            let turn = self.gate.turn();
            let code = parse_code(code)?;
            let email = match &self.state {
                State::SigningUp(d) => d.email().to_string(),
                _ => return Err(Error::WrongState),
            };
            policy::enforce(pw, Some(&email), self.breach.as_deref())?;
            let State::SigningUp(draft) = std::mem::replace(&mut self.state, State::NoAccount)
            else {
                return Err(Error::WrongState);
            };
            let platform = match self.platform_for(None) {
                Ok(p) => p,
                Err(e) => {
                    self.state = State::SigningUp(draft);
                    return Err(e);
                }
            };
            let result = signup::finish(
                &self.config,
                &self.api(),
                &self.config.data_dir,
                platform,
                *draft,
                code,
                pw,
            );
            let result = result.and_then(|u| u.enter(&Api(&self.line)));
            match result {
                Ok(u) => {
                    done_even_if_locked(self.opened(turn, u))?;
                    self.refresh_local(pw);
                    Ok(())
                }
                Err(e) => {
                    // Committed but not unlocked (for example the full login failed): locked.
                    self.state = match Profile::load(&self.config.data_dir) {
                        Ok(Some(p)) => State::Locked(Box::new(p)),
                        _ => State::NoAccount,
                    };
                    Err(e)
                }
            }
        })
    }

    /// `unlock(pw)`: online unlock (02 section 3.2).
    pub fn unlock(&mut self, pw: &str) -> Result<(), Error> {
        memory::scrubbed(|| {
            let State::Locked(profile) = &self.state else {
                return Err(Error::WrongState);
            };
            let profile = (**profile).clone();
            let platform = self.platform_for(Some(profile.key_storage))?;
            let attempt = self.gate.begin();
            let api = Api(&self.line);
            let dir = &self.config.data_dir;
            let now = session::now_ms();
            let online = unlock::unlock(
                &self.config,
                &api,
                dir,
                profile.clone(),
                platform.clone(),
                pw,
            );
            let u = match online {
                Ok(u) => u,
                // A lock ended the request, not the server's silence.
                Err(_) if attempt.stopped() => return Err(Error::Locked),
                // 02 section 3.9: the record only after the server gave no answer; never after
                // a definitive one.
                Err(e @ (Error::Unreachable | Error::Server(ErrorCode::Unavailable))) => {
                    let (g, key) = match local::open(dir, &platform, &profile, pw, now) {
                        Ok(k) => k,
                        Err(Error::Unreachable) => return Err(e),
                        Err(le) => return Err(le),
                    };
                    let u = unlock::offline(dir, profile, platform, g, key)?;
                    let u = u.enter(&api)?;
                    self.discard_quick();
                    self.last_password_unlock = Some(now);
                    return self.opened(attempt.turn, u);
                }
                Err(e) => return Err(e),
            };
            let entered = u.enter(&api);
            let mut u = entered.map_err(|e| if attempt.stopped() { Error::Locked } else { e })?;
            // 06 section 3.5: a removal left uncovered is covered at the next password entry.
            // The unlock stands either way; `rotation_pending` shows what remains.
            let _ = revoke::cover(&self.config, &api, dir, &mut u, pw);
            // The next sync looks for new vaults too, so one that this unlock misses comes then.
            if u.catch_up(&api).is_ok() {
                let _ = u.find_vaults(&api);
            }
            // 02 section 3.8: a new record at every online unlock. Failing to make one leaves
            // the device without offline unlock, not locked.
            let _ = local::create(dir, &u.device.platform, &u.profile, &u.ak, pw, now);
            self.discard_quick();
            self.last_password_unlock = Some(now);
            self.opened(attempt.turn, u)
        })
    }

    /// `change_password(current, new)` (02 section 3.6): the current password through a login,
    /// the new one through the policy and breach check, a staged registration, and generation
    /// `n+1` committed with it. The server ends every other session of the account; this
    /// device stays unlocked under the new password.
    pub fn change_password(&mut self, current: &str, new: &str) -> Result<(), Error> {
        memory::scrubbed(|| {
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            policy::enforce(new, Some(u.profile.email.as_str()), self.breach.as_deref())?;
            let api = Api(&self.line);
            generation::reregister(
                &self.config,
                &api,
                &self.config.data_dir,
                u,
                current,
                Some(new),
            )?;
            // 02 section 3.8: a new record under the new password and generation.
            self.refresh_local(new);
            Ok(())
        })
    }

    /// `reregister(pw)` (02 section 3.7): re-registration with the same password and generation
    /// `n+1`, as after a device removal.
    pub fn reregister(&mut self, pw: &str) -> Result<(), Error> {
        memory::scrubbed(|| {
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            let api = Api(&self.line);
            generation::reregister(&self.config, &api, &self.config.data_dir, u, pw, None)?;
            self.refresh_local(pw);
            Ok(())
        })
    }

    /// `answer_wrap_request(device_id, generation)` (06 section 3.4.7): seals the current
    /// generation to another active device of this account that asked for it. `false` if the
    /// request does not apply (another generation, an unknown or removed device).
    pub fn answer_wrap_request(&mut self, device_id: &str, generation: u32) -> Result<bool, Error> {
        memory::scrubbed(|| {
            let requester = items::parse_id(device_id)?;
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            let api = Api(&self.line);
            generation::answer_wrap_request(&api, u, &requester, generation)
        })
    }

    /// `enroll_begin(email, password)` on a device with no account (06 section 3.4.1, SAS
    /// mode): chip keys, the new-device login, and the request with its commitment. The user
    /// then approves on another device.
    pub fn enroll_begin(&mut self, email: &str, pw: &str) -> Result<EnrollProgress, Error> {
        memory::scrubbed(|| {
            if !matches!(self.state, State::NoAccount | State::Wiped(_)) {
                return Err(Error::WrongState);
            }
            self.start_afresh();
            let email =
                Text::<320>::new(email.trim().to_string()).map_err(|_| Error::InvalidInput)?;
            let platform = self.platform_for(None)?;
            let api = Api(&self.line);
            let p = enroll::begin(&self.config, &api, platform, email, pw)?;
            self.state = State::Pending(Box::new(p));
            Ok(EnrollProgress::WaitingForApprover)
        })
    }

    /// `enroll_status()`: polls the run. Once the other device has added this one, verifies
    /// the handover, opens the account key and unlocks (06 section 3.4.5).
    pub fn enroll_status(&mut self) -> Result<EnrollProgress, Error> {
        memory::scrubbed(|| {
            let api = Api(&self.line);
            let State::Pending(p) = &mut self.state else {
                return Err(Error::WrongState);
            };
            let polled = match p.poll(&api) {
                Ok(x) => x,
                Err(e) => return Err(self.enroll_failed(e)),
            };
            let enroll::Polled::Handover(h) = polled else {
                let enroll::Polled::Progress(x) = polled else {
                    unreachable!()
                };
                return Ok(x);
            };
            let turn = self.gate.turn();
            // A handover that fails to verify leaves the device pending (3.4.5, step 2).
            let v = p.verify_handover(&self.config, &api, &h)?;
            let State::Pending(p) = std::mem::replace(&mut self.state, State::NoAccount) else {
                return Err(Error::Internal);
            };
            let profile = v.profile.clone();
            let dir = &self.config.data_dir;
            profile.save(dir)?;
            match p.finish(&api, dir, v).and_then(|u| u.enter(&api)) {
                Ok(u) => {
                    done_even_if_locked(self.opened(turn, u))?;
                    Ok(EnrollProgress::Done)
                }
                Err(e) => {
                    self.state = State::Locked(Box::new(profile));
                    Err(e)
                }
            }
        })
    }

    /// `enroll_enter_code(digits)`: the six digits the other device shows (06 section 3.4.3,
    /// step 4). A wrong code ends the run with `SasMismatch`.
    pub fn enroll_enter_code(&mut self, digits: &str) -> Result<EnrollProgress, Error> {
        memory::scrubbed(|| {
            let api = Api(&self.line);
            let State::Pending(p) = &mut self.state else {
                return Err(Error::WrongState);
            };
            match p.enter_code(&api, digits) {
                Ok(x) => Ok(x),
                Err(e) => Err(self.enroll_failed(e)),
            }
        })
    }

    /// `enroll_cancel()`: ends the run and destroys this device's new keys.
    pub fn enroll_cancel(&mut self) -> Result<(), Error> {
        let State::Pending(_) = &self.state else {
            return Err(Error::WrongState);
        };
        if let State::Pending(p) = std::mem::replace(&mut self.state, State::NoAccount) {
            p.abort(&self.api());
        }
        Ok(())
    }

    /// A failed step: a protocol failure, an expired or closed run ends the run (06 section
    /// 3.4.3, step 6); a transport failure leaves it to be retried.
    fn enroll_failed(&mut self, e: Error) -> Error {
        use arg_proto::transport::ErrorCode as C;
        let fatal = matches!(
            e,
            Error::Protocol(_)
                | Error::Server(C::NotFound | C::SessionExpired | C::Unauthorized | C::Integrity)
        );
        if fatal {
            match std::mem::replace(&mut self.state, State::NoAccount) {
                State::Pending(p) => p.abort(&self.api()),
                other => self.state = other,
            }
        }
        e
    }

    /// `approve_requests()`: the account's open enrollment requests, with tier and
    /// server-reported time and network.
    pub fn approve_requests(&mut self) -> Result<Vec<EnrollmentRequestInfo>, Error> {
        let api = Api(&self.line);
        let State::Unlocked(u) = &mut self.state else {
            return Err(Error::Locked);
        };
        enroll::requests(&api, u)
    }

    /// `approve_begin(id, password)`: a fresh password, then the offer for request `id`
    /// (06 sections 3.4.2 and 3.4.3, step 1).
    pub fn approve_begin(&mut self, id: &str, pw: &str) -> Result<EnrollmentRequestInfo, Error> {
        memory::scrubbed(|| {
            let id = items::parse_id(id)?;
            let api = Api(&self.line);
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            enroll::begin_approval(&self.config, &api, u, &id, pw)
        })
    }

    /// `approve_status(id)`: the six digits to show once the new device has revealed its
    /// nonce. A reveal that does not match its commitment ends the run with `SasMismatch`.
    pub fn approve_status(&mut self, id: &str) -> Result<ApproveProgress, Error> {
        let id = items::parse_id(id)?;
        let api = Api(&self.line);
        let State::Unlocked(u) = &mut self.state else {
            return Err(Error::Locked);
        };
        let r = enroll::approval_status(&api, u, &id);
        if matches!(r, Err(Error::Protocol(_))) {
            enroll::cancel_approval(&api, u, &id);
        }
        r
    }

    /// `approve_confirm(id)`: the user saw "Code accepted" on the new device. Adds it as soon
    /// as its possession signature is there; call again while `WaitingForDevice`.
    pub fn approve_confirm(&mut self, id: &str) -> Result<ApproveProgress, Error> {
        memory::scrubbed(|| {
            let id = items::parse_id(id)?;
            let api = Api(&self.line);
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            let r = enroll::confirm_approval(&self.config, &api, u, &id);
            if matches!(r, Err(Error::Protocol(_))) {
                enroll::cancel_approval(&api, u, &id);
            }
            r
        })
    }

    /// `approve_cancel(id)`: refuses or abandons request `id`.
    pub fn approve_cancel(&mut self, id: &str) -> Result<(), Error> {
        let id = items::parse_id(id)?;
        let api = Api(&self.line);
        let State::Unlocked(u) = &mut self.state else {
            return Err(Error::Locked);
        };
        enroll::cancel_approval(&api, u, &id);
        Ok(())
    }

    /// `lock()`: zeroizes every key (01 section 3.10, Z-5), then ends the session on the
    /// server. Where the app locks by itself it calls [`Gate::lock`] first, which does not wait
    /// for the core.
    pub fn lock(&mut self) {
        let last = memory::scrubbed(|| {
            self.gate.close();
            self.new_kit = None;
            self.clone_alert = self.clone_alert();
            let mut last = Vec::new();
            self.state = match std::mem::replace(&mut self.state, State::NoAccount) {
                State::Unlocked(mut u) => {
                    // 02 section 3.10, step 1: the box is sealed before the keys go.
                    self.quick = self.seal_quick(&u);
                    last.extend(u.session.last_request());
                    State::Locked(Box::new(u.profile.clone()))
                }
                State::SigningUp(_) => State::NoAccount,
                // The kit's keys go; the request continues when the kit is typed again.
                State::Recovering(_) => State::idle(&self.config.data_dir),
                // Locking zeroizes KEK_mp, which ends the run (01 section 3.10).
                State::Pending(p) => {
                    last = p.close();
                    State::NoAccount
                }
                s => s,
            };
            last
        });
        // No key is left, whether or not the server answers.
        self.line.farewell(last);
        self.gate.lift_cut();
    }
}

/// Local and quick unlock (DESIGN sections 4.6 and 5; 02 sections 3.8 to 3.10).
impl Core {
    /// `local_unlock_settings()`: `W`, whether a record exists and how many guesses it allows,
    /// and quick unlock.
    pub fn local_unlock_settings(&self) -> Result<LocalUnlockInfo, Error> {
        let State::Unlocked(u) = &self.state else {
            return Err(Error::Locked);
        };
        let dir = &self.config.data_dir;
        let settings = local::LocalSettings::load(dir);
        let platform = &u.device.platform;
        let record = local::has_record(dir);
        let (guess_limit, tier_c) = match local::kind_for(platform) {
            _ if !record => (GuessLimit::NoRecord, false),
            Some(arg_proto::unlock::ProtectorKind::Tpm) => {
                let da = platform.da_settings().ok();
                if arg_proto::unlock::DaSettings::weak(da.as_ref()) {
                    (GuessLimit::None, true)
                } else {
                    let da = da.ok_or(Error::Internal)?;
                    (
                        GuessLimit::TpmLockout {
                            max_auth_fail: da.max_auth_fail,
                            lockout_interval: da.lockout_interval,
                        },
                        false,
                    )
                }
            }
            Some(arg_proto::unlock::ProtectorKind::ChipAgreement) => {
                if platform.storage() == KeyStorage::SecureEnclave {
                    (GuessLimit::PresenceThenOffline, false)
                } else {
                    (GuessLimit::ChipThenOffline, false)
                }
            }
            Some(arg_proto::unlock::ProtectorKind::Keystore) | None => (GuessLimit::None, true),
        };
        Ok(LocalUnlockInfo {
            window_days: settings.window_days(),
            record,
            tier_c,
            guess_limit,
            quick_unlock: settings.quick,
            quick_available: local::quick_available(platform),
        })
    }

    /// `set_offline_window(days)`: 0 (off) to 30 (02 section 2.9). Off destroys the record at
    /// once; a new value applies to the record from the next online unlock, and a shorter one
    /// also to the current record (02 section 3.9, step 2's `W_current`).
    pub fn set_offline_window(&mut self, days: u32) -> Result<(), Error> {
        let State::Unlocked(u) = &self.state else {
            return Err(Error::Locked);
        };
        if days > 30 {
            return Err(Error::InvalidInput);
        }
        let dir = &self.config.data_dir;
        let mut settings = local::LocalSettings::load(dir);
        settings.window_ms = u64::from(days) * 86_400_000;
        settings.save(dir)?;
        if days == 0 {
            local::destroy(dir, &u.device.platform);
        }
        Ok(())
    }

    /// `set_quick_unlock(on)`: refused where 07 provides no `BK` (02 section 3.10). Off
    /// discards any box.
    pub fn set_quick_unlock(&mut self, on: bool) -> Result<(), Error> {
        let State::Unlocked(u) = &self.state else {
            return Err(Error::Locked);
        };
        if on && !local::quick_available(&u.device.platform) {
            return Err(Error::Unsupported);
        }
        let dir = &self.config.data_dir;
        let mut settings = local::LocalSettings::load(dir);
        settings.quick = on;
        settings.save(dir)?;
        if !on {
            self.discard_quick();
        }
        Ok(())
    }

    /// `quick_unlock()` (02 section 3.10, step 2): user presence opens the box. Success
    /// leaves the device without a session, as after a local unlock. Any failure discards the
    /// box: `QuickUnlockUnavailable`, and the password is needed.
    pub fn quick_unlock(&mut self) -> Result<(), Error> {
        memory::scrubbed(|| {
            let State::Locked(profile) = &self.state else {
                return Err(Error::WrongState);
            };
            let profile = (**profile).clone();
            let unavailable = Error::Protocol(arg_proto::Error::QuickUnlockUnavailable);
            let Some(q) = self.quick.take() else {
                return Err(unavailable);
            };
            let turn = self.gate.turn();
            let platform = self.platform_for(Some(profile.key_storage))?;
            let (g, key) = q.open(&platform, &profile, session::now_ms())?;
            let api = Api(&self.line);
            let u = unlock::offline(&self.config.data_dir, profile, platform, g, key)
                .map_err(|_| unavailable)?
                .enter(&api)?;
            self.opened(turn, u)
        })
    }

    /// `lock_with_password()`: lock and discard the quick-unlock box, so the next unlock needs
    /// the master password (02 section 3.10, step 3).
    pub fn lock_with_password(&mut self) {
        let quick = self.quick.take();
        self.lock();
        if let Some(q) = self.quick.take().or(quick) {
            self.discard_platform_box(q);
        }
    }

    fn discard_quick(&mut self) {
        if let Some(q) = self.quick.take() {
            self.discard_platform_box(q);
        }
    }

    fn discard_platform_box(&self, q: local::QuickBox) {
        let storage = match &self.state {
            State::Locked(p) => Some(p.key_storage),
            State::Unlocked(u) => Some(u.profile.key_storage),
            _ => None,
        };
        if let Ok(p) = self.platform_for(storage) {
            q.discard(&p);
        }
    }

    /// 02 section 3.10, step 1, when the user enabled it, 07 provides `BK`, and the last
    /// password unlock was less than `N` ago: `expires_at = min(last_password_unlock + N,
    /// last_online_unlock + W)`.
    fn seal_quick(&self, u: &Unlocked) -> Option<local::QuickBox> {
        let dir = &self.config.data_dir;
        let settings = local::LocalSettings::load(dir);
        let platform = &u.device.platform;
        let now = session::now_ms();
        let last_pw = self.last_password_unlock?;
        let last_online = local::issued_at(dir)?;
        let expires_at = last_pw
            .saturating_add(local::N_MS)
            .min(last_online.saturating_add(settings.window_ms));
        if !settings.quick || !local::quick_available(platform) || now >= expires_at {
            return None;
        }
        local::seal_quick(platform, &u.profile, &u.ak, now, expires_at).ok()
    }

    /// DESIGN section 4.3: a device that sees a newer generation than its record holds
    /// destroys the record; the next online unlock makes a new one.
    fn follow_generation(&mut self) {
        if let State::Unlocked(u) = &self.state {
            let dir = &self.config.data_dir;
            if local::record_generation(dir).is_some_and(|g| g < u.list.current().generation.get())
            {
                local::destroy(dir, &u.device.platform);
            }
        }
    }

    /// A new record after a password entry that changed the account (02 section 3.8).
    fn refresh_local(&mut self, pw: &str) {
        if let State::Unlocked(u) = &self.state {
            let now = session::now_ms();
            let _ = local::create(
                &self.config.data_dir,
                &u.device.platform,
                &u.profile,
                &u.ak,
                pw,
                now,
            );
            self.last_password_unlock = Some(now);
        }
    }
}

/// The Recovery Kit: replacement on an unlocked device, recovery on a new one, and the
/// requests other devices see (DESIGN section 4.5; 06 sections 3.7, 3.8, 3.10).
impl Core {
    /// `replace_kit()`: a new kit's text, for display and printing; again only after three
    /// failed confirmations. A new call before confirmation draws another kit.
    pub fn replace_kit(&mut self) -> Result<Zeroizing<String>, Error> {
        memory::scrubbed(|| {
            let State::Unlocked(u) = &self.state else {
                return Err(Error::Locked);
            };
            if !self.new_kit.as_ref().is_some_and(|k| !k.is_confirmed()) {
                let avoid: Vec<Id> = u
                    .list
                    .devices
                    .iter()
                    .map(|d| d.record.device_id)
                    .chain(u.list.kits.iter().map(|k| k.record.slot_id))
                    .collect();
                self.new_kit = Some(kit::NewKit::new(u.profile.user_id, &avoid)?);
            }
            self.new_kit.as_mut().ok_or(Error::Internal)?.text()
        })
    }

    /// The positions (from 1) of the three groups `replace_kit_confirm` asks for.
    pub fn replace_kit_challenge(&self) -> Result<[usize; 3], Error> {
        self.new_kit.as_ref().ok_or(Error::WrongState)?.challenge()
    }

    /// `replace_kit_confirm(groups, pw)`: the three groups typed from the new kit; when they
    /// match, the password (fresh, 06 section 3.7) commits the replacement and the vault keys
    /// rotate. Returns whether the groups matched.
    pub fn replace_kit_confirm(&mut self, groups: &[&str], pw: &str) -> Result<bool, Error> {
        memory::scrubbed(|| {
            let api = Api(&self.line);
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            let k = self.new_kit.as_mut().ok_or(Error::WrongState)?;
            if !k.is_confirmed() && !k.confirm(groups)? {
                return Ok(false);
            }
            kit::replace(&self.config, &api, &self.config.data_dir, u, pw, k)
                .map_err(|e| self.on_refusal(e))?;
            self.new_kit = None;
            Ok(true)
        })
    }

    /// `recover_begin(kit_text, pw)` on a device with no account (06 section 3.8): reads the
    /// kit, creates chip keys, proves the password if one is given (a 24-hour waiting period
    /// instead of 48), and opens the request, or continues this device's earlier one.
    pub fn recover_begin(
        &mut self,
        kit_text: &str,
        pw: Option<&str>,
    ) -> Result<RecoverProgress, Error> {
        memory::scrubbed(|| {
            if !matches!(
                self.state,
                State::NoAccount | State::Wiped(_) | State::Recovering(_) | State::Unanswered(_)
            ) {
                return Err(Error::WrongState);
            }
            let platform = self.platform_for(None)?;
            let api = Api(&self.line);
            let mut r = recover::Recovering::begin(
                &self.config,
                &api,
                &self.config.data_dir,
                platform,
                kit_text,
                pw,
            )?;
            let p = r.status(&self.config, &api)?;
            self.start_afresh();
            self.state = State::Recovering(Box::new(r));
            Ok(p)
        })
    }

    /// `recover_status()`: the waiting period's end, or whether the request was cancelled.
    pub fn recover_status(&mut self) -> Result<RecoverProgress, Error> {
        let api = Api(&self.line);
        match &mut self.state {
            State::Recovering(r) => r.status(&self.config, &api),
            State::Unanswered(_) => Ok(RecoverProgress::UNANSWERED),
            _ => Err(Error::WrongState),
        }
    }

    /// `recover_kit()`: the new kit's text (06 section 3.10, step 2).
    pub fn recover_kit(&mut self) -> Result<Zeroizing<String>, Error> {
        memory::scrubbed(|| match &mut self.state {
            State::Recovering(r) => r.new_kit()?.text(),
            _ => Err(Error::WrongState),
        })
    }

    /// The positions (from 1) of the three groups `recover_confirm_kit` asks for.
    pub fn recover_kit_challenge(&mut self) -> Result<[usize; 3], Error> {
        match &mut self.state {
            State::Recovering(r) => r.new_kit()?.challenge(),
            _ => Err(Error::WrongState),
        }
    }

    /// `recover_confirm_kit(groups)`: the three groups typed from the new kit.
    pub fn recover_confirm_kit(&mut self, groups: &[&str]) -> Result<bool, Error> {
        memory::scrubbed(|| match &mut self.state {
            State::Recovering(r) => r.new_kit()?.confirm(groups),
            _ => Err(Error::WrongState),
        })
    }

    /// `recover_finish(pw)` after the end time, with the new kit confirmed (06 section 3.10):
    /// any password that passes the policy, the old one included (M2-07). The account ends
    /// with this device as its only one, a new generation and the new kit; this device is
    /// unlocked. While the state is [`RecoverState::Unanswered`], `pw` is the password chosen
    /// then; `NotRecovered` says that the step had not gone through and the kit is needed.
    pub fn recover_finish(&mut self, pw: &str) -> Result<(), Error> {
        memory::scrubbed(|| {
            let turn = self.gate.turn();
            let platform = match &self.state {
                State::Unanswered(last) => Some(self.platform_for(Some(last.key_storage()))?),
                _ => None,
            };
            let api = Api(&self.line);
            let dir = &self.config.data_dir;
            let finished = match &mut self.state {
                State::Recovering(r) => {
                    policy::enforce(pw, None, self.breach.as_deref())?;
                    r.finish(&self.config, &api, dir, pw)
                }
                State::Unanswered(last) => {
                    let platform = platform.ok_or(Error::Internal)?;
                    last.finish(&self.config, &api, dir, platform, pw)
                        .and_then(|u| u.ok_or(Error::NotRecovered))
                }
                _ => return Err(Error::WrongState),
            };
            let u = match finished {
                Ok(u) => u,
                Err(Error::NotRecovered) => {
                    let last = std::mem::replace(&mut self.state, State::NoAccount);
                    if let State::Unanswered(last) = last {
                        last.forget(dir)?;
                    }
                    return Err(Error::NotRecovered);
                }
                Err(e) => {
                    // Committed but not unlocked: this is the account's device now, locked.
                    if let Ok(Some(p)) = Profile::load(dir) {
                        self.state = State::Locked(Box::new(p));
                    }
                    return Err(e);
                }
            };
            done_even_if_locked(self.opened(turn, u))?;
            self.refresh_local(pw);
            Ok(())
        })
    }

    /// `recover_cancel()`: cancels this device's request with the kit and forgets it. While the
    /// state is [`RecoverState::Unanswered`] there is nothing to cancel, and the user can type a
    /// kit instead.
    pub fn recover_cancel(&mut self) -> Result<(), Error> {
        match &self.state {
            State::Recovering(r) if !r.is_unanswered() => {}
            State::Recovering(_) | State::Unanswered(_) => {
                self.state = State::NoAccount;
                return Ok(());
            }
            _ => return Err(Error::WrongState),
        }
        let State::Recovering(r) = std::mem::replace(&mut self.state, State::NoAccount) else {
            return Err(Error::Internal);
        };
        r.cancel(&self.config, &Api(&self.line), &self.config.data_dir)
    }

    /// `recovery_requests()`: the account's recovery requests whose opens verify.
    pub fn recovery_requests(&mut self) -> Result<Vec<RecoveryRequestInfo>, Error> {
        let api = Api(&self.line);
        let State::Unlocked(u) = &mut self.state else {
            return Err(Error::Locked);
        };
        recover::requests(&api, u).map_err(|e| self.on_refusal(e))
    }

    /// `cancel_recovery(id, pw)`: cancels an open request after a fresh password. If the kit
    /// opened it, replace the kit next.
    pub fn cancel_recovery(&mut self, id: &str, pw: &str) -> Result<(), Error> {
        memory::scrubbed(|| {
            let id = items::parse_id(id)?;
            let api = Api(&self.line);
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            recover::cancel_request(&self.config, &api, u, &id, pw).map_err(|e| self.on_refusal(e))
        })
    }
}

/// Devices, removal and push (DESIGN sections 4.3, 4.7 and 5).
impl Core {
    /// 02 section 3.2, C5, and 06 section 3.5, step 6: refreshes this device's own list and,
    /// if it shows this device removed, wipes (06 section 3.14) and returns `DeviceRemoved`.
    /// Never on the server's word: only the verified list decides.
    fn verify_removal(&mut self) -> Result<(), Error> {
        let api = Api(&self.line);
        let State::Unlocked(u) = &mut self.state else {
            return Ok(());
        };
        if let Some(r) = revoke::refresh(&api, u)? {
            self.gate.close();
            if let State::Unlocked(u) = std::mem::replace(&mut self.state, State::Wiped(r.clone()))
            {
                revoke::wipe(&self.config.data_dir, u, &r);
            }
            return Err(Error::DeviceRemoved);
        }
        Ok(())
    }

    /// After a server refusal of this device: verify the own list first (02 section 3.2, C5).
    fn on_refusal(&mut self, e: Error) -> Error {
        match e {
            Error::Server(ErrorCode::DeviceNotActive) => self.verify_removal().err().unwrap_or(e),
            e => e,
        }
    }

    /// `devices()`: the account's active devices, after refreshing the list.
    pub fn devices(&mut self) -> Result<Vec<DeviceInfo>, Error> {
        memory::scrubbed(|| {
            self.verify_removal().map_err(|e| self.on_refusal(e))?;
            let State::Unlocked(u) = &self.state else {
                return Err(Error::Locked);
            };
            Ok(revoke::devices(u))
        })
    }

    /// `rename_device(id, name)`: gives one of the account's devices a name that all of them
    /// show (05 section 2.2, rule 8). An empty one takes it back.
    pub fn rename_device(&mut self, id: &str, name: &str) -> Result<(), Error> {
        memory::scrubbed(|| {
            let device = items::parse_id(id)?;
            let name = names::check(name)?;
            // What the other devices wrote comes first, so that this adds to it.
            if matches!(&self.state, State::Unlocked(u) if !u.session.is_offline()) {
                self.sync().map(drop).or_else(vault::queued_anyway)?;
            }
            let State::Unlocked(u) = &self.state else {
                return Err(Error::Locked);
            };
            let devices = u.list.devices.iter();
            let devices: BTreeMap<Id, bool> = devices
                .map(|d| (d.record.device_id, d.removed_seq.is_none()))
                .collect();
            if devices.get(&device) != Some(&true) {
                return Err(Error::NotFound);
            }
            let first = u.first_vault();
            self.write_vault(&first, |env, v| names::give(env, v, device, name, &devices))
        })
    }

    /// `removal_preview(id)`: the devices that removing `id` takes with it for "lost" and
    /// "compromised", and whether the Recovery Kit came from them (06 section 3.5, step 0).
    pub fn removal_preview(&mut self, id: &str) -> Result<RemovalPreview, Error> {
        memory::scrubbed(|| {
            let target = items::parse_id(id)?;
            let api = Api(&self.line);
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            revoke::preview(&api, u, &target)
        })
    }

    /// `remove_device(id, reason, used_unlocked, password, new_password)` (06 section 3.5):
    /// the removal, a fence notice to each vault, then generation `n+1` with a re-registration
    /// (a password change with `new_password`) and the vault keys rotated.
    /// Removing this device itself wipes it.
    pub fn remove_device(
        &mut self,
        id: &str,
        reason: RemoveReason,
        used_unlocked: bool,
        pw: &str,
        new_pw: Option<&str>,
    ) -> Result<RemovalOutcome, Error> {
        memory::scrubbed(|| {
            let target = items::parse_id(id)?;
            let api = Api(&self.line);
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            if let Some(n) = new_pw {
                policy::enforce(n, Some(u.profile.email.as_str()), self.breach.as_deref())?;
            }
            let me = u.profile.device_id;
            let out = revoke::remove(
                &self.config,
                &api,
                &self.config.data_dir,
                u,
                &target,
                reason,
                used_unlocked,
                pw,
                new_pw,
            )
            .map_err(|e| self.on_refusal(e))?;
            if target == me {
                let r = Removal {
                    by: me.to_string(),
                    at: session::now_ms(),
                    recovery: false,
                };
                self.gate.close();
                if let State::Unlocked(u) =
                    std::mem::replace(&mut self.state, State::Wiped(r.clone()))
                {
                    revoke::wipe(&self.config.data_dir, u, &r);
                }
            }
            Ok(out)
        })
    }

    /// `notices()` (06 section 3.15): from the verified list and recovery requests, plus the
    /// server's alerts, labelled server-reported. Offline, the list as last verified.
    pub fn notices(&mut self) -> Result<Vec<Notice>, Error> {
        memory::scrubbed(|| {
            if matches!(&self.state, State::Unlocked(u) if !u.session.is_offline()) {
                self.verify_removal().map_err(|e| self.on_refusal(e))?;
                // The app calls this every minute: a held log, or content the server left out,
                // is asked for again, so that the user learns of data withheld for a day even if
                // nothing else syncs. So is a vault that the connection closed.
                if let State::Unlocked(u) = &self.state {
                    let (waiting, closed) = (u.waiting_vaults(), u.vaults.may_return());
                    if !waiting.is_empty() {
                        let _ = self.sync_vaults(&waiting);
                    }
                    if closed {
                        let _ = self.find_vaults();
                    }
                }
            }
            let api = Api(&self.line);
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            notices::list(&api, u).map_err(|e| self.on_refusal(e))
        })
    }

    /// `export(pw, path)` (05 section 3.17; DESIGN section 4.8): after a fresh password, the live
    /// items of the user's open vaults at their current versions, written to `path`, which the
    /// user chose in the system dialog. Arg does not protect the file; the app says so, and how
    /// much is not in it ([`ExportSummary`]).
    pub fn export(&mut self, pw: &str, path: &Path) -> Result<ExportSummary, Error> {
        memory::scrubbed(|| {
            let api = Api(&self.line);
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            let r = (|| {
                if u.session.is_offline() {
                    return Err(Error::Unreachable);
                }
                let (full, input) = generation::fresh_login(&self.config, &api, u, pw)?;
                drop(input);
                full.end(&api);
                // Rule 2: the current versions.
                for id in u.own_vaults() {
                    u.with(&api, &id, |env, v| {
                        v.pull(env)?;
                        // A backup without the hidden items would look whole.
                        let whole = v.is_complete();
                        let missing = Error::Protocol(arg_proto::Error::BlobMissing);
                        whole.then_some(()).ok_or(missing)
                    })?;
                }
                // Nothing is written once a lock was asked for.
                if !self.gate.is_open() {
                    return Err(Error::Locked);
                }
                let mut items = Vec::new();
                let mut fill_only = 0;
                let first = u.first_vault();
                for (vault_id, vault) in u.vaults.confirmed() {
                    for (id, r) in vault.shown() {
                        // Rule 2: what the user may only fill stays here.
                        if vault.require(id, Permission::View).is_err() {
                            fill_only += 1;
                            continue;
                        }
                        let r = ItemRecordV1::from_bytes(r)?;
                        if *vault_id != first || !names::is_names(&r) {
                            items.push((*id, r));
                        }
                    }
                }
                let text = export::render(&mut items, session::now_ms());
                export::write(path, &text)?;
                Ok(ExportSummary {
                    items: items.len(),
                    fill_only,
                    vaults_left_out: u.vaults.shut(),
                })
            })();
            r.map_err(|e| self.on_refusal(e))
        })
    }

    /// `delete_account(pw)` (06 section 3.17): removes the other devices, deletes the account
    /// on the server, and wipes this device, which returns to the no-account phase. The app
    /// offers [`Core::export`] first and says that the deletion is final.
    pub fn delete_account(&mut self, pw: &str) -> Result<(), Error> {
        memory::scrubbed(|| {
            let api = Api(&self.line);
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            let r = deletion::delete(&self.config, &api, u, pw);
            r.map_err(|e| self.on_refusal(e))?;
            // Step 6.
            self.gate.close();
            self.last_password_unlock = None;
            if let State::Unlocked(u) = std::mem::replace(&mut self.state, State::NoAccount) {
                revoke::erase(&self.config.data_dir, u);
            }
            Ok(())
        })
    }

    /// `push_request()`: the authenticated `GET /v1/push` for the app to hold open while
    /// unlocked (DESIGN section 4.7). Open it before the next command, since it carries the
    /// session's next sequence number. Pass each event's data to [`Core::on_push`], and
    /// `None` when the stream ends; then ask for a new one.
    pub fn push_request(&mut self) -> Result<Request, Error> {
        let State::Unlocked(u) = &mut self.state else {
            return Err(Error::Locked);
        };
        u.session.request("GET", "/v1/push", Vec::new(), None)
    }

    /// Opens the push stream: `open` sends the request and returns the stream. A lock ends the
    /// wait for it as it ends other requests; a stream that comes later is dropped.
    pub fn open_push<T: Send + 'static>(
        &mut self,
        open: impl FnOnce(Request) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let request = self.push_request()?;
        self.line.run(move || open(request))
    }

    /// `on_push(data)`: an event's data (a hex `PushMessage`), or `None` when the stream
    /// ended. A push is never trusted: it only prompts a vault sync, a refresh of this
    /// device's own list, and an answer to a wrap request (06 section 3.4.7). A removed device
    /// is answered `DeviceNotActive`, verifies its own list and wipes (06 section 3.5, step 6):
    /// `DeviceRemoved`.
    pub fn on_push(&mut self, data: Option<&str>) -> Result<(), Error> {
        memory::scrubbed(|| {
            let State::Unlocked(u) = &self.state else {
                return Ok(());
            };
            let msg = data
                .and_then(transport::unhex)
                .and_then(|b| PushMessage::from_bytes(&b).ok());
            // A push about one vault prompts a sync of that one. If this device does not know it,
            // or missed pushes, it looks for new ones too.
            let vault = match &msg {
                Some(m) if m.kind == PushKind::Vault => m.subject,
                _ => None,
            };
            let synced = match vault {
                Some(id) if u.vaults.get(&id).is_ok() => self.sync_vaults(&[id]),
                _ => self.sync_all(vault.is_some() || data.is_none()),
            };
            let synced = synced.map_err(|e| self.on_refusal(e));
            if let Err(e @ (Error::Unreachable | Error::DeviceRemoved)) = synced {
                return Err(e);
            }
            // The list decides even if the server did not refuse this device, and even if the
            // vault's log stopped.
            self.verify_removal()?;
            self.follow_generation();
            if let Some(PushMessage {
                kind: PushKind::Wraps,
                subject: Some(device),
                seq,
                ..
            }) = msg
            {
                let api = Api(&self.line);
                if let (State::Unlocked(u), Ok(g)) = (&mut self.state, u32::try_from(seq)) {
                    // Best effort: a request that does not apply is ignored.
                    let _ = generation::answer_wrap_request(&api, u, &device, g);
                }
            }
            synced.map(|_| ())
        })
    }
}

/// The vault, item, generator, policy, import, clipboard and auto-lock commands (DESIGN
/// section 5).
impl Core {
    /// The unlocked account, to read from. `Locked` also after [`Gate::lock`]: this core's own
    /// lock is then only a matter of time.
    fn account(&self) -> Result<&Unlocked, Error> {
        match &self.state {
            State::Unlocked(u) if self.gate.is_open() => Ok(u),
            _ => Err(Error::Locked),
        }
    }

    fn with_vault<T>(
        &mut self,
        id: &Id,
        f: impl FnOnce(&mut Env<'_>, &mut Vault) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.account()?;
        let api = Api(&self.line);
        let State::Unlocked(u) = &mut self.state else {
            return Err(Error::Locked);
        };
        let done = u.with(&api, id, f);
        // An import can queue thousands of writes, for which the comparison is slow.
        #[cfg(debug_assertions)]
        if let Ok(vault) = u.vaults.get(id) {
            assert!(
                vault.queued() > 100 || self.gate.is_in_step(vault),
                "the fill channel sees another vault"
            );
        }
        done
    }

    /// [`Core::with_vault`] for a command about the item that the user's window calls `name`
    /// ([`Unlocked::item_name`]).
    fn with_item<T>(
        &mut self,
        name: &str,
        f: impl FnOnce(&mut Env<'_>, &mut Vault, Id) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let (vault, item) = self.account()?.item_named(name)?;
        self.with_vault(&vault, |env, v| f(env, v, item))
    }

    /// A change that a connected browser asked for ([`Reply::Change`]; 08 section 3.7, step 7).
    /// The cache has stored it when this returns. It does not wait for the server: call
    /// [`Core::sync`] once the answer is sent. An error ends the connection without an answer.
    pub fn change(&mut self, change: Change) -> Result<Answer, Error> {
        memory::scrubbed(|| {
            let (gate, ticket) = (self.gate.clone(), change.ticket);
            let vault = change.vault();
            self.with_vault(&vault, |env, v| {
                let (line, settles) = (change.line(), change.settles);
                let answer = gate.change(&ticket, line, settles, |view, row| {
                    change.store(view, v, env, row)
                })?;
                v.publish(env);
                Ok(answer)
            })
        })
    }

    /// Marks an item as one that the user may only fill, until the next lock. Such items come
    /// with M4; the tests of docs/m3/DESIGN.md section 6 need one now.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn mark_fill_only(&mut self, id: &str) -> Result<(), Error> {
        self.with_item(id, |env, v, id| {
            v.mark_fill_only(id);
            v.publish(env);
            Ok(())
        })
    }

    /// Pull, rebase and push in some vaults. An entry that names data this device has not
    /// verified holds the log: this account's device list is refreshed, and the pull resumes (05
    /// section 3.5, step 4). `Pending` if the log is still held. What is wrong with one vault
    /// does not keep the others back, and is returned at the end.
    fn sync_vaults(&mut self, vaults: &[Id]) -> Result<SyncState, Error> {
        let sync = |c: &mut Self, vaults: &[Id]| -> Result<Failed, Error> {
            c.account()?;
            let api = Api(&c.line);
            let State::Unlocked(u) = &mut c.state else {
                return Err(Error::Locked);
            };
            u.each(&api, vaults, |env, v| v.sync_now(env))
        };
        let mut failed = sync(self, vaults)?;
        let held = failed.held();
        if !held.is_empty() {
            self.verify_removal()?;
            failed = failed.without(&held).and(sync(self, &held)?);
        }
        failed.result()?;
        Ok(self.account()?.vaults.sync())
    }

    /// [`Core::sync_vaults`] for all open ones. `find`: looks for new ones too.
    fn sync_all(&mut self, find: bool) -> Result<SyncState, Error> {
        let open = self.account()?.open_vaults();
        let synced = self.sync_vaults(&open);
        if let Err(e) = &synced
            && !vaults::of_one_vault(e)
        {
            return synced;
        }
        if find {
            let found = self.find_vaults();
            synced?;
            found?;
            return Ok(self.account()?.vaults.sync());
        }
        synced
    }

    /// Looks for vaults that another device of the user's created, and for those that the
    /// connection closed.
    fn find_vaults(&mut self) -> Result<(), Error> {
        self.account()?;
        let api = Api(&self.line);
        let State::Unlocked(u) = &mut self.state else {
            return Err(Error::Locked);
        };
        let found = u.find_vaults(&api);
        if matches!(found, Err(Error::Protocol(_))) {
            // The device list did not verify, above all because this device is not in it.
            self.verify_removal()?;
        }
        found
    }

    /// [`Core::with_vault`] for a write, which `f` queues. If the vault's log is held, tries to
    /// resume it; the write waits either way.
    fn write_vault<T>(
        &mut self,
        id: &Id,
        f: impl FnOnce(&mut Env<'_>, &mut Vault) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let done = self.with_vault(id, f)?;
        if matches!(&self.state, State::Unlocked(u) if u.is_held(id))
            && self.sync_vaults(&[*id]) == Err(Error::DeviceRemoved)
        {
            return Err(Error::DeviceRemoved);
        }
        Ok(done)
    }

    /// [`Core::write_vault`] for an item ([`Core::with_item`]).
    fn write_item<T>(
        &mut self,
        name: &str,
        f: impl FnOnce(&mut Env<'_>, &mut Vault, Id) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let (vault, item) = self.account()?.item_named(name)?;
        self.write_vault(&vault, |env, v| f(env, v, item))
    }

    fn record(vault: &Vault, id: &Id) -> Result<ItemRecordV1, Error> {
        let r = vault.content(id).ok_or(Error::NotFound)?;
        Ok(ItemRecordV1::from_bytes(r)?)
    }

    /// `list_items(query)`: live items whose title, user name, URL or tag contains `query`
    /// (case-insensitive), or the trash with `deleted`. Sorted by title. Of all vaults that are
    /// open and confirmed.
    pub fn list_items(&mut self, query: &str, deleted: bool) -> Result<Vec<ItemSummary>, Error> {
        memory::scrubbed(|| {
            let u = self.account()?;
            Self::list(u, u.vaults.confirmed(), query, deleted)
        })
    }

    /// [`Core::list_items`] of one vault, which may be unconfirmed: the user looks at it before
    /// they confirm it.
    pub fn list_vault(
        &mut self,
        vault: &str,
        query: &str,
        deleted: bool,
    ) -> Result<Vec<ItemSummary>, Error> {
        memory::scrubbed(|| {
            let id = items::parse_id(vault)?;
            let u = self.account()?;
            Self::list(u, [(&id, u.vaults.get(&id)?)].into_iter(), query, deleted)
        })
    }

    fn list<'a>(
        u: &Unlocked,
        vaults: impl Iterator<Item = (&'a Id, &'a Vault)>,
        query: &str,
        deleted: bool,
    ) -> Result<Vec<ItemSummary>, Error> {
        let first = u.first_vault();
        let mut out = Vec::new();
        for (vault, v) in vaults {
            for id in v.ids() {
                if v.is_live(id) == deleted {
                    continue;
                }
                let r = Self::record(v, id)?;
                let names = *vault == first && names::is_names(&r);
                if items::matches(&r, query) && !names {
                    let name = u.item_name(vault, id);
                    let conflicted = v.is_conflicted(id);
                    out.push(items::summary(name, vault, &r, deleted, conflicted));
                }
            }
        }
        out.sort_by_key(|s| s.title.to_lowercase());
        Ok(out)
    }

    /// `get_item(id)`: the item, with every secret field replaced by a "present" flag.
    pub fn get_item(&mut self, id: &str) -> Result<ItemView, Error> {
        memory::scrubbed(|| {
            let u = self.account()?;
            let (vault, id) = u.item_named(id)?;
            let v = u.vaults.get(&vault)?;
            Ok(items::view(
                u.item_name(&vault, &id),
                v.view_version(&id),
                &Self::record(v, &id)?,
                !v.is_live(&id),
                v.is_conflicted(&id),
                v.is_held(&id),
            ))
        })
    }

    /// `reveal_field(id, field)`: one value, after an explicit user action.
    pub fn reveal_field(&mut self, id: &str, field: Field) -> Result<Zeroizing<String>, Error> {
        memory::scrubbed(|| {
            self.with_item(id, |_, v, id| {
                v.require(&id, Permission::View)?;
                items::field(&Self::record(v, &id)?, field, unix_secs())
            })
        })
    }

    /// `copy_field(id, field)`: the core writes the clipboard and clears it after the set
    /// time if it still holds the value (DESIGN section 4.7).
    pub fn copy_field(&mut self, id: &str, field: Field) -> Result<(), Error> {
        memory::scrubbed(|| {
            let value = self.reveal_field(id, field)?;
            self.gate.guard().copy(&value, Instant::now()).map(|_| ())
        })
    }

    /// `totp_code(id)`: the code and the seconds it stays valid.
    pub fn totp_code(&mut self, id: &str) -> Result<(Zeroizing<String>, u32), Error> {
        memory::scrubbed(|| {
            self.with_item(id, |_, v, id| {
                v.require(&id, Permission::View)?;
                let r = Self::record(v, &id)?;
                totp::code(items::totp_params(&r).ok_or(Error::NotFound)?, unix_secs())
            })
        })
    }

    /// `save_item(draft)`: creates or updates an item; returns its id and version. A write the
    /// server cannot take now stays queued (05 section 3.8) and still returns.
    pub fn save_item(&mut self, draft: &ItemDraft) -> Result<(String, u64), Error> {
        memory::scrubbed(|| {
            let u = self.account()?;
            let (vault, item) = match (&draft.id, &draft.vault) {
                (Some(name), _) => u.item_named(name).map(|(v, i)| (v, Some(i)))?,
                (None, Some(vault)) => (items::parse_id(vault)?, None),
                (None, None) => (u.first_vault(), None),
            };
            let (id, version) = self.write_vault(&vault, |env, v| {
                let (id, old, kind, base) = match item {
                    None => (crate::rng::id()?, None, VaultEntryType::CreateItem, 0),
                    Some(id) => {
                        v.require(&id, Permission::Edit)?;
                        if !v.is_live(&id) {
                            return Err(Error::Protocol(arg_proto::Error::ItemStateInvalid));
                        }
                        let cur = v.view_version(&id);
                        if draft.base_version == 0 || draft.base_version > cur {
                            return Err(Error::InvalidInput);
                        }
                        (
                            id,
                            Some(Self::record(v, &id)?),
                            VaultEntryType::UpdateItem,
                            draft.base_version,
                        )
                    }
                };
                let r = items::build(draft, old.as_ref())?;
                let version = v.write(env, id, kind, base, Some(&items::encode(&r)))?;
                Ok((id, version))
            })?;
            Ok((self.account()?.item_name(&vault, &id), version))
        })
    }

    /// `move_item(id, vault)` (05 section 3.12): creates the item in another vault, and when the
    /// server has it there, deletes it in this one. Returns its new id. Its history stays behind,
    /// in the trash. If the connection fails in between, a copy may remain, and nothing is lost.
    pub fn move_item(&mut self, id: &str, vault: &str) -> Result<String, Error> {
        memory::scrubbed(|| {
            let target = items::parse_id(vault)?;
            let u = self.account()?;
            let (source, item) = u.item_named(id)?;
            if source == target {
                return Err(Error::InvalidInput);
            }
            let is_first = source == u.first_vault();
            // The newest content moves.
            let synced = self.sync_vaults(&[source, target]);
            synced.map_err(|e| self.on_refusal(e))?;
            let mut record = self.with_vault(&source, |_, v| {
                v.writable()?;
                v.require(&item, Permission::Edit)?;
                if !v.is_live(&item) {
                    return Err(Error::Protocol(arg_proto::Error::ItemStateInvalid));
                }
                if v.is_held(&item) {
                    return Err(Error::Conflict);
                }
                let r = Self::record(v, &item)?;
                let names = is_first && names::is_names(&r);
                (!names).then_some(r).ok_or(Error::NotFound)
            })?;
            record.moved_from = Some(ItemOrigin {
                vault_id: source,
                item_id: item,
            });
            let new = crate::rng::id()?;
            let record = items::encode(&record);
            let there = self.write_vault(&target, |env, v| {
                v.write(env, new, VaultEntryType::CreateItem, 0, Some(&record))?;
                v.is_committed_or_withdraw(env, new)
            })?;
            if !there {
                return Err(Error::Unreachable);
            }
            self.write_vault(&source, |env, v| {
                let base = v.view_version(&item);
                v.write(env, item, VaultEntryType::DeleteItem, base, None)
            })?;
            Ok(self.account()?.item_name(&target, &new))
        })
    }

    /// `delete_item(id)`: moves the item to the trash (a tombstone; history stays).
    pub fn delete_item(&mut self, id: &str) -> Result<u64, Error> {
        memory::scrubbed(|| {
            self.write_item(id, |env, v, id| {
                v.require(&id, Permission::Edit)?;
                if !v.is_live(&id) {
                    return Err(Error::Protocol(arg_proto::Error::ItemStateInvalid));
                }
                let base = v.view_version(&id);
                v.write(env, id, VaultEntryType::DeleteItem, base, None)
            })
        })
    }

    /// `restore_item(id)`: brings an item back from the trash with its last content. For an
    /// item whose edit waits because it was deleted elsewhere, this keeps the edit.
    pub fn restore_item(&mut self, id: &str) -> Result<u64, Error> {
        memory::scrubbed(|| {
            self.write_item(id, |env, v, id| {
                v.require(&id, Permission::Edit)?;
                if v.is_held(&id) {
                    v.resolve(env, id, true)?;
                    return Ok(v.view_version(&id));
                }
                if v.is_live(&id) {
                    return Err(Error::Protocol(arg_proto::Error::ItemStateInvalid));
                }
                let r = v.content(&id).ok_or(Error::NotFound)?.clone();
                let base = v.view_version(&id);
                v.write(env, id, VaultEntryType::RestoreItem, base, Some(&r[..]))
            })
        })
    }

    /// Resolves a write that waits for the user (05 section 3.7): `keep` pushes it, otherwise
    /// it is dropped. If none waits, dismisses the item's conflict mark.
    pub fn resolve_conflict(&mut self, id: &str, keep: bool) -> Result<(), Error> {
        memory::scrubbed(|| {
            self.write_item(id, |env, v, id| {
                v.require(&id, Permission::Edit)?;
                v.resolve(env, id, keep)
            })
        })
    }

    /// `item_history(id)`: the 32 newest content versions, newest first (05 section 3.9).
    pub fn item_history(&mut self, id: &str) -> Result<Vec<HistoryEntry>, Error> {
        memory::scrubbed(|| {
            self.with_item(id, |env, v, id| {
                v.require(&id, Permission::View)?;
                let it = v.state.items.get(&id).ok_or(Error::NotFound)?;
                let newest = it.newest_content().item_version;
                let mut out = Vec::new();
                for x in it.versions.iter().rev().take(vault::HISTORY_KEEP) {
                    out.push(HistoryEntry {
                        version: x.item_version,
                        created_at: x.created_at,
                        current: x.item_version == newest && it.live,
                        available: v.has_blob(env.cache, &x.blob_hash)?,
                    });
                }
                Ok(out)
            })
        })
    }

    /// `restore_version(id, version)`: writes an older version's content as the newest.
    pub fn restore_version(&mut self, id: &str, version: u64) -> Result<u64, Error> {
        memory::scrubbed(|| {
            self.write_item(id, |env, v, id| {
                v.require(&id, Permission::Edit)?;
                let r = v.read_version(env.cache, id, version)?;
                let base = v.view_version(&id);
                let kind = if v.is_live(&id) {
                    VaultEntryType::UpdateItem
                } else {
                    VaultEntryType::RestoreItem
                };
                v.write(env, id, kind, base, Some(&r[..]))
            })
        })
    }

    /// The first vault's name (05 section 2.6).
    pub fn vault_name(&mut self) -> Result<String, Error> {
        memory::scrubbed(|| {
            let u = self.account()?;
            u.vaults.get(&u.first_vault())?.name()
        })
    }

    /// `vaults()`: the user's vaults, the first one first, with what is wrong with any of them.
    pub fn vaults(&mut self) -> Result<Vec<VaultInfo>, Error> {
        memory::scrubbed(|| Ok(self.account()?.vault_infos()))
    }

    /// `create_vault(name)` (05 section 3.1): a further personal vault, with a name of 1 to 64
    /// characters. Returns its id. Needs the server.
    pub fn create_vault(&mut self, name: &str) -> Result<String, Error> {
        memory::scrubbed(|| {
            let name = vaults::check_name(name)?;
            self.verify_removal().map_err(|e| self.on_refusal(e))?;
            let api = Api(&self.line);
            let State::Unlocked(u) = &mut self.state else {
                return Err(Error::Locked);
            };
            let made = u.create_vault(&api, name);
            made.map(|id| id.to_string())
                .map_err(|e| self.on_refusal(e))
        })
    }

    /// `rename_vault(id, name)`. Needs the server.
    pub fn rename_vault(&mut self, id: &str, name: &str) -> Result<(), Error> {
        memory::scrubbed(|| {
            let id = items::parse_id(id)?;
            let name = vaults::check_name(name)?;
            let renamed = self.with_vault(&id, |env, v| v.rename(env, name));
            renamed.map_err(|e| self.on_refusal(e))
        })
    }

    /// `confirm_vault(id)` (05 section 3.16): the user has seen that a removed device created the
    /// vault, and keeps it. Needs the server. Nothing happens if the vault is confirmed.
    pub fn confirm_vault(&mut self, id: &str) -> Result<(), Error> {
        memory::scrubbed(|| {
            let id = items::parse_id(id)?;
            self.verify_removal().map_err(|e| self.on_refusal(e))?;
            let confirmed = self.with_vault(&id, |env, v| match v.confirmed {
                true => Ok(()),
                false => v.confirm(env),
            });
            confirmed.map_err(|e| self.on_refusal(e))?;
            let stands = self.account()?.vaults.get(&id)?.confirmed;
            stands.then_some(()).ok_or(Error::Internal)
        })
    }

    /// Pulls and pushes now (05 sections 3.5 and 3.6) in every vault, and looks for new ones
    /// (3.16). An error of one vault is returned when the others are done.
    pub fn sync(&mut self) -> Result<SyncState, Error> {
        memory::scrubbed(|| {
            let r = self.sync_all(true).map_err(|e| self.on_refusal(e));
            self.follow_generation();
            r
        })
    }

    /// [`Core::sync`] at a given time (ms since 1970), for tests of [`SyncProblem`].
    pub fn sync_at(&mut self, now_ms: u64) -> Result<SyncState, Error> {
        let clock = |c: &mut Self, at| {
            if let State::Unlocked(u) = &mut c.state {
                u.held.at = at;
            }
        };
        clock(self, Some(now_ms));
        let r = self.sync();
        clock(self, None);
        r
    }

    /// `generate(options)`: a password or passphrase, and its strength in bits.
    pub fn generate(&self, options: &GeneratorOptions) -> Result<(Zeroizing<String>, f64), Error> {
        memory::scrubbed(|| generator::generate(options))
    }

    /// `check_password(pw)`: the master-password policy's estimate and breach check.
    pub fn check_password(&self, pw: &str) -> PasswordCheck {
        memory::scrubbed(|| {
            let email = match &self.state {
                State::SigningUp(d) => Some(d.email().to_string()),
                _ => None,
            };
            policy::check(pw, email.as_deref(), self.breach.as_deref())
        })
    }

    /// `import(format)`: the app passes the file the user picked in the system dialog. The
    /// core reads it; nothing of it reaches the UI but the summary. The file stays
    /// unencrypted on disk, which the UI then tells the user (DESIGN section 4.9, step 5).
    pub fn import(&mut self, format: ImportFormat, path: &Path) -> Result<ImportSummary, Error> {
        memory::scrubbed(|| {
            let (records, mut summary) = import::read(path, format)?;
            let first = self.account()?.first_vault();
            self.write_vault(&first, |env, v| {
                let encoded: Vec<_> = records.iter().map(items::encode).collect();
                summary.imported = v.create_many(env, &encoded)?;
                Ok(summary)
            })
        })
    }

    /// `settings_get()`.
    pub fn settings_get(&self) -> Settings {
        self.gate.guard().settings
    }

    /// `settings_set(values)`: refused outside the bounds of [`Settings`].
    pub fn settings_set(&mut self, s: Settings) -> Result<(), Error> {
        s.save(&self.config.data_dir)?;
        self.gate.guard().settings = s;
        Ok(())
    }

    /// Input to Arg's window: restarts the idle timer.
    pub fn note_activity(&mut self) {
        self.gate.note_activity();
    }

    /// A lock trigger from the system (DESIGN section 4.6), after [`Gate::lock`].
    pub fn system_event(&mut self, e: SystemEvent) {
        memory::scrubbed(|| {
            self.lock();
            // 02 section 3.10: the box goes at exit, with its `BK`, which would otherwise stay
            // in the chip with nothing to open.
            if e == SystemEvent::Quit {
                self.discard_quick();
            }
        })
    }

    /// Runs the timers and locks when the idle timer asks for it. The app uses [`Gate::tick`],
    /// which does not wait for the core.
    pub fn tick(&mut self) {
        self.tick_at(Instant::now());
    }

    /// [`Core::tick`] at a given time, for tests.
    pub fn tick_at(&mut self, now: Instant) {
        memory::scrubbed(|| {
            if self.gate.tick_at(now) {
                self.lock();
            }
        })
    }

    /// The lock scan's needles (DESIGN section 8.4, tests/lock_scan.rs): the account key, the
    /// keys derived from it (`AWK_n`, `UEK_n`'s private scalar), the cache key and the vault
    /// keys, each XOR `mask`, so the test never holds them in the clear. Session keys are left
    /// out: the server holds them too, and in the test it runs in the same process. While pending:
    /// `KEK_mp`. While recovering: the kit's private keys. Empty in the other phases.
    #[cfg(feature = "lock-scan")]
    #[doc(hidden)]
    pub fn lock_scan_needles(&self, mask: &[u8; 32]) -> Vec<(String, [u8; 32])> {
        memory::scrubbed(|| {
            let mut out = Vec::new();
            let mut add = |name: String, key: &[u8; 32]| {
                out.push((name, std::array::from_fn(|i| key[i] ^ mask[i])));
            };
            let u = match &self.state {
                State::Unlocked(u) => u,
                State::Pending(p) => {
                    add("KEK_mp".into(), p.scan_key());
                    return out;
                }
                State::Recovering(r) => {
                    for (name, k) in r.scan_keys() {
                        add(name.into(), k);
                    }
                    return out;
                }
                _ => return out,
            };
            add("account key".into(), u.ak.scan_key());
            if let Ok(awk) = u.ak.awk() {
                add("AWK".into(), awk.expose());
            }
            if let Ok(uek) = u.ak.uek() {
                add("UEK private key".into(), uek.private().expose());
            }
            add("cache key".into(), u.cache.scan_key());
            self.gate
                .scan_keys(|k| add("a browser's channel key".into(), k));
            let first = u.first_vault();
            for (id, v) in u.vaults.open() {
                for (n, k) in v.scan_keys() {
                    add(
                        match *id == first {
                            true => format!("vault key {n}"),
                            false => format!("vault key {n} of {id}"),
                        },
                        k,
                    );
                }
            }
            out
        })
    }

    /// [`Core::note_activity`] at a given time, for tests.
    pub fn note_activity_at(&mut self, now: Instant) {
        self.gate.guard().input(now);
    }
}

/// A sign-up, an enrolment and a recovery are done once the server has them, whether or not a
/// lock came before their end: the account is then simply locked.
fn done_even_if_locked(opened: Result<(), Error>) -> Result<(), Error> {
    match opened {
        Err(Error::Locked) => Ok(()),
        r => r,
    }
}

fn unix_secs() -> u64 {
    session::now_ms() / 1000
}

/// A sign-up code as the server's mail shows it: 32 hexadecimal digits, in either case, with
/// any spaces or hyphens.
fn parse_code(code: &str) -> Result<[u8; 16], Error> {
    let digits: Vec<u8> = code
        .bytes()
        .filter(|c| !matches!(c, b' ' | b'-'))
        .map(|c| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(Error::InvalidInput),
        })
        .collect::<Result<_, _>>()?;
    if digits.len() != 32 {
        return Err(Error::InvalidInput);
    }
    let mut out = [0u8; 16];
    for (i, pair) in digits.chunks(2).enumerate() {
        out[i] = (pair[0] << 4) | pair[1];
    }
    Ok(out)
}

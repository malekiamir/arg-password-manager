//! Shared state: the database pool, server keys, configuration, the push hub, and the records
//! that stay in memory.
//!
//! In memory: login challenges (120 s) and OPAQUE login states waiting for KE3 (60 s). A
//! restart drops logins in progress, which the client retries. Everything else that spec 02
//! section 4.1 calls short-lived (sessions, request nonces, rate-limit counters) is in
//! PostgreSQL, so it survives a restart (docs/m2/DESIGN.md section 6).

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arg_crypto::opaque::{ArgS1, opaque_ke::ServerLogin};
use arg_proto::auth::SessionClass;
use arg_proto::transport::{Alert, PushKind};
use arg_proto::types::{Id, PublicKey};
use sqlx::PgPool;
use tokio::sync::Notify;
use zeroize::Zeroizing;

use crate::keys::ServerKeys;
use crate::limits::Limits;
use crate::log::Log;
use crate::metrics::Metrics;
use crate::push::Hub;

/// Session lifetimes (spec 02 section 3.4, item 2) and step-up timings (section 3.5), in ms.
#[derive(Clone, Debug)]
pub struct SessionPolicy {
    /// One epoch of a `full` session: 12 hours.
    pub epoch_ms: u64,
    /// A refresh is accepted once the epoch is this old: 6 hours.
    pub refresh_after_ms: u64,
    /// A `full` session in total, across refreshes: 7 days.
    pub total_ms: u64,
    /// A `pending_device` session: 30 minutes, not renewable.
    pub pending_ms: u64,
    /// A `staged_confirmation` session: 10 minutes.
    pub staged_ms: u64,
    /// The freshness rule of section 2.5.1: an epoch-0 session under 5 minutes old.
    pub fresh_login_ms: u64,
    /// A step-up `request_nonce`: 60 seconds.
    pub nonce_ms: u64,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        const MIN: u64 = 60_000;
        Self {
            epoch_ms: 12 * 60 * MIN,
            refresh_after_ms: 6 * 60 * MIN,
            total_ms: 7 * 24 * 60 * MIN,
            pending_ms: 30 * MIN,
            staged_ms: 10 * MIN,
            fresh_login_ms: 5 * MIN,
            nonce_ms: MIN,
        }
    }
}

/// Server configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// `DEPLOYMENT_ID`: OPAQUE's server identity and `server_identity` in signed structures.
    pub deployment_id: String,
    /// Rate-limit budgets.
    pub limits: Limits,
    /// Session lifetimes.
    pub sessions: SessionPolicy,
    /// Recovery sessions and waiting periods.
    pub recovery: RecoveryPolicy,
    /// Where the JSON log goes; dropped by default.
    pub log: Log,
}

/// Recovery (02 section 3.13; 06 sections 2.10 and 3.8, step 7).
#[derive(Clone, Debug)]
pub struct RecoveryPolicy {
    /// A `recovery` session: 30 minutes, not renewable.
    pub session_ms: u64,
    /// `T_kit`: the kit waiting period without a password proof, 48 hours (D-22).
    pub t_kit_ms: u64,
    /// The kit waiting period with a password proof: 24 hours.
    pub proved_ms: u64,
    /// A password proof counts if its new-device login completed this recently: 30 minutes.
    pub proof_window_ms: u64,
}

impl Default for RecoveryPolicy {
    fn default() -> Self {
        const MIN: u64 = 60_000;
        Self {
            session_ms: 30 * MIN,
            t_kit_ms: 48 * 60 * MIN,
            proved_ms: 24 * 60 * MIN,
            proof_window_ms: 30 * MIN,
        }
    }
}

impl Config {
    /// The given deployment with the spec's default limits and lifetimes.
    pub fn new(deployment_id: impl Into<String>) -> Self {
        Self {
            deployment_id: deployment_id.into(),
            limits: Limits::default(),
            sessions: SessionPolicy::default(),
            recovery: RecoveryPolicy::default(),
            log: Log::default(),
        }
    }
}

/// Sends mail (DESIGN M2 section 6): a log sender for development; an SMTP sender when a
/// provider is chosen (DECISIONS.md M2-03).
pub trait Mailer: Send + Sync {
    /// Sends a sign-up code (spec 06 section 3.1, step 2).
    fn signup_code(&self, email: &str, code: &[u8; 16]);

    /// Sends a login alert (spec 02 section 4.5). The default sends nothing.
    fn alert(&self, email: &str, kind: PushKind, alert: &Alert) {
        let _ = (email, kind, alert);
    }
}

/// Writes mail as text lines instead of sending it, for development deployments only: a line
/// holds the address and the sign-up code. It is not the server's log ([`Log`]), which may
/// hold neither.
#[derive(Debug, Default)]
pub struct DevMailer(Option<Mutex<std::fs::File>>);

impl DevMailer {
    /// Mail on standard error.
    pub fn stderr() -> Self {
        Self(None)
    }

    /// Mail appended to the file at `path`, created with mode 0600.
    pub fn file(path: &std::path::Path) -> std::io::Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        Ok(Self(Some(Mutex::new(options.open(path)?))))
    }

    fn line(&self, text: &str) {
        match &self.0 {
            None => eprintln!("{text}"),
            Some(f) => {
                let mut f = f.lock().unwrap_or_else(|p| p.into_inner());
                // A lost development mail shows up as a missing code.
                let _ = writeln!(f, "{text}");
            }
        }
    }
}

impl Mailer for DevMailer {
    fn signup_code(&self, email: &str, code: &[u8; 16]) {
        self.line(&format!(
            "arg-server: sign-up code for {email}: {}",
            crate::session::hex(code)
        ));
    }

    fn alert(&self, email: &str, kind: PushKind, alert: &Alert) {
        self.line(&format!(
            "arg-server: alert for {email}: {kind:?} from {} at {} ms, {} failures",
            alert.network.as_str(),
            alert.at,
            alert.failures
        ));
    }
}

/// `LoginChallenge` issued, waiting for its `LoginHello` (valid 120 s).
pub(crate) struct Challenge {
    pub user_id: Id,
    pub issued: Instant,
}

/// What S4 counted provisionally, undone at S7.
pub(crate) struct Provisional {
    /// Rate-limit events to forget.
    pub events: Vec<i64>,
    /// The enrolled device whose consecutive failures to reset.
    pub device: Option<[u8; 16]>,
}

/// KE2 sent, waiting for KE3 (due within 60 s).
pub(crate) struct PendingLogin {
    pub state: ServerLogin<ArgS1>,
    pub user_id: Id,
    pub device_id: Id,
    pub class: SessionClass,
    pub candidate_key: Option<PublicKey>,
    pub provisional: Provisional,
    pub peer: std::net::IpAddr,
}

/// Who a request comes from, once its tag verified.
#[derive(Clone, Debug)]
pub struct SessionView {
    /// The current epoch's session id.
    pub id: [u8; 16],
    /// The epoch-0 session id, which names the session across refreshes.
    pub origin: [u8; 16],
    /// The account.
    pub user_id: Id,
    /// The device.
    pub device_id: Id,
    /// The class.
    pub class: SessionClass,
    /// The new device's key, for `pending_device` and sign-up `staged_confirmation`.
    pub candidate_key: Option<PublicKey>,
    /// The epoch.
    pub epoch: u32,
    /// When the login that opened the session finished (server clock, ms).
    pub login_at: i64,
}

#[derive(Default)]
pub(crate) struct Volatile {
    pub challenges: HashMap<[u8; 32], Challenge>,
    pub logins: HashMap<[u8; 32], (Instant, PendingLogin)>,
    last_prune: Option<Instant>,
}

pub(crate) const CHALLENGE_TTL: Duration = Duration::from_secs(120);
pub(crate) const KE3_TTL: Duration = Duration::from_secs(60);

impl Volatile {
    /// Drops expired records, at most once a second.
    pub fn prune(&mut self, now: Instant) {
        if self
            .last_prune
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(1))
        {
            return;
        }
        self.last_prune = Some(now);
        self.challenges
            .retain(|_, c| now.duration_since(c.issued) < CHALLENGE_TTL);
        // An expired login keeps its provisional failure (RFC 9807 section 9.2).
        self.logins
            .retain(|_, (t, _)| now.duration_since(*t) < KE3_TTL);
    }
}

struct Inner {
    db: PgPool,
    keys: ServerKeys,
    config: Config,
    mailer: Arc<dyn Mailer>,
    mem: Mutex<Volatile>,
    hub: Hub,
    outbox: Notify,
    session_seal: Zeroizing<[u8; 32]>,
    metrics: Metrics,
}

/// The state every handler shares.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl AppState {
    /// Builds the state. Call [`crate::migrate`] on the pool first, and start the outbox
    /// worker with [`AppState::spawn_worker`] (or drive it with [`AppState::deliver`]).
    pub fn new(db: PgPool, keys: ServerKeys, config: Config, mailer: Arc<dyn Mailer>) -> Self {
        let session_seal = keys.derive_key(b"arg-server/session-keys");
        Self(Arc::new(Inner {
            db,
            keys,
            config,
            mailer,
            mem: Mutex::new(Volatile::default()),
            hub: Hub::default(),
            outbox: Notify::new(),
            session_seal,
            metrics: Metrics::default(),
        }))
    }

    /// Ends every push stream, so that a graceful shutdown does not wait for them. Clients
    /// reconnect.
    pub fn close_streams(&self) {
        self.hub().close_all();
    }

    pub(crate) fn log(&self) -> &Log {
        &self.0.config.log
    }

    pub(crate) fn metrics(&self) -> &Metrics {
        &self.0.metrics
    }

    pub(crate) fn db(&self) -> &PgPool {
        &self.0.db
    }

    pub(crate) fn keys(&self) -> &ServerKeys {
        &self.0.keys
    }

    pub(crate) fn config(&self) -> &Config {
        &self.0.config
    }

    pub(crate) fn mailer(&self) -> &dyn Mailer {
        &*self.0.mailer
    }

    pub(crate) fn hub(&self) -> &Hub {
        &self.0.hub
    }

    pub(crate) fn outbox_notify(&self) -> &Notify {
        &self.0.outbox
    }

    pub(crate) fn session_seal(&self) -> &[u8; 32] {
        &self.0.session_seal
    }

    /// Locks the in-memory records, pruning expired ones. Never held across an `await`.
    pub(crate) fn mem(&self) -> MutexGuard<'_, Volatile> {
        let mut g = self.0.mem.lock().unwrap_or_else(|p| p.into_inner());
        g.prune(Instant::now());
        g
    }
}

/// Milliseconds since the Unix epoch (server clock; advisory only, spec 00 section 9).
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

//! Runs the real arg-server in process, on a fresh database of the throwaway cluster of
//! `scripts/ci/with-postgres.sh`, and gives the core a transport into it.

#![allow(dead_code)]

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arg_core::{
    ApproveProgress, Config, Core, EnrollProgress, Error, Keys, Request, Response, Transport,
};
use arg_platform::Platform;
use arg_proto::registry::KeyStorage;
use arg_proto::types::Id;
use arg_server::{AppState, Limits, Log, Mailer, ServerKeys};
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

pub const DEPLOYMENT: &str = "arg-test-deployment";

#[derive(Default)]
pub struct MemoryMailer(pub Mutex<Vec<(String, [u8; 16])>>);

impl Mailer for MemoryMailer {
    fn signup_code(&self, email: &str, code: &[u8; 16]) {
        self.0.lock().unwrap().push((email.to_string(), *code));
    }
}

/// Rewrites a response body, by request path.
pub type Tamper = Box<dyn Fn(&str, &mut Vec<u8>) + Send>;

/// Gives the answer to a request, by its method and path, in the server's place.
pub type Refuse = Box<dyn Fn(&str, &str) -> Option<Result<Response, Error>> + Send>;

/// The server's in-process transport. `tamper` may rewrite a response body, and
/// `request_tamper` a request body, by request path (the hostile transport of DESIGN section
/// 8.2).
pub struct InProcess {
    rt: Arc<tokio::runtime::Runtime>,
    app: Router,
    pub tamper: Arc<Mutex<Option<Tamper>>>,
    pub request_tamper: Arc<Mutex<Option<Tamper>>>,
    pub refuse: Arc<Mutex<Option<Refuse>>>,
    /// The end of a path whose next answer is lost after the server handled the request.
    pub lose: Arc<Mutex<Option<&'static str>>>,
    /// Shared with the harness: while set, every request fails as unreachable.
    pub offline: Arc<AtomicBool>,
}

impl Transport for InProcess {
    fn send(&self, req: Request) -> Result<Response, Error> {
        if self.offline.load(Ordering::SeqCst) {
            return Err(Error::Unreachable);
        }
        if let Some(f) = self.refuse.lock().unwrap().as_ref()
            && let Some(answer) = f(req.method, &req.path)
        {
            return answer;
        }
        let mut b = axum::http::Request::builder()
            .method(req.method)
            .uri(&req.path);
        for (k, v) in &req.headers {
            b = b.header(*k, v);
        }
        let mut sent = req.body;
        if let Some(t) = self.request_tamper.lock().unwrap().as_ref() {
            t(&req.path, &mut sent);
        }
        let mut r = b.body(Body::from(sent)).unwrap();
        r.extensions_mut()
            .insert(ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                40000,
            ))));
        let (status, mut body) = self.rt.block_on(async {
            let resp = self.app.clone().oneshot(r).await.unwrap();
            let status = resp.status().as_u16();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        });
        if let Some(t) = self.tamper.lock().unwrap().as_ref() {
            t(&req.path, &mut body);
        }
        let mut lose = self.lose.lock().unwrap();
        if lose.is_some_and(|end| req.path.ends_with(end)) {
            *lose = None;
            return Err(Error::Unreachable);
        }
        Ok(Response { status, body })
    }
}

/// The rewriters of a core's transport.
#[derive(Clone)]
pub struct Hooks {
    pub response: Arc<Mutex<Option<Tamper>>>,
    pub request: Arc<Mutex<Option<Tamper>>>,
    refuse: Arc<Mutex<Option<Refuse>>>,
    lose: Arc<Mutex<Option<&'static str>>>,
}

impl Hooks {
    pub fn on_response(&self, f: impl Fn(&str, &mut Vec<u8>) + Send + 'static) {
        *self.response.lock().unwrap() = Some(Box::new(f));
    }

    pub fn on_request(&self, f: impl Fn(&str, &mut Vec<u8>) + Send + 'static) {
        *self.request.lock().unwrap() = Some(Box::new(f));
    }

    /// Requests that `f` answers do not reach the server.
    pub fn refuse(
        &self,
        f: impl Fn(&str, &str) -> Option<Result<Response, Error>> + Send + 'static,
    ) {
        *self.refuse.lock().unwrap() = Some(Box::new(f));
    }

    /// The next answer to a path with this end is lost, after the server handled the request.
    pub fn lose_answer(&self, end: &'static str) {
        *self.lose.lock().unwrap() = Some(end);
    }

    pub fn clear(&self) {
        *self.response.lock().unwrap() = None;
        *self.request.lock().unwrap() = None;
        *self.refuse.lock().unwrap() = None;
    }
}

pub struct Harness {
    pub rt: Arc<tokio::runtime::Runtime>,
    pub app: Router,
    pub mail: Arc<MemoryMailer>,
    pub server_pk: Vec<u8>,
    pub db: sqlx::PgPool,
    pub platform: Arc<Platform>,
    pub dir: PathBuf,
    pub offline: Arc<AtomicBool>,
    /// The server's JSON log.
    pub logs: Arc<Mutex<Vec<String>>>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A fresh database, server and data directory, or `None` (skip) when no test cluster is
/// configured.
pub fn harness() -> Option<Harness> {
    let Ok(url) = std::env::var("ARG_TEST_DATABASE_URL") else {
        assert!(
            std::env::var("ARG_REQUIRE_DB").is_err(),
            "ARG_REQUIRE_DB is set but ARG_TEST_DATABASE_URL is not"
        );
        eprintln!("skipped: run under scripts/ci/with-postgres.sh");
        return None;
    };
    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap(),
    );
    let admin = PgConnectOptions::from_str(&url).expect("url");
    let id = Id::random().unwrap();
    let name = format!("t_{id}");
    let db = rt.block_on(async {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(admin.clone())
            .await
            .expect("connect");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&pool)
            .await
            .expect("create db");
        pool.close().await;
        let db = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(admin.database(&name))
            .await
            .expect("connect");
        arg_server::migrate(&db).await.expect("migrate");
        db
    });
    let keys = ServerKeys::generate().unwrap();
    let server_pk = keys.public_key();
    let mail = Arc::new(MemoryMailer::default());
    let logs = Arc::new(Mutex::new(Vec::new()));
    let sink = logs.clone();
    let app = arg_server::router(AppState::new(
        db.clone(),
        keys,
        arg_server::Config {
            limits: Limits::default(),
            log: Log::to(move |l| sink.lock().unwrap().push(l.to_string())),
            ..arg_server::Config::new(DEPLOYMENT)
        },
        mail.clone(),
    ));
    let dir = std::env::temp_dir().join(format!("arg-core-test-{id}"));
    Some(Harness {
        rt,
        app,
        mail,
        server_pk,
        db,
        platform: Arc::new(test_platform()),
        dir,
        offline: Arc::new(AtomicBool::new(false)),
        logs,
    })
}

/// The chip these tests use: the software backend, or with `ARG_TEST_CHIP=secure-enclave` this
/// Mac's Secure Enclave (DESIGN section 8.5 runs the drill there too), or with
/// `ARG_TEST_CHIP=tpm` a Linux TPM, which in CI is swtpm (docs/m2/DESIGN.md section 1; build
/// with `--features arg-platform/swtpm-tests`). `software-tpm` is the software backend posing
/// as that TPM, to check on any machine that a test does not assume a Secure Enclave. Never the
/// Keychain, which would write to the user's login keychain.
fn test_platform() -> Platform {
    match std::env::var("ARG_TEST_CHIP").as_deref() {
        Err(_) => Platform::software(KeyStorage::SecureEnclave),
        Ok("secure-enclave") => {
            Platform::for_storage(KeyStorage::SecureEnclave).expect("no Secure Enclave here")
        }
        Ok("tpm") => Platform::for_storage(KeyStorage::Esapi).expect("no usable TPM here"),
        Ok("software-tpm") => Platform::software(KeyStorage::Esapi),
        Ok(other) => panic!("ARG_TEST_CHIP={other}: use `secure-enclave`, `tpm` or `software-tpm`"),
    }
}

impl Harness {
    pub fn transport(&self) -> InProcess {
        InProcess {
            rt: self.rt.clone(),
            app: self.app.clone(),
            tamper: Arc::default(),
            request_tamper: Arc::default(),
            refuse: Arc::default(),
            lose: Arc::default(),
            offline: self.offline.clone(),
        }
    }

    /// A core on `h.dir/name` whose transport's rewriters the test keeps.
    pub fn hostile_core(&self, name: &str) -> (Core, Hooks) {
        let dir = self.dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let t = self.transport();
        let hooks = Hooks {
            response: t.tamper.clone(),
            request: t.request_tamper.clone(),
            refuse: t.refuse.clone(),
            lose: t.lose.clone(),
        };
        let core = Core::new(
            Config {
                data_dir: dir,
                ..self.config()
            },
            Box::new(t),
            Keys::Fixed(self.platform.clone()),
        )
        .unwrap();
        (core, hooks)
    }

    /// Cuts the server off, or reconnects it.
    pub fn set_offline(&self, yes: bool) {
        self.offline.store(yes, Ordering::SeqCst);
    }

    /// A core on another data directory with this harness's chip.
    pub fn core_at(&self, dir: &std::path::Path) -> Core {
        Core::new(
            Config {
                data_dir: dir.to_path_buf(),
                ..self.config()
            },
            Box::new(self.transport()),
            Keys::Fixed(self.platform.clone()),
        )
        .unwrap()
    }

    pub fn config(&self) -> Config {
        Config {
            deployment_id: DEPLOYMENT.into(),
            server_keys: vec![self.server_pk.clone()],
            data_dir: self.dir.clone(),
        }
    }

    /// A core on this harness's data directory and software chip, as after a restart.
    pub fn core(&self) -> Core {
        Core::new(
            self.config(),
            Box::new(self.transport()),
            Keys::Fixed(self.platform.clone()),
        )
        .unwrap()
    }

    pub fn last_code(&self, email: &str) -> String {
        let mail = self.mail.0.lock().unwrap();
        let (_, code) = mail.iter().rev().find(|(e, _)| e == email).expect("code");
        code.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// The groups at `positions` (from 1) of a kit's text form.
pub fn groups(kit: &str, positions: [usize; 3]) -> Vec<String> {
    let body = kit.strip_prefix("ARGK1-").unwrap();
    let all: Vec<&str> = body.split('-').collect();
    assert_eq!(all.len(), 22);
    positions.iter().map(|p| all[p - 1].to_string()).collect()
}

/// Sign-up through the command API, confirming the kit; returns the kit text.
pub fn sign_up(h: &Harness, core: &mut Core, email: &str, pw: &str) -> Result<String, Error> {
    core.signup_begin(email)?;
    let kit = core.signup_kit()?.to_string();
    let typed = groups(&kit, core.signup_kit_challenge()?);
    let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
    assert!(core.signup_confirm_kit(&typed)?);
    core.signup_finish(&h.last_code(email), pw)?;
    Ok(kit)
}

/// A core on `h.dir/name`: another device, or the same one after a restart.
pub fn core_in(h: &Harness, name: &str) -> Core {
    let dir = h.dir.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    h.core_at(&dir)
}

/// `n` enrolls through `e` (06 section 3.4, SAS mode).
pub fn enroll(e: &mut Core, n: &mut Core, email: &str, pw: &str) {
    n.enroll_begin(email, pw).unwrap();
    approve(e, n, pw);
}

/// `e` approves the request `n` has open, and the user types the code on `n`.
pub fn approve(e: &mut Core, n: &mut Core, pw: &str) {
    let id = e.approve_requests().unwrap()[0].id.clone();
    e.approve_begin(&id, pw).unwrap();
    e.approve_status(&id).unwrap();
    assert_eq!(n.enroll_status().unwrap(), EnrollProgress::EnterCode);
    let ApproveProgress::ShowCode(code) = e.approve_status(&id).unwrap() else {
        panic!("no code");
    };
    n.enroll_enter_code(&code).unwrap();
    assert_eq!(e.approve_confirm(&id).unwrap(), ApproveProgress::Done);
    assert_eq!(n.enroll_status().unwrap(), EnrollProgress::Done);
}

/// Shows and confirms a new kit with `show`, `challenge` and `confirm`; returns its text.
pub fn confirm_new_kit(
    core: &mut Core,
    show: fn(&mut Core) -> Result<zeroize::Zeroizing<String>, Error>,
    challenge: fn(&mut Core) -> Result<[usize; 3], Error>,
    confirm: impl FnOnce(&mut Core, &[&str]) -> Result<bool, Error>,
) -> String {
    let kit = show(core).unwrap().to_string();
    let typed = groups(&kit, challenge(core).unwrap());
    let typed: Vec<&str> = typed.iter().map(String::as_str).collect();
    assert!(confirm(core, &typed).unwrap());
    kit
}

/// The recovery waiting period, cut short in the database: it rests on the server alone (06
/// section 4.3; DESIGN section 8.4).
pub fn end_waiting(h: &Harness) {
    h.rt.block_on(async {
        sqlx::query("UPDATE recoveries SET end_time = 0 WHERE status = 1")
            .execute(&h.db)
            .await
            .unwrap();
    });
}

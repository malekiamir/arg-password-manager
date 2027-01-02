//! Test client for the arg-server integration tests: a software device key, the OPAQUE client
//! and request authentication, driving the router in process. Each test gets its own database
//! in the throwaway cluster of `scripts/ci/with-postgres.sh`.

#![allow(dead_code)]

use std::str::FromStr;
use std::sync::{Arc, Mutex};

use arg_crypto::keys::SoftwareKeyPair;
use arg_crypto::opaque::opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
};
use arg_crypto::opaque::{ArgS1, context};
use arg_crypto::reg;
use arg_proto::auth::{
    LoginChallenge, LoginHandle, LoginHello, LoginHelloTbs, LoginInit, RequestAuthInput,
    SessionClass, SessionKdfContext, SessionKeys, SignedRequestTbs, StepUpOperation,
    opaque_password_input,
};
use arg_proto::registry::{KeyUsage, SUITE_S1};
use arg_proto::transport::{
    self, Alert, ErrorCode, ErrorResponse, LoginFinish, LoginStartResponse, PushKind, RefreshInfo,
    RegisterFinish, RegisterStart, RegisterStartResponse, RequestNonce, SessionInfo,
    SignupCodeRequest, StepUp,
};
use arg_proto::types::{Bytes, Id, PublicKey, Signature, Text};
use arg_proto::{Decode, Encode};
use arg_server::{AppState, Config, Limits, Log, Mailer, ServerKeys, SessionPolicy};
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;

pub const DEPLOYMENT: &str = "arg-test-deployment";

/// Captures sign-up codes instead of mailing them.
#[derive(Default)]
pub struct MemoryMailer(pub Mutex<Vec<(String, [u8; 16])>>);

impl Mailer for MemoryMailer {
    fn signup_code(&self, email: &str, code: &[u8; 16]) {
        self.0.lock().unwrap().push((email.to_string(), *code));
    }

    fn alert(&self, email: &str, kind: PushKind, _alert: &Alert) {
        ALERTS.lock().unwrap().push((email.to_string(), kind));
    }
}

/// Alerts mailed by any harness in this test binary, as `(email, kind)`.
pub static ALERTS: Mutex<Vec<(String, PushKind)>> = Mutex::new(Vec::new());

pub fn alerts_for(email: &str) -> Vec<PushKind> {
    ALERTS
        .lock()
        .unwrap()
        .iter()
        .filter(|(e, _)| e == email)
        .map(|(_, k)| *k)
        .collect()
}

impl MemoryMailer {
    pub fn last_for(&self, email: &str) -> Option<[u8; 16]> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(e, _)| e == email)
            .map(|(_, c)| *c)
    }
}

pub struct Harness {
    pub app: Router,
    pub state: AppState,
    pub mail: Arc<MemoryMailer>,
    pub server_pk: Vec<u8>,
    pub db: sqlx::PgPool,
    pub key_bytes: Vec<u8>,
    pub config: Config,
    /// The server's JSON log.
    pub logs: Arc<Mutex<Vec<String>>>,
}

/// A fresh database and server, or `None` (skip) when no test cluster is configured.
pub async fn harness_full(limits: Limits, sessions: SessionPolicy) -> Option<Harness> {
    let Ok(url) = std::env::var("ARG_TEST_DATABASE_URL") else {
        assert!(
            std::env::var("ARG_REQUIRE_DB").is_err(),
            "ARG_REQUIRE_DB is set but ARG_TEST_DATABASE_URL is not"
        );
        eprintln!("skipped: run under scripts/ci/with-postgres.sh");
        return None;
    };
    let admin = PgConnectOptions::from_str(&url).expect("url");
    let name = format!("t_{}", Id::random().unwrap());
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(admin.clone())
        .await
        .expect("connect");
    // `name` is `t_` and 32 hex digits.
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
    let keys = ServerKeys::generate().unwrap();
    let server_pk = keys.public_key();
    let mail = Arc::new(MemoryMailer::default());
    let key_bytes = keys.to_bytes().to_vec();
    let logs = Arc::new(Mutex::new(Vec::new()));
    let sink = logs.clone();
    let config = Config {
        limits,
        sessions,
        log: Log::to(move |l| sink.lock().unwrap().push(l.to_string())),
        ..Config::new(DEPLOYMENT)
    };
    let state = AppState::new(db.clone(), keys, config.clone(), mail.clone());
    Some(Harness {
        app: arg_server::router(state.clone()),
        state,
        mail,
        server_pk,
        db,
        key_bytes,
        config,
        logs,
    })
}

pub async fn harness_with(limits: Limits) -> Option<Harness> {
    harness_full(limits, SessionPolicy::default()).await
}

pub async fn harness() -> Option<Harness> {
    harness_with(Limits::default()).await
}

impl Harness {
    /// The same database and server keys in a new server process: what a restart keeps.
    pub fn restarted(&self) -> Harness {
        let keys = ServerKeys::from_bytes(&self.key_bytes).unwrap();
        let state = AppState::new(
            self.db.clone(),
            keys,
            self.config.clone(),
            self.mail.clone(),
        );
        Harness {
            app: arg_server::router(state.clone()),
            state,
            mail: self.mail.clone(),
            server_pk: self.server_pk.clone(),
            db: self.db.clone(),
            key_bytes: self.key_bytes.clone(),
            config: self.config.clone(),
            logs: self.logs.clone(),
        }
    }
}

#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn ok<T: Decode>(&self) -> T {
        assert!(
            self.status.is_success(),
            "status {} code {:?}",
            self.status,
            self.code()
        );
        T::from_bytes(&self.body).expect("decode")
    }
    pub fn code(&self) -> Option<ErrorCode> {
        ErrorResponse::from_bytes(&self.body).ok().map(|e| e.code)
    }
    pub fn err(&self, status: StatusCode, code: ErrorCode) {
        assert_eq!((self.status, self.code()), (status, Some(code)));
    }
}

impl Harness {
    pub async fn send(&self, req: Request<Body>) -> Reply {
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        Reply { status, body }
    }

    pub async fn post_from(&self, ip: [u8; 4], path: &str, body: Vec<u8>) -> Reply {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("content-type", transport::MEDIA_TYPE)
            .body(Body::from(body))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(std::net::SocketAddr::from((ip, 40000))));
        self.send(req).await
    }

    pub async fn post(&self, path: &str, body: Vec<u8>) -> Reply {
        self.post_from([127, 0, 0, 1], path, body).await
    }

    pub async fn signup_code(&self, email: &str) -> Option<[u8; 16]> {
        let r = self
            .post(
                "/v1/signup/code",
                SignupCodeRequest {
                    email: Text::new(email.into()).unwrap(),
                }
                .to_bytes(),
            )
            .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
        self.mail.last_for(email)
    }
}

/// One device: a software signing key standing in for the chip key.
pub struct Device {
    pub device_id: Id,
    pub key: SoftwareKeyPair,
}

impl Device {
    pub fn new() -> Self {
        Self {
            device_id: Id::random().unwrap(),
            key: SoftwareKeyPair::generate().unwrap(),
        }
    }
    pub fn public(&self) -> PublicKey {
        PublicKey::new(self.key.public()).unwrap()
    }
}

pub fn password_input(user: &Id, pw: &str) -> zeroize::Zeroizing<Vec<u8>> {
    opaque_password_input(user, DEPLOYMENT, pw).unwrap()
}

fn ids(user: &Id) -> Identifiers<'_> {
    Identifiers {
        client: Some(&user.as_bytes()[..]),
        server: Some(DEPLOYMENT.as_bytes()),
    }
}

/// Registration (spec 02 section 3.1, client steps 2 to 5) with a sign-up code. Returns the
/// registration's `export_key`.
pub async fn register(
    h: &Harness,
    email: &str,
    code: [u8; 16],
    user: &Id,
    pw: &str,
) -> Result<Vec<u8>, Reply> {
    let mut rng = arg_crypto::random::os_rng();
    let input = password_input(user, pw);
    let start = ClientRegistration::<ArgS1>::start(&mut rng, &input).unwrap();
    let registration_id = Id::random().unwrap();
    let r = h
        .post(
            "/v1/register/start",
            RegisterStart {
                suite: SUITE_S1,
                signup_token: code,
                email: Text::new(email.into()).unwrap(),
                user_id: *user,
                registration_id,
                request: Bytes::new(start.message.serialize().to_vec()).unwrap(),
            }
            .to_bytes(),
        )
        .await;
    if !r.status.is_success() {
        return Err(r);
    }
    let resp: RegisterStartResponse = r.ok();
    let fin = start
        .state
        .finish(
            &mut rng,
            &input,
            RegistrationResponse::deserialize(&resp.response).unwrap(),
            ClientRegistrationFinishParameters::new(ids(user), None),
        )
        .unwrap();
    assert_eq!(
        fin.server_s_pk.serialize().to_vec(),
        h.server_pk,
        "server_s_pk pinned"
    );
    let r = h
        .post(
            "/v1/register/finish",
            RegisterFinish {
                user_id: *user,
                registration_id,
                upload: Bytes::new(fin.message.serialize().to_vec()).unwrap(),
            }
            .to_bytes(),
        )
        .await;
    if r.status != StatusCode::NO_CONTENT {
        return Err(r);
    }
    Ok(fin.export_key.to_vec())
}

/// An open session, as the client holds it.
pub struct Session {
    pub keys: SessionKeys,
    pub seq: u64,
    pub info: SessionInfo,
    pub export_key: Vec<u8>,
    pub epoch: u32,
    pub user_id: Id,
    pub device_id: Id,
    pub class: SessionClass,
}

impl Session {
    /// A request carrying 02's request MAC (section 2.5.4) with the next sequence number.
    pub fn request(&mut self, method: Method, target: &str, body: Vec<u8>) -> Request<Body> {
        self.request_with(method, target, body, None)
    }

    fn request_with(
        &mut self,
        method: Method,
        target: &str,
        body: Vec<u8>,
        step_up: Option<String>,
    ) -> Request<Body> {
        self.seq += 1;
        let digest = transport::request_digest(method.as_str(), target, &body).unwrap();
        let input = RequestAuthInput {
            session_id: self.keys.session_id,
            epoch: self.epoch,
            seq: self.seq,
            request_digest: digest,
        };
        let tag = self.keys.tag(&input);
        let mut b = Request::builder()
            .method(method)
            .uri(target)
            .header(transport::HEADER_SESSION, hex(&self.keys.session_id))
            .header(transport::HEADER_EPOCH, self.epoch.to_string())
            .header(transport::HEADER_SEQ, self.seq.to_string())
            .header(transport::HEADER_TAG, hex(&tag));
        if let Some(v) = step_up {
            b = b.header(transport::HEADER_STEP_UP, v);
        }
        b.body(Body::from(body)).unwrap()
    }

    /// A fresh request nonce (spec 02 section 3.5, step 1).
    pub async fn nonce(&mut self, h: &Harness) -> Reply {
        let req = self.request(Method::POST, "/v1/stepup/nonce", vec![]);
        h.send(req).await
    }

    /// The `SignedRequestTBS` for a request this session is about to send.
    pub fn step_up_tbs(
        &self,
        device: &Device,
        nonce: [u8; 32],
        op: StepUpOperation,
        method: &Method,
        target: &str,
        body: &[u8],
    ) -> SignedRequestTbs {
        SignedRequestTbs {
            suite: SUITE_S1,
            server_identity: Text::new(DEPLOYMENT.into()).unwrap(),
            user_id: self.user_id,
            device_id: self.device_id,
            device_key_hash: device.public().key_hash(KeyUsage::DeviceSigning),
            session_id: self.keys.session_id,
            request_nonce: nonce,
            operation: op,
            request_digest: transport::request_digest(method.as_str(), target, body).unwrap(),
            created_at: 0,
        }
    }

    /// A request carrying a given step-up header value.
    pub fn request_step_up(
        &mut self,
        method: Method,
        target: &str,
        body: Vec<u8>,
        header: String,
    ) -> Request<Body> {
        self.request_with(method, target, body, Some(header))
    }

    /// A step-up request (spec 02 section 3.5): fetches a nonce, signs, and sends.
    pub async fn step_up(
        &mut self,
        h: &Harness,
        device: &Device,
        op: StepUpOperation,
        method: Method,
        target: &str,
        body: Vec<u8>,
    ) -> (Reply, [u8; 32]) {
        let n: RequestNonce = self.nonce(h).await.ok();
        let tbs = self.step_up_tbs(device, n.nonce, op, &method, target, &body);
        let header = step_up_header(device, tbs);
        let req = self.request_step_up(method, target, body, header);
        (h.send(req).await, n.nonce)
    }

    /// Refreshes the session (step-up `0x0003`) and moves to the next epoch on success.
    pub async fn refresh(&mut self, h: &Harness, device: &Device) -> Reply {
        let (r, nonce) = self
            .step_up(
                h,
                device,
                StepUpOperation::RefreshSession,
                Method::POST,
                "/v1/session/refresh",
                vec![],
            )
            .await;
        if r.status.is_success() {
            let info: RefreshInfo = r.ok();
            assert_eq!(info.epoch, self.epoch + 1);
            self.keys = SessionKeys::derive(
                self.keys.chain_key.expose(),
                &SessionKdfContext {
                    user_id: self.user_id,
                    device_id: self.device_id,
                    session_class: self.class,
                    epoch: info.epoch,
                    nonce,
                },
            )
            .unwrap();
            self.epoch = info.epoch;
            self.seq = 0;
        }
        r
    }
}

/// The hex header value of a signed step-up.
pub fn step_up_header(device: &Device, tbs: SignedRequestTbs) -> String {
    let signature =
        Signature(arg_crypto::ecdsa::sign(&device.key, reg::SIG_REQUEST, &tbs.to_bytes()).unwrap());
    hex(&StepUp { tbs, signature }.to_bytes())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub struct LoginOpts<'a> {
    pub handle: LoginHandle,
    pub class: SessionClass,
    pub candidate: bool,
    pub device: &'a Device,
    pub ip: [u8; 4],
}

/// Login (spec 02 section 3.2, client steps C2 to C9). `Err` carries the failing reply, or
/// `None` when the client's own OPAQUE finish failed (it then sends no KE3).
pub async fn login(h: &Harness, o: LoginOpts<'_>, pw: &str) -> Result<Session, Option<Reply>> {
    let r = h
        .post_from(
            o.ip,
            "/v1/login/init",
            LoginInit {
                suite: SUITE_S1,
                handle: o.handle,
            }
            .to_bytes(),
        )
        .await;
    if !r.status.is_success() {
        return Err(Some(r));
    }
    let ch: LoginChallenge = r.ok();
    let user = ch.user_id;
    let mut rng = arg_crypto::random::os_rng();
    let input = password_input(&user, pw);
    let start = ClientLogin::<ArgS1>::start(&mut rng, &input).unwrap();
    let pk = o.device.public();
    let tbs = LoginHelloTbs {
        suite: SUITE_S1,
        session_class: o.class,
        server_identity: Text::new(DEPLOYMENT.into()).unwrap(),
        user_id: user,
        device_id: o.device.device_id,
        device_key_hash: pk.key_hash(KeyUsage::DeviceSigning),
        candidate_key: o.candidate.then_some(pk),
        login_nonce: ch.login_nonce,
        ke1: Bytes::new(start.message.serialize().to_vec()).unwrap(),
        created_at: 0,
    };
    let signature = Signature(
        arg_crypto::ecdsa::sign(&o.device.key, reg::SIG_SESSION_AUTH, &tbs.to_bytes()).unwrap(),
    );
    let r = h
        .post_from(
            o.ip,
            "/v1/login/start",
            LoginHello { tbs, signature }.to_bytes(),
        )
        .await;
    if !r.status.is_success() {
        return Err(Some(r));
    }
    let ke2: LoginStartResponse = r.ok();
    assert_eq!(ke2.ke2.len(), 259, "KE2 size (spec 02 section 4.4, item 2)");
    let ctx = context();
    let fin = start
        .state
        .finish(
            &mut rng,
            &input,
            CredentialResponse::deserialize(&ke2.ke2).unwrap(),
            ClientLoginFinishParameters::new(Some(&ctx), ids(&user), None),
        )
        .map_err(|_| None)?;
    assert_eq!(
        fin.server_s_pk.serialize().to_vec(),
        h.server_pk,
        "server_s_pk pinned"
    );
    let r = h
        .post_from(
            o.ip,
            "/v1/login/finish",
            LoginFinish {
                login_nonce: ch.login_nonce,
                ke3: Bytes::new(fin.message.serialize().to_vec()).unwrap(),
            }
            .to_bytes(),
        )
        .await;
    if !r.status.is_success() {
        return Err(Some(r));
    }
    let info: SessionInfo = r.ok();
    let keys = SessionKeys::derive(
        &fin.session_key,
        &SessionKdfContext {
            user_id: user,
            device_id: o.device.device_id,
            session_class: o.class,
            epoch: 0,
            nonce: ch.login_nonce,
        },
    )
    .unwrap();
    Ok(Session {
        keys,
        seq: 0,
        info,
        export_key: fin.export_key.to_vec(),
        epoch: 0,
        user_id: user,
        device_id: o.device.device_id,
        class: o.class,
    })
}

/// Sign-up up to the confirmation login (spec 06 section 3.1, steps 2 and 6): returns the new
/// account's `user_id`, its first device and the `staged_confirmation` session.
pub async fn staged_signup(h: &Harness, email: &str, pw: &str) -> (Id, Device, Session) {
    let code = h.signup_code(email).await.expect("code mailed");
    let user = Id::random().unwrap();
    let export_key = register(h, email, code, &user, pw)
        .await
        .map_err(|r| r.code())
        .expect("registered");
    let device = Device::new();
    let s = login(
        h,
        LoginOpts {
            handle: LoginHandle::UserId(user),
            class: SessionClass::StagedConfirmation,
            candidate: true,
            device: &device,
            ip: [127, 0, 0, 1],
        },
        pw,
    )
    .await
    .map_err(|e| e.map(|r| (r.status, r.code())))
    .expect("confirmation login");
    // Client step 7: the confirmation login's export_key equals the registration's.
    assert_eq!(s.export_key, export_key);
    (user, device, s)
}

// Statements for sign-up and vault writes. Boxes hold random bytes: the server never opens them.

use std::num::NonZeroU32;

use arg_proto::envelope::{ChainLink, HeadRef, SignedStatement, StatementTbs};
use arg_proto::keys::{
    AccountKeyGeneration, AccountKeyRef, AccountKeyWraps, DeviceKeyRef, KeyRef, KeyWrapBody,
    KeyWrapPayload, RotationReason, VaultKeyRef, WrapBox, WrapContext, WrapKind,
};
use arg_proto::logs::{
    Detached, DeviceListPayload, DeviceRecord, KeyPossessionTBS, PossessionPurpose,
    RecoveryKitRecord,
};
use arg_proto::registry::{KeyStorage, LogKind, StatementType};
use arg_proto::types::{AeadBox, Hash, HpkeBox, Set};
use arg_proto::vault::{ItemBox, ItemKeyIntro, ItemVersion, OwnerKind, VaultOwner, VaultPayload};

pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    arg_crypto::random::fill(&mut v).unwrap();
    v
}

fn fresh_pk() -> PublicKey {
    PublicKey::new(SoftwareKeyPair::generate().unwrap().public()).unwrap()
}

pub fn aead<const M: u32>(len: usize) -> AeadBox<M> {
    AeadBox {
        nonce: arg_crypto::random::array().unwrap(),
        ciphertext: Bytes::new(rand_bytes(len)).unwrap(),
    }
}

fn hpke<const M: u32>(len: usize) -> HpkeBox<M> {
    HpkeBox {
        enc: fresh_pk(),
        ciphertext: Bytes::new(rand_bytes(len)).unwrap(),
    }
}

fn one() -> NonZeroU32 {
    NonZeroU32::new(1).unwrap()
}

/// What the client tracks for one signed-up account.
pub struct Account {
    pub user: Id,
    pub device: Device,
    pub enc: SoftwareKeyPair,
    pub counter: u64,
    pub vault: Id,
    pub vault_head: (u64, Hash),
    pub device_list_head: HeadRef,
    /// What the genesis names by hash.
    pub detached: Detached,
}

impl Account {
    pub fn statement(
        &mut self,
        ty: StatementType,
        chain: Option<ChainLink>,
        observed: Vec<HeadRef>,
        payload: Vec<u8>,
    ) -> SignedStatement {
        self.counter += 1;
        let tbs = StatementTbs {
            suite: SUITE_S1,
            statement_type: ty.code(),
            signer_user_id: self.user,
            signer_device_id: self.device.device_id,
            signer_key_hash: self.device.public().key_hash(KeyUsage::DeviceSigning),
            signer_counter: self.counter,
            created_at: 0,
            chain,
            observed_heads: Set::new(observed).unwrap(),
            payload: Bytes::new(payload).unwrap(),
        };
        SignedStatement::sign(tbs, |label, m| {
            arg_crypto::ecdsa::sign(&self.device.key, label, m)
        })
        .unwrap()
    }

    /// The genesis of a vault, with boxes that nobody can open.
    pub fn vault_genesis(
        &mut self,
        vault: Id,
        owner_kind: OwnerKind,
        owner_id: Id,
    ) -> SignedStatement {
        let owner_wrap = KeyWrapBody {
            context: WrapContext {
                wrap_kind: WrapKind::VaultKeyUnderAk,
                wrapped: KeyRef::VaultKey(VaultKeyRef {
                    vault_id: vault,
                    version: one(),
                }),
                wrapping: KeyRef::AccountKey(AccountKeyRef {
                    user_id: self.user,
                    generation: one(),
                }),
            },
            r#box: WrapBox::Aead(aead(48)),
        };
        let payload = VaultPayload::Genesis {
            owner: VaultOwner {
                owner_kind,
                owner_id,
            },
            vk_commit: Hash(arg_crypto::random::array().unwrap()),
            owner_wrap: Some(owner_wrap),
            root_grant_id: None,
            metadata: aead(512 + 16),
        };
        let chain = ChainLink {
            log_kind: LogKind::VaultLog,
            log_id: vault,
            seq: 0,
            prev: Hash::ZERO,
        };
        let observed = vec![self.device_list_head.clone()];
        let ty = StatementType::VaultWrite;
        self.statement(ty, Some(chain), observed, payload.to_bytes())
    }

    /// An item write extending the vault head, with its blob. `bucket` is the padded record size.
    pub fn item_write(&mut self, bucket: usize) -> (Vec<u8>, Vec<u8>) {
        let blob: ItemBox = aead(bucket + 16);
        let v = ItemVersion {
            item_id: Id::random().unwrap(),
            item_version: 1,
            base_version: 0,
            ik_serial: 1,
            new_key: Some(ItemKeyIntro {
                vk_version: 1,
                ik_wrap: aead(48),
                ik_commit: Hash(arg_crypto::random::array().unwrap()),
            }),
            blob_hash: blob.ciphertext_hash(),
            blob_size: (bucket + 16) as u32,
        };
        let (seq, prev) = self.vault_head;
        let chain = ChainLink {
            log_kind: LogKind::VaultLog,
            log_id: self.vault,
            seq: seq + 1,
            prev,
        };
        let observed = vec![self.device_list_head.clone()];
        let s = self.statement(
            StatementType::VaultWrite,
            Some(chain),
            observed,
            VaultPayload::CreateItem(v).to_bytes(),
        );
        self.vault_head = (seq + 1, s.tbs.statement_hash());
        (s.to_bytes(), blob.to_bytes())
    }
}

fn possession(
    signer: &SoftwareKeyPair,
    purpose: PossessionPurpose,
    user: &Id,
    slot: &Id,
    sig: &PublicKey,
    enc: &PublicKey,
    introducer: Hash,
) -> Signature {
    let tbs = KeyPossessionTBS {
        suite: SUITE_S1,
        purpose,
        user_id: *user,
        slot_id: *slot,
        sig_pk: *sig,
        enc_pk: *enc,
        introducer,
        prev: Hash::ZERO,
    };
    Signature(arg_crypto::ecdsa::sign(signer, reg::SIG_KEY_POSSESSION, &tbs.to_bytes()).unwrap())
}

/// Spec 06 section 3.1, steps 7 to 9: the device-list genesis, the device wrap and the personal
/// vault genesis, as exact bytes.
pub fn signup_statements(user: Id, device: Device) -> (Account, Vec<Vec<u8>>) {
    let enc = SoftwareKeyPair::generate().unwrap();
    let (sig_pk, enc_pk) = (device.public(), PublicKey::new(enc.public()).unwrap());
    let kit_sig = SoftwareKeyPair::generate().unwrap();
    let (kit_sig_pk, kit_enc_pk) = (PublicKey::new(kit_sig.public()).unwrap(), fresh_pk());
    let slot = Id::random().unwrap();
    let dev_hash = sig_pk.key_hash(KeyUsage::DeviceSigning);
    // M2 clients send no evidence; the server keeps it all the same. Placeholder bytes.
    let evidence = rand_bytes(300);
    let first_device = DeviceRecord {
        device_id: device.device_id,
        sig_pk,
        enc_pk,
        key_storage: KeyStorage::SecureEnclave,
        attestation_hash: arg_proto::logs::evidence_hash(&evidence),
        possession: possession(
            &device.key,
            PossessionPurpose::Device,
            &user,
            &device.device_id,
            &sig_pk,
            &enc_pk,
            dev_hash,
        ),
    };
    let recovery_kit = RecoveryKitRecord {
        slot_id: slot,
        sig_pk: kit_sig_pk,
        enc_pk: kit_enc_pk,
        possession: possession(
            &kit_sig,
            PossessionPurpose::RecoveryKit,
            &user,
            &slot,
            &kit_sig_pk,
            &kit_enc_pk,
            dev_hash,
        ),
    };
    let wraps = AccountKeyWraps {
        generation: one(),
        previous_wrap: None,
        recovery_wrap: hpke(48),
    };
    let record = AccountKeyGeneration {
        generation: one(),
        uek_public_key: fresh_pk(),
        reason: RotationReason::SignUp,
        previous_wrap_hash: None,
        recovery_key_hash: kit_enc_pk.key_hash(KeyUsage::KitEncryption),
        recovery_wrap_hash: wraps.hashes().1,
    };
    let vault = Id::random().unwrap();
    let mut acct = Account {
        user,
        device,
        enc,
        counter: 0,
        vault,
        vault_head: (0, Hash::ZERO),
        device_list_head: HeadRef {
            log_kind: LogKind::DeviceList,
            log_id: user,
            seq: 0,
            entry_hash: Hash::ZERO,
        },
        detached: Detached {
            wraps: Some(wraps),
            evidence: Some(Bytes::new(evidence).unwrap()),
        },
    };
    let genesis = acct.statement(
        StatementType::DeviceListEntry,
        Some(ChainLink {
            log_kind: LogKind::DeviceList,
            log_id: user,
            seq: 0,
            prev: Hash::ZERO,
        }),
        vec![],
        DeviceListPayload::Genesis {
            first_device,
            recovery_kit,
            record,
        }
        .to_bytes(),
    );
    acct.device_list_head.entry_hash = genesis.tbs.statement_hash();
    let wrap = acct.statement(
        StatementType::KeyWrap,
        None,
        vec![acct.device_list_head.clone()],
        KeyWrapPayload {
            body: KeyWrapBody {
                context: WrapContext {
                    wrap_kind: WrapKind::AkToDevice,
                    wrapped: KeyRef::AccountKey(AccountKeyRef {
                        user_id: user,
                        generation: one(),
                    }),
                    wrapping: KeyRef::DeviceKey(DeviceKeyRef {
                        user_id: user,
                        device_id: acct.device.device_id,
                        key_hash: enc_pk.key_hash(KeyUsage::DeviceEncryption),
                    }),
                },
                r#box: WrapBox::Hpke(hpke(92)),
            },
            grant_id: None,
        }
        .to_bytes(),
    );
    let vault_genesis = acct.vault_genesis(vault, OwnerKind::Personal, user);
    acct.vault_head = (0, vault_genesis.tbs.statement_hash());
    (
        acct,
        vec![
            genesis.to_bytes(),
            wrap.to_bytes(),
            vault_genesis.to_bytes(),
        ],
    )
}

pub fn commit_body(detached: &Detached, statements: &[Vec<u8>]) -> Vec<u8> {
    transport::SignupCommit {
        statements: arg_proto::types::List::new(
            statements
                .iter()
                .map(|s| Bytes::new(s.clone()).unwrap())
                .collect(),
        )
        .unwrap(),
        detached: detached.clone(),
    }
    .to_bytes()
}

/// A committed account and a `full` session on its first device.
pub async fn signed_up(h: &Harness, email: &str, pw: &str) -> (Account, Session, Vec<Vec<u8>>) {
    let (user, device, mut staged) = staged_signup(h, email, pw).await;
    let (acct, statements) = signup_statements(user, device);
    let r = h
        .send(staged.request(
            Method::POST,
            "/v1/signup/commit",
            commit_body(&acct.detached, &statements),
        ))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "commit: {:?}", r.code());
    let s = login(
        h,
        LoginOpts {
            handle: LoginHandle::UserId(user),
            class: SessionClass::Full,
            candidate: false,
            device: &acct.device,
            ip: [127, 0, 0, 1],
        },
        pw,
    )
    .await
    .map_err(|e| e.map(|r| (r.status, r.code())))
    .expect("full login");
    (acct, s, statements)
}

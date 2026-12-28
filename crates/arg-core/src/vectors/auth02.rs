//! 02 section 6.2 for M1: items 1 to 5. Items 6 to 8 (local unlock, windows, recovery sessions)
//! belong to M2.

use arg_crypto::keys::SoftwareKeyPair;
use arg_crypto::opaque::{ArgS1, context, opaque_ke};
use arg_crypto::reg;
use arg_proto::Encode;
use arg_proto::auth::{
    CredentialIdentifier, LoginHello, LoginHelloTbs, RequestAuthInput, SessionClass,
    SessionKdfContext, SessionKeys, SignedRequestTbs, StepUpOperation, opaque_password_input,
};
use arg_proto::registry::{KeyUsage, SUITE_S1};
use arg_proto::transport::ErrorCode;
use arg_proto::types::{Bytes, Id, Signature, Text};
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, Identifiers, RegistrationUpload, ServerLogin,
    ServerLoginParameters, ServerRegistration, ServerSetup,
};
use serde_json::{Map, Value};

use super::{
    CREATED_AT, DEPLOYMENT, File, Fx, Tweak, V, bad_signatures, decode, det, det32, file, flip,
    hex, id, kp, ok, pk,
};

pub(super) fn files() -> Vec<File> {
    vec![
        rfc9807(),
        password_input(),
        s1_registration(),
        s1_login(),
        login_hello(),
        session_kdf(),
        request_mac(),
        signed_request(),
    ]
}

/// Item 1: RFC 9807 appendix C's P256-SHA256 vectors, as fetched into arg-crypto's fixtures.
/// crates/arg-crypto/tests/opaque.rs runs them through `ArgS1`'s structure with the identity KSF.
fn rfc9807() -> File {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../arg-crypto/tests/fixtures/rfc9807-p256.json"
    ))
    .expect("fixture");
    let mut v = Vec::new();
    let groups = fixture["vectors"].as_object().expect("vectors");
    for (name, g) in groups {
        let mut vec = V::new(
            format!("rfc9807-{}", name.to_lowercase().replace('.', "-")),
            format!(
                "RFC 9807 appendix {name} (P256-SHA256, identity KSF); reproduced by crates/arg-crypto/tests/opaque.rs"
            ),
        );
        let mut config = Map::new();
        for (k, x) in g["Configuration"].as_object().expect("config") {
            config.insert(k.clone(), x.clone());
        }
        vec = vec.i("configuration", Value::Object(config));
        for (k, x) in g["Input Values"].as_object().expect("inputs") {
            vec = vec.i(k, x.clone());
        }
        for (k, x) in g["Intermediate Values"].as_object().into_iter().flatten() {
            vec = vec.m(k, x.clone());
        }
        for (k, x) in g["Output Values"].as_object().expect("outputs") {
            vec = vec.o(k, x.clone());
        }
        v.push(vec);
    }
    file("opaque-rfc9807-p256", "02-auth-unlock.md", "2.2", v)
}

fn password_input() -> File {
    let user = Fx::new().user;
    let cases: [(&str, &str, String); 6] = [
        (
            "ascii",
            "ASCII, unchanged by NFKD",
            "correct horse battery staple".into(),
        ),
        (
            "ligature",
            "U+FB01 becomes \"fi\"",
            "\u{FB01}nance passphrase".into(),
        ),
        (
            "combining",
            "U+00E9 becomes e and U+0301",
            "caf\u{E9} au lait".into(),
        ),
        (
            "katakana",
            "Katakana with dakuten decomposed",
            "\u{30D1}\u{30B9}\u{30EF}\u{30FC}\u{30C9}".into(),
        ),
        (
            "hangul",
            "Hangul syllables decomposed into jamo",
            "\u{BE44}\u{BC00}\u{BC88}\u{D638}".into(),
        ),
        ("max-length", "1,024 bytes, the maximum", "a".repeat(1024)),
    ];
    let mut v = Vec::new();
    for (name, d, pw) in cases {
        let n = crate::password::normalize(&pw);
        let input = ok(name, opaque_password_input(&user, DEPLOYMENT, &n));
        v.push(
            V::new(format!("password-input-{name}"), d)
                .i("password", pw.as_str())
                .ih("user_id", user.as_bytes())
                .i("server_identity", DEPLOYMENT)
                .mh("nfkd", n.as_bytes())
                .oh("password_input", &input),
        );
    }
    for (name, d, pw) in [
        ("1025-bytes", "1,025 bytes", "a".repeat(1025)),
        (
            "nul",
            "Contains U+0000",
            "correct horse\u{0}battery".to_string(),
        ),
    ] {
        let n = crate::password::normalize(&pw);
        v.push(
            V::new(format!("password-input-{name}"), d)
                .i("password", pw.as_str())
                .ih("user_id", user.as_bytes())
                .i("server_identity", DEPLOYMENT)
                .reject("Malformed", opaque_password_input(&user, DEPLOYMENT, &n)),
        );
    }
    file("opaque-password-input", "02-auth-unlock.md", "2.3", v)
}

/// Deterministic randomness for opaque-ke, recording each draw.
struct Rec {
    tag: String,
    n: u32,
    draws: Vec<Vec<u8>>,
}

impl Rec {
    fn new(tag: &str) -> Self {
        Self {
            tag: tag.into(),
            n: 0,
            draws: Vec::new(),
        }
    }
}

impl rand_core::TryRng for Rec {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_be_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_be_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let b = det(&format!("{}/{}", self.tag, self.n), dst.len());
        self.n += 1;
        dst.copy_from_slice(&b);
        self.draws.push(b);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Rec {}

const PASSWORD: &str = "correct horse battery staple";

fn ids(user: &Id) -> Identifiers<'_> {
    Identifiers {
        client: Some(&user.as_bytes()[..]),
        server: Some(DEPLOYMENT.as_bytes()),
    }
}

fn credential(user: Id, registration: &str) -> Vec<u8> {
    CredentialIdentifier {
        user_id: user,
        registration_id: id(registration),
    }
    .to_bytes()
}

fn pw_input(user: &Id, pw: &str) -> Vec<u8> {
    opaque_password_input(user, DEPLOYMENT, &crate::password::normalize(pw))
        .expect("input")
        .to_vec()
}

struct Registration {
    setup: ServerSetup<ArgS1>,
    record: ServerRegistration<ArgS1>,
    request: Vec<u8>,
    response: Vec<u8>,
    upload: Vec<u8>,
    export_key: Vec<u8>,
    draws: Vec<Vec<u8>>,
}

/// A server setup from `opaque-setup`, and one registration of `user` under `cred`.
fn register(user: &Id, cred: &[u8], tag: &str) -> Registration {
    let mut setup_rng = Rec::new("opaque-setup");
    let setup = ServerSetup::<ArgS1>::new(&mut setup_rng);
    let mut rng = Rec::new(tag);
    let input = pw_input(user, PASSWORD);
    let start = ClientRegistration::<ArgS1>::start(&mut rng, &input).expect("start");
    let request = start.message.serialize().to_vec();
    let resp = ServerRegistration::<ArgS1>::start(&setup, start.message, cred).expect("server");
    let response = resp.message.serialize().to_vec();
    let fin = start
        .state
        .finish(
            &mut rng,
            &input,
            resp.message,
            ClientRegistrationFinishParameters::new(ids(user), None),
        )
        .expect("finish");
    let upload = fin.message.serialize().to_vec();
    let mut draws = setup_rng.draws;
    draws.extend(rng.draws);
    Registration {
        setup,
        record: ServerRegistration::finish(fin.message),
        request,
        response,
        upload,
        export_key: fin.export_key.to_vec(),
        draws,
    }
}

fn s1_registration() -> File {
    let user = Fx::new().user;
    let cred = credential(user, "registration");
    let r = register(&user, &cred, "opaque-registration");
    let base = |id_: &str, d: &str| {
        V::new(id_, d)
            .i("password", PASSWORD)
            .ih("password_input", &pw_input(&user, PASSWORD))
            .ih("client_identity", user.as_bytes())
            .ih("server_identity", DEPLOYMENT.as_bytes())
            .ih("credential_identifier", &cred)
    };
    let truncated = r.upload[..r.upload.len() - 1].to_vec();
    let v = vec![
        base(
            "opaque-s1-registration-001",
            "ARG-S1 registration with Argon2id; randomness: server setup, then the client",
        )
        .r(&r.draws)
        .mh("server_public_key", &r.setup.keypair().public().serialize())
        .oh("registration_request", &r.request)
        .oh("registration_response", &r.response)
        .oh("registration_upload", &r.upload)
        .oh("export_key", &r.export_key),
        base(
            "opaque-s1-registration-truncated-upload",
            "registration_upload one byte short",
        )
        .ih("registration_upload", &truncated)
        .reject(
            "Malformed",
            RegistrationUpload::<ArgS1>::deserialize(&truncated)
                .map_err(|_| arg_proto::Error::Malformed),
        ),
    ];
    file("opaque-s1-registration", "02-auth-unlock.md", "3.1", v)
}

struct LoginRun {
    ke1: Vec<u8>,
    ke2: Vec<u8>,
    ke3: Vec<u8>,
    result: Result<(Vec<u8>, Vec<u8>), crate::Error>,
    draws: Vec<Vec<u8>>,
}

/// One login. `record` is the server's (None: the fake-record path); `client` is the identity
/// the client finishes with.
fn login(
    reg: &Registration,
    record: Option<ServerRegistration<ArgS1>>,
    user: &Id,
    client: &Id,
    cred: &[u8],
    password: &str,
    tag: &str,
) -> LoginRun {
    let mut rng = Rec::new(tag);
    let ctx = context();
    let input = pw_input(client, password);
    let start = ClientLogin::<ArgS1>::start(&mut rng, &input).expect("start");
    let ke1 = start.message.serialize().to_vec();
    let s = ServerLogin::start(
        &mut rng,
        &reg.setup,
        record,
        start.message,
        cred,
        ServerLoginParameters {
            context: Some(&ctx),
            identifiers: ids(user),
        },
    )
    .expect("server start");
    let ke2 = s.message.serialize().to_vec();
    let fin = start.state.finish(
        &mut rng,
        &input,
        s.message,
        ClientLoginFinishParameters::new(Some(&ctx), ids(client), None),
    );
    let (ke3, result) = match fin {
        Ok(f) => {
            let ke3 = f.message.serialize().to_vec();
            let server = s
                .state
                .finish(
                    f.message,
                    ServerLoginParameters {
                        context: Some(&ctx),
                        identifiers: ids(user),
                    },
                )
                .expect("server finish");
            assert_eq!(server.session_key.to_vec(), f.session_key.to_vec());
            (ke3, Ok((f.export_key.to_vec(), f.session_key.to_vec())))
        }
        // 02 section 2.11: every OPAQUE failure is AuthFailed.
        Err(_) => (Vec::new(), Err(crate::Error::AuthFailed)),
    };
    LoginRun {
        ke1,
        ke2,
        ke3,
        result,
        draws: rng.draws,
    }
}

fn s1_login() -> File {
    let user = Fx::new().user;
    let cred = credential(user, "registration");
    let reg = register(&user, &cred, "opaque-registration");
    let base = |id_: &str, d: &str| {
        V::new(id_, d)
            .ih("client_identity", user.as_bytes())
            .ih("server_identity", DEPLOYMENT.as_bytes())
            .ih("credential_identifier", &cred)
            .ih("context", &context())
            .ih("registration_upload", &reg.upload)
            .r(&reg.draws)
    };
    let run = login(
        &reg,
        Some(reg.record.clone()),
        &user,
        &user,
        &cred,
        PASSWORD,
        "opaque-login",
    );
    let (export_key, session_key) = ok("opaque-s1-login-001", run.result);
    assert_eq!(
        export_key, reg.export_key,
        "login export_key equals registration's"
    );
    let mut v = vec![
        base(
            "opaque-s1-login-001",
            "ARG-S1 login after opaque-s1-registration-001; randomness: the registration's, then the login's",
        )
        .i("password", PASSWORD)
        .r(&run.draws)
        .oh("ke1", &run.ke1)
        .oh("ke2", &run.ke2)
        .oh("ke3", &run.ke3)
        .oh("session_key", &session_key)
        .oh("export_key", &export_key),
    ];
    let other = id("user-2");
    let new_cred = credential(user, "registration-2");
    let unknown_cred = credential(id("unknown-user"), "unknown-registration");
    let cases = [
        (
            "wrong-password",
            "Wrong password",
            Some(reg.record.clone()),
            user,
            cred.clone(),
            "correct horse battery stapler",
        ),
        (
            "fake-record",
            "Unknown account: the server's fake record (RFC 9807 section 6.3.2.2)",
            None,
            user,
            unknown_cred,
            PASSWORD,
        ),
        (
            "wrong-client-identity",
            "The client finishes with another client_identity",
            Some(reg.record.clone()),
            other,
            cred.clone(),
            PASSWORD,
        ),
        (
            "old-record-new-credential",
            "The record registered under one credential identifier, served under a new one",
            Some(reg.record.clone()),
            user,
            new_cred,
            PASSWORD,
        ),
    ];
    for (name, d, record, client, c, pw) in cases {
        let run = login(
            &reg,
            record,
            &user,
            &client,
            &c,
            pw,
            &format!("opaque-login-{name}"),
        );
        v.push(
            base(&format!("opaque-s1-login-{name}"), d)
                .i("password", pw)
                .ih("client_finish_identity", client.as_bytes())
                .ih("server_credential_identifier", &c)
                .r(&run.draws)
                .oh("ke1", &run.ke1)
                .oh("ke2", &run.ke2)
                .reject("AuthFailed", run.result),
        );
    }
    file("opaque-s1-login", "02-auth-unlock.md", "3.2", v)
}

fn hello_tbs(
    fx: &Fx,
    class: SessionClass,
    signer: &SoftwareKeyPair,
    candidate: bool,
) -> LoginHelloTbs {
    LoginHelloTbs {
        suite: SUITE_S1,
        session_class: class,
        server_identity: Text::new(DEPLOYMENT.into()).unwrap(),
        user_id: fx.user,
        device_id: fx.device_id,
        device_key_hash: pk(signer).key_hash(KeyUsage::DeviceSigning),
        candidate_key: candidate.then(|| pk(signer)),
        login_nonce: det32("login-nonce"),
        ke1: Bytes::new(det("ke1", 98)).unwrap(),
        created_at: CREATED_AT,
    }
}

fn signed_hello(
    tbs: LoginHelloTbs,
    signer: &SoftwareKeyPair,
    label: arg_crypto::label::SigLabel,
) -> LoginHello {
    let signature = Signature(arg_crypto::ecdsa::sign(signer, label, &tbs.to_bytes()).unwrap());
    LoginHello { tbs, signature }
}

fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len())
        .position(|w| w == needle)
        .expect("present")
}

fn login_hello() -> File {
    let fx = Fx::new();
    let cand = kp("candidate");
    let listed = fx.sig_pk();
    struct Case<'a> {
        name: &'a str,
        d: &'a str,
        hello: LoginHello,
        listed: Option<arg_proto::types::PublicKey>,
        candidate_listed: bool,
        may_stage: bool,
        error: Option<&'a str>,
    }
    let good = |class, candidate: bool| {
        let signer = if candidate { &cand } else { &fx.dk_sig };
        signed_hello(
            hello_tbs(&fx, class, signer, candidate),
            signer,
            reg::SIG_SESSION_AUTH,
        )
    };
    let case = |name, d, hello, listed, candidate_listed, may_stage, error| Case {
        name,
        d,
        hello,
        listed,
        candidate_listed,
        may_stage,
        error,
    };
    let full = good(SessionClass::Full, false);
    let mut cases = vec![
        case(
            "full",
            "full, listed device",
            full.clone(),
            Some(listed),
            false,
            false,
            None,
        ),
        case(
            "staged-listed",
            "staged_confirmation, listed device",
            good(SessionClass::StagedConfirmation, false),
            Some(listed),
            false,
            false,
            None,
        ),
        case(
            "pending-device",
            "pending_device, candidate key",
            good(SessionClass::PendingDevice, true),
            None,
            false,
            false,
            None,
        ),
        case(
            "staged-candidate",
            "staged_confirmation with a candidate key: a user with no device list yet, or a recovery commit (3.13)",
            good(SessionClass::StagedConfirmation, true),
            None,
            false,
            true,
            None,
        ),
        case(
            "device-not-active",
            "full, device not active",
            full.clone(),
            None,
            false,
            false,
            Some("DeviceNotActive"),
        ),
        case(
            "candidate-present-full",
            "candidate_key wrongly present: class full",
            good(SessionClass::Full, true),
            None,
            false,
            true,
            Some("Integrity"),
        ),
        case(
            "candidate-absent-pending",
            "candidate_key wrongly absent: class pending_device",
            good(SessionClass::PendingDevice, false),
            Some(listed),
            false,
            false,
            Some("Integrity"),
        ),
        case(
            "staged-candidate-refused",
            "staged_confirmation with a candidate key for a user who has a device list",
            good(SessionClass::StagedConfirmation, true),
            None,
            false,
            false,
            Some("Integrity"),
        ),
        case(
            "candidate-listed",
            "The candidate key is in a device list",
            good(SessionClass::PendingDevice, true),
            None,
            true,
            false,
            Some("Integrity"),
        ),
        case(
            "recovery-class",
            "class recovery: opened by RecoveryHello, not OPAQUE",
            good(SessionClass::Recovery, false),
            Some(listed),
            false,
            false,
            Some("Integrity"),
        ),
    ];
    let mut t = hello_tbs(&fx, SessionClass::Full, &fx.dk_sig, false);
    t.device_key_hash = pk(&cand).key_hash(KeyUsage::DeviceSigning);
    cases.push(case(
        "key-hash",
        "device_key_hash of another key",
        signed_hello(t, &fx.dk_sig, reg::SIG_SESSION_AUTH),
        Some(listed),
        false,
        false,
        Some("Integrity"),
    ));
    let mut t = hello_tbs(&fx, SessionClass::Full, &fx.dk_sig, false);
    t.suite = 0x0002;
    cases.push(case(
        "wrong-suite",
        "suite 0x0002",
        signed_hello(t, &fx.dk_sig, reg::SIG_SESSION_AUTH),
        Some(listed),
        false,
        false,
        Some("Integrity"),
    ));
    let mut t = hello_tbs(&fx, SessionClass::Full, &fx.dk_sig, false);
    t.server_identity = Text::new("other.example".into()).unwrap();
    cases.push(case(
        "server-identity",
        "Another deployment's server_identity",
        signed_hello(t, &fx.dk_sig, reg::SIG_SESSION_AUTH),
        Some(listed),
        false,
        false,
        Some("Integrity"),
    ));
    cases.push(case(
        "wrong-label",
        "Signed under arg/S1/sig/request",
        signed_hello(
            hello_tbs(&fx, SessionClass::Full, &fx.dk_sig, false),
            &fx.dk_sig,
            reg::SIG_REQUEST,
        ),
        Some(listed),
        false,
        false,
        Some("Integrity"),
    ));
    for (k, bad) in bad_signatures(&full.signature.0) {
        let mut h = full.clone();
        h.signature = Signature(bad);
        cases.push(Case {
            name: k,
            d: "Signature variant (00 section 11, rule 6)",
            hello: h,
            listed: Some(listed),
            candidate_listed: false,
            may_stage: false,
            error: Some("Integrity"),
        });
    }
    let fields: [(&str, Tweak<LoginHelloTbs>); 4] = [
        ("bit-user-id", |t| t.user_id = id("user-2")),
        ("bit-login-nonce", |t| t.login_nonce[0] ^= 1),
        ("bit-ke1", |t| t.ke1 = Bytes::new(flip(&t.ke1, 0)).unwrap()),
        ("bit-created-at", |t| t.created_at ^= 1),
    ];
    for (name, f) in fields {
        let mut h = full.clone();
        f(&mut h.tbs);
        cases.push(Case {
            name,
            d: "A signed field changed after signing",
            hello: h,
            listed: Some(listed),
            candidate_listed: false,
            may_stage: false,
            error: Some("Integrity"),
        });
    }
    let mut v = Vec::new();
    for c in cases {
        let res = c.hello.check(
            DEPLOYMENT,
            c.listed.as_ref(),
            c.candidate_listed,
            c.may_stage,
        );
        let base = V::new(format!("login-hello-{}", c.name), c.d)
            .i("server_identity", DEPLOYMENT)
            .i(
                "listed_key",
                c.listed.map_or(Value::Null, |k| hex(k.as_bytes())),
            )
            .i("candidate_listed", c.candidate_listed)
            .i("may_stage", c.may_stage)
            .ih("login_hello", &c.hello.to_bytes());
        v.push(match c.error {
            None => {
                let signer = ok(c.name, res.map_err(|_| crate::Error::Internal));
                base.oh("signer", signer.as_bytes())
            }
            Some(code) => base.reject_code(code, res),
        });
    }
    let pending = good(SessionClass::PendingDevice, true);
    let bytes = pending.to_bytes();
    let mut compressed = bytes.clone();
    compressed[find(&bytes, pk(&cand).as_bytes())] = 0x02;
    v.push(
        V::new(
            "login-hello-compressed-candidate",
            "candidate_key with first byte 0x02",
        )
        .ih("login_hello", &compressed)
        .reject("Malformed", decode::<LoginHello>(&compressed)),
    );
    let trailing = [bytes, vec![0]].concat();
    v.push(
        V::new("login-hello-trailing", "One byte after the structure")
            .ih("login_hello", &trailing)
            .reject("Malformed", decode::<LoginHello>(&trailing)),
    );
    file("login-hello", "02-auth-unlock.md", "2.5.2", v)
}

fn kdf_ctx(fx: &Fx, class: SessionClass, epoch: u32, nonce: [u8; 32]) -> SessionKdfContext {
    SessionKdfContext {
        user_id: fx.user,
        device_id: fx.device_id,
        session_class: class,
        epoch,
        nonce,
    }
}

fn session_kdf() -> File {
    let fx = Fx::new();
    let session_key = det32("session-key");
    let mut v = Vec::new();
    let c0 = kdf_ctx(&fx, SessionClass::Full, 0, det32("login-nonce"));
    let k0 = ok("session-kdf-001", SessionKeys::derive(&session_key, &c0));
    let c1 = kdf_ctx(&fx, SessionClass::Full, 1, det32("refresh-nonce"));
    let k1 = ok(
        "session-kdf-002",
        SessionKeys::derive(k0.chain_key.expose(), &c1),
    );
    let cs = kdf_ctx(
        &fx,
        SessionClass::StagedConfirmation,
        0,
        det32("login-nonce"),
    );
    let ks = ok("session-kdf-003", SessionKeys::derive(&session_key, &cs));
    for (id_, d, ikm, ctx, k) in [
        (
            "session-kdf-001",
            "Epoch 0 of a full session: ikm is session_key",
            session_key.to_vec(),
            &c0,
            &k0,
        ),
        (
            "session-kdf-002",
            "Epoch 1: ikm is epoch 0's chain_key, nonce the refresh request_nonce",
            k0.chain_key.expose().to_vec(),
            &c1,
            &k1,
        ),
        (
            "session-kdf-003",
            "Epoch 0 of a staged_confirmation session",
            session_key.to_vec(),
            &cs,
            &ks,
        ),
    ] {
        v.push(
            V::new(id_, d)
                .ih("ikm", &ikm)
                .ih("user_id", fx.user.as_bytes())
                .ih("device_id", fx.device_id.as_bytes())
                .i("session_class", ctx.session_class.code())
                .i("epoch", ctx.epoch)
                .ih("nonce", &ctx.nonce)
                .mh("context", &ctx.to_bytes())
                .oh("request_key", k.request_key.expose())
                .oh("session_id", &k.session_id)
                .oh("chain_key", k.chain_key.expose()),
        );
    }
    file("session-kdf", "02-auth-unlock.md", "2.5.3", v)
}

fn request_mac() -> File {
    let fx = Fx::new();
    let k0 = SessionKeys::derive(
        &det32("session-key"),
        &kdf_ctx(&fx, SessionClass::Full, 0, det32("login-nonce")),
    )
    .unwrap();
    let k1 = SessionKeys::derive(
        k0.chain_key.expose(),
        &kdf_ctx(&fx, SessionClass::Full, 1, det32("refresh-nonce")),
    )
    .unwrap();
    let input = RequestAuthInput {
        session_id: k0.session_id,
        epoch: 0,
        seq: 1,
        request_digest: det32("request-digest"),
    };
    let tag = k0.tag(&input);
    // The server answers a failed tag with SessionExpired (arg-server's session layer).
    let check = |k: &SessionKeys, i: &RequestAuthInput, t: &[u8]| {
        if k.verify_tag(i, t) {
            Ok(())
        } else {
            Err(ErrorCode::SessionExpired)
        }
    };
    let base = |id_: &str, d: &str, i: &RequestAuthInput| {
        V::new(id_, d)
            .ih("request_key", k0.request_key.expose())
            .ih("session_id", &i.session_id)
            .i("epoch", i.epoch)
            .i("seq", super::u64s(i.seq))
            .ih("request_digest", &i.request_digest)
            .mh("input", &i.to_bytes())
    };
    ok(
        "request-mac-001",
        check(&k0, &input, &tag).map_err(|_| crate::Error::Internal),
    );
    let mut v = vec![
        base(
            "request-mac-001",
            "Tag of the first request of epoch 0",
            &input,
        )
        .oh("tag", &tag),
    ];
    let changes: [(&str, Tweak<RequestAuthInput>); 4] = [
        ("session-id", |i| i.session_id[0] ^= 1),
        ("epoch", |i| i.epoch = 1),
        ("seq", |i| i.seq = 2),
        ("digest", |i| i.request_digest[31] ^= 1),
    ];
    for (name, f) in changes {
        let mut i = input.clone();
        f(&mut i);
        v.push(
            base(
                &format!("request-mac-{name}"),
                &format!("{name} changed; the tag is epoch 0's"),
                &i,
            )
            .ih("tag", &tag)
            .reject_code("SessionExpired", check(&k0, &i, &tag)),
        );
    }
    let bad = flip(&tag, 0);
    v.push(
        base(
            "request-mac-tag-bit",
            "First bit of the tag flipped",
            &input,
        )
        .ih("tag", &bad)
        .reject_code("SessionExpired", check(&k0, &input, &bad)),
    );
    v.push(
        base(
            "request-mac-other-epoch-key",
            "Checked under epoch 1's request_key",
            &input,
        )
        .ih("tag", &tag)
        .reject_code("SessionExpired", check(&k1, &input, &tag)),
    );
    file("request-mac", "02-auth-unlock.md", "2.5.4", v)
}

fn signed_request() -> File {
    let fx = Fx::new();
    let cand = kp("candidate");
    let tbs = |op, signer: &SoftwareKeyPair| SignedRequestTbs {
        suite: SUITE_S1,
        server_identity: Text::new(DEPLOYMENT.into()).unwrap(),
        user_id: fx.user,
        device_id: fx.device_id,
        device_key_hash: pk(signer).key_hash(KeyUsage::DeviceSigning),
        session_id: det("session-id", 16).try_into().unwrap(),
        request_nonce: det32("request-nonce"),
        operation: op,
        request_digest: det32("request-digest"),
        created_at: CREATED_AT,
    };
    let verify = |signer: &SoftwareKeyPair, label, t: &[u8], s: &[u8]| {
        arg_crypto::ecdsa::verify(signer.public(), label, t, s)
    };
    let mut v = Vec::new();
    let mut step_up = None;
    for (id_, d, op, signer) in [
        (
            "signed-request-001",
            "Step-up re-registration with a new password, signed by DK_sig",
            StepUpOperation::ReRegisterNewPassword,
            &fx.dk_sig,
        ),
        (
            "signed-request-002",
            "A recovery call (0x0007), signed by the recovery session's candidate_key",
            StepUpOperation::RecoveryCall,
            &cand,
        ),
    ] {
        let t = tbs(op, signer).to_bytes();
        let sig = arg_crypto::ecdsa::sign(signer, reg::SIG_REQUEST, &t).unwrap();
        ok(id_, verify(signer, reg::SIG_REQUEST, &t, &sig));
        v.push(
            V::new(id_, d)
                .ih("signer_pk", signer.public())
                .ih("tbs", &t)
                .oh("signature", &sig),
        );
        step_up.get_or_insert((t, sig));
    }
    let (t, sig) = step_up.expect("first");
    let base = |id_: &str, d: &str, t: &[u8], s: &[u8]| {
        V::new(id_, d)
            .ih("signer_pk", fx.dk_sig.public())
            .ih("tbs", t)
            .ih("signature", s)
    };
    for (k, bad) in bad_signatures(&sig) {
        v.push(
            base(
                &format!("signed-request-{k}"),
                "Signature variant (00 section 11, rule 6)",
                &t,
                &bad,
            )
            .reject(
                "BadSignature",
                verify(&fx.dk_sig, reg::SIG_REQUEST, &t, &bad),
            ),
        );
    }
    v.push(
        base(
            "signed-request-wrong-label",
            "Verified under arg/S1/sig/session-auth",
            &t,
            &sig,
        )
        .reject(
            "BadSignature",
            verify(&fx.dk_sig, reg::SIG_SESSION_AUTH, &t, &sig),
        ),
    );
    let other_op = tbs(StepUpOperation::DeleteAccount, &fx.dk_sig).to_bytes();
    v.push(
        base(
            "signed-request-operation",
            "operation changed to 0x0006 after signing",
            &other_op,
            &sig,
        )
        .reject(
            "BadSignature",
            verify(&fx.dk_sig, reg::SIG_REQUEST, &other_op, &sig),
        ),
    );
    let op_at = 2 + 4 + DEPLOYMENT.len() + 16 + 16 + 32 + 16 + 32;
    let mut unlisted = t.clone();
    unlisted[op_at..op_at + 2].copy_from_slice(&0x000Cu16.to_be_bytes());
    v.push(
        base(
            "signed-request-unlisted-operation",
            "operation 0x000C is unlisted",
            &unlisted,
            &sig,
        )
        .reject("Malformed", decode::<SignedRequestTbs>(&unlisted)),
    );
    file("signed-request", "02-auth-unlock.md", "2.5.4", v)
}

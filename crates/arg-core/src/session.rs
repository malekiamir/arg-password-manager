//! The OPAQUE client and sessions (spec 02 sections 3.1, 3.2 and 3.4).

use arg_crypto::opaque::opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
};
use arg_crypto::opaque::{ArgS1, context};
use arg_crypto::reg;
use arg_proto::Encode;
use arg_proto::auth::{
    LoginChallenge, LoginHandle, LoginHello, LoginHelloTbs, LoginInit, RequestAuthInput,
    SessionClass, SessionKdfContext, SessionKeys, SignedRequestTbs, StepUpOperation,
};
use arg_proto::registry::{KeyUsage, SUITE_S1};
use arg_proto::transport::{
    self, LoginFinish, LoginStartResponse, RegisterFinish, RegisterStage, RegisterStart,
    RegisterStartResponse, RequestNonce, SessionInfo, StepUp,
};
use arg_proto::types::{Bytes, Id, Signature, Text};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::keys::Device;
use crate::transport::{Api, Request, decode, hex};
use crate::{Config, Error};

/// `export_key` (01 K-02): zeroized on drop, used only for KD-1.
pub(crate) type ExportKey = Zeroizing<Vec<u8>>;

fn identifiers<'a>(user: &'a Id, cfg: &'a Config) -> Identifiers<'a> {
    Identifiers {
        client: Some(&user.as_bytes()[..]),
        server: Some(cfg.deployment_id.as_bytes()),
    }
}

/// `server_s_pk` is in the compiled set (02 section 2.4).
fn pinned(cfg: &Config, server_s_pk: &[u8]) -> Result<(), Error> {
    if cfg
        .server_keys
        .iter()
        .any(|k| bool::from(k[..].ct_eq(server_s_pk)))
    {
        Ok(())
    } else {
        Err(Error::ServerKeyMismatch)
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// How a registration starts: with a sign-up code, or in a `full` session (re-registration,
/// 02 sections 3.6 and 3.7).
pub(crate) enum Start<'a> {
    SignUp {
        email: &'a Text<320>,
        code: [u8; 16],
    },
    Session(&'a mut Session),
    /// In a `recovery` session (02 section 3.13, client step 4).
    Recovery(&'a mut crate::recover::RecoverySession, &'a Device),
}

/// Registration (02 section 3.1, client steps 2 to 5). Returns the registration's
/// `export_key`.
pub(crate) fn register(
    api: &Api<'_>,
    cfg: &Config,
    how: Start<'_>,
    user: &Id,
    input: &[u8],
) -> Result<ExportKey, Error> {
    let mut rng = arg_crypto::random::os_rng();
    let start = ClientRegistration::<ArgS1>::start(&mut rng, input).map_err(|_| Error::Internal)?;
    let registration_id = crate::rng::id()?;
    let request = Bytes::new(start.message.serialize().to_vec())?;
    let resp: RegisterStartResponse = decode(&match how {
        Start::SignUp { email, code } => api.post(
            "/v1/register/start",
            &RegisterStart {
                suite: SUITE_S1,
                signup_token: code,
                email: email.clone(),
                user_id: *user,
                registration_id,
                request,
            },
        )?,
        Start::Session(s) => s.call(
            api,
            "POST",
            "/v1/register/stage",
            RegisterStage {
                registration_id,
                request,
            }
            .to_bytes(),
        )?,
        Start::Recovery(s, device) => s.call(
            api,
            cfg,
            device,
            "POST",
            "/v1/recovery/stage",
            RegisterStage {
                registration_id,
                request,
            }
            .to_bytes(),
        )?,
    })?;
    let response =
        RegistrationResponse::deserialize(&resp.response).map_err(|_| Error::AuthFailed)?;
    let fin = start
        .state
        .finish(
            &mut rng,
            input,
            response,
            ClientRegistrationFinishParameters::new(identifiers(user, cfg), None),
        )
        .map_err(|_| Error::AuthFailed)?;
    pinned(cfg, &fin.server_s_pk.serialize())?;
    api.post(
        "/v1/register/finish",
        &RegisterFinish {
            user_id: *user,
            registration_id,
            upload: Bytes::new(fin.message.serialize().to_vec())?,
        },
    )?;
    Ok(Zeroizing::new(fin.export_key.to_vec()))
}

/// An open session (02 section 2.5): epoch 0 keys and the last sequence number sent.
pub(crate) struct Session {
    /// `None` after a local or quick unlock: no session exists (02 section 3.9, step 8).
    keys: Option<SessionKeys>,
    seq: u64,
}

impl Session {
    /// No session: every call fails as [`Error::Unreachable`], so writes queue and syncing
    /// waits for an online unlock (02 section 3.9, step 8; DESIGN section 4.1).
    pub fn offline() -> Self {
        Self { keys: None, seq: 0 }
    }

    /// Whether this is [`Session::offline`].
    pub fn is_offline(&self) -> bool {
        self.keys.is_none()
    }

    /// A request carrying the request MAC (02 section 2.5.4) with the next sequence number.
    pub fn call(
        &mut self,
        api: &Api<'_>,
        method: &'static str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        self.call_with(api, method, path, body, None)
    }

    /// A step-up request (02 section 3.5, client step 1): a fresh `request_nonce`, then
    /// `SignedRequestTBS` signed by `DK_sig`, sent with the MACed `POST`.
    #[allow(
        clippy::too_many_arguments,
        reason = "SignedRequestTBS draws on the session, deployment, device, user and request"
    )]
    pub fn step_up(
        &mut self,
        api: &Api<'_>,
        cfg: &Config,
        device: &Device,
        user: &Id,
        op: StepUpOperation,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        let n: RequestNonce = decode(&self.call(api, "POST", "/v1/stepup/nonce", Vec::new())?)?;
        let tbs = SignedRequestTbs {
            suite: SUITE_S1,
            server_identity: Text::new(cfg.deployment_id.clone())?,
            user_id: *user,
            device_id: device.device_id,
            device_key_hash: device.sig_hash(),
            session_id: self.keys.as_ref().ok_or(Error::Unreachable)?.session_id,
            request_nonce: n.nonce,
            operation: op,
            request_digest: transport::request_digest("POST", path, &body)?,
            created_at: now_ms(),
        };
        let signature = Signature(device.sign(reg::SIG_REQUEST, &tbs.to_bytes())?);
        let header = hex(&StepUp { tbs, signature }.to_bytes());
        self.call_with(
            api,
            "POST",
            path,
            body,
            Some((transport::HEADER_STEP_UP, header)),
        )
    }

    fn call_with(
        &mut self,
        api: &Api<'_>,
        method: &'static str,
        path: &str,
        body: Vec<u8>,
        extra: Option<(&'static str, String)>,
    ) -> Result<Vec<u8>, Error> {
        let req = self.request(method, path, body, extra)?;
        api.call(req)
    }

    /// A request carrying the request MAC with the next sequence number, for the caller to
    /// send: the push stream, which the app holds open (DESIGN section 4.7).
    pub fn request(
        &mut self,
        method: &'static str,
        path: &str,
        body: Vec<u8>,
        extra: Option<(&'static str, String)>,
    ) -> Result<Request, Error> {
        let keys = self.keys.as_ref().ok_or(Error::Unreachable)?;
        self.seq += 1;
        let digest = transport::request_digest(method, path, &body)?;
        let tag = keys.tag(&RequestAuthInput {
            session_id: keys.session_id,
            epoch: 0,
            seq: self.seq,
            request_digest: digest,
        });
        let mut headers = vec![
            (transport::HEADER_SESSION, hex(&keys.session_id)),
            (transport::HEADER_EPOCH, "0".into()),
            (transport::HEADER_SEQ, self.seq.to_string()),
            (transport::HEADER_TAG, hex(&tag)),
        ];
        if method == "POST" {
            headers.push(("content-type", transport::MEDIA_TYPE.into()));
        }
        headers.extend(extra);
        Ok(Request {
            method,
            path: path.into(),
            headers,
            body,
        })
    }

    /// Ends the session on the server (02 section 3.4, item 5). Failures are ignored: the keys
    /// are dropped either way, which ends the session for this client.
    pub fn end(mut self, api: &Api<'_>) {
        api.farewell(self.last_request().into_iter().collect());
    }

    /// Drops the keys and returns the request that ends the session on the server. `None` if
    /// there is no session.
    pub fn last_request(&mut self) -> Option<Request> {
        let last = self.request("POST", "/v1/session/end", Vec::new(), None);
        self.keys = None;
        last.ok()
    }
}

/// Login, spec 02 section 3.2, client steps C2 to C9, as `device` for `user`. With
/// `candidate`, the device's key is sent as `candidate_key` (sign-up's confirmation login).
/// Returns the session and the login's `export_key`.
pub(crate) fn login(
    api: &Api<'_>,
    cfg: &Config,
    user: &Id,
    device: &Device,
    class: SessionClass,
    candidate: bool,
    input: &[u8],
) -> Result<(Session, ExportKey), Error> {
    // C2.
    let ch = challenge(api, LoginHandle::UserId(*user))?;
    if ch.user_id != *user {
        return Err(Error::AuthFailed);
    }
    login_after(api, cfg, &ch, device, class, candidate, input)
}

/// New-device login (02 section 3.3): C2 by email, whose `user_id` is a claim that a wrong
/// password fails at C6; then C3 to C9 as a `pending_device` session with `candidate_key`.
/// Returns the session, the `export_key` and the claimed `user_id`.
pub(crate) fn login_new_device(
    api: &Api<'_>,
    cfg: &Config,
    email: &Text<320>,
    device: &Device,
    pw: &str,
) -> Result<(Session, ExportKey, Id), Error> {
    let ch = challenge(api, LoginHandle::Email(email.clone()))?;
    let input = crate::password::input(&ch.user_id, cfg, pw)?;
    let (s, e) = login_after(
        api,
        cfg,
        &ch,
        device,
        SessionClass::PendingDevice,
        true,
        &input,
    )?;
    Ok((s, e, ch.user_id))
}

pub(crate) fn challenge(api: &Api<'_>, handle: LoginHandle) -> Result<LoginChallenge, Error> {
    decode(&api.post(
        "/v1/login/init",
        &LoginInit {
            suite: SUITE_S1,
            handle,
        },
    )?)
}

/// C3 to C9 after the challenge, for its `user_id`.
fn login_after(
    api: &Api<'_>,
    cfg: &Config,
    ch: &LoginChallenge,
    device: &Device,
    class: SessionClass,
    candidate: bool,
    input: &[u8],
) -> Result<(Session, ExportKey), Error> {
    let user = &ch.user_id;
    // C3, C4.
    let mut rng = arg_crypto::random::os_rng();
    let start = ClientLogin::<ArgS1>::start(&mut rng, input).map_err(|_| Error::Internal)?;
    let pk = *device.sig.public_key();
    let tbs = LoginHelloTbs {
        suite: SUITE_S1,
        session_class: class,
        server_identity: Text::new(cfg.deployment_id.clone())?,
        user_id: *user,
        device_id: device.device_id,
        device_key_hash: pk.key_hash(KeyUsage::DeviceSigning),
        candidate_key: candidate.then_some(pk),
        login_nonce: ch.login_nonce,
        ke1: Bytes::new(start.message.serialize().to_vec())?,
        created_at: now_ms(),
    };
    let signature = Signature(device.sign(reg::SIG_SESSION_AUTH, &tbs.to_bytes())?);
    // C5.
    let ke2: LoginStartResponse =
        decode(&api.post("/v1/login/start", &LoginHello { tbs, signature })?)?;
    // C6, C7: on failure, send no KE3.
    let response = CredentialResponse::deserialize(&ke2.ke2).map_err(|_| Error::AuthFailed)?;
    let ctx = context();
    let fin = start
        .state
        .finish(
            &mut rng,
            input,
            response,
            ClientLoginFinishParameters::new(Some(&ctx), identifiers(user, cfg), None),
        )
        .map_err(|_| Error::AuthFailed)?;
    pinned(cfg, &fin.server_s_pk.serialize())?;
    // C8: session keys, then the session key goes (`fin` is dropped at the end of this
    // function; the library zeroizes it).
    let keys = SessionKeys::derive(
        &fin.session_key,
        &SessionKdfContext {
            user_id: *user,
            device_id: device.device_id,
            session_class: class,
            epoch: 0,
            nonce: ch.login_nonce,
        },
    )?;
    let export_key = Zeroizing::new(fin.export_key.to_vec());
    // C9. The server's code is passed on: after C6 a refusal is either an integrity failure
    // or a late KE3 (more than 60 s), and the client cannot tell which.
    let info: SessionInfo = decode(&api.post(
        "/v1/login/finish",
        &LoginFinish {
            login_nonce: ch.login_nonce,
            ke3: Bytes::new(fin.message.serialize().to_vec())?,
        },
    )?)?;
    if info.session_class != class {
        return Err(Error::Protocol(arg_proto::Error::Unauthorized));
    }
    Ok((
        Session {
            keys: Some(keys),
            seq: 0,
        },
        export_key,
    ))
}

/// The confirmation login's `export_key` equals the registration's (02 section 3.1, client
/// step 7), in constant time.
pub(crate) fn same_export_key(a: &[u8], b: &[u8]) -> Result<(), Error> {
    if bool::from(a.ct_eq(b)) {
        Ok(())
    } else {
        Err(Error::StagedRecordMismatch)
    }
}

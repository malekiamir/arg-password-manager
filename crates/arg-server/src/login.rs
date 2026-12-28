//! Login (spec 02 section 3.2, server steps S1 to S7) and sessions.

use std::net::IpAddr;
use std::time::Instant;

use arg_crypto::opaque::opaque_ke::{
    CredentialFinalization, CredentialRequest, Identifiers, ServerLogin, ServerLoginParameters,
    ServerRegistration,
};
use arg_crypto::opaque::{ArgS1, context};
use arg_proto::auth::{
    CredentialIdentifier, LoginChallenge, LoginHandle, LoginHello, LoginInit, SessionClass,
    SessionKdfContext, SessionKeys,
};
use arg_proto::registry::{KeyUsage, SUITE_S1};
use arg_proto::transport::{
    Alert, ErrorCode, LoginFinish, LoginStartResponse, PushKind, SessionInfo,
};
use arg_proto::types::{Id, PublicKey, Text};
use arg_proto::{Decode, Encode};
use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;

use crate::db;
use crate::error::{ApiError, encoded};
use crate::limits::{self, Bucket, Net};
use crate::session::Peer;
use crate::state::{
    AppState, CHALLENGE_TTL, Challenge, KE3_TTL, PendingLogin, Provisional, SessionView, now_ms,
};

const DAY_MS: i64 = 24 * 3600 * 1000;

pub(crate) fn decode<T: Decode>(b: &[u8]) -> Result<T, ApiError> {
    T::from_bytes(b).map_err(ApiError::from)
}

fn code(c: ErrorCode) -> ApiError {
    ApiError::Code(c)
}

/// Server-defined email normalization (spec 02 section 4.1): trimmed, ASCII-lowercased, one `@`
/// with both sides non-empty, no control characters or spaces.
pub(crate) fn normalize_email(e: &str) -> Result<String, ApiError> {
    let e = e.trim().to_ascii_lowercase();
    let ok = e.len() <= 320
        && e.split('@').count() == 2
        && !e.starts_with('@')
        && !e.ends_with('@')
        && !e.chars().any(|c| c.is_control() || c.is_whitespace());
    if ok {
        Ok(e)
    } else {
        Err(code(ErrorCode::Malformed))
    }
}

impl AppState {
    fn identifiers<'a>(&'a self, user: &'a Id) -> Identifiers<'a> {
        Identifiers {
            client: Some(&user.as_bytes()[..]),
            server: Some(self.config().deployment_id.as_bytes()),
        }
    }

    /// Fake `user_id` for an unknown email (spec 02 section 4.4, item 1).
    fn fake_user_id(&self, email: &str) -> Id {
        Id::new(self.keys().enum_prf(b"user", email.as_bytes())).expect("non-zero")
    }

    /// Fake credential identifier, stable per `user_id`.
    fn fake_credential(&self, user: &Id) -> Vec<u8> {
        CredentialIdentifier {
            user_id: *user,
            registration_id: Id::new(self.keys().enum_prf(b"registration", user.as_bytes()))
                .expect("non-zero"),
        }
        .to_bytes()
    }

    pub(crate) async fn b1(&self, ip: IpAddr) -> Result<(), ApiError> {
        let limit = self.config().limits.b1_per_10_min;
        if limits::admit(
            self.db(),
            Bucket::B1,
            Net::host(ip).bytes(),
            limit,
            now_ms(),
        )
        .await?
        {
            Ok(())
        } else {
            Err(code(ErrorCode::RateLimited))
        }
    }
}

/// Which failure count a login belongs to, for the alerts of 02 section 4.3: B3's per enrolled
/// device, or B4's per account for candidate keys.
struct FailureScope<'a> {
    user: &'a Id,
    device: &'a Id,
    candidate: Option<&'a PublicKey>,
    peer: IpAddr,
}

/// Queues a `LoginFailures` alert when the failures counted up to `until` reach the threshold
/// (B3: at 5 for an enrolled device; B4: after 3 for candidate keys), at most once a day per
/// device. Returns whether it queued one.
async fn failure_alert(
    st: &AppState,
    conn: &mut sqlx::PgConnection,
    f: &FailureScope<'_>,
    now: i64,
    until: i64,
) -> Result<bool, ApiError> {
    let lim = &st.config().limits;
    // B3 counts per enrolled device; B4 per account, whichever new keys were tried.
    let (bucket, key, threshold, subject): (Bucket, &[u8], usize, &Id) = match f.candidate {
        None => (Bucket::B3, f.device.as_bytes(), lim.b3_alert_at, f.device),
        Some(_) => (
            Bucket::NewDeviceFailures,
            f.user.as_bytes(),
            lim.b4_alert_after,
            f.user,
        ),
    };
    let failures = limits::count_between(conn, bucket, key, now - DAY_MS, until).await?;
    if failures < threshold {
        return Ok(false);
    }
    let alert = Alert {
        at: now as u64,
        network: Text::new(Net::label(f.peer))?,
        device_id: *f.device,
        key_hash: f.candidate.map(|k| k.key_hash(KeyUsage::DeviceSigning)),
        failures: failures as u32,
    };
    Ok(crate::push::alert(
        conn,
        f.user,
        PushKind::LoginFailures,
        *subject,
        alert,
        Some(DAY_MS),
        now,
    )
    .await?)
}

/// S1. `POST /v1/login/init`.
pub(crate) async fn init(
    State(st): State<AppState>,
    Peer(ip): Peer,
    body: Bytes,
) -> Result<Response, ApiError> {
    st.b1(ip).await?;
    let init: LoginInit = decode(&body)?;
    if init.suite != SUITE_S1 {
        return Err(code(ErrorCode::UnknownSuite));
    }
    let user_id = match init.handle {
        // A user_id handle names itself, real or not; S5 serves the fake record for it.
        LoginHandle::UserId(id) => id,
        LoginHandle::Email(e) => {
            let email = normalize_email(e.as_str())?;
            match db::user_by_email(st.db(), &email).await? {
                Some(id) => id,
                None => st.fake_user_id(&email),
            }
        }
    };
    let login_nonce: [u8; 32] =
        arg_crypto::random::array().map_err(|_| code(ErrorCode::Unavailable))?;
    st.mem().challenges.insert(
        login_nonce,
        Challenge {
            user_id,
            issued: Instant::now(),
        },
    );
    Ok(encoded(&LoginChallenge {
        login_nonce,
        user_id,
    }))
}

/// S2 to S5. `POST /v1/login/start` with a `LoginHello`; answers KE2.
pub(crate) async fn start(
    State(st): State<AppState>,
    Peer(ip): Peer,
    body: Bytes,
) -> Result<Response, ApiError> {
    st.b1(ip).await?;
    let integrity = || code(ErrorCode::Integrity);
    // S2.
    let hello: LoginHello = decode(&body).map_err(|_| integrity())?;
    let t = &hello.tbs;
    if t.suite != SUITE_S1 || t.server_identity.as_str() != st.config().deployment_id {
        return Err(integrity());
    }
    {
        let mut mem = st.mem();
        let c = mem
            .challenges
            .remove(&t.login_nonce)
            .ok_or_else(integrity)?;
        if c.user_id != t.user_id || c.issued.elapsed() >= CHALLENGE_TTL {
            return Err(integrity());
        }
    }
    // S3. Strict decoding makes Encode(tbs) the received bytes less the signature.
    let (listed, candidate_listed, may_stage) = match &t.candidate_key {
        None => {
            let devices = db::active_devices(st.db(), &t.user_id).await?;
            let listed = devices
                .into_iter()
                .find(|(d, _)| *d == t.device_id)
                .map(|(_, pk)| pk);
            (listed, false, false)
        }
        Some(ck) => (
            None,
            db::key_listed(st.db(), ck).await?,
            // Sign-up's confirmation, or a recovery's (02 section 3.13, Commit).
            !db::has_devices(st.db(), &t.user_id).await?
                || (t.session_class == SessionClass::StagedConfirmation
                    && crate::recovery::may_stage(&st, &t.user_id, ck).await?),
        ),
    };
    hello
        .check(
            &st.config().deployment_id,
            listed.as_ref(),
            candidate_listed,
            may_stage,
        )
        .map_err(code)?;

    // S4, and S5's provisional failure (RFC 9807 section 9.2), in one transaction under the
    // advisory locks of every counter involved.
    let now = now_ms();
    let net = Net::block(ip);
    let lim = st.config().limits.clone();
    let device_key = *t.device_id.as_bytes();
    let user = *t.user_id.as_bytes();
    let listed = t.candidate_key.is_none();
    let ck: Option<[u8; 65]> = t.candidate_key.map(|k| *k.as_bytes());
    let user_net = [&user[..], net.bytes()].concat();
    let mut keys: Vec<(Bucket, &[u8])> = vec![(Bucket::B2, net.bytes())];
    match &ck {
        None => keys.push((Bucket::B3, &device_key)),
        Some(ck) => keys.extend([
            (Bucket::B4Net, &user_net[..]),
            (Bucket::B4, &user[..]),
            (Bucket::B5, &ck[..]),
            (Bucket::NewDeviceFailures, &user[..]),
        ]),
    }
    let mut tx = st.db().begin().await?;
    limits::lock(&mut tx, &keys).await?;
    if limits::count(&mut tx, Bucket::B2, net.bytes(), now).await? >= lim.b2_per_hour {
        return Err(code(ErrorCode::RateLimited));
    }
    match &ck {
        None => {
            if limits::consecutive_blocked(&mut tx, &device_key, now).await?
                || limits::count(&mut tx, Bucket::B3, &device_key, now).await? >= lim.b3_per_day
            {
                return Err(code(ErrorCode::RateLimited));
            }
        }
        Some(ck) => {
            let pending = crate::session::pending_count(&mut tx, &user, now).await?;
            let refused = limits::count(&mut tx, Bucket::B4Net, &user_net, now).await?
                >= lim.b4_per_net_day
                || limits::count(&mut tx, Bucket::B4, &user, now).await? >= lim.b4_per_day
                || limits::count(&mut tx, Bucket::B5, ck, now).await? >= lim.b5_per_day
                || (t.session_class == SessionClass::PendingDevice && pending >= lim.b6_pending);
            if refused {
                return Err(code(ErrorCode::RateLimited));
            }
            limits::record(&mut tx, Bucket::B4Net, &user_net, now).await?;
            limits::record(&mut tx, Bucket::B4, &user, now).await?;
            limits::record(&mut tx, Bucket::B5, ck, now).await?;
        }
    }
    let mut events = vec![limits::record(&mut tx, Bucket::B2, net.bytes(), now).await?];
    if listed {
        events.push(limits::record(&mut tx, Bucket::B3, &device_key, now).await?);
        limits::consecutive_fail(&mut tx, &device_key, now).await?;
    } else {
        events.push(limits::record(&mut tx, Bucket::NewDeviceFailures, &user, now).await?);
    }
    // Earlier attempts whose KE3 never came, or failed, are failures by now.
    let scope = FailureScope {
        user: &t.user_id,
        device: &t.device_id,
        candidate: t.candidate_key.as_ref(),
        peer: ip,
    };
    let alerted =
        failure_alert(&st, &mut tx, &scope, now, now - KE3_TTL.as_millis() as i64).await?;
    tx.commit().await?;
    if alerted {
        st.wake_outbox();
    }
    let provisional = Provisional {
        events,
        device: listed.then_some(device_key),
    };

    // S5. The staged record for `staged_confirmation`, else the active one; `None` with a fake
    // identifier for an unknown account (spec 02 section 4.4, item 2).
    let found = match t.session_class {
        SessionClass::StagedConfirmation => db::staged_record(st.db(), &t.user_id, now).await?,
        _ => db::active_record(st.db(), &t.user_id).await?,
    };
    let (record, credential) = match found {
        Some((registration_id, bytes)) => (
            Some(
                ServerRegistration::<ArgS1>::deserialize(&bytes)
                    .map_err(|_| code(ErrorCode::Unavailable))?,
            ),
            CredentialIdentifier {
                user_id: t.user_id,
                registration_id,
            }
            .to_bytes(),
        ),
        None => (None, st.fake_credential(&t.user_id)),
    };
    let ke1 = CredentialRequest::<ArgS1>::deserialize(&t.ke1).map_err(|_| integrity())?;
    let ctx = context();
    let started = ServerLogin::start(
        &mut arg_crypto::random::os_rng(),
        &st.keys().setup,
        record,
        ke1,
        &credential,
        ServerLoginParameters {
            context: Some(&ctx),
            identifiers: st.identifiers(&t.user_id),
        },
    )
    .map_err(|_| integrity())?;
    let pending = PendingLogin {
        state: started.state,
        user_id: t.user_id,
        device_id: t.device_id,
        class: t.session_class,
        candidate_key: t.candidate_key,
        provisional,
        peer: ip,
    };
    st.mem()
        .logins
        .insert(t.login_nonce, (Instant::now(), pending));
    Ok(encoded(&LoginStartResponse {
        ke2: arg_proto::types::Bytes::new(started.message.serialize().to_vec())?,
    }))
}

/// S6 and S7. `POST /v1/login/finish` with KE3; creates the session.
pub(crate) async fn finish(State(st): State<AppState>, body: Bytes) -> Result<Response, ApiError> {
    let fin: LoginFinish = decode(&body)?;
    let (t0, p) = st
        .mem()
        .logins
        .remove(&fin.login_nonce)
        .ok_or(code(ErrorCode::AuthFailed))?;
    if t0.elapsed() >= KE3_TTL {
        return Err(code(ErrorCode::AuthFailed));
    }
    let ctx = context();
    let out = CredentialFinalization::<ArgS1>::deserialize(&fin.ke3)
        .ok()
        .and_then(|ke3| {
            p.state
                .finish(
                    ke3,
                    ServerLoginParameters {
                        context: Some(&ctx),
                        identifiers: st.identifiers(&p.user_id),
                    },
                )
                .ok()
        });
    let now = now_ms();
    let Some(out) = out else {
        // A confirmed failure: it may reach an alert threshold now.
        let scope = FailureScope {
            user: &p.user_id,
            device: &p.device_id,
            candidate: p.candidate_key.as_ref(),
            peer: p.peer,
        };
        let mut conn = st.db().acquire().await?;
        if failure_alert(&st, &mut conn, &scope, now, now).await? {
            st.wake_outbox();
        }
        return Err(code(ErrorCode::AuthFailed));
    };
    let keys = SessionKeys::derive(
        &out.session_key,
        &SessionKdfContext {
            user_id: p.user_id,
            device_id: p.device_id,
            session_class: p.class,
            epoch: 0,
            nonce: fin.login_nonce,
        },
    )?;
    let policy = &st.config().sessions;
    let (epoch_ms, total_ms) = match p.class {
        SessionClass::Full => (policy.epoch_ms, policy.total_ms),
        SessionClass::PendingDevice => (policy.pending_ms, policy.pending_ms),
        _ => (policy.staged_ms, policy.staged_ms),
    };
    let expires_at = now + total_ms as i64;
    let epoch_expires = (now + epoch_ms as i64).min(expires_at);
    // S7: the provisional failure was not one.
    limits::forget(st.db(), &p.provisional.events).await?;
    if let Some(d) = p.provisional.device {
        limits::consecutive_reset(st.db(), &d).await?;
    }
    let id = keys.session_id;
    let view = SessionView {
        id,
        origin: id,
        user_id: p.user_id,
        device_id: p.device_id,
        class: p.class,
        candidate_key: p.candidate_key,
        epoch: 0,
        login_at: now,
    };
    crate::session::create(&st, &view, &keys, epoch_expires, expires_at).await?;
    // A completed new-device login proves the password for a kit recovery by this key within
    // 30 minutes (06 section 3.8, step 7).
    if let (SessionClass::PendingDevice, Some(ck)) = (p.class, &p.candidate_key) {
        let mut conn = st.db().acquire().await?;
        let key = [&p.user_id.as_bytes()[..], &ck.as_bytes()[..]].concat();
        limits::record(&mut conn, Bucket::PasswordProof, &key, now).await?;
    }
    // A pending-device login alerts the user's devices and mailbox (spec 02 section 4.5).
    if p.class == SessionClass::PendingDevice {
        let alert = Alert {
            at: now as u64,
            network: Text::new(Net::label(p.peer))?,
            device_id: p.device_id,
            key_hash: p.candidate_key.map(|k| k.key_hash(KeyUsage::DeviceSigning)),
            failures: 0,
        };
        let mut conn = st.db().acquire().await?;
        let device = p.device_id;
        if crate::push::alert(
            &mut conn,
            &p.user_id,
            PushKind::NewDeviceLogin,
            device,
            alert,
            None,
            now,
        )
        .await?
        {
            st.wake_outbox();
        }
    }
    Ok(encoded(&SessionInfo {
        session_class: p.class,
        expires_at: epoch_expires as u64,
    }))
}

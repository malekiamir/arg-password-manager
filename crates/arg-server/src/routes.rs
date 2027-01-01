//! Routes of DESIGN section 6 other than login.

use arg_crypto::opaque::ArgS1;
use arg_crypto::opaque::opaque_ke::{RegistrationRequest, RegistrationUpload, ServerRegistration};
use arg_proto::Encode;
use arg_proto::auth::{
    CredentialIdentifier, SessionClass, SessionKdfContext, SessionKeys, StepUpOperation,
};
use arg_proto::registry::SUITE_S1;
use arg_proto::transport::{
    ErrorCode, MAX_BODY, RefreshInfo, RegisterFinish, RegisterStart, RegisterStartResponse,
    RequestNonce, SignupCodeRequest,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use crate::db;
use crate::error::{ApiError, encoded};
use crate::limits::{self, Bucket, Net};
use crate::login::{self, decode, normalize_email};
use crate::session::{Authed, Peer};
use crate::state::{AppState, now_ms};

const SIGNUP_TOKEN_TTL_MS: i64 = 24 * 3600 * 1000;
const STAGED_TTL_MS: i64 = 10 * 60 * 1000;

pub(crate) fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/signup/code", post(signup_code))
        .route("/v1/register/start", post(register_start))
        .route("/v1/register/finish", post(register_finish))
        .route("/v1/login/init", post(login::init))
        .route("/v1/login/start", post(login::start))
        .route("/v1/login/finish", post(login::finish))
        .route("/v1/signup/commit", post(crate::signup::commit))
        .route("/v1/register/stage", post(crate::rereg::stage))
        .route("/v1/register/commit", post(crate::rereg::commit))
        .route("/v1/wraps/request", post(crate::rereg::request))
        .route("/v1/wraps", post(crate::rereg::upload))
        .route("/v1/devices/{user}", get(crate::vaults::devices))
        .route("/v1/devices/{user}/append", post(crate::enroll::append))
        .route("/v1/enroll", get(crate::enroll::list))
        .route("/v1/enroll/request", post(crate::enroll::submit))
        .route("/v1/enroll/{request}", get(crate::enroll::get))
        .route("/v1/enroll/{request}/offer", post(crate::enroll::offer))
        .route("/v1/enroll/{request}/reveal", post(crate::enroll::reveal))
        .route(
            "/v1/enroll/{request}/possession",
            post(crate::enroll::possession),
        )
        .route("/v1/enroll/{request}/cancel", post(crate::enroll::cancel))
        .route("/v1/wraps/{device}", get(crate::vaults::wraps))
        .route(
            "/v1/vaults/{vault}/log",
            get(crate::vaults::read_log).post(crate::vaults::append),
        )
        .route("/v1/recovery", get(crate::recovery::status))
        .route("/v1/recovery/hello", post(crate::recovery::hello))
        .route("/v1/recovery/nonce", post(crate::recovery::nonce))
        .route("/v1/recovery/list", get(crate::recovery::list))
        .route("/v1/recovery/wraps", get(crate::recovery::newest_wraps))
        .route("/v1/recovery/open", post(crate::recovery::open))
        .route("/v1/recovery/cancel", post(crate::recovery::cancel_kit))
        .route("/v1/recovery/stage", post(crate::recovery::stage))
        .route("/v1/recovery/commit", post(crate::recovery::commit))
        .route("/v1/recovery/requests", get(crate::recovery::requests))
        .route(
            "/v1/recovery/requests/cancel",
            post(crate::recovery::cancel_device),
        )
        .route("/v1/account", get(crate::recovery::account))
        .route("/v1/account/wraps", get(crate::vaults::account_wraps))
        .route("/v1/account/delete", post(crate::delete::delete))
        .route("/v1/session/end", post(session_end))
        .route("/v1/session/refresh", post(session_refresh))
        .route("/v1/stepup/nonce", post(stepup_nonce))
        .route("/v1/push", get(crate::push::stream))
        .route("/v1/alerts", get(crate::push::alerts))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::metrics::observe,
        ))
        .with_state(state)
}

fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

/// `POST /v1/signup/code` (spec 06 section 3.1, step 2; spec 02 B7 and section 4.4, item 3):
/// the same answer whether or not the address is registered.
async fn signup_code(
    State(st): State<AppState>,
    Peer(ip): Peer,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req: SignupCodeRequest = decode(&body)?;
    let email = normalize_email(req.email.as_str())?;
    {
        let lim = st.config().limits.clone();
        let now = now_ms();
        let net = Net::block(ip);
        let mut tx = st.db().begin().await?;
        let keys = [
            (Bucket::B7Net, net.bytes()),
            (Bucket::B7Email, email.as_bytes()),
        ];
        limits::lock(&mut tx, &keys).await?;
        if limits::count(&mut tx, Bucket::B7Net, net.bytes(), now).await? >= lim.b7_per_net_hour
            || limits::count(&mut tx, Bucket::B7Email, email.as_bytes(), now).await?
                >= lim.b7_per_email_day
        {
            return Err(ApiError::Code(ErrorCode::RateLimited));
        }
        for (b, k) in keys {
            limits::record(&mut tx, b, k, now).await?;
        }
        tx.commit().await?;
    }
    if db::user_by_email(st.db(), &email).await?.is_none() {
        let code: [u8; 16] =
            arg_crypto::random::array().map_err(|_| ApiError::Code(ErrorCode::Unavailable))?;
        sqlx::query(
            "INSERT INTO signup_tokens (token_hash, email, expires_at) VALUES ($1, $2, $3)",
        )
        .bind(&arg_crypto::hash::h(&code)[..])
        .bind(&email)
        .bind(now_ms() + SIGNUP_TOKEN_TTL_MS)
        .execute(st.db())
        .await?;
        st.mailer().signup_code(&email, &code);
    }
    // A registered address gets no code; telling its owner is M2's mail work.
    Ok(no_content())
}

/// `POST /v1/register/start` at sign-up (spec 02 section 3.1, server steps 1 to 2).
async fn register_start(State(st): State<AppState>, body: Bytes) -> Result<Response, ApiError> {
    let req: RegisterStart = decode(&body)?;
    if req.suite != SUITE_S1 {
        return Err(ApiError::Code(ErrorCode::UnknownSuite));
    }
    let email = normalize_email(req.email.as_str())?;
    let request = RegistrationRequest::<ArgS1>::deserialize(&req.request)
        .map_err(|_| ApiError::Code(ErrorCode::Malformed))?;
    let now = now_ms();
    let user = &req.user_id.as_bytes()[..];
    let mut tx = st.db().begin().await?;
    // The token: single use, unexpired, for this address.
    let token_ok = sqlx::query(
        "DELETE FROM signup_tokens WHERE token_hash = $1 AND email = $2 AND expires_at > $3",
    )
    .bind(&arg_crypto::hash::h(&req.signup_token)[..])
    .bind(&email)
    .bind(now)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if !token_ok {
        return Err(ApiError::Code(ErrorCode::Unauthorized));
    }
    // A user_id already taken or staged, or a registration_id already used: Duplicate.
    let taken = sqlx::query("SELECT 1 FROM accounts WHERE user_id = $1 OR email = $2")
        .bind(user)
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?
        .is_some()
        || sqlx::query("SELECT 1 FROM staged_records WHERE user_id = $1 AND expires_at > $2")
            .bind(user)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
    if taken {
        return Err(ApiError::Code(ErrorCode::Duplicate));
    }
    let fresh = sqlx::query("INSERT INTO registration_ids (user_id, registration_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(user)
        .bind(&req.registration_id.as_bytes()[..])
        .execute(&mut *tx)
        .await?
        .rows_affected()
        == 1;
    if !fresh {
        return Err(ApiError::Code(ErrorCode::Duplicate));
    }
    let credential = CredentialIdentifier {
        user_id: req.user_id,
        registration_id: req.registration_id,
    };
    let response =
        ServerRegistration::<ArgS1>::start(&st.keys().setup, request, &credential.to_bytes())
            .map_err(|_| ApiError::Code(ErrorCode::Malformed))?;
    sqlx::query(
        "INSERT INTO staged_records (user_id, registration_id, email, record, expires_at)
         VALUES ($1, $2, $3, NULL, $4)
         ON CONFLICT (user_id) DO UPDATE SET registration_id = $2, email = $3, record = NULL, candidate_key = NULL, expires_at = $4",
    )
    .bind(user)
    .bind(&req.registration_id.as_bytes()[..])
    .bind(&email)
    .bind(now + STAGED_TTL_MS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(encoded(&RegisterStartResponse {
        response: arg_proto::types::Bytes::new(response.message.serialize().to_vec())?,
    }))
}

/// `POST /v1/register/finish`: stores the upload as staged, never as active (server step 3).
async fn register_finish(State(st): State<AppState>, body: Bytes) -> Result<Response, ApiError> {
    let req: RegisterFinish = decode(&body)?;
    let upload = RegistrationUpload::<ArgS1>::deserialize(&req.upload)
        .map_err(|_| ApiError::Code(ErrorCode::Malformed))?;
    let record = ServerRegistration::finish(upload).serialize().to_vec();
    let stored = sqlx::query(
        "UPDATE staged_records SET record = $3
         WHERE user_id = $1 AND registration_id = $2 AND record IS NULL AND expires_at > $4",
    )
    .bind(&req.user_id.as_bytes()[..])
    .bind(&req.registration_id.as_bytes()[..])
    .bind(&record)
    .bind(now_ms())
    .execute(st.db())
    .await?
    .rows_affected();
    if stored != 1 {
        return Err(ApiError::Code(ErrorCode::NotFound));
    }
    Ok(no_content())
}

/// `POST /v1/session/end` (spec 02 section 3.4, item 5): any class.
async fn session_end(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    crate::session::end(&st, &[a.session.origin]).await?;
    Ok(no_content())
}

/// `POST /v1/stepup/nonce` (spec 02 section 3.5, step 1): a single-use `request_nonce` for
/// this session, valid 60 seconds. Classes that can submit no step-up get none.
async fn stepup_nonce(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    if matches!(
        a.session.class,
        SessionClass::PendingDevice | SessionClass::Recovery
    ) {
        return Err(ApiError::Code(ErrorCode::Unauthorized));
    }
    let nonce: [u8; 32] =
        arg_crypto::random::array().map_err(|_| ApiError::Code(ErrorCode::Unavailable))?;
    let expires_at = now_ms() + st.config().sessions.nonce_ms as i64;
    sqlx::query("INSERT INTO request_nonces (nonce, session_id, expires_at) VALUES ($1, $2, $3)")
        .bind(&nonce[..])
        .bind(&a.session.id[..])
        .bind(expires_at)
        .execute(st.db())
        .await?;
    Ok(encoded(&RequestNonce {
        nonce,
        expires_at: expires_at as u64,
    }))
}

/// `POST /v1/session/refresh` (spec 02 section 3.4, item 3): step-up `0x0003` on a `full`
/// session whose epoch is at least 6 hours old. Both sides derive epoch `e+1` from epoch `e`'s
/// `chain_key` and the step-up's `request_nonce`; the old epoch's keys are gone. An early
/// refresh is `RateLimited`; the session's total lifetime does not grow.
async fn session_refresh(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    let nonce = a.step_up(&st, StepUpOperation::RefreshSession).await?;
    let s = &a.session;
    let policy = &st.config().sessions;
    let now = now_ms();
    if s.class != SessionClass::Full || now - a.epoch_at < policy.refresh_after_ms as i64 {
        return Err(ApiError::Code(ErrorCode::RateLimited));
    }
    let epoch = s
        .epoch
        .checked_add(1)
        .ok_or(ApiError::Code(ErrorCode::SessionExpired))?;
    let next = SessionKeys::derive(
        a.keys.chain_key.expose(),
        &SessionKdfContext {
            user_id: s.user_id,
            device_id: s.device_id,
            session_class: s.class,
            epoch,
            nonce,
        },
    )?;
    let sealed = crate::session::seal_keys(&st, &next, epoch)?;
    let epoch_expires = (now + policy.epoch_ms as i64).min(a.expires_at);
    let moved = sqlx::query(
        "UPDATE sessions SET session_id = $2, epoch = $3, last_seq = 0, keys = $4, epoch_at = $5,
             epoch_expires = $6
         WHERE session_id = $1 AND epoch = $7",
    )
    .bind(&s.id[..])
    .bind(&next.session_id[..])
    .bind(epoch as i32)
    .bind(&sealed)
    .bind(now)
    .bind(epoch_expires)
    .bind(s.epoch as i32)
    .execute(st.db())
    .await?
    .rows_affected()
        == 1;
    if !moved {
        return Err(ApiError::Code(ErrorCode::SessionExpired));
    }
    Ok(encoded(&RefreshInfo {
        epoch,
        expires_at: epoch_expires as u64,
    }))
}

/// `GET /healthz`: the process answers.
async fn healthz() -> Response {
    no_content()
}

/// `GET /readyz`: the database answers.
async fn readyz(State(st): State<AppState>) -> Response {
    match sqlx::query("SELECT 1").execute(st.db()).await {
        Ok(_) => no_content(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

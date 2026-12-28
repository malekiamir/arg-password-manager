//! Sessions in PostgreSQL (docs/m2/DESIGN.md section 6), request authentication (spec 02
//! sections 2.5.4 and 3.4), step-up checks (section 3.5) and the peer-address extractor.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use arg_crypto::Secret;
use arg_proto::Decode;
use arg_proto::auth::{RequestAuthInput, SessionClass, SessionKeys, StepUpOperation};
use arg_proto::registry::{KeyUsage, SUITE_S1};
use arg_proto::transport::{
    ErrorCode, HEADER_EPOCH, HEADER_SEQ, HEADER_SESSION, HEADER_STEP_UP, HEADER_TAG, MAX_BODY,
    StepUp, request_digest,
};
use arg_proto::types::PublicKey;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use sqlx::Row;
use zeroize::Zeroizing;

use crate::db;
use crate::error::ApiError;
use crate::state::{AppState, SessionView, now_ms};

/// Lowercase hex.
pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Exactly `N` bytes of lowercase hex.
pub(crate) fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let v = unhex_vec(s)?;
    v.try_into().ok()
}

/// Lowercase hex of any even length.
pub(crate) fn unhex_vec(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    s.chunks(2)
        .map(|p| Some((digit(p[0])? << 4) | digit(p[1])?))
        .collect()
}

/// The peer's address. Without connection info (in-process tests) it is loopback.
pub struct Peer(pub IpAddr);

impl FromRequestParts<AppState> for Peer {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, ApiError> {
        Ok(Peer(peer(parts)))
    }
}

fn peer(parts: &Parts) -> IpAddr {
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn expired() -> ApiError {
    ApiError::Code(ErrorCode::SessionExpired)
}

// Session keys at rest: XChaCha20-Poly1305 under a key derived from the server's key file,
// bound to the session id and epoch. A copy of the database alone cannot forge requests.

fn seal_ad(session_id: &[u8; 16], epoch: u32) -> Vec<u8> {
    let mut ad = b"arg-server/session-keys".to_vec();
    ad.extend_from_slice(session_id);
    ad.extend_from_slice(&epoch.to_be_bytes());
    ad
}

/// `nonce || ciphertext` of `request_key || chain_key`.
pub(crate) fn seal_keys(
    st: &AppState,
    keys: &SessionKeys,
    epoch: u32,
) -> Result<Vec<u8>, ApiError> {
    let unavailable = || ApiError::Code(ErrorCode::Unavailable);
    let cipher = XChaCha20Poly1305::new_from_slice(st.session_seal()).map_err(|_| unavailable())?;
    let nonce: [u8; 24] = arg_crypto::random::array().map_err(|_| unavailable())?;
    let mut buf = Vec::with_capacity(64 + 16);
    buf.extend_from_slice(keys.request_key.expose());
    buf.extend_from_slice(keys.chain_key.expose());
    cipher
        .encrypt_in_place(
            &XNonce::from(nonce),
            &seal_ad(&keys.session_id, epoch),
            &mut buf,
        )
        .map_err(|_| unavailable())?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&buf);
    Ok(out)
}

fn open_keys(
    st: &AppState,
    session_id: [u8; 16],
    epoch: u32,
    sealed: &[u8],
) -> Result<SessionKeys, ApiError> {
    let unavailable = || ApiError::Code(ErrorCode::Unavailable);
    if sealed.len() != 24 + 64 + 16 {
        return Err(unavailable());
    }
    let cipher = XChaCha20Poly1305::new_from_slice(st.session_seal()).map_err(|_| unavailable())?;
    let nonce: [u8; 24] = sealed[..24].try_into().expect("24 bytes");
    let mut buf = Zeroizing::new(sealed[24..].to_vec());
    cipher
        .decrypt_in_place(
            &XNonce::from(nonce),
            &seal_ad(&session_id, epoch),
            &mut *buf,
        )
        .map_err(|_| unavailable())?;
    Ok(SessionKeys {
        request_key: Secret::from_slice(&buf[..32]).map_err(|_| unavailable())?,
        session_id,
        chain_key: Secret::from_slice(&buf[32..64]).map_err(|_| unavailable())?,
    })
}

/// Stores a new session at epoch 0.
pub(crate) async fn create(
    st: &AppState,
    view: &SessionView,
    keys: &SessionKeys,
    epoch_expires: i64,
    expires_at: i64,
) -> Result<(), ApiError> {
    let sealed = seal_keys(st, keys, 0)?;
    sqlx::query(
        "INSERT INTO sessions (session_id, origin, user_id, device_id, class, candidate_key,
             epoch, last_seq, keys, login_at, epoch_at, epoch_expires, expires_at)
         VALUES ($1, $1, $2, $3, $4, $5, 0, 0, $6, $7, $7, $8, $9)",
    )
    .bind(&keys.session_id[..])
    .bind(&view.user_id.as_bytes()[..])
    .bind(&view.device_id.as_bytes()[..])
    .bind(i32::from(view.class.code()))
    .bind(view.candidate_key.as_ref().map(|k| k.as_bytes().to_vec()))
    .bind(&sealed)
    .bind(view.login_at)
    .bind(epoch_expires)
    .bind(expires_at)
    .execute(st.db())
    .await?;
    Ok(())
}

/// Ends sessions by origin, and closes their push streams (spec 02 section 3.4, item 5).
pub(crate) async fn end(st: &AppState, origins: &[[u8; 16]]) -> Result<(), ApiError> {
    let ids: Vec<Vec<u8>> = origins.iter().map(|o| o.to_vec()).collect();
    sqlx::query("DELETE FROM sessions WHERE origin = ANY($1)")
        .bind(&ids)
        .execute(st.db())
        .await?;
    for o in origins {
        st.hub().close_session(o);
    }
    Ok(())
}

/// Concurrent `pending_device` sessions of an account (B6).
pub(crate) async fn pending_count(
    conn: &mut sqlx::PgConnection,
    user: &[u8],
    now: i64,
) -> Result<usize, sqlx::Error> {
    let n: i64 = sqlx::query(
        "SELECT count(*) AS n FROM sessions WHERE user_id = $1 AND class = $2 AND expires_at > $3",
    )
    .bind(user)
    .bind(i32::from(SessionClass::PendingDevice.code()))
    .bind(now)
    .fetch_one(&mut *conn)
    .await?
    .try_get("n")?;
    Ok(n as usize)
}

/// Drops expired sessions and request nonces.
pub(crate) async fn prune(db: &sqlx::PgPool, now: i64) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE expires_at <= $1 OR epoch_expires <= $1")
        .bind(now)
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM recovery_sessions WHERE expires_at <= $1")
        .bind(now)
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM request_nonces WHERE expires_at <= $1")
        .bind(now)
        .execute(db)
        .await?;
    Ok(())
}

/// A request whose tag verified, with its body.
pub struct Authed {
    /// The session.
    pub session: SessionView,
    /// The epoch's keys; refresh derives the next epoch from `chain_key`.
    pub(crate) keys: SessionKeys,
    /// When the epoch started (server clock, ms).
    pub(crate) epoch_at: i64,
    /// When the epoch expires (server clock, ms).
    pub(crate) epoch_expires: i64,
    /// When the session expires in total (server clock, ms).
    pub(crate) expires_at: i64,
    /// The request's `request_digest`.
    pub(crate) digest: [u8; 32],
    /// The step-up header, decoded, if present.
    step_up: Option<Result<StepUp, ()>>,
    /// The raw body.
    pub body: Bytes,
}

impl FromRequest<AppState> for Authed {
    type Rejection = ApiError;
    async fn from_request(req: Request, st: &AppState) -> Result<Self, ApiError> {
        let (parts, body) = req.into_parts();
        let body = axum::body::to_bytes(body, MAX_BODY)
            .await
            .map_err(|_| ApiError::from(ErrorCode::Malformed))?;
        let header = |name: &str| {
            parts
                .headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(expired)
        };
        let session_id = unhex::<16>(header(HEADER_SESSION)?).ok_or_else(expired)?;
        let epoch: u32 = header(HEADER_EPOCH)?.parse().map_err(|_| expired())?;
        let seq: u64 = header(HEADER_SEQ)?.parse().map_err(|_| expired())?;
        let tag = unhex::<32>(header(HEADER_TAG)?).ok_or_else(expired)?;
        let step_up = parts.headers.get(HEADER_STEP_UP).map(|v| {
            v.to_str()
                .ok()
                .and_then(unhex_vec)
                .and_then(|b| StepUp::from_bytes(&b).ok())
                .ok_or(())
        });
        let target = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let digest = request_digest(parts.method.as_str(), target, &body)?;

        // `active` is false for a removed device (06 section 3.5, step 2), null for a candidate.
        let row = sqlx::query(
            "SELECT s.origin, s.user_id, s.device_id, s.class, s.candidate_key, s.epoch, s.keys,
                    s.login_at, s.epoch_at, s.epoch_expires, s.expires_at, d.active
             FROM sessions s LEFT JOIN devices d
               ON d.user_id = s.user_id AND d.device_id = s.device_id
             WHERE s.session_id = $1",
        )
        .bind(&session_id[..])
        .fetch_optional(st.db())
        .await?
        .ok_or_else(expired)?;
        let now = now_ms();
        let epoch_expires: i64 = row.try_get("epoch_expires")?;
        let expires_at: i64 = row.try_get("expires_at")?;
        let row_epoch: i32 = row.try_get("epoch")?;
        // 02 section 3.4, item 1: an expired session or epoch, or another epoch.
        if now >= epoch_expires || now >= expires_at || i64::from(row_epoch) != i64::from(epoch) {
            return Err(expired());
        }
        let sealed: Vec<u8> = row.try_get("keys")?;
        let keys = open_keys(st, session_id, epoch, &sealed)?;
        let input = RequestAuthInput {
            session_id,
            epoch,
            seq,
            request_digest: digest,
        };
        if seq == 0 || !keys.verify_tag(&input, &tag) {
            return Err(expired());
        }
        // A sequence number already accepted in this epoch: the update matches no row.
        let fresh = sqlx::query(
            "UPDATE sessions SET last_seq = $3 WHERE session_id = $1 AND epoch = $2 AND last_seq < $3",
        )
        .bind(&session_id[..])
        .bind(row_epoch)
        .bind(seq as i64)
        .execute(st.db())
        .await?
        .rows_affected()
            == 1;
        if !fresh {
            return Err(expired());
        }
        // 06 section 3.5, step 2: a removed device is answered only `DeviceNotActive`, after its
        // request authenticated. The one exception is reading its own device list, so that it
        // can verify its removal and wipe (02 section 3.2, C5; 06 section 3.14).
        let user_id = db::id(row.try_get("user_id")?)?;
        let active: Option<bool> = row.try_get("active")?;
        if active == Some(false) {
            let own_list = parts.method == axum::http::Method::GET
                && parts.uri.path() == format!("/v1/devices/{user_id}");
            if !own_list {
                return Err(ApiError::Code(ErrorCode::DeviceNotActive));
            }
        }
        let class_code: i32 = row.try_get("class")?;
        let class = SessionClass::from_code(class_code as u16).map_err(|_| expired())?;
        let origin: Vec<u8> = row.try_get("origin")?;
        let candidate: Option<Vec<u8>> = row.try_get("candidate_key")?;
        let candidate_key = candidate
            .map(|b| PublicKey::new(&b))
            .transpose()
            .map_err(|_| expired())?;
        Ok(Authed {
            session: SessionView {
                id: session_id,
                origin: origin.try_into().map_err(|_| expired())?,
                user_id,
                device_id: db::id(row.try_get("device_id")?)?,
                class,
                candidate_key,
                epoch,
                login_at: row.try_get("login_at")?,
            },
            keys,
            epoch_at: row.try_get("epoch_at")?,
            epoch_expires,
            expires_at,
            digest,
            step_up,
            body,
        })
    }
}

/// Whether a class may submit an operation (spec 02 section 3.5, server check 2).
fn class_allows(class: SessionClass, op: StepUpOperation) -> bool {
    use StepUpOperation as Op;
    match class {
        SessionClass::Full => !matches!(op, Op::RecoveryCall | Op::CommitRecovery),
        SessionClass::StagedConfirmation => matches!(
            op,
            Op::ReRegisterNewPassword | Op::ReRegisterSamePassword | Op::CommitRecovery
        ),
        SessionClass::Recovery => op == Op::RecoveryCall,
        SessionClass::PendingDevice => false,
    }
}

/// Whether an operation needs an epoch-0 session under 5 minutes old (section 2.5.1).
pub(crate) fn needs_fresh_login(op: StepUpOperation) -> bool {
    use StepUpOperation as Op;
    !matches!(
        op,
        Op::RefreshSession | Op::EndOtherSessions | Op::RecoveryCall
    )
}

impl Authed {
    /// The operation named in the step-up header, if one decoded; the full checks are
    /// [`Authed::step_up`]'s.
    pub(crate) fn step_up_operation(&self) -> Option<arg_proto::auth::StepUpOperation> {
        self.step_up
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .map(|u| u.tbs.operation)
    }

    /// Spec 02 section 3.5, server side, after the MAC: the class allows `op`; the freshness
    /// rule; the nonce is unused and unexpired, then marked used; the device, key hash,
    /// session, operation and digest are this request's; the signature verifies. Fails with
    /// `StepUpRequired` (missing, stale or spent) or `Integrity` (does not match or verify).
    /// Returns the request nonce.
    pub(crate) async fn step_up(
        &self,
        st: &AppState,
        op: StepUpOperation,
    ) -> Result<[u8; 32], ApiError> {
        let required = || ApiError::Code(ErrorCode::StepUpRequired);
        let integrity = || ApiError::Code(ErrorCode::Integrity);
        let s = &self.session;
        if !class_allows(s.class, op) {
            return Err(required());
        }
        let now = now_ms();
        if needs_fresh_login(op)
            && (s.epoch != 0 || now - s.login_at >= st.config().sessions.fresh_login_ms as i64)
        {
            return Err(required());
        }
        let up = match &self.step_up {
            None => return Err(required()),
            Some(Err(())) => return Err(integrity()),
            Some(Ok(up)) => up,
        };
        let t = &up.tbs;
        let spent = sqlx::query(
            "DELETE FROM request_nonces WHERE nonce = $1 AND session_id = $2 AND expires_at > $3",
        )
        .bind(&t.request_nonce[..])
        .bind(&s.id[..])
        .bind(now)
        .execute(st.db())
        .await?
        .rows_affected()
            != 1;
        if spent {
            return Err(required());
        }
        let key = match &s.candidate_key {
            Some(ck) => *ck,
            None => db::active_devices(st.db(), &s.user_id)
                .await?
                .into_iter()
                .find(|(d, _)| *d == s.device_id)
                .map(|(_, pk)| pk)
                .ok_or(ApiError::Code(ErrorCode::DeviceNotActive))?,
        };
        let matches = t.suite == SUITE_S1
            && t.server_identity.as_str() == st.config().deployment_id
            && t.user_id == s.user_id
            && t.device_id == s.device_id
            && t.device_key_hash == key.key_hash(KeyUsage::DeviceSigning)
            && t.session_id == s.id
            && t.operation == op
            && t.request_digest == self.digest;
        if !matches {
            return Err(integrity());
        }
        arg_crypto::ecdsa::verify(
            key.as_bytes(),
            arg_crypto::reg::SIG_REQUEST,
            &arg_proto::Encode::to_bytes(t),
            &up.signature.0,
        )
        .map_err(|_| integrity())?;
        Ok(t.request_nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Spec 02 section 3.5, server check 2, and the freshness column of section 2.5.1.
    #[test]
    fn step_up_class_and_freshness_rules() {
        use StepUpOperation as Op;
        for &op in Op::ALL {
            let recovery_only = matches!(op, Op::RecoveryCall);
            let staged = matches!(
                op,
                Op::ReRegisterNewPassword | Op::ReRegisterSamePassword | Op::CommitRecovery
            );
            assert_eq!(
                class_allows(SessionClass::Full, op),
                !matches!(op, Op::RecoveryCall | Op::CommitRecovery),
                "{op:?}"
            );
            assert_eq!(class_allows(SessionClass::StagedConfirmation, op), staged);
            assert_eq!(class_allows(SessionClass::Recovery, op), recovery_only);
            assert!(!class_allows(SessionClass::PendingDevice, op));
            let fresh = !matches!(
                op,
                Op::RefreshSession | Op::EndOtherSessions | Op::RecoveryCall
            );
            assert_eq!(needs_fresh_login(op), fresh, "{op:?}");
        }
    }

    #[test]
    fn hex_round_trip() {
        assert_eq!(unhex::<2>("0aff"), Some([0x0a, 0xff]));
        assert_eq!(unhex::<2>("0AFF"), None);
        assert_eq!(unhex_vec("abc"), None);
        assert_eq!(hex(&[1, 2]), "0102");
    }
}

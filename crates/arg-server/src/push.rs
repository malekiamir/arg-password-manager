//! Push and notifications (docs/m2/DESIGN.md sections 4.7 and 6; DECISIONS.md M2-13).
//!
//! - `GET /v1/push` is a Server-Sent Events stream for a `full` or `pending_device` session,
//!   authenticated like any request. It ends when the epoch ends, when the session ends, or
//!   when the server closes it on revocation.
//! - Notifications are rows in `outbox`, written in the transaction that causes them. A worker
//!   sends each to the user's live streams and, where marked, by mail, then marks it sent.
//! - A push only prompts a refresh, and is best effort: a full or missing stream drops it.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::Duration;

use arg_proto::auth::SessionClass;
use arg_proto::transport::{Alert, Alerts, ErrorCode, PushKind, PushMessage};
use arg_proto::types::{Id, List};
use arg_proto::{Decode, Encode};
use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::Stream;
use sqlx::{PgConnection, Row};
use tokio::sync::mpsc;

use crate::error::{ApiError, DbFault, encoded};
use crate::log::{Field, Level};
use crate::session::{Authed, hex};
use crate::state::{AppState, now_ms};

/// Messages a slow stream may fall behind by before pushes to it are dropped.
const STREAM_BUFFER: usize = 64;
/// Alerts the app can list (`GET /v1/alerts`), and sent rows kept that long.
const ALERT_DAYS_MS: i64 = 30 * 24 * 3600 * 1000;
/// Rows the worker sends per transaction.
const BATCH: i64 = 100;

struct Conn {
    origin: [u8; 16],
    device: [u8; 16],
    tx: mpsc::Sender<PushMessage>,
}

/// Live push streams by account.
#[derive(Default)]
pub(crate) struct Hub {
    conns: Mutex<HashMap<[u8; 16], Vec<Conn>>>,
}

impl Hub {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 16], Vec<Conn>>> {
        self.conns.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn attach(&self, user: &Id, origin: [u8; 16], device: &Id) -> mpsc::Receiver<PushMessage> {
        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        self.lock().entry(*user.as_bytes()).or_default().push(Conn {
            origin,
            device: *device.as_bytes(),
            tx,
        });
        rx
    }

    /// Sends to every live stream of `user`; returns how many took it.
    pub(crate) fn send(&self, user: &[u8; 16], msg: &PushMessage) -> usize {
        let mut map = self.lock();
        let Some(conns) = map.get_mut(user) else {
            return 0;
        };
        let mut sent = 0;
        conns.retain(|c| match c.tx.try_send(msg.clone()) {
            Ok(()) => {
                sent += 1;
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => true,
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        });
        if conns.is_empty() {
            map.remove(user);
        }
        sent
    }

    /// Closes the streams of a session.
    pub(crate) fn close_session(&self, origin: &[u8; 16]) {
        let mut map = self.lock();
        for conns in map.values_mut() {
            conns.retain(|c| c.origin != *origin);
        }
        map.retain(|_, c| !c.is_empty());
    }

    /// Open streams.
    pub(crate) fn streams(&self) -> usize {
        self.lock().values().map(Vec::len).sum()
    }

    /// Closes every stream, at shutdown.
    pub(crate) fn close_all(&self) {
        self.lock().clear();
    }

    /// Closes every stream of a user, on the account's deletion (delete.rs).
    pub(crate) fn close_user(&self, user: &Id) {
        self.lock().remove(user.as_bytes());
    }

    /// Closes the streams of a device, on its removal (revoke.rs).
    pub(crate) fn close_device(&self, user: &Id, device: &Id) {
        let mut map = self.lock();
        if let Some(conns) = map.get_mut(user.as_bytes()) {
            conns.retain(|c| c.device != *device.as_bytes());
        }
        map.retain(|_, c| !c.is_empty());
    }
}

/// `GET /v1/push`: the event stream.
pub(crate) async fn stream(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    let s = &a.session;
    if !matches!(s.class, SessionClass::Full | SessionClass::PendingDevice) {
        return Err(ApiError::Code(ErrorCode::Unauthorized));
    }
    let left = (a.epoch_expires.min(a.expires_at) - now_ms()).max(0) as u64;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(left);
    let rx = st.hub().attach(&s.user_id, s.origin, &s.device_id);
    Ok(Sse::new(events(rx, deadline))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(25)))
        .into_response())
}

fn events(
    rx: mpsc::Receiver<PushMessage>,
    deadline: tokio::time::Instant,
) -> impl Stream<Item = Result<Event, Infallible>> {
    futures_util::stream::unfold(rx, move |mut rx| async move {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(m)) => Some((
                Ok(Event::default()
                    .id(m.id.to_string())
                    .data(hex(&m.to_bytes()))),
                rx,
            )),
            // Closed by the server, or the epoch ended.
            _ => None,
        }
    })
}

/// Queues a notification in the caller's transaction. Call [`AppState::wake_outbox`] after
/// the commit.
pub(crate) async fn enqueue(
    conn: &mut PgConnection,
    user: &Id,
    kind: PushKind,
    subject: Option<Id>,
    seq: u64,
    alert: Option<Alert>,
    now: i64,
) -> Result<(), sqlx::Error> {
    let mail = alert.is_some();
    let message = PushMessage {
        id: 0,
        kind,
        subject,
        seq,
        alert,
    };
    sqlx::query(
        "INSERT INTO outbox (user_id, kind, subject, message, mail, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&user.as_bytes()[..])
    .bind(i32::from(kind.code()))
    .bind(subject.map(|s| s.as_bytes().to_vec()))
    .bind(message.to_bytes())
    .bind(mail)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Queues an alert for an existing account, unless one of the same kind and `subject` (the
/// device, or the account for account-wide counts) was queued within `dedupe_ms`. Returns
/// whether it queued one. Unknown accounts get none; their rate limits behave the same either
/// way.
pub(crate) async fn alert(
    conn: &mut PgConnection,
    user: &Id,
    kind: PushKind,
    subject: Id,
    alert: Alert,
    dedupe_ms: Option<i64>,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let exists = sqlx::query("SELECT 1 FROM accounts WHERE user_id = $1")
        .bind(&user.as_bytes()[..])
        .fetch_optional(&mut *conn)
        .await?
        .is_some();
    if !exists {
        return Ok(false);
    }
    if let Some(window) = dedupe_ms {
        let recent = sqlx::query(
            "SELECT 1 FROM outbox WHERE user_id = $1 AND kind = $2 AND subject = $3 AND created_at > $4",
        )
        .bind(&user.as_bytes()[..])
        .bind(i32::from(kind.code()))
        .bind(&subject.as_bytes()[..])
        .bind(now - window)
        .fetch_optional(&mut *conn)
        .await?
        .is_some();
        if recent {
            return Ok(false);
        }
    }
    enqueue(conn, user, kind, Some(subject), 0, Some(alert), now).await?;
    Ok(true)
}

impl AppState {
    /// Prompts the worker to send queued notifications.
    pub(crate) fn wake_outbox(&self) {
        self.outbox_notify().notify_one();
    }

    /// Sends queued notifications once: to live push streams, and by mail where marked.
    /// Returns how many rows it sent. [`AppState::spawn_worker`] calls it in a loop; tests call
    /// it directly.
    pub async fn deliver(&self) -> Result<usize, sqlx::Error> {
        let mut total = 0;
        loop {
            let mut tx = self.db().begin().await?;
            let rows = sqlx::query(
                "SELECT o.id, o.user_id, o.message, o.mail, a.email
                 FROM outbox o LEFT JOIN accounts a ON a.user_id = o.user_id
                 WHERE o.sent_at IS NULL ORDER BY o.id LIMIT $1
                 FOR UPDATE OF o SKIP LOCKED",
            )
            .bind(BATCH)
            .fetch_all(&mut *tx)
            .await?;
            let n = rows.len();
            let mut ids = Vec::with_capacity(n);
            for row in rows {
                let id: i64 = row.try_get("id")?;
                ids.push(id);
                let user: Vec<u8> = row.try_get("user_id")?;
                let bytes: Vec<u8> = row.try_get("message")?;
                // Rows this server wrote; one that fails to decode is marked sent and dropped.
                let (Ok(user), Ok(mut msg)) =
                    (<[u8; 16]>::try_from(user), PushMessage::from_bytes(&bytes))
                else {
                    continue;
                };
                msg.id = id as u64;
                self.hub().send(&user, &msg);
                let mail: bool = row.try_get("mail")?;
                let email: Option<String> = row.try_get("email")?;
                if let (true, Some(email), Some(alert)) = (mail, email, &msg.alert) {
                    self.mailer().alert(&email, msg.kind, alert);
                }
            }
            if !ids.is_empty() {
                sqlx::query("UPDATE outbox SET sent_at = $2 WHERE id = ANY($1)")
                    .bind(&ids)
                    .bind(now_ms())
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            total += n;
            self.metrics()
                .notifications
                .fetch_add(n as u64, Ordering::Relaxed);
            if (n as i64) < BATCH {
                return Ok(total);
            }
        }
    }

    /// Drops expired sessions, nonces, rate-limit events and old sent notifications.
    pub async fn prune(&self) -> Result<(), sqlx::Error> {
        let now = now_ms();
        crate::session::prune(self.db(), now).await?;
        crate::limits::prune(self.db(), now).await?;
        sqlx::query("DELETE FROM outbox WHERE sent_at IS NOT NULL AND created_at < $1")
            .bind(now - ALERT_DAYS_MS)
            .execute(self.db())
            .await?;
        Ok(())
    }

    fn worker_failed(&self, task: &'static str, e: &sqlx::Error) {
        self.metrics().db_errors.fetch_add(1, Ordering::Relaxed);
        self.log().event(
            Level::Error,
            "worker",
            &[Field::Task(task), Field::Db(&DbFault::from(e))],
        );
    }

    /// Starts the worker: sends notifications as they are queued (and every 5 seconds), and
    /// prunes once a minute. Errors are retried on the next round.
    pub fn spawn_worker(&self) -> tokio::task::JoinHandle<()> {
        let st = self.clone();
        tokio::spawn(async move {
            let mut last_prune = tokio::time::Instant::now();
            loop {
                if let Err(e) = st.deliver().await {
                    st.worker_failed("outbox", &e);
                }
                if last_prune.elapsed() >= Duration::from_secs(60) {
                    last_prune = tokio::time::Instant::now();
                    if let Err(e) = st.prune().await {
                        st.worker_failed("prune", &e);
                    }
                }
                tokio::select! {
                    _ = st.outbox_notify().notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
        })
    }
}

/// `GET /v1/alerts` (`full` sessions): the server-reported alerts of the last 30 days.
pub(crate) async fn alerts(State(st): State<AppState>, a: Authed) -> Result<Response, ApiError> {
    if a.session.class != SessionClass::Full {
        return Err(ApiError::Code(ErrorCode::Unauthorized));
    }
    let rows = sqlx::query(
        "SELECT id, message FROM outbox WHERE user_id = $1 AND kind = ANY($2) AND created_at > $3
         ORDER BY id DESC LIMIT 256",
    )
    .bind(&a.session.user_id.as_bytes()[..])
    .bind(vec![
        i32::from(PushKind::NewDeviceLogin.code()),
        i32::from(PushKind::LoginFailures.code()),
    ])
    .bind(now_ms() - ALERT_DAYS_MS)
    .fetch_all(st.db())
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let id: i64 = row.try_get("id")?;
        let bytes: Vec<u8> = row.try_get("message")?;
        let mut msg = PushMessage::from_bytes(&bytes)?;
        msg.id = id as u64;
        out.push(msg);
    }
    Ok(encoded(&Alerts {
        alerts: List::new(out)?,
    }))
}

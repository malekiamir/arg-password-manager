//! M2 WP3 (docs/m2/DESIGN.md section 6): sessions in PostgreSQL, step-up, refresh, push,
//! notifications, alerts and rate limits that survive a restart.

mod common;

use std::time::Duration;

use arg_proto::Decode;
use arg_proto::auth::{LoginHandle, SessionClass, StepUpOperation};
use arg_proto::registry::KeyUsage;
use arg_proto::transport::{
    AccountInfo, Alerts, ErrorCode, PushKind, PushMessage, SignupCodeRequest, VaultAppend,
};
use arg_proto::types::{Bytes, List, Text};
use arg_server::{Limits, SessionPolicy};
use axum::body::Body;
use axum::http::{Method, StatusCode};
use common::*;
use http_body_util::BodyExt;
use sqlx::Row;
use tower::ServiceExt;

const PW: &str = "correct horse battery staple";

fn instant_refresh() -> SessionPolicy {
    SessionPolicy {
        refresh_after_ms: 0,
        ..SessionPolicy::default()
    }
}

fn devices_path(s: &Session) -> String {
    format!("/v1/devices/{}", hex(s.user_id.as_bytes()))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The next push message on an event stream, or `None` when the stream ended.
async fn next_push(body: &mut Body) -> Option<PushMessage> {
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .expect("no push within 5 s")?
            .ok()?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let text = String::from_utf8(data.to_vec()).unwrap();
        if let Some(line) = text.lines().find_map(|l| l.strip_prefix("data: ")) {
            return Some(PushMessage::from_bytes(&unhex(line)).unwrap());
        }
    }
}

async fn open_push(h: &Harness, s: &mut Session) -> Body {
    let resp = h
        .app
        .clone()
        .oneshot(s.request(Method::GET, "/v1/push", vec![]))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()["content-type"].to_str().unwrap(),
        "text/event-stream"
    );
    resp.into_body()
}

#[tokio::test]
async fn sessions_survive_a_restart_with_sealed_keys_and_no_replay() {
    let Some(h) = harness().await else { return };
    let (_acct, mut s, _) = signed_up(&h, "restart@example.com", PW).await;
    let path = devices_path(&s);
    assert!(
        h.send(s.request(Method::GET, &path, vec![]))
            .await
            .status
            .is_success()
    );

    // The stored keys are sealed: the request key appears nowhere in the row.
    let sealed: Vec<u8> = sqlx::query("SELECT keys FROM sessions")
        .fetch_one(&h.db)
        .await
        .unwrap()
        .get("keys");
    let rk = s.keys.request_key.expose();
    assert!(
        !sealed.windows(32).any(|w| w == rk),
        "request key stored in clear"
    );

    // A new server process on the same database and key file keeps the session.
    let h2 = h.restarted();
    assert!(
        h2.send(s.request(Method::GET, &path, vec![]))
            .await
            .status
            .is_success()
    );
    // A sequence number accepted before the restart stays spent.
    s.seq -= 1;
    h2.send(s.request(Method::GET, &path, vec![]))
        .await
        .err(StatusCode::UNAUTHORIZED, ErrorCode::SessionExpired);

    // Another key file cannot open the stored keys.
    let other = Harness {
        key_bytes: arg_server::ServerKeys::generate()
            .unwrap()
            .to_bytes()
            .to_vec(),
        ..h2.restarted()
    }
    .restarted();
    assert!(
        !other
            .send(s.request(Method::GET, &path, vec![]))
            .await
            .status
            .is_success()
    );
}

#[tokio::test]
async fn step_up_checks_class_nonce_binding_and_signature() {
    let Some(h) = harness_full(Limits::default(), instant_refresh()).await else {
        return;
    };
    let (acct, mut s, _) = signed_up(&h, "stepup@example.com", PW).await;
    let target = "/v1/session/refresh";

    // No step-up header.
    h.send(s.request(Method::POST, target, vec![]))
        .await
        .err(StatusCode::FORBIDDEN, ErrorCode::StepUpRequired);

    // Signed for another operation: rejected, and the nonce is spent.
    let n: arg_proto::transport::RequestNonce = s.nonce(&h).await.ok();
    let wrong_op = s.step_up_tbs(
        &acct.device,
        n.nonce,
        StepUpOperation::ChangeEmail,
        &Method::POST,
        target,
        &[],
    );
    let header = step_up_header(&acct.device, wrong_op);
    h.send(s.request_step_up(Method::POST, target, vec![], header))
        .await
        .err(StatusCode::BAD_REQUEST, ErrorCode::Integrity);
    let right = s.step_up_tbs(
        &acct.device,
        n.nonce,
        StepUpOperation::RefreshSession,
        &Method::POST,
        target,
        &[],
    );
    let header = step_up_header(&acct.device, right);
    h.send(s.request_step_up(Method::POST, target, vec![], header))
        .await
        .err(StatusCode::FORBIDDEN, ErrorCode::StepUpRequired);

    // Signed by another key.
    let n: arg_proto::transport::RequestNonce = s.nonce(&h).await.ok();
    let tbs = s.step_up_tbs(
        &acct.device,
        n.nonce,
        StepUpOperation::RefreshSession,
        &Method::POST,
        target,
        &[],
    );
    let header = step_up_header(&Device::new(), tbs);
    h.send(s.request_step_up(Method::POST, target, vec![], header))
        .await
        .err(StatusCode::BAD_REQUEST, ErrorCode::Integrity);

    // Signed over another request.
    let n: arg_proto::transport::RequestNonce = s.nonce(&h).await.ok();
    let tbs = s.step_up_tbs(
        &acct.device,
        n.nonce,
        StepUpOperation::RefreshSession,
        &Method::POST,
        "/v1/session/end",
        &[],
    );
    let header = step_up_header(&acct.device, tbs);
    h.send(s.request_step_up(Method::POST, target, vec![], header))
        .await
        .err(StatusCode::BAD_REQUEST, ErrorCode::Integrity);

    // A header that does not decode.
    h.send(s.request_step_up(Method::POST, target, vec![], "00ff".into()))
        .await
        .err(StatusCode::BAD_REQUEST, ErrorCode::Integrity);

    // A pending session gets no nonce.
    let new = Device::new();
    let mut pending = login(
        &h,
        LoginOpts {
            handle: LoginHandle::Email(Text::new("stepup@example.com".into()).unwrap()),
            class: SessionClass::PendingDevice,
            candidate: true,
            device: &new,
            ip: [127, 0, 0, 1],
        },
        PW,
    )
    .await
    .map_err(|e| e.map(|r| r.code()))
    .expect("pending login");
    pending
        .nonce(&h)
        .await
        .err(StatusCode::FORBIDDEN, ErrorCode::Unauthorized);

    // And the correct one works.
    assert!(s.refresh(&h, &acct.device).await.status.is_success());
}

#[tokio::test]
async fn refresh_moves_to_a_new_epoch_and_ends_the_old_one() {
    let Some(h) = harness_full(Limits::default(), instant_refresh()).await else {
        return;
    };
    let (acct, mut s, _) = signed_up(&h, "refresh@example.com", PW).await;
    let path = devices_path(&s);
    let old_id = s.keys.session_id;
    let stale = s.request(Method::GET, &path, vec![]);
    let r = s.refresh(&h, &acct.device).await;
    assert!(r.status.is_success(), "{:?}", r.code());
    assert_eq!(s.epoch, 1);
    assert_ne!(s.keys.session_id, old_id);
    // Epoch 0's request no longer authenticates; epoch 1's does.
    h.send(stale)
        .await
        .err(StatusCode::UNAUTHORIZED, ErrorCode::SessionExpired);
    assert!(
        h.send(s.request(Method::GET, &path, vec![]))
            .await
            .status
            .is_success()
    );
    // Again, to epoch 2.
    assert!(s.refresh(&h, &acct.device).await.status.is_success());
    assert_eq!(s.epoch, 2);
    assert!(
        h.send(s.request(Method::GET, &path, vec![]))
            .await
            .status
            .is_success()
    );
}

#[tokio::test]
async fn refresh_waits_for_half_an_epoch() {
    let Some(h) = harness().await else { return };
    let (acct, mut s, _) = signed_up(&h, "early@example.com", PW).await;
    let r = s.refresh(&h, &acct.device).await;
    r.err(StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited);
    assert_eq!(s.epoch, 0);
    assert!(
        h.send(s.request(Method::GET, &devices_path(&s), vec![]))
            .await
            .status
            .is_success()
    );
}

#[tokio::test]
async fn push_carries_vault_heads_and_ends_with_the_session() {
    let Some(h) = harness().await else { return };
    let (mut acct, mut s, _) = signed_up(&h, "push@example.com", PW).await;
    let mut stream = open_push(&h, &mut s).await;

    let (w, b) = acct.item_write(512);
    let body = VaultAppend {
        entries: List::new(vec![Bytes::new(w).unwrap()]).unwrap(),
        blobs: List::new(vec![Bytes::new(b).unwrap()]).unwrap(),
    };
    let vault = hex(acct.vault.as_bytes());
    let r = h
        .send(s.request(
            Method::POST,
            &format!("/v1/vaults/{vault}/log"),
            arg_proto::Encode::to_bytes(&body),
        ))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.code());
    assert_eq!(h.state.deliver().await.unwrap(), 1);
    let m = next_push(&mut stream).await.expect("push");
    assert_eq!(m.kind, PushKind::Vault);
    assert_eq!(m.subject, Some(acct.vault));
    assert_eq!(m.seq, acct.vault_head.0);
    assert!(m.alert.is_none());
    // Sent once.
    assert_eq!(h.state.deliver().await.unwrap(), 0);

    // Ending the session closes its stream.
    let r = h
        .send(s.request(Method::POST, "/v1/session/end", vec![]))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(next_push(&mut stream).await.is_none());
}

#[tokio::test]
async fn new_device_login_alerts_the_devices_and_the_mailbox() {
    let Some(h) = harness().await else { return };
    let email = "newdevice@example.com";
    let (_acct, mut s, _) = signed_up(&h, email, PW).await;
    let mut stream = open_push(&h, &mut s).await;
    let new = Device::new();
    let mut pending = login(
        &h,
        LoginOpts {
            handle: LoginHandle::Email(Text::new(email.into()).unwrap()),
            class: SessionClass::PendingDevice,
            candidate: true,
            device: &new,
            ip: [198, 51, 100, 7],
        },
        PW,
    )
    .await
    .map_err(|e| e.map(|r| r.code()))
    .expect("pending login");
    assert_eq!(h.state.deliver().await.unwrap(), 1);
    let m = next_push(&mut stream).await.expect("push");
    assert_eq!(m.kind, PushKind::NewDeviceLogin);
    let a = m.alert.expect("details");
    assert_eq!(a.device_id, new.device_id);
    assert_eq!(
        a.key_hash,
        Some(new.public().key_hash(KeyUsage::DeviceSigning))
    );
    assert_eq!(a.network.as_str(), "198.51.100.0/24");
    assert_eq!(alerts_for(email), vec![PushKind::NewDeviceLogin]);
    // Only an accepted device reads the account's address and vaults (06 section 3.10, step 7).
    let info: AccountInfo = h
        .send(s.request(Method::GET, "/v1/account", vec![]))
        .await
        .ok();
    assert_eq!((info.email.as_str(), info.vaults.len()), (email, 1));
    h.send(pending.request(Method::GET, "/v1/account", vec![]))
        .await
        .err(StatusCode::FORBIDDEN, ErrorCode::Unauthorized);
    // The app can list it.
    let list: Alerts = h
        .send(s.request(Method::GET, "/v1/alerts", vec![]))
        .await
        .ok();
    assert_eq!(list.alerts.len(), 1);
    assert_eq!(list.alerts[0].kind, PushKind::NewDeviceLogin);
}

#[tokio::test]
async fn failed_new_device_logins_alert_once_after_three() {
    let Some(h) = harness().await else { return };
    let email = "failures@example.com";
    let (_acct, _s, _) = signed_up(&h, email, PW).await;
    let attempt = |ip: [u8; 4]| {
        let h = &h;
        async move {
            let d = Device::new();
            let r = login(
                h,
                LoginOpts {
                    handle: LoginHandle::Email(Text::new(email.into()).unwrap()),
                    class: SessionClass::PendingDevice,
                    candidate: true,
                    device: &d,
                    ip,
                },
                "wrong password",
            )
            .await;
            // The client's own OPAQUE finish fails, so it sends no KE3.
            assert!(matches!(r, Err(None)));
        }
    };
    for _ in 0..3 {
        attempt([203, 0, 113, 1]).await;
    }
    assert_eq!(h.state.deliver().await.unwrap(), 0, "no alert yet");
    // Their KE3 never came: a minute later they are failures.
    sqlx::query("UPDATE rate_events SET at = at - 120000")
        .execute(&h.db)
        .await
        .unwrap();
    attempt([203, 0, 113, 2]).await;
    attempt([203, 0, 113, 3]).await;
    assert_eq!(h.state.deliver().await.unwrap(), 1);
    assert_eq!(alerts_for(email), vec![PushKind::LoginFailures]);
}

#[tokio::test]
async fn rate_limits_survive_a_restart() {
    let Some(h) = harness().await else { return };
    let email = "limited@example.com";
    for _ in 0..3 {
        h.signup_code(email).await;
    }
    let h2 = h.restarted();
    let r = h2
        .post_from(
            [192, 0, 2, 9],
            "/v1/signup/code",
            arg_proto::Encode::to_bytes(&SignupCodeRequest {
                email: Text::new(email.into()).unwrap(),
            }),
        )
        .await;
    r.err(StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited);
}

#[tokio::test]
async fn health_and_readiness() {
    let Some(h) = harness().await else { return };
    let get = |p: &str| {
        axum::http::Request::builder()
            .uri(p)
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(h.send(get("/healthz")).await.status, StatusCode::NO_CONTENT);
    assert_eq!(h.send(get("/readyz")).await.status, StatusCode::NO_CONTENT);
}

/// 02 section 4.3, B2 to B4 and B6 (THREAT_MODEL T-DEV-02 and T-NET-03): guesses from new
/// devices cannot lock out an enrolled one, and an enrolled one that guesses backs off, then
/// stops for the day, without using up the new devices' budget.
#[tokio::test]
async fn enrolled_and_new_devices_have_budgets_of_their_own() {
    let limits = Limits {
        b3_per_day: 5,
        // Sign-up's own confirmation login takes one.
        b4_per_day: 5,
        ..Limits::default()
    };
    let Some(h) = harness_with(limits).await else {
        return;
    };
    let email = "budgets@example.com";
    let (acct, _s, _) = signed_up(&h, email, PW).await;
    let user = acct.user;
    // An answered attempt with the wrong password ends at the client (02 C6): `Err(None)`.
    let new_device = |ip: [u8; 4], pw: &'static str| {
        let h = &h;
        async move {
            let d = Device::new();
            let o = LoginOpts {
                handle: LoginHandle::Email(Text::new(email.into()).unwrap()),
                class: SessionClass::PendingDevice,
                candidate: true,
                device: &d,
                ip,
            };
            login(h, o, pw).await.map(drop)
        }
    };
    let enrolled = |pw: &'static str| {
        let (h, device) = (&h, &acct.device);
        async move {
            let o = LoginOpts {
                handle: LoginHandle::UserId(user),
                class: SessionClass::Full,
                candidate: false,
                device,
                ip: [127, 0, 0, 1],
            };
            login(h, o, pw).await.map(drop)
        }
    };
    let limited = |r: Result<(), Option<Reply>>| match r {
        Err(Some(r)) => r.err(StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited),
        _ => panic!("not limited"),
    };

    // Strangers use up B4 from four networks; then even the right password is refused there,
    // and the enrolled device still gets in.
    for i in 0..4 {
        assert!(matches!(
            new_device([203, 0, i, 1], "a wrong password").await,
            Err(None)
        ));
    }
    limited(new_device([203, 0, 9, 1], PW).await);
    assert!(enrolled(PW).await.is_ok());

    // B3: the third failure in a row starts the backoff, which also refuses the right password.
    let later = |ms: i64| {
        let db = &h.db;
        async move {
            for q in [
                "UPDATE device_failures SET last_at = last_at - $1",
                "UPDATE rate_events SET at = at - $1",
            ] {
                sqlx::query(q).bind(ms).execute(db).await.unwrap();
            }
        }
    };
    for _ in 0..3 {
        assert!(matches!(enrolled("a wrong password").await, Err(None)));
    }
    limited(enrolled(PW).await);
    later(61_000).await;
    // The fourth failure doubles the wait to two minutes.
    assert!(matches!(enrolled("a wrong password").await, Err(None)));
    later(61_000).await;
    limited(enrolled(PW).await);
    later(60_000).await;
    // Success ends the run of failures, so the next one brings no wait.
    assert!(enrolled(PW).await.is_ok());
    assert!(matches!(enrolled("a wrong password").await, Err(None)));
    // That was the fifth failure of the day, this budget's last: no wait helps, the day does.
    later(3_600_000).await;
    limited(enrolled(PW).await);
    later(24 * 3_600_000).await;
    assert!(enrolled(PW).await.is_ok());
    assert!(matches!(
        new_device([203, 0, 10, 1], "a wrong password").await,
        Err(None)
    ));
}

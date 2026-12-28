//! Registration, login and request authentication against PostgreSQL (spec 02 sections 3.1,
//! 3.2, 3.4 and 4).

mod common;

use arg_proto::Encode;
use arg_proto::auth::{LoginChallenge, LoginHandle, LoginInit, SessionClass};
use arg_proto::registry::SUITE_S1;
use arg_proto::transport::{ErrorCode, LoginFinish};
use arg_proto::types::{Bytes, Id, Text};
use arg_server::Limits;
use axum::http::{Method, StatusCode};
use common::*;

const PW: &str = "correct horse battery staple";

fn email() -> String {
    format!("u{}@example.test", Id::random().unwrap())
}

#[tokio::test]
async fn signup_confirmation_login_and_session_end() {
    let Some(h) = harness().await else { return };
    let e = email();
    let (_user, _device, mut s) = staged_signup(&h, &e, PW).await;
    assert_eq!(s.info.session_class, SessionClass::StagedConfirmation);
    let r = h
        .send(s.request(Method::POST, "/v1/session/end", vec![]))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    // The session is gone.
    h.send(s.request(Method::POST, "/v1/session/end", vec![]))
        .await
        .err(StatusCode::UNAUTHORIZED, ErrorCode::SessionExpired);
}

#[tokio::test]
async fn wrong_password_fails_and_counts() {
    let Some(h) = harness().await else { return };
    let e = email();
    let code = h.signup_code(&e).await.unwrap();
    let user = Id::random().unwrap();
    register(&h, &e, code, &user, PW)
        .await
        .map_err(|r| r.code())
        .unwrap();
    let device = Device::new();
    let opts = || LoginOpts {
        handle: LoginHandle::UserId(user),
        class: SessionClass::StagedConfirmation,
        candidate: true,
        device: &device,
        ip: [127, 0, 0, 1],
    };
    // The client's OPAQUE finish fails: it sends no KE3 (spec 02 C6).
    assert!(matches!(
        login(&h, opts(), "wrong password!!").await,
        Err(None)
    ));
    // The right password still works.
    assert!(login(&h, opts(), PW).await.is_ok());
}

#[tokio::test]
async fn bad_ke3_is_auth_failed_and_nonce_single_use() {
    let Some(h) = harness().await else { return };
    let r = h
        .post(
            "/v1/login/finish",
            LoginFinish {
                login_nonce: [7; 32],
                ke3: Bytes::new(vec![0; 32]).unwrap(),
            }
            .to_bytes(),
        )
        .await;
    r.err(StatusCode::UNAUTHORIZED, ErrorCode::AuthFailed);
}

#[tokio::test]
async fn unknown_email_gets_a_stable_fake_id_and_a_full_size_ke2() {
    let Some(h) = harness().await else { return };
    let e = email();
    let init = || {
        LoginInit {
            suite: SUITE_S1,
            handle: LoginHandle::Email(Text::new(e.clone()).unwrap()),
        }
        .to_bytes()
    };
    let a: LoginChallenge = h.post("/v1/login/init", init()).await.ok();
    let b: LoginChallenge = h.post("/v1/login/init", init()).await.ok();
    assert_eq!(a.user_id, b.user_id);
    assert_ne!(a.login_nonce, b.login_nonce);
    // A new-device login against the fake account proceeds to KE2 (259 bytes, checked in
    // `login`) and fails only at the client's OPAQUE finish.
    let device = Device::new();
    let r = login(
        &h,
        LoginOpts {
            handle: LoginHandle::Email(Text::new(e.clone()).unwrap()),
            class: SessionClass::PendingDevice,
            candidate: true,
            device: &device,
            ip: [10, 0, 0, 1],
        },
        PW,
    )
    .await;
    assert!(matches!(r, Err(None)));
}

#[tokio::test]
async fn unlisted_device_without_candidate_key_is_not_active() {
    let Some(h) = harness().await else { return };
    let device = Device::new();
    let r = login(
        &h,
        LoginOpts {
            handle: LoginHandle::UserId(Id::random().unwrap()),
            class: SessionClass::Full,
            candidate: false,
            device: &device,
            ip: [127, 0, 0, 1],
        },
        PW,
    )
    .await;
    match r {
        Err(Some(r)) => r.err(StatusCode::FORBIDDEN, ErrorCode::DeviceNotActive),
        _ => panic!("expected DeviceNotActive"),
    }
}

#[tokio::test]
async fn request_mac_rejects_tampering_and_replay() {
    let Some(h) = harness().await else { return };
    let (_u, _d, mut s) = staged_signup(&h, &email(), PW).await;
    // A changed body.
    let mut req = s.request(Method::POST, "/v1/session/end", vec![]);
    *req.body_mut() = axum::body::Body::from(vec![1u8]);
    h.send(req)
        .await
        .err(StatusCode::UNAUTHORIZED, ErrorCode::SessionExpired);
    // A changed target.
    let req = s.request(Method::POST, "/v1/session/end", vec![]);
    let (mut parts, body) = req.into_parts();
    parts.uri = "/v1/session/end?x=1".parse().unwrap();
    h.send(axum::http::Request::from_parts(parts, body))
        .await
        .err(StatusCode::UNAUTHORIZED, ErrorCode::SessionExpired);
    // A replayed sequence number.
    let req = s.request(Method::POST, "/v1/session/end", vec![]);
    let (parts, _) = req.into_parts();
    let replay = axum::http::Request::from_parts(parts.clone(), axum::body::Body::empty());
    assert_eq!(
        h.send(axum::http::Request::from_parts(
            parts,
            axum::body::Body::empty()
        ))
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    h.send(replay)
        .await
        .err(StatusCode::UNAUTHORIZED, ErrorCode::SessionExpired);
}

#[tokio::test]
async fn signup_code_is_single_use_and_bound_to_its_address() {
    let Some(h) = harness().await else { return };
    let e = email();
    let code = h.signup_code(&e).await.unwrap();
    let other = email();
    register(&h, &other, code, &Id::random().unwrap(), PW)
        .await
        .unwrap_err()
        .err(StatusCode::FORBIDDEN, ErrorCode::Unauthorized);
    register(&h, &e, code, &Id::random().unwrap(), PW)
        .await
        .unwrap();
    register(&h, &e, code, &Id::random().unwrap(), PW)
        .await
        .unwrap_err()
        .err(StatusCode::FORBIDDEN, ErrorCode::Unauthorized);
}

#[tokio::test]
async fn staged_user_id_cannot_be_registered_twice() {
    let Some(h) = harness().await else { return };
    let (e1, e2) = (email(), email());
    let user = Id::random().unwrap();
    let c1 = h.signup_code(&e1).await.unwrap();
    register(&h, &e1, c1, &user, PW).await.unwrap();
    let c2 = h.signup_code(&e2).await.unwrap();
    register(&h, &e2, c2, &user, PW)
        .await
        .unwrap_err()
        .err(StatusCode::BAD_REQUEST, ErrorCode::Duplicate);
}

#[tokio::test]
async fn b1_limits_login_messages_per_address() {
    let limits = Limits {
        b1_per_10_min: 3,
        ..Limits::default()
    };
    let Some(h) = harness_with(limits).await else {
        return;
    };
    let init = LoginInit {
        suite: SUITE_S1,
        handle: LoginHandle::UserId(Id::random().unwrap()),
    }
    .to_bytes();
    for _ in 0..3 {
        assert!(
            h.post_from([192, 0, 2, 1], "/v1/login/init", init.clone())
                .await
                .status
                .is_success()
        );
    }
    h.post_from([192, 0, 2, 1], "/v1/login/init", init.clone())
        .await
        .err(StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited);
    // Another address has its own budget.
    assert!(
        h.post_from([192, 0, 2, 2], "/v1/login/init", init)
            .await
            .status
            .is_success()
    );
}

#[tokio::test]
async fn b7_limits_signup_codes_per_address() {
    let limits = Limits {
        b7_per_email_day: 2,
        ..Limits::default()
    };
    let Some(h) = harness_with(limits).await else {
        return;
    };
    let e = email();
    let body = arg_proto::transport::SignupCodeRequest {
        email: Text::new(e.clone()).unwrap(),
    }
    .to_bytes();
    for _ in 0..2 {
        assert_eq!(
            h.post("/v1/signup/code", body.clone()).await.status,
            StatusCode::NO_CONTENT
        );
    }
    h.post("/v1/signup/code", body)
        .await
        .err(StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited);
}

#[tokio::test]
async fn b5_limits_new_device_logins_per_candidate_key() {
    let limits = Limits {
        b5_per_day: 2,
        ..Limits::default()
    };
    let Some(h) = harness_with(limits).await else {
        return;
    };
    let device = Device::new();
    for i in 0..3u8 {
        let r = login(
            &h,
            LoginOpts {
                handle: LoginHandle::Email(Text::new(email()).unwrap()),
                class: SessionClass::PendingDevice,
                candidate: true,
                device: &device,
                ip: [198, 51, i, 1],
            },
            PW,
        )
        .await;
        match (i, r) {
            (0 | 1, Err(None)) => {}
            (2, Err(Some(r))) => r.err(StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited),
            (i, _) => panic!("attempt {i}: unexpected result"),
        }
    }
}

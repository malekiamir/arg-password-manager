//! Operations (docs/m2/DESIGN.md section 6): the JSON log's allow-list, the metrics, and the end
//! of the push streams at shutdown.

mod common;

use arg_proto::Encode;
use arg_proto::transport::{ErrorCode, SignupCodeRequest};
use arg_proto::types::Text;
use arg_server::{LOG_KEYS, metrics_router};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::*;
use http_body_util::BodyExt;
use tower::ServiceExt;

const PW: &str = "correct horse battery staple";

async fn metrics(h: &Harness) -> String {
    let req = Request::get("/metrics").body(Body::empty()).unwrap();
    let resp = metrics_router(h.state.clone()).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

/// The parsed log, with every key checked against the allow-list.
fn log_of(h: &Harness) -> Vec<serde_json::Value> {
    let lines = h.logs.lock().unwrap();
    lines
        .iter()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).expect("JSON");
            for key in v.as_object().unwrap().keys() {
                assert!(LOG_KEYS.contains(&key.as_str()), "{key} in {l}");
            }
            v
        })
        .collect()
}

#[tokio::test]
async fn requests_are_logged_and_counted_by_route_without_ids() {
    let Some(h) = harness().await else { return };
    let email = "ops@example.com";
    let (_acct, mut s, _) = signed_up(&h, email, PW).await;
    let user = hex(s.user_id.as_bytes());
    let path = format!("/v1/devices/{user}");
    assert_eq!(
        h.send(s.request(Method::GET, &path, vec![])).await.status,
        StatusCode::OK
    );
    // No session, an unknown path, and a body no route decodes.
    h.send(Request::get(&path).body(Body::empty()).unwrap())
        .await
        .err(StatusCode::UNAUTHORIZED, ErrorCode::SessionExpired);
    let unknown = Request::get("/v1/secret-path").body(Body::empty()).unwrap();
    assert_eq!(h.send(unknown).await.status, StatusCode::NOT_FOUND);
    h.post("/v1/login/init", email.as_bytes().to_vec()).await;

    let log = log_of(&h);
    let last = |route: &str| log.iter().rev().find(|v| v["route"] == route).unwrap();
    let refused = last("/v1/devices/{user}");
    assert_eq!(refused["event"], "request");
    assert_eq!(refused["status"], 401);
    assert_eq!(refused["code"], "SessionExpired");
    assert_eq!(last("unmatched")["status"], 404);
    assert_eq!(last("/v1/login/init")["code"], "Malformed");

    let text = metrics(&h).await;
    for want in [
        "arg_requests_total{method=\"GET\",route=\"/v1/devices/{user}\",status=\"200\"} 1\n",
        "arg_requests_total{method=\"GET\",route=\"unmatched\",status=\"404\"} 1\n",
        "arg_request_duration_seconds_count{route=\"/v1/devices/{user}\"} 2\n",
        "arg_request_duration_seconds_bucket{route=\"/v1/devices/{user}\",le=\"+Inf\"} 2\n",
        "arg_push_streams 0\n",
        "arg_database_errors_total 0\n",
    ] {
        assert!(text.contains(want), "{want} missing from:\n{text}");
    }
    // Neither says who or from where.
    let all = format!("{text}{}", h.logs.lock().unwrap().join("\n"));
    for never in [email, "ops", &user, "secret-path", "127.0.0.1"] {
        assert!(!all.contains(never), "{never} in the log or the metrics");
    }
}

#[tokio::test]
async fn a_database_failure_is_logged_by_class_only() {
    let Some(h) = harness().await else { return };
    h.db.close().await;
    let req = SignupCodeRequest {
        email: Text::new("down@example.com".into()).unwrap(),
    };
    h.post("/v1/signup/code", req.to_bytes())
        .await
        .err(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Unavailable);
    let log = log_of(&h);
    let v = log.last().unwrap();
    assert_eq!((&v["level"], &v["status"]), (&"error".into(), &503.into()));
    assert_eq!(
        (&v["code"], &v["db"]),
        (&"Unavailable".into(), &"pool_closed".into())
    );
    assert!(metrics(&h).await.contains("arg_database_errors_total 1\n"));
}

#[tokio::test]
async fn shutdown_ends_the_push_streams() {
    let Some(h) = harness().await else { return };
    let (_acct, mut s, _) = signed_up(&h, "stop@example.com", PW).await;
    let req = s.request(Method::GET, "/v1/push", vec![]);
    let resp = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(metrics(&h).await.contains("arg_push_streams 1\n"));
    h.state.close_streams();
    let end = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut body = resp.into_body();
        while body.frame().await.is_some() {}
    });
    end.await.expect("the stream ended");
    assert!(metrics(&h).await.contains("arg_push_streams 0\n"));
}

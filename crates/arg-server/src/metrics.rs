//! Request logging and metrics (docs/m2/DESIGN.md section 6, "Operations"). Metrics are in the
//! Prometheus text format, on their own router, which `main` binds to a loopback port.
//!
//! Labels are the method, the route's template and the status, so their number is bounded and
//! no user, device or address appears.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::error::Outcome;
use crate::log::{Field, Level};
use crate::state::{AppState, now_ms};

/// Upper bounds of the duration histogram, in ms.
const BUCKETS_MS: [u64; 10] = [5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 10_000];

#[derive(Default)]
struct Route {
    answers: BTreeMap<(&'static str, u16), u64>,
    /// Per bucket, not cumulative; the last one is above every bound.
    durations: [u64; BUCKETS_MS.len() + 1],
    sum: Duration,
}

/// The counters.
pub(crate) struct Metrics {
    started_ms: i64,
    routes: Mutex<BTreeMap<String, Route>>,
    pub db_errors: AtomicU64,
    pub notifications: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            started_ms: now_ms(),
            routes: Mutex::default(),
            db_errors: AtomicU64::new(0),
            notifications: AtomicU64::new(0),
        }
    }
}

impl Metrics {
    fn routes(&self) -> MutexGuard<'_, BTreeMap<String, Route>> {
        self.routes.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn request(&self, method: &'static str, route: &str, status: u16, took: Duration) {
        let mut map = self.routes();
        if !map.contains_key(route) {
            map.insert(route.to_string(), Route::default());
        }
        let r = map.get_mut(route).expect("just inserted");
        *r.answers.entry((method, status)).or_default() += 1;
        let ms = took.as_millis() as u64;
        let i = BUCKETS_MS.partition_point(|b| *b < ms);
        r.durations[i] += 1;
        r.sum += took;
    }
}

/// Counts and logs every request, by its route's template.
pub(crate) async fn observe(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = match *req.method() {
        Method::GET => "GET",
        Method::POST => "POST",
        _ => "other",
    };
    let route = req.extensions().get::<MatchedPath>().cloned();
    let response = next.run(req).await;
    let route = route.as_ref().map_or("unmatched", MatchedPath::as_str);
    let took = start.elapsed();
    let status = response.status().as_u16();
    st.metrics().request(method, route, status, took);
    let mut fields = vec![
        Field::Method(method),
        Field::Route(route),
        Field::Status(status),
        Field::Ms(took.as_millis() as u64),
    ];
    let outcome = response.extensions().get::<Outcome>();
    let mut level = Level::Info;
    if let Some(o) = outcome {
        fields.push(Field::Code(o.code));
        if let Some(db) = &o.db {
            level = Level::Error;
            st.metrics().db_errors.fetch_add(1, Ordering::Relaxed);
            fields.push(Field::Db(db));
        }
    }
    st.log().event(level, "request", &fields);
    response
}

/// `GET /metrics`. Serve it on a loopback address only.
pub fn metrics_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(metrics))
        .with_state(state)
}

async fn metrics(State(st): State<AppState>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        render(&st),
    )
        .into_response()
}

fn head(name: &str, kind: &str, help: &str, out: &mut String) {
    let _ = write!(out, "# HELP {name} {help}\n# TYPE {name} {kind}\n");
}

fn render(st: &AppState) -> String {
    let m = st.metrics();
    let mut out = String::new();
    {
        let routes = m.routes();
        head(
            "arg_requests_total",
            "counter",
            "Requests answered.",
            &mut out,
        );
        for (route, r) in routes.iter() {
            for ((method, status), n) in &r.answers {
                let _ = writeln!(
                    out,
                    "arg_requests_total{{method=\"{method}\",route=\"{route}\",status=\"{status}\"}} {n}"
                );
            }
        }
        let name = "arg_request_duration_seconds";
        head(name, "histogram", "Time to the response's head.", &mut out);
        for (route, r) in routes.iter() {
            let mut total = 0;
            for (i, n) in r.durations.iter().enumerate() {
                total += n;
                let le = BUCKETS_MS
                    .get(i)
                    .map_or("+Inf".to_string(), |b| (*b as f64 / 1000.0).to_string());
                let _ = writeln!(
                    out,
                    "{name}_bucket{{route=\"{route}\",le=\"{le}\"}} {total}"
                );
            }
            let _ = writeln!(
                out,
                "{name}_sum{{route=\"{route}\"}} {}",
                r.sum.as_secs_f64()
            );
            let _ = writeln!(out, "{name}_count{{route=\"{route}\"}} {total}");
        }
    }
    let size = st.db().size();
    let idle = st.db().num_idle() as u64;
    for (name, kind, help, value) in [
        (
            "arg_push_streams",
            "gauge",
            "Open push streams.",
            st.hub().streams() as u64,
        ),
        (
            "arg_notifications_total",
            "counter",
            "Notifications taken from the outbox.",
            m.notifications.load(Ordering::Relaxed),
        ),
        (
            "arg_database_errors_total",
            "counter",
            "Failed database operations.",
            m.db_errors.load(Ordering::Relaxed),
        ),
        (
            "arg_database_connections",
            "gauge",
            "Open database connections.",
            u64::from(size),
        ),
        (
            "arg_database_connections_idle",
            "gauge",
            "Idle database connections.",
            idle,
        ),
        (
            "arg_start_time_seconds",
            "gauge",
            "When the server started.",
            (m.started_ms / 1000) as u64,
        ),
    ] {
        head(name, kind, help, &mut out);
        let _ = writeln!(out, "{name} {value}");
    }
    out
}

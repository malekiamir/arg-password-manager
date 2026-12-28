//! The server's log: one JSON object per line, built only from the fields of [`Field`]
//! (docs/m2/DESIGN.md section 6, "Operations").
//!
//! The allow-list is the type. A field exists only if it has a variant here, and each variant
//! takes a typed value, so an email address, an id, a network address, a request body or an
//! error text has no way in. `tests/ops.rs` and arg-core's no-plaintext drill check the output.

use std::net::SocketAddr;
use std::sync::Arc;

use arg_proto::transport::ErrorCode;

use crate::error::DbFault;
use crate::session::hex;
use crate::state::now_ms;

/// Everything a log line may say besides `ts`, `level` and `event`.
#[derive(Clone, Copy, Debug)]
pub enum Field<'a> {
    /// `DEPLOYMENT_ID`.
    Deployment(&'a str),
    /// The server's OPAQUE public key, which clients pin.
    ServerPk(&'a [u8]),
    /// The address the server itself listens on.
    Listen(SocketAddr),
    /// The metrics address, on loopback.
    Metrics(SocketAddr),
    /// Whether the listener speaks TLS.
    Tls(bool),
    /// The request method.
    Method(&'static str),
    /// The route's template, such as `/v1/devices/{user}`: never the path with its ids.
    Route(&'a str),
    /// The response status.
    Status(u16),
    /// Milliseconds until the response's head.
    Ms(u64),
    /// The Arg error code of a refusal.
    Code(ErrorCode),
    /// What failed in the database: a class or an SQLSTATE, never the message.
    Db(&'a DbFault),
    /// The part of the server that reports.
    Task(&'static str),
}

/// The keys a log line can have.
pub const LOG_KEYS: [&str; 15] = [
    "ts",
    "level",
    "event",
    "deployment",
    "server_s_pk",
    "listen",
    "metrics",
    "tls",
    "method",
    "route",
    "status",
    "ms",
    "code",
    "db",
    "task",
];

/// `s` if it is short and plain ASCII without quotes or spaces, else `?`.
fn plain(s: &str) -> &str {
    let ok = |c: u8| c.is_ascii_alphanumeric() || b"._:/{}-".contains(&c);
    if !s.is_empty() && s.len() <= 200 && s.bytes().all(ok) {
        s
    } else {
        "?"
    }
}

impl Field<'_> {
    /// The key and the JSON value.
    fn render(&self) -> (&'static str, String) {
        let text = |s: &str| format!("\"{}\"", plain(s));
        match self {
            Self::Deployment(d) => ("deployment", text(d)),
            Self::ServerPk(k) => ("server_s_pk", format!("\"{}\"", hex(k))),
            Self::Listen(a) => ("listen", format!("\"{a}\"")),
            Self::Metrics(a) => ("metrics", format!("\"{a}\"")),
            Self::Tls(b) => ("tls", b.to_string()),
            Self::Method(m) => ("method", text(m)),
            Self::Route(r) => ("route", text(r)),
            Self::Status(s) => ("status", s.to_string()),
            Self::Ms(n) => ("ms", n.to_string()),
            Self::Code(c) => ("code", text(&format!("{c:?}"))),
            Self::Db(f) => ("db", text(f.as_str())),
            Self::Task(t) => ("task", text(t)),
        }
    }
}

/// How much a line matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Normal operation.
    Info,
    /// Something failed that the server retries or reports to the client.
    Error,
}

type Sink = Arc<dyn Fn(&str) + Send + Sync>;

/// Where log lines go. The default drops them.
#[derive(Clone, Default)]
pub struct Log(Option<Sink>);

impl core::fmt::Debug for Log {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Log").field(&self.0.is_some()).finish()
    }
}

impl Log {
    /// Lines on standard error.
    pub fn stderr() -> Self {
        Self::to(|l| eprintln!("{l}"))
    }

    /// Lines to `sink`, without the line end.
    pub fn to(sink: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(sink)))
    }

    /// Writes one line.
    pub fn event(&self, level: Level, event: &'static str, fields: &[Field<'_>]) {
        let Some(sink) = &self.0 else { return };
        let level = match level {
            Level::Info => "info",
            Level::Error => "error",
        };
        let mut line = format!(
            "{{\"ts\":{},\"level\":\"{level}\",\"event\":\"{}\"",
            now_ms(),
            plain(event)
        );
        for f in fields {
            let (key, value) = f.render();
            line.push_str(&format!(",\"{key}\":{value}"));
        }
        line.push('}');
        sink(&line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn a_line_holds_only_its_fields_and_nothing_unplain() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let to = seen.clone();
        let log = Log::to(move |l| to.lock().unwrap().push(l.to_string()));
        log.event(
            Level::Info,
            "request",
            &[
                Field::Method("GET"),
                Field::Route("/v1/devices/{user}"),
                Field::Status(403),
                Field::Code(ErrorCode::DeviceNotActive),
            ],
        );
        log.event(
            Level::Error,
            "start",
            &[Field::Deployment("x\",\"email\":\"a@b.c")],
        );
        let lines = seen.lock().unwrap();
        assert!(lines[0].ends_with(
            ",\"level\":\"info\",\"event\":\"request\",\"method\":\"GET\",\
             \"route\":\"/v1/devices/{user}\",\"status\":403,\"code\":\"DeviceNotActive\"}"
        ));
        assert!(lines[1].ends_with("\"event\":\"start\",\"deployment\":\"?\"}"));
        Log::default().event(Level::Info, "start", &[]);
    }

    #[test]
    fn every_field_has_an_allowed_key() {
        let addr: SocketAddr = "[::1]:9".parse().unwrap();
        for f in [
            Field::Deployment("d"),
            Field::ServerPk(&[1]),
            Field::Listen(addr),
            Field::Metrics(addr),
            Field::Tls(true),
            Field::Method("GET"),
            Field::Route("/"),
            Field::Status(200),
            Field::Ms(1),
            Field::Code(ErrorCode::Malformed),
            Field::Db(&DbFault::class("io")),
            Field::Task("outbox"),
        ] {
            assert!(LOG_KEYS.contains(&f.render().0), "{f:?}");
        }
    }
}

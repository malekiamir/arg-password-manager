//! `arg-server`.
//!
//! Environment (docs: `deploy/README.md`):
//! - `ARG_DATABASE_URL` (required);
//! - `ARG_LISTEN` (default `127.0.0.1:8443`);
//! - `ARG_TLS_CERT` and `ARG_TLS_KEY`: PEM files. With both set the server speaks TLS 1.3 on
//!   any address; without them it speaks plain HTTP and listens on loopback addresses only;
//! - `ARG_KEY_FILE` (default `arg-server.key`, created with mode 0600 if missing);
//! - `ARG_DEPLOYMENT_ID` (default `arg-dev-m1`, the development deployment of the M1 design,
//!   section 4.3). Only `arg-dev-` deployments start: there is no mail provider yet (DECISIONS.md
//!   M2-03), and the development mailer writes sign-up codes down;
//! - `ARG_METRICS_LISTEN`: a loopback address for `GET /metrics`; unset, no metrics are served;
//! - `ARG_DEV_MAIL_FILE`: a file that gets the mail; unset, mail goes to standard error;
//! - `ARG_DEV_RECOVERY_WAIT_S`: seconds a recovery waits instead of 48 (or 24) hours, for the
//!   cross-machine drills.
//!
//! Standard error carries the JSON log (`arg_server::Log`). SIGINT and SIGTERM stop the server:
//! it stops accepting, closes the push streams and lets requests in progress finish.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arg_server::{AppState, Config, DevMailer, Field, Level, Log, RecoveryPolicy, ServerKeys};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// At shutdown, plain HTTP requests in progress get this long to finish (as `serve_tls`).
const GRACE: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct Settings {
    database_url: String,
    listen: SocketAddr,
    tls: Option<(PathBuf, PathBuf)>,
    key_file: PathBuf,
    deployment_id: String,
    metrics: Option<SocketAddr>,
    mail_file: Option<PathBuf>,
    recovery_wait: Option<Duration>,
}

impl Settings {
    fn read(get: impl Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        let raw = |k: &str| get(k).filter(|v| !v.is_empty());
        let text = |k: &str| {
            raw(k)
                .map(|v| v.into_string().map_err(|_| format!("{k} is not text")))
                .transpose()
        };
        let address = |k: &str| {
            text(k)?
                .map(|v| {
                    v.parse::<SocketAddr>()
                        .map_err(|_| format!("{k} must be an IP address and a port"))
                })
                .transpose()
        };
        let listen = address("ARG_LISTEN")?.unwrap_or(SocketAddr::from(([127, 0, 0, 1], 8443)));
        let tls = match (raw("ARG_TLS_CERT"), raw("ARG_TLS_KEY")) {
            (Some(cert), Some(key)) => Some((cert.into(), key.into())),
            (None, None) => None,
            _ => return Err("set both ARG_TLS_CERT and ARG_TLS_KEY, or neither".into()),
        };
        if tls.is_none() && !listen.ip().is_loopback() {
            return Err("without TLS the server listens on loopback addresses only".into());
        }
        let deployment_id = text("ARG_DEPLOYMENT_ID")?.unwrap_or_else(|| "arg-dev-m1".into());
        if !deployment_id.starts_with("arg-dev-") {
            return Err(
                "only arg-dev- deployments start: this build has no mail provider (DECISIONS.md \
                 M2-03), and the development mailer writes sign-up codes down"
                    .into(),
            );
        }
        let metrics = address("ARG_METRICS_LISTEN")?;
        if metrics.is_some_and(|a| !a.ip().is_loopback()) {
            return Err("ARG_METRICS_LISTEN must be a loopback address".into());
        }
        let recovery_wait = text("ARG_DEV_RECOVERY_WAIT_S")?
            .map(|v| {
                v.parse()
                    .map(Duration::from_secs)
                    .map_err(|_| "ARG_DEV_RECOVERY_WAIT_S must be a number of seconds")
            })
            .transpose()?;
        Ok(Self {
            database_url: text("ARG_DATABASE_URL")?.ok_or("ARG_DATABASE_URL is not set")?,
            listen,
            tls,
            key_file: raw("ARG_KEY_FILE")
                .unwrap_or_else(|| "arg-server.key".into())
                .into(),
            deployment_id,
            metrics,
            mail_file: raw("ARG_DEV_MAIL_FILE").map(Into::into),
            recovery_wait,
        })
    }

    fn config(&self, log: Log) -> Config {
        let mut c = Config {
            log,
            ..Config::new(self.deployment_id.clone())
        };
        if let Some(wait) = self.recovery_wait {
            let ms = wait.as_millis() as u64;
            c.recovery = RecoveryPolicy {
                t_kit_ms: ms,
                proved_ms: ms,
                ..c.recovery
            };
        }
        c
    }
}

/// Completes on SIGINT, and on Unix also on SIGTERM, which container runtimes send.
async fn stop_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    () = interrupt => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => interrupt.await,
        }
    }
    #[cfg(not(unix))]
    interrupt.await;
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let s = Settings::read(|k| std::env::var_os(k))?;
    let log = Log::stderr();
    let keys = ServerKeys::load_or_create(&s.key_file)?;
    let pk = keys.public_key();
    let mailer = match &s.mail_file {
        Some(p) => DevMailer::file(p)?,
        None => DevMailer::stderr(),
    };
    let db = sqlx::postgres::PgPoolOptions::new()
        .max_connections(16)
        .connect(&s.database_url)
        .await?;
    arg_server::migrate(&db).await?;
    let state = AppState::new(db, keys, s.config(log.clone()), Arc::new(mailer));
    state.spawn_worker();

    let listener = tokio::net::TcpListener::bind(s.listen).await?;
    let mut fields = vec![
        Field::Deployment(&s.deployment_id),
        Field::ServerPk(&pk),
        Field::Listen(listener.local_addr()?),
        Field::Tls(s.tls.is_some()),
    ];
    if let Some(addr) = s.metrics {
        let metrics = tokio::net::TcpListener::bind(addr).await?;
        fields.push(Field::Metrics(metrics.local_addr()?));
        let router = arg_server::metrics_router(state.clone());
        tokio::spawn(async move { axum::serve(metrics, router).await });
    }
    log.event(Level::Info, "start", &fields);

    let (stopping, stopped) = tokio::sync::oneshot::channel();
    let shutdown = {
        let (state, log) = (state.clone(), log.clone());
        async move {
            stop_signal().await;
            log.event(Level::Info, "stop", &[]);
            state.close_streams();
            let _ = stopping.send(());
        }
    };
    let router = arg_server::router(state);
    match s.tls {
        #[cfg(feature = "tls")]
        Some((cert, key)) => {
            let config = arg_server::tls_config(&std::fs::read(cert)?, &std::fs::read(key)?)?;
            drop(stopped);
            arg_server::serve_tls(listener, config, router, shutdown).await?;
        }
        #[cfg(not(feature = "tls"))]
        Some(_) => return Err("this build has no TLS (feature `tls`)".into()),
        None => {
            let service = router.into_make_service_with_connect_info::<SocketAddr>();
            let serve = axum::serve(listener, service).with_graceful_shutdown(shutdown);
            let overdue = async {
                if stopped.await.is_ok() {
                    tokio::time::sleep(GRACE).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                r = serve => r?,
                () = overdue => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(vars: &[(&str, &str)]) -> Result<Settings, String> {
        Settings::read(|k| {
            vars.iter()
                .chain(&[("ARG_DATABASE_URL", "postgres://x")])
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.into())
        })
    }

    #[test]
    fn defaults_are_the_loopback_development_server() {
        let s = read(&[]).unwrap();
        assert_eq!(s.listen.to_string(), "127.0.0.1:8443");
        assert_eq!(s.deployment_id, "arg-dev-m1");
        assert!(s.tls.is_none() && s.metrics.is_none() && s.mail_file.is_none());
        let policy = s.config(Log::default()).recovery;
        assert_eq!(policy.t_kit_ms, 48 * 3_600_000);
        // An empty variable counts as unset, as in the sample configuration.
        assert!(
            read(&[("ARG_METRICS_LISTEN", "")])
                .unwrap()
                .metrics
                .is_none()
        );
        assert!(Settings::read(|_| None).is_err());
    }

    #[test]
    fn unsafe_combinations_do_not_start() {
        for vars in [
            &[("ARG_LISTEN", "0.0.0.0:8443")][..],
            &[("ARG_TLS_CERT", "a.pem")],
            &[("ARG_METRICS_LISTEN", "0.0.0.0:9464")],
            &[("ARG_DEPLOYMENT_ID", "arg-eu-1")],
            &[("ARG_LISTEN", "localhost")],
            &[("ARG_DEV_RECOVERY_WAIT_S", "soon")],
        ] {
            assert!(read(vars).is_err(), "{vars:?}");
        }
        let s = read(&[
            ("ARG_LISTEN", "192.0.2.1:8443"),
            ("ARG_TLS_CERT", "a.pem"),
            ("ARG_TLS_KEY", "k.pem"),
            ("ARG_DEV_RECOVERY_WAIT_S", "30"),
        ])
        .unwrap();
        let policy = s.config(Log::default()).recovery;
        assert_eq!((policy.t_kit_ms, policy.proved_ms), (30_000, 30_000));
    }
}

//! The Arg server (docs/m1/DESIGN.md section 6; docs/m2/DESIGN.md section 6): OPAQUE
//! registration and login with the device signature (spec 02), request-authenticated sessions
//! with refresh and step-up, push, notifications, and storage of statements and ciphertext on
//! PostgreSQL.
//!
//! The server is untrusted for confidentiality and authenticity (spec 00 section 1.4). Every
//! check here is a second line behind the clients' own verification, made with the same
//! `arg-proto` code (plan section 5).
//!
//! Login challenges and OPAQUE states waiting for KE3 stay in memory (under two minutes);
//! sessions, nonces, rate limits and notifications are in PostgreSQL. The binary serves TLS 1.3
//! (feature `tls`), or plain HTTP on a loopback address for development.

mod db;
mod delete;
mod devlist;
mod enroll;
mod error;
mod keys;
mod limits;
mod log;
mod login;
mod metrics;
mod push;
mod recovery;
mod rereg;
mod revoke;
mod routes;
mod session;
mod signup;
mod state;
#[cfg(feature = "tls")]
mod tls;
mod vaults;
mod verify;

pub use db::migrate;
pub use error::{ApiError, DbFault};
pub use keys::ServerKeys;
pub use limits::Limits;
pub use log::{Field, LOG_KEYS, Level, Log};
pub use metrics::metrics_router;
pub use state::{AppState, Config, DevMailer, Mailer, RecoveryPolicy, SessionPolicy};
#[cfg(feature = "tls")]
pub use tls::{serve_tls, tls_config, tls_config_der};

/// The HTTP routes of DESIGN section 6.
pub fn router(state: AppState) -> axum::Router {
    routes::router(state)
}

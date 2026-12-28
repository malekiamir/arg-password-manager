//! Error responses: an [`ErrorResponse`] body with no free text, or for a compare-and-swap
//! conflict a [`LogEntries`] body with the newer entries (status 409 only).

use arg_proto::Encode;
use arg_proto::transport::{ErrorCode, ErrorResponse, LogEntries, MEDIA_TYPE};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

/// What a handler can fail with.
#[derive(Debug)]
pub enum ApiError {
    /// A registered code.
    Code(ErrorCode),
    /// The append does not extend the head; the newer entries.
    Conflict(LogEntries),
    /// The database failed. The client sees `Unavailable`.
    Database(DbFault),
}

/// What failed in the database, for the log: a class or an SQLSTATE. The error's own text can
/// quote stored values, so it is never kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbFault(String);

impl DbFault {
    pub(crate) fn class(name: &'static str) -> Self {
        Self(name.into())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&sqlx::Error> for DbFault {
    fn from(e: &sqlx::Error) -> Self {
        Self::class(match e {
            sqlx::Error::Database(d) => match d.code() {
                Some(state) => return Self(state.into_owned()),
                None => "database",
            },
            sqlx::Error::Io(_) => "io",
            sqlx::Error::PoolTimedOut => "pool_timeout",
            sqlx::Error::PoolClosed => "pool_closed",
            sqlx::Error::RowNotFound => "row_not_found",
            sqlx::Error::Protocol(_) => "protocol",
            _ => "other",
        })
    }
}

/// How a request was refused, attached to its response for the log (metrics.rs).
#[derive(Clone, Debug)]
pub(crate) struct Outcome {
    pub code: ErrorCode,
    pub db: Option<DbFault>,
}

impl From<ErrorCode> for ApiError {
    fn from(c: ErrorCode) -> Self {
        Self::Code(c)
    }
}

impl From<arg_proto::Error> for ApiError {
    fn from(e: arg_proto::Error) -> Self {
        Self::Code(e.into())
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        Self::Database(DbFault::from(&e))
    }
}

fn status(code: ErrorCode) -> StatusCode {
    use ErrorCode as C;
    match code {
        C::AuthFailed | C::SessionExpired => StatusCode::UNAUTHORIZED,
        C::Unauthorized | C::DeviceNotActive | C::StepUpRequired => StatusCode::FORBIDDEN,
        C::NotFound => StatusCode::NOT_FOUND,
        C::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        C::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        C::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::BAD_REQUEST,
    }
}

/// A `200` response with an Arg-encoded body.
pub fn encoded<T: Encode>(body: &T) -> Response {
    ([(header::CONTENT_TYPE, MEDIA_TYPE)], body.to_bytes()).into_response()
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (code, db) = match self {
            Self::Code(code) => (code, None),
            Self::Database(fault) => (ErrorCode::Unavailable, Some(fault)),
            Self::Conflict(entries) => {
                let mut r = encoded(&entries);
                *r.status_mut() = StatusCode::CONFLICT;
                r.extensions_mut().insert(Outcome {
                    code: ErrorCode::Conflict,
                    db: None,
                });
                return r;
            }
        };
        let mut r = encoded(&ErrorResponse { code });
        *r.status_mut() = status(code);
        r.extensions_mut().insert(Outcome { code, db });
        r
    }
}

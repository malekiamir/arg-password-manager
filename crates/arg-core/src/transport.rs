//! The M1 transport (DESIGN section 6): Arg-encoded bodies over HTTP. The core does not open
//! connections itself; the embedding app supplies a [`Transport`] (the desktop app's HTTP
//! client, or the tests' in-process server).

use arg_proto::transport::{self, ErrorCode, ErrorResponse};
use arg_proto::{Decode, Encode};

use crate::Error;
use crate::gate::Gate;
use crate::line::Line;

/// One HTTP request. `path` is the request target, such as `/v1/login/init`.
#[derive(Clone, Debug)]
pub struct Request {
    /// `GET` or `POST`.
    pub method: &'static str,
    /// The request target.
    pub path: String,
    /// Header names in lower case, and values.
    pub headers: Vec<(&'static str, String)>,
    /// The body; empty for `GET`.
    pub body: Vec<u8>,
}

/// One HTTP response.
#[derive(Clone, Debug)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The body.
    pub body: Vec<u8>,
}

/// Sends requests to the Arg server. Implementations hold no secrets: everything they carry is
/// protected by the protocol (spec 02 section 5.4).
pub trait Transport: Send + Sync {
    /// Sends `req` and waits for the response. An error means no response arrived.
    fn send(&self, req: Request) -> Result<Response, Error>;
}

/// Calls the server's endpoints, decoding Arg error bodies into [`Error::Server`].
pub(crate) struct Api<'a>(pub &'a Line);

impl Api<'_> {
    /// The gate that can end the requests.
    pub fn gate(&self) -> &Gate {
        self.0.gate()
    }

    /// Sends requests whose answers do not matter ([`Line::farewell`]).
    pub fn farewell(&self, last: Vec<Request>) {
        self.0.farewell(last);
    }

    /// `POST` without a session.
    pub fn post(&self, path: &str, body: &impl Encode) -> Result<Vec<u8>, Error> {
        self.call(Request {
            method: "POST",
            path: path.into(),
            headers: vec![("content-type", transport::MEDIA_TYPE.into())],
            body: body.to_bytes(),
        })
    }

    /// Sends a request and returns the body of a success, or the server's error code.
    pub fn call(&self, req: Request) -> Result<Vec<u8>, Error> {
        let resp = self.0.send(req)?;
        if (200..300).contains(&resp.status) {
            return Ok(resp.body);
        }
        // 05 section 4.2, step 4: the body lists the newer entries, which a pull fetches with
        // their blobs.
        if resp.status == 409 {
            return Err(Error::Server(ErrorCode::Conflict));
        }
        match ErrorResponse::from_bytes(&resp.body) {
            Ok(e) => Err(Error::Server(e.code)),
            Err(_) => Err(Error::Server(ErrorCode::Unavailable)),
        }
    }
}

/// Decodes a server response body. A body that does not decode means the server is not
/// speaking this protocol.
pub(crate) fn decode<T: Decode>(body: &[u8]) -> Result<T, Error> {
    T::from_bytes(body).map_err(|_| Error::Unreachable)
}

/// Lowercase or uppercase hex to bytes; `None` if malformed.
pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

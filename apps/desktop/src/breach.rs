//! The breach-check service (arg-core `BREACH_SERVICE`; docs/m1/DESIGN.md section 4.8) over
//! HTTPS: TLS 1.3 against Mozilla's roots, on a connection separate from Arg's. A request holds
//! five hex digits of a SHA-1.

use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;

use arg_core::{Error, Request, Response, Transport};

use crate::net::{CONNECT_TIMEOUT, IO_TIMEOUT, exchange, tls_client};

/// The transport to the breach service.
pub struct BreachTransport {
    config: Arc<rustls::ClientConfig>,
}

/// The breach service's host.
pub const BREACH_HOST: &str = "api.pwnedpasswords.com";

impl BreachTransport {
    pub fn new() -> Result<Self, String> {
        let config = tls_client(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })?;
        Ok(Self { config })
    }
}

impl Transport for BreachTransport {
    fn send(&self, req: Request) -> Result<Response, Error> {
        let addr = (BREACH_HOST, 443)
            .to_socket_addrs()
            .map_err(|_| Error::Unreachable)?
            .next()
            .ok_or(Error::Unreachable)?;
        let tcp =
            TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).map_err(|_| Error::Unreachable)?;
        tcp.set_read_timeout(Some(IO_TIMEOUT)).ok();
        tcp.set_write_timeout(Some(IO_TIMEOUT)).ok();
        let name =
            rustls::pki_types::ServerName::try_from(BREACH_HOST).map_err(|_| Error::Internal)?;
        let conn = rustls::ClientConnection::new(self.config.clone(), name)
            .map_err(|_| Error::Unreachable)?;
        exchange(rustls::StreamOwned::new(conn, tcp), BREACH_HOST, &req)
    }
}

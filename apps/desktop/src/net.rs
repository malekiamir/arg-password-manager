//! The core's transport to Arg's server (arg-core `Transport`), and the HTTP client the breach
//! check shares (breach.rs).
//!
//! A minimal HTTP/1.1 client: one request per connection (`Connection: close`), bodies framed by
//! `Content-Length`, chunked encoding or the end of the stream. The server is either plain HTTP
//! on a loopback address, or HTTPS on an IP address with a certificate from the development
//! certificate authority the caller passes (docs/m2/DESIGN.md section 6: `deploy/` creates it,
//! and only development builds reach this code). TLS 1.3 only, through rustls with the AWS-LC
//! provider; no other root is trusted.
//!
//! The response parser reads data an untrusted server controls: it bounds every length and
//! fails closed. Nothing it carries is secret (spec 02 section 5.4).
//!
//! The cross-machine drill (crates/arg-server/examples/lan_drill.rs) compiles this file too, so
//! it uses nothing from the rest of the app.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use arg_core::{Error, Request, Response, Transport};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest response body: a vault-log page of 64 entries with blobs of up to 64 KiB each fits.
const MAX_BODY: usize = 32 << 20;
const MAX_HEADER_LINE: usize = 8 << 10;
const MAX_HEADERS: usize = 100;

/// TLS 1.3 with the AWS-LC provider, trusting `roots` only.
pub fn tls_client(roots: RootCertStore) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS configuration: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// A connection to Arg's server.
enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Stream {
    fn tcp(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Tls(s) => &s.sock,
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

/// Arg's server.
pub struct ServerTransport {
    addr: SocketAddr,
    host: String,
    tls: Option<Arc<ClientConfig>>,
}

impl ServerTransport {
    /// `url` is `http://<loopback address>:<port>`, or `https://<IP address>:<port>` with
    /// `ca_pem`, the PEM certificate of the development authority that issued the server's.
    pub fn new(url: &str, ca_pem: Option<&[u8]>) -> Result<Self, String> {
        let (rest, https) = match (url.strip_prefix("http://"), url.strip_prefix("https://")) {
            (Some(rest), _) => (rest, false),
            (_, Some(rest)) => (rest, true),
            _ => return Err("the server URL must start with http:// or https://".into()),
        };
        let host = rest.trim_end_matches('/');
        let addr: SocketAddr = host
            .parse()
            .map_err(|_| "the server URL must name an IP address and a port")?;
        let tls = if https {
            let pem = ca_pem.ok_or("an https:// server needs its development CA certificate")?;
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(pem) {
                let cert = cert.map_err(|_| "the CA file is not a PEM certificate")?;
                roots
                    .add(cert)
                    .map_err(|_| "the CA certificate is not usable")?;
            }
            if roots.is_empty() {
                return Err("the CA file holds no certificate".into());
            }
            Some(tls_client(roots)?)
        } else {
            if !addr.ip().is_loopback() {
                return Err("plain http:// reaches a loopback address only".into());
            }
            None
        };
        Ok(Self {
            addr,
            host: host.into(),
            tls,
        })
    }

    fn connect(&self) -> Result<Stream, Error> {
        let tcp = TcpStream::connect_timeout(&self.addr, CONNECT_TIMEOUT)
            .map_err(|_| Error::Unreachable)?;
        tcp.set_read_timeout(Some(IO_TIMEOUT)).ok();
        tcp.set_write_timeout(Some(IO_TIMEOUT)).ok();
        let Some(config) = &self.tls else {
            return Ok(Stream::Plain(tcp));
        };
        let name = ServerName::from(self.addr.ip());
        let conn = ClientConnection::new(config.clone(), name).map_err(|_| Error::Unreachable)?;
        Ok(Stream::Tls(Box::new(StreamOwned::new(conn, tcp))))
    }
}

impl Transport for ServerTransport {
    fn send(&self, req: Request) -> Result<Response, Error> {
        exchange(self.connect()?, &self.host, &req)
    }
}

/// Sends one request and reads its response.
pub fn exchange<S: Read + Write>(
    mut stream: S,
    host: &str,
    req: &Request,
) -> Result<Response, Error> {
    write_request(&mut stream, host, req)?;
    read_response(BufReader::new(stream))
}

fn write_request<S: Write>(stream: &mut S, host: &str, req: &Request) -> Result<(), Error> {
    let mut head = format!(
        "{} {} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n",
        req.method, req.path
    );
    for (name, value) in &req.headers {
        if value.contains(['\r', '\n']) || req.path.contains(['\r', '\n', ' ']) {
            return Err(Error::InvalidInput);
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if req.method == "POST" {
        head.push_str(&format!("content-length: {}\r\n", req.body.len()));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(&req.body))
        .and_then(|()| stream.flush())
        .map_err(|_| Error::Unreachable)
}

fn line<R: BufRead>(r: &mut R) -> Result<String, Error> {
    let mut buf = Vec::new();
    r.by_ref()
        .take(MAX_HEADER_LINE as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|_| Error::Unreachable)?;
    if buf.len() > MAX_HEADER_LINE || !buf.ends_with(b"\n") {
        return Err(Error::Unreachable);
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).map_err(|_| Error::Unreachable)
}

/// A response's status and body framing.
struct Head {
    status: u16,
    length: Option<usize>,
    chunked: bool,
}

fn read_head<R: BufRead>(r: &mut R) -> Result<Head, Error> {
    let status_line = line(r)?;
    let mut parts = status_line.splitn(3, ' ');
    let (version, code) = (parts.next(), parts.next());
    if !matches!(version, Some("HTTP/1.1" | "HTTP/1.0")) {
        return Err(Error::Unreachable);
    }
    let status: u16 = code
        .filter(|c| c.len() == 3)
        .and_then(|c| c.parse().ok())
        .ok_or(Error::Unreachable)?;
    let mut length = None;
    let mut chunked = false;
    for n in 0.. {
        if n > MAX_HEADERS {
            return Err(Error::Unreachable);
        }
        let l = line(r)?;
        if l.is_empty() {
            break;
        }
        let (name, value) = l.split_once(':').ok_or(Error::Unreachable)?;
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                let v: usize = value.parse().map_err(|_| Error::Unreachable)?;
                if length.is_some_and(|old| old != v) {
                    return Err(Error::Unreachable);
                }
                length = Some(v);
            }
            "transfer-encoding" => {
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err(Error::Unreachable);
                }
                chunked = true;
            }
            _ => {}
        }
    }
    if chunked && length.is_some() {
        return Err(Error::Unreachable);
    }
    Ok(Head {
        status,
        length,
        chunked,
    })
}

/// Parses a response. Any framing it cannot read is `Unreachable`: no usable answer arrived.
pub fn read_response<R: BufRead>(mut r: R) -> Result<Response, Error> {
    let Head {
        status,
        length,
        chunked,
    } = read_head(&mut r)?;
    let body = if chunked {
        read_chunked(&mut r)?
    } else if let Some(n) = length {
        if n > MAX_BODY {
            return Err(Error::Unreachable);
        }
        let mut body = vec![0; n];
        r.read_exact(&mut body).map_err(|_| Error::Unreachable)?;
        body
    } else {
        let mut body = Vec::new();
        r.take(MAX_BODY as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|_| Error::Unreachable)?;
        if body.len() > MAX_BODY {
            return Err(Error::Unreachable);
        }
        body
    };
    Ok(Response { status, body })
}

fn read_chunked<R: BufRead>(r: &mut R) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    loop {
        let size_line = line(r)?;
        let size = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size, 16).map_err(|_| Error::Unreachable)?;
        if size == 0 {
            // Trailers, up to the empty line.
            for _ in 0..=MAX_HEADERS {
                if line(r)?.is_empty() {
                    return Ok(body);
                }
            }
            return Err(Error::Unreachable);
        }
        if size > MAX_BODY - body.len() {
            return Err(Error::Unreachable);
        }
        let start = body.len();
        body.resize(start + size, 0);
        r.read_exact(&mut body[start..])
            .map_err(|_| Error::Unreachable)?;
        if !line(r)?.is_empty() {
            return Err(Error::Unreachable);
        }
    }
}

/// Longest line, and longest event, the push stream accepts.
const MAX_EVENT: usize = 64 << 10;
/// The server sends a keep-alive comment every 15 s; silence this long ends the stream.
const STREAM_IDLE: Duration = Duration::from_secs(60);

/// A connection that waits for its request.
pub struct Ready {
    stream: Stream,
    host: String,
}

impl ServerTransport {
    /// Connects, which can take [`CONNECT_TIMEOUT`] and more, so that the request itself is
    /// quick.
    pub fn ready(&self) -> Result<Ready, Error> {
        let mut stream = self.connect()?;
        if let Stream::Tls(s) = &mut stream {
            // The handshake.
            let done = s.conn.complete_io(&mut s.sock);
            done.map_err(|_| Error::Unreachable)?;
        }
        Ok(Ready {
            stream,
            host: self.host.clone(),
        })
    }

    /// [`Ready::open_stream`] on a new connection.
    #[allow(dead_code, reason = "the drill and the smoke test use it")]
    pub fn open_stream(&self, req: &Request) -> Result<EventStream, Error> {
        self.ready()?.open_stream(req)
    }
}

impl Ready {
    /// Opens `GET /v1/push`, a Server-Sent Events stream (DESIGN section 4.7), and reads its
    /// head. The caller holds the core's lock until this returns, so the request's sequence
    /// number reaches the server before the next command's.
    pub fn open_stream(self, req: &Request) -> Result<EventStream, Error> {
        let Self { mut stream, host } = self;
        write_request(&mut stream, &host, req)?;
        let mut r = BufReader::new(stream);
        let head = read_head(&mut r)?;
        if head.status != 200 || !head.chunked {
            return Err(Error::Unreachable);
        }
        r.get_ref().tcp().set_read_timeout(Some(STREAM_IDLE)).ok();
        Ok(EventStream {
            body: BufReader::new(Chunks {
                inner: r,
                left: 0,
                started: false,
                done: false,
            }),
        })
    }
}

/// A chunked body read as it arrives.
struct Chunks<R> {
    inner: R,
    /// Bytes left in the current chunk.
    left: usize,
    started: bool,
    done: bool,
}

impl<R: BufRead> Read for Chunks<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let bad = || std::io::Error::from(std::io::ErrorKind::InvalidData);
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            if self.started && !line(&mut self.inner).map_err(|_| bad())?.is_empty() {
                return Err(bad());
            }
            self.started = true;
            let size_line = line(&mut self.inner).map_err(|_| bad())?;
            let size = size_line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size, 16).map_err(|_| bad())?;
            if size == 0 {
                self.done = true;
                return Ok(0);
            }
            self.left = size;
        }
        let n = buf.len().min(self.left);
        let n = self.inner.read(&mut buf[..n])?;
        if n == 0 {
            return Err(bad());
        }
        self.left -= n;
        Ok(n)
    }
}

/// The push stream's events.
pub struct EventStream {
    body: BufReader<Chunks<BufReader<Stream>>>,
}

impl EventStream {
    /// The next event's data, or `None` when the stream ends, falls silent or breaks framing.
    /// Comments (the keep-alives) and other fields are skipped.
    pub fn next_event(&mut self) -> Option<String> {
        next_event(&mut self.body)
    }
}

fn next_event<R: BufRead>(r: &mut R) -> Option<String> {
    let mut data: Option<String> = None;
    loop {
        let mut buf = Vec::new();
        r.by_ref()
            .take(MAX_EVENT as u64 + 1)
            .read_until(b'\n', &mut buf)
            .ok()?;
        if buf.is_empty() || buf.len() > MAX_EVENT || !buf.ends_with(b"\n") {
            return None;
        }
        let text = String::from_utf8(buf).ok()?;
        let l = text.trim_end_matches(['\r', '\n']);
        if l.is_empty() {
            if data.is_some() {
                return data;
            }
            continue;
        }
        if let Some(v) = l.strip_prefix("data:") {
            let v = v.strip_prefix(' ').unwrap_or(v);
            let d = data.get_or_insert_with(String::new);
            if !d.is_empty() {
                d.push('\n');
            }
            d.push_str(v);
            if d.len() > MAX_EVENT {
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &[u8]) -> Result<Response, Error> {
        read_response(raw)
    }

    #[test]
    fn frames_by_length_chunks_and_end_of_stream() {
        let r = parse(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef").unwrap();
        assert_eq!((r.status, &r.body[..]), (200, &b"abc"[..]));
        let r = parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\nT: 1\r\n\r\n").unwrap();
        assert_eq!(&r.body[..], b"abcde");
        let r = parse(b"HTTP/1.0 409 Conflict\r\n\r\nrest").unwrap();
        assert_eq!((r.status, &r.body[..]), (409, &b"rest"[..]));
    }

    #[test]
    fn push_events_come_through_chunks_and_skip_comments() {
        // An event split across chunks, a comment, an unknown field, and the end.
        let mut raw = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
        for piece in [": hi\n", "\ndata: 0a", "0b\nid: 1\n", "\n", "data: ff\n\n"] {
            raw.extend_from_slice(format!("{:x}\r\n{piece}\r\n", piece.len()).as_bytes());
        }
        raw.extend_from_slice(b"0\r\n\r\n");
        let mut r = BufReader::new(&raw[..]);
        let head = read_head(&mut r).unwrap();
        assert!(head.chunked && head.status == 200);
        let mut body = BufReader::new(Chunks {
            inner: r,
            left: 0,
            started: false,
            done: false,
        });
        assert_eq!(next_event(&mut body).as_deref(), Some("0a0b"));
        assert_eq!(next_event(&mut body).as_deref(), Some("ff"));
        assert_eq!(next_event(&mut body), None);
    }

    /// The push loop connects first and asks later (src/push.rs).
    #[test]
    fn a_ready_connection_has_sent_nothing_yet() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let ready = ServerTransport::new(&url, None).unwrap().ready().unwrap();
        let (mut peer, _) = server.accept().unwrap();
        peer.set_nonblocking(true).unwrap();
        let nothing = peer.read(&mut [0; 1]).map_err(|e| e.kind());
        assert_eq!(nothing, Err(std::io::ErrorKind::WouldBlock));
        peer.set_nonblocking(false).unwrap();
        let head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\na\r\ndata: 0b\n\n\r\n";
        peer.write_all(head.as_bytes()).unwrap();
        let req = Request {
            method: "GET",
            path: "/v1/push".into(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let mut events = ready.open_stream(&req).unwrap();
        assert_eq!(events.next_event().as_deref(), Some("0b"));
        let mut sent = [0; 21];
        peer.read_exact(&mut sent).unwrap();
        assert_eq!(&sent, b"GET /v1/push HTTP/1.1");
    }

    #[test]
    fn refuses_bad_framing() {
        for raw in [
            &b"HTTP/2 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffff\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcX\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nno-colon\r\n\r\n",
            b"HTTP/1.1 200 OK",
        ] {
            assert!(parse(raw).is_err(), "{}", String::from_utf8_lossy(raw));
        }
    }

    #[test]
    fn server_url_is_loopback_http_or_https_with_a_ca() {
        // The certificate of a throwaway P-256 authority; its key was discarded.
        const CA: &[u8] = include_bytes!("../testdata/dev-ca.pem");
        let ok = |url: &str, ca: Option<&[u8]>| ServerTransport::new(url, ca).is_ok();
        assert!(ok("http://127.0.0.1:8443", None));
        assert!(ok("http://[::1]:8443/", None));
        assert!(ok("https://10.0.0.1:8443", Some(CA)));
        assert!(ok("https://[fe80::1]:8443/", Some(CA)));
        // Never TLS without an explicit authority, never plain HTTP off this machine.
        assert!(!ok("https://127.0.0.1:8443", None));
        assert!(!ok("https://127.0.0.1:8443", Some(b"")));
        assert!(!ok(
            "https://127.0.0.1:8443",
            Some(b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
        ));
        assert!(!ok("http://10.0.0.1:8443", None));
        assert!(!ok("http://10.0.0.1:8443", Some(CA)));
        assert!(!ok("http://localhost:8443", None));
        assert!(!ok("https://localhost:8443", Some(CA)));
        assert!(!ok("ftp://127.0.0.1:8443", None));
    }

    #[test]
    fn header_injection_is_refused() {
        let req = Request {
            method: "GET",
            path: "/x".into(),
            headers: vec![("a", "b\r\nevil: 1".into())],
            body: Vec::new(),
        };
        let mut out = Vec::new();
        struct Sink<'a>(&'a mut Vec<u8>);
        impl Read for Sink<'_> {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
        }
        impl Write for Sink<'_> {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(matches!(
            exchange(Sink(&mut out), "h", &req),
            Err(Error::InvalidInput)
        ));
        assert!(out.is_empty());
    }
}

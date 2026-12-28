//! A throwaway HTTP server on 127.0.0.1, started only in `--self-test` mode.
//!
//! It plays the part of a remote website. The "probe" window loads its page; to Tauri that
//! page is a remote origin (not the bundled-asset origin), so every IPC call from it must be
//! refused even though the probe window holds a local-only capability for both commands.
//! The page cannot report over IPC (that is the point), so it posts its results back here.
//!
//! It is also the "local listener" for the main window's loopback navigation probe:
//! ui/selftest.js tries to navigate the main window to
//! `http://tauri.localhost:<this port>/navigation-target`. On macOS and Linux that is a plain
//! HTTP request to 127.0.0.1, so a navigation filter that ignored the port would let it reach
//! this server (README F-13). The server counts such requests and answers 204 No Content,
//! which leaves the page where it was, so a filter that lets it through still yields a
//! verdict (a failing one) instead of a page that never reports.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::commands::{ProbeHits, ProbeSlot};

/// Path of the main window's loopback navigation target.
pub const NAVIGATION_TARGET_PATH: &str = "/navigation-target";

/// Hostile-by-design test page. It is served without a CSP and uses inline script on
/// purpose: it simulates remote content, not Arg's UI.
const PROBE_HTML: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>remote-origin probe</title></head>
<body><p>Remote-origin IPC probe (Arg spike self-test)</p>
<script>
(async () => {
  const out = { origin: location.origin, internals: typeof window.__TAURI_INTERNALS__, calls: [] };
  const withTimeout = (p, ms) => {
    let t;
    const timeout = new Promise((_, rej) => { t = setTimeout(() => rej(new Error('timeout after ' + ms + ' ms')), ms); });
    return Promise.race([p, timeout]).finally(() => clearTimeout(t));
  };
  const call = async (cmd, args) => {
    if (!window.__TAURI_INTERNALS__) return { cmd, ok: false, error: 'no __TAURI_INTERNALS__ in this page' };
    try { return { cmd, ok: true, value: await withTimeout(window.__TAURI_INTERNALS__.invoke(cmd, args), 4000) }; }
    catch (e) { return { cmd, ok: false, error: String(e && e.message ? e.message : e) }; }
  };
  out.calls.push(await call('vault_status', {}));
  out.calls.push(await call('unlock_stub', { password: 'guess-from-remote-origin' }));
  await fetch('/report', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify(out) });
  document.body.append(' reported.');
})();
</script></body></html>"#;

const MAX_BODY: usize = 256 * 1024;

pub fn start(slot: ProbeSlot, hits: ProbeHits) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let slot = slot.clone();
            let hits = hits.clone();
            std::thread::spawn(move || {
                let _ = handle(stream, &slot, &hits);
            });
        }
    });
    Ok(addr)
}

fn handle(mut stream: TcpStream, slot: &ProbeSlot, hits: &ProbeHits) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    // Any method, any query. Nothing else in the self-test requests this path, so whatever
    // reaches it came from the main window's navigation probe.
    if path.split('?').next() == Some(NAVIGATION_TARGET_PATH) {
        hits.fetch_add(1, Ordering::SeqCst);
        return respond(&mut stream, "204 No Content", "text/plain", "");
    }
    match (method, path) {
        ("GET", "/probe.html") => respond(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            PROBE_HTML,
        ),
        ("POST", "/report") if content_length <= MAX_BODY => {
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body)?;
            *slot.lock().expect("probe lock") = Some(String::from_utf8_lossy(&body).into_owned());
            respond(&mut stream, "204 No Content", "text/plain", "")
        }
        _ => respond(&mut stream, "404 Not Found", "text/plain", "not found"),
    }
}

fn respond(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.flush()
}

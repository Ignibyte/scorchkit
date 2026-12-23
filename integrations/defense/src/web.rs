//! One bounded HTTP/1.1 request to an authorized target, one bounded response
//! summary out. Plaintext HTTP only (the lab range target speaks http). No
//! redirect is followed and no cookie is kept: the caller composes each request
//! and carries its own session state, so this stays a single stateless probe.
//! The response body is returned as bounded, lossy UTF-8 plus its true length
//! and digest — never unbounded bytes.
use scorchkit_core::sha256_hex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
const IO_TIMEOUT: Duration = Duration::from_millis(4000);
const MAX_BODY_IN: usize = 64 * 1024;
const MAX_RESPONSE: usize = 256 * 1024;
const MAX_BODY_OUT: usize = 32 * 1024;
const MAX_HEADERS: usize = 32;
const METHODS: [&str; 7] = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    method: String,
    host: String,
    port: u16,
    path: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
}

fn printable(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// A header name or value the caller may not set: the request framing is ours.
fn reserved(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("transfer-encoding")
}

fn valid(request: &Request) -> bool {
    METHODS.contains(&request.method.as_str())
        && request.port != 0
        && printable(&request.host, 253)
        && !request.host.bytes().any(|b| matches!(b, b' ' | b'\t' | b':' | b'/' | b'\\'))
        && request.path.starts_with('/')
        && printable(&request.path, 4096)
        && request.headers.len() <= MAX_HEADERS
        && request.headers.iter().all(|(name, value)| {
            printable(name, 128)
                && !reserved(name)
                && !name.bytes().any(|b| matches!(b, b':' | b' '))
                && value.len() <= 4096
                && value.bytes().all(|b| (0x20..0x7f).contains(&b) || b == b'\t')
        })
        && request.body.as_ref().is_none_or(|b| b.len() <= MAX_BODY_IN)
}

/// Send the request and summarize the response. `None` on any framing, size or
/// transport error — fail closed, reveal nothing raw.
pub fn request(spec: &Request) -> Option<Value> {
    if !valid(spec) {
        return None;
    }
    let mut wire = format!(
        "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n",
        spec.method, spec.path, spec.host, spec.port
    );
    for (name, value) in &spec.headers {
        wire.push_str(name);
        wire.push_str(": ");
        wire.push_str(value);
        wire.push_str("\r\n");
    }
    if let Some(body) = &spec.body {
        wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    wire.push_str("\r\n");
    if let Some(body) = &spec.body {
        wire.push_str(body);
    }

    let address = (spec.host.as_str(), spec.port);
    let mut stream = address
        .to_socket_addrs()
        .ok()?
        .next()
        .and_then(|addr| TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).ok())?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).ok()?;
    stream.write_all(wire.as_bytes()).ok()?;
    stream.flush().ok()?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > MAX_RESPONSE {
                    raw.truncate(MAX_RESPONSE);
                    break;
                }
            }
            Err(_) => break,
        }
    }
    summarize(&raw)
}

fn summarize(raw: &[u8]) -> Option<Value> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.splitn(3, ' ');
    let _http = parts.next()?;
    let status: u16 = parts.next()?.parse().ok()?;
    let reason = parts.next().unwrap_or("");
    let headers: Vec<Value> = lines
        .filter_map(|line| line.split_once(':'))
        .take(MAX_HEADERS)
        .map(|(name, value)| json!([name.trim(), value.trim()]))
        .collect();
    let shown = body.len().min(MAX_BODY_OUT);
    Some(json!({
        "schema": "scorchkit.web.v1",
        "status": status,
        "reason": reason,
        "headers": headers,
        "body": String::from_utf8_lossy(&body[..shown]),
        "body_bytes": body.len(),
        "body_sha256": sha256_hex(body),
        "truncated": body.len() > shown,
    }))
}

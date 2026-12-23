//! Bounded, unprivileged TCP connect reconnaissance. One target, a bounded port
//! set, aggregate facts out. No raw payloads are sent and no raw bytes are
//! returned: a banner is reported only as its length and a SHA-256, never as
//! content. No SYN/raw scan, no scripts, no OS or version probes. The worker
//! holds no network unless its launcher attaches it to an authorized range, so
//! on the default `--network=none` profile every connect simply fails closed.
use scorchkit_core::sha256_hex;
use serde_json::{json, Value};
use std::io::Read;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// A connect sweep probes at most this many ports in one request.
const MAX_PORTS: usize = 64;
/// Per-port connect budget. With scoped threads the wall time stays near this.
const CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
/// How long to wait for a server-initiated banner before giving up.
const BANNER_TIMEOUT: Duration = Duration::from_millis(600);
/// Banner bytes read for fingerprinting; only their count and digest leave here.
const MAX_BANNER: usize = 512;

/// A host label or IP literal: bounded length, restricted charset. No scheme,
/// path, userinfo or port — those are not reconnaissance targets.
fn valid_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 253
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

/// Parse a bounded port spec: comma-separated ports and `a-b` ranges, every
/// port in 1..=65535, at most `MAX_PORTS` distinct ports in total.
fn parse_ports(spec: &str) -> Option<Vec<u16>> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        if let Some((lo, hi)) = part.split_once('-') {
            let (lo, hi): (u16, u16) = (lo.parse().ok()?, hi.parse().ok()?);
            if lo == 0 || hi < lo {
                return None;
            }
            for port in lo..=hi {
                ports.push(port);
                if ports.len() > MAX_PORTS {
                    return None;
                }
            }
        } else {
            let port: u16 = part.parse().ok()?;
            if port == 0 {
                return None;
            }
            ports.push(port);
            if ports.len() > MAX_PORTS {
                return None;
            }
        }
    }
    if ports.is_empty() {
        return None;
    }
    ports.sort_unstable();
    ports.dedup();
    Some(ports)
}

/// One port: attempt a TCP connect; if open and fingerprinting, read a bounded
/// banner and report only its length and digest. `None` means closed/filtered.
fn probe(target: &str, port: u16, fingerprint: bool) -> Option<Value> {
    let address = (target, port).to_socket_addrs().ok()?.next()?;
    let mut stream = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).ok()?;
    let mut row = json!({ "port": port, "proto": "tcp" });
    if fingerprint {
        let _ = stream.set_read_timeout(Some(BANNER_TIMEOUT));
        let mut buffer = [0u8; MAX_BANNER];
        let read = stream.read(&mut buffer).unwrap_or(0);
        row["banner_bytes"] = json!(read);
        if read > 0 {
            row["banner_sha256"] = json!(sha256_hex(&buffer[..read]));
        }
    }
    Some(row)
}

/// Sweep the target's ports concurrently (bounded set, scoped threads keep wall
/// time near one connect budget) and return aggregate facts.
pub fn recon(target: &str, port_spec: &str, fingerprint: bool) -> Option<Value> {
    if !valid_target(target) {
        return None;
    }
    let ports = parse_ports(port_spec)?;
    let mut open: Vec<Value> = std::thread::scope(|scope| {
        let handles: Vec<_> = ports
            .iter()
            .map(|&port| scope.spawn(move || probe(target, port, fingerprint)))
            .collect();
        handles
            .into_iter()
            .filter_map(|handle| handle.join().ok().flatten())
            .collect()
    });
    open.sort_by_key(|row| row["port"].as_u64().unwrap_or(0));
    Some(json!({
        "schema": "scorchkit.recon.v1",
        "target": target,
        "fingerprint": fingerprint,
        "scanned": ports.len(),
        "open_count": open.len(),
        "open": open,
    }))
}

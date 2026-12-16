//! Shared TLS probe — certificate inspection used by both the DAST
//! `scanner::ssl` module and the infra [`crate::infra::tls_probe`]
//! module.
//!
//! Extracts the parts that don't depend on "is this an HTTPS URL or an
//! IP + port?" so DAST and infra can both analyse a peer certificate
//! without duplicating the rustls/x509 glue.
//!
//! ## Probe modes
//!
//! - [`TlsMode::Implicit`] — `TcpStream::connect` → immediate TLS
//!   handshake. Used for HTTPS (443), SMTPS (465), LDAPS (636),
//!   IMAPS (993), POP3S (995).
//! - [`TlsMode::Starttls`] — plain TCP connect, read the service
//!   greeting, send a protocol-specific `STARTTLS`-equivalent command,
//!   read the positive response, then upgrade the same stream to TLS.
//!   Used for SMTP (25/587), IMAP (143), POP3 (110).
//! - [`TlsMode::RdpTls`] — plain TCP connect, drive the RDP X.224
//!   Connection Request / Connection Confirm dance (MS-RDPBCGR)
//!   requesting `PROTOCOL_SSL`, then upgrade to TLS. Used for RDP
//!   (3389). NLA-only hosts respond with `RDP_NEG_FAILURE`; the probe
//!   surfaces that as an Info finding rather than failing the scan.
//!
//! ## Cert-check helpers
//!
//! [`check_certificate`] runs the same four checks regardless of
//! caller (expiration, self-signed, weak signature, subject/SAN
//! mismatch) and returns a `Vec<Finding>` tagged with the caller's
//! module id. DAST and infra surface consistent findings this way.
//!
//! ## What's out of scope
//!
//! - **TLS protocol-version enumeration** and **cipher-suite
//!   enumeration** now live in [`crate::engine::tls_enum`]. That module
//!   answers "which versions / ciphers will the server accept?" while
//!   this one answers "is the peer certificate valid?".

use std::io::{self};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::policy_network::PolicyNetwork;
use x509_parser::prelude::*;

use crate::engine::finding::Finding;
use crate::engine::severity::Severity;

/// Maximum bytes we'll read while waiting for a STARTTLS-phase
/// response. 4 KiB is far above any legitimate greeting and protects
/// us from misbehaving peers.
const STARTTLS_READ_BUDGET: usize = 4 * 1024;

/// Time to wait for each network phase (TCP connect, greeting read,
/// STARTTLS response read, TLS handshake).
const DEFAULT_PHASE_TIMEOUT: Duration = Duration::from_secs(5);

/// Certificate information extracted from a TLS handshake.
///
/// Mirrors the shape used across the scanner + infra + reporting
/// layers. All fields are owned — the struct survives past the
/// short-lived parse borrow.
#[derive(Debug, Clone)]
pub struct CertInfo {
    /// Subject Common Name (or `"unknown"` if missing).
    pub subject_cn: String,
    /// Issuer Common Name (or `"unknown"` if missing).
    pub issuer_cn: String,
    /// Not-Before timestamp in RFC 2822 form.
    pub not_before: String,
    /// Not-After timestamp in RFC 2822 form.
    pub not_after: String,
    /// Signed days until expiry — negative when already expired.
    pub days_until_expiry: i64,
    /// Convenience: `days_until_expiry < 0`.
    pub is_expired: bool,
    /// True when subject == issuer.
    pub is_self_signed: bool,
    /// Human-readable signature algorithm (e.g. `"SHA-256 with RSA"`
    /// or `"SHA-1 with RSA (WEAK)"`).
    pub signature_algorithm: String,
    /// Subject Alternative Names (DNS + IP forms).
    pub san_names: Vec<String>,
}

/// How to reach the TLS handshake.
#[derive(Debug, Clone, Copy)]
pub enum TlsMode {
    /// Direct TLS — port is TLS-wrapped from byte zero.
    Implicit,
    /// Plain connect → protocol-specific upgrade → TLS.
    Starttls(StarttlsProtocol),
    /// Plain connect → RDP X.224 Connection Request / Connection
    /// Confirm negotiation (MS-RDPBCGR, requesting `PROTOCOL_SSL`) →
    /// TLS. Used for RDP on port 3389.
    RdpTls,
}

/// Protocols that carry their own STARTTLS-equivalent command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StarttlsProtocol {
    /// SMTP — `EHLO` then `STARTTLS`.
    Smtp,
    /// IMAP — `a001 STARTTLS`.
    Imap,
    /// POP3 — `STLS`.
    Pop3,
}

/// Probe a host/port for a TLS certificate.
///
/// Returns the parsed [`CertInfo`] on success, or a human-readable
/// error string on any failure (TCP refused, STARTTLS rejected, TLS
/// handshake failed, unparsable cert). The caller surfaces the
/// error as a finding — the probe itself never panics.
///
/// The total wall-clock bound is roughly
/// `4 * DEFAULT_PHASE_TIMEOUT` (connect + greeting + STARTTLS
/// response + handshake).
///
/// # Errors
///
/// Returns an `Err(String)` describing the failure phase.
pub(crate) async fn probe_tls(
    network: &PolicyNetwork,
    host: &str,
    port: u16,
    mode: TlsMode,
) -> std::result::Result<CertInfo, String> {
    let addr = format!("{host}:{port}");
    let tcp = network
        .connect(host, port, DEFAULT_PHASE_TIMEOUT)
        .await
        .map_err(|error| format!("tcp connect to {addr} failed: {error}"))?;

    let tcp = match mode {
        TlsMode::Implicit => tcp,
        TlsMode::Starttls(protocol) => run_starttls_preamble(tcp, protocol)
            .await
            .map_err(|e| format!("STARTTLS preamble failed ({protocol:?}): {e}"))?,
        TlsMode::RdpTls => run_rdp_x224_preamble(tcp)
            .await
            .map_err(|e| format!("RDP-TLS X.224 preamble failed: {e}"))?,
    };

    // Install a default crypto provider lazily; `install_default`
    // returns `Err` if one is already set — safe to ignore.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config =
        rustls::ClientConfig::builder().with_root_certificates(root_store).with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid server name: {e}"))?;

    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tls_stream = timeout(DEFAULT_PHASE_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| format!("TLS handshake with {addr} timed out"))?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let (_, server_conn) = tls_stream.get_ref();
    let certs =
        server_conn.peer_certificates().ok_or_else(|| "no peer certificates".to_string())?;
    if certs.is_empty() {
        return Err("empty certificate chain".to_string());
    }
    parse_certificate(certs[0].as_ref())
}

/// Drive the STARTTLS-equivalent command dance for the given
/// protocol, returning the same `TcpStream` ready for TLS upgrade.
///
/// Exposed at crate scope so [`crate::engine::tls_enum`] can reuse the
/// STARTTLS preamble without duplicating the wire protocol.
///
/// # Errors
///
/// Returns an I/O error if the TCP read/write fails, if the peer
/// closes before sending a positive STARTTLS response, or if the
/// protocol-specific negative response (e.g. SMTP not-220, IMAP
/// not-OK, POP3 not-`+OK`) is received.
pub(crate) async fn run_starttls_preamble(
    mut tcp: TcpStream,
    protocol: StarttlsProtocol,
) -> io::Result<TcpStream> {
    // Read initial greeting.
    read_line_with_budget(&mut tcp).await?;

    match protocol {
        StarttlsProtocol::Smtp => {
            tcp.write_all(b"EHLO scorchkit\r\n").await?;
            // SMTP EHLO response is multi-line: every line but the
            // last has `-` after the code, last has a space. Read
            // until we see the single-space terminator.
            read_smtp_multiline(&mut tcp).await?;
            tcp.write_all(b"STARTTLS\r\n").await?;
            let resp = read_line_with_budget(&mut tcp).await?;
            if !resp.starts_with(b"220") {
                return Err(io::Error::other(format!(
                    "SMTP server rejected STARTTLS: {}",
                    String::from_utf8_lossy(&resp).trim_end()
                )));
            }
        }
        StarttlsProtocol::Imap => {
            tcp.write_all(b"a001 STARTTLS\r\n").await?;
            let resp = read_line_with_budget(&mut tcp).await?;
            if !resp.starts_with(b"a001 OK") {
                return Err(io::Error::other(format!(
                    "IMAP server rejected STARTTLS: {}",
                    String::from_utf8_lossy(&resp).trim_end()
                )));
            }
        }
        StarttlsProtocol::Pop3 => {
            tcp.write_all(b"STLS\r\n").await?;
            let resp = read_line_with_budget(&mut tcp).await?;
            if !resp.starts_with(b"+OK") {
                return Err(io::Error::other(format!(
                    "POP3 server rejected STLS: {}",
                    String::from_utf8_lossy(&resp).trim_end()
                )));
            }
        }
    }
    Ok(tcp)
}

// -------------------------------------------------------------------
// RDP-TLS (X.224 / TPKT / MS-RDPBCGR) preamble
// -------------------------------------------------------------------

/// TPKT (RFC 1006) protocol version.
const TPKT_VERSION: u8 = 0x03;
/// X.224 Connection Request TPDU type (low nibble = CDT credit = 0).
const X224_CR_TPDU: u8 = 0xE0;
/// X.224 Connection Confirm TPDU type.
const X224_CC_TPDU: u8 = 0xD0;
/// MS-RDPBCGR 2.2.1.2.1 — `RDP_NEG_RSP` success.
const RDP_NEG_RSP_TYPE: u8 = 0x02;
/// MS-RDPBCGR 2.2.1.2.2 — `RDP_NEG_FAILURE`.
const RDP_NEG_FAILURE_TYPE: u8 = 0x03;
/// MS-RDPBCGR negotiation protocol identifier: `PROTOCOL_SSL`.
const RDP_PROTOCOL_SSL: u32 = 0x0000_0001;
/// Upper bound on a Connection Confirm TPKT we will accept. Real CCs
/// are ~19 bytes; anything past this is either garbage or a misbehaving
/// peer and we refuse to allocate room for it.
const RDP_CC_MAX_LEN: usize = 256;
/// Minimum valid Connection Confirm TPKT length — 4 (TPKT header) + 7
/// (X.224 CC fixed) + 8 (`RDP_NEG_RSP` or `RDP_NEG_FAILURE`).
const RDP_CC_MIN_LEN: usize = 19;

/// Fixed 38-byte X.224 Connection Request we send to negotiate
/// RDP-TLS. Deterministic — no runtime branching, no per-host
/// variation.
///
/// Layout (offsets in bytes):
///
/// | Offset | Bytes | Meaning |
/// |--------|-------|---------|
/// | 0      | `03 00` | TPKT version 3 + reserved |
/// | 2      | `00 26` | TPKT total length = 38 (big-endian u16) |
/// | 4      | `21` | X.224 LI = 33 (= TPKT length − 5; FreeRDP/rdesktop convention covers the entire TPDU including user data) |
/// | 5      | `E0` | X.224 CR-TPDU type (CDT = 0) |
/// | 6-9    | `00 00 00 00` | DST-REF / SRC-REF |
/// | 10     | `00` | Class 0 / no options |
/// | 11-29  | `"Cookie: mstshash=\r\n"` | MS-RDPBCGR 2.2.1.1 cookie — empty username (19 bytes, matches rdesktop/FreeRDP defaults) |
/// | 30     | `01` | `RDP_NEG_REQ` type |
/// | 31     | `00` | `RDP_NEG_REQ` flags (no `CORRELATION_INFO`) |
/// | 32-33  | `08 00` | `RDP_NEG_REQ` length = 8 (little-endian u16, fixed) |
/// | 34-37  | `01 00 00 00` | requestedProtocols = `PROTOCOL_SSL` (little-endian u32) |
const RDP_CR_PACKET: [u8; 38] = [
    // TPKT header (4 bytes, big-endian length)
    0x03,
    0x00,
    0x00,
    0x26, //
    // X.224 CR TPDU header (7 bytes)
    0x21,
    X224_CR_TPDU,
    0x00,
    0x00,
    0x00,
    0x00,
    0x00, //
    // Cookie: 19 bytes — "Cookie: mstshash=\r\n"
    b'C',
    b'o',
    b'o',
    b'k',
    b'i',
    b'e',
    b':',
    b' ', //
    b'm',
    b's',
    b't',
    b's',
    b'h',
    b'a',
    b's',
    b'h',
    b'=',
    b'\r',
    b'\n', //
    // RDP_NEG_REQ (8 bytes, little-endian length + requestedProtocols)
    0x01,
    0x00,
    0x08,
    0x00,
    0x01,
    0x00,
    0x00,
    0x00,
];

/// Drive the RDP-TLS X.224 Connection Request → Connection Confirm
/// handshake on a freshly-connected [`TcpStream`] and return the same
/// stream, ready for a rustls upgrade.
///
/// Sends the fixed 38-byte [`RDP_CR_PACKET`] asking for `PROTOCOL_SSL`,
/// then reads and validates the server's Connection Confirm. Hosts that
/// require CredSSP/NLA respond with `RDP_NEG_FAILURE`; that becomes an
/// `Err` here (and later an Info finding in the caller) — never a
/// panic.
///
/// All network I/O is bounded by [`DEFAULT_PHASE_TIMEOUT`].
async fn run_rdp_x224_preamble(mut tcp: TcpStream) -> io::Result<TcpStream> {
    // --- Send CR ---------------------------------------------------
    timeout(DEFAULT_PHASE_TIMEOUT, tcp.write_all(&RDP_CR_PACKET))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out writing X.224 CR"))??;

    // --- Read CC TPKT header (first 4 bytes) to discover length ---
    let mut tpkt = [0u8; 4];
    read_exact_with_timeout(&mut tcp, &mut tpkt).await?;
    if tpkt[0] != TPKT_VERSION {
        return Err(io::Error::other(format!("bad TPKT version in CC: 0x{:02x}", tpkt[0])));
    }
    let tpkt_len = usize::from(u16::from_be_bytes([tpkt[2], tpkt[3]]));
    if !(RDP_CC_MIN_LEN..=RDP_CC_MAX_LEN).contains(&tpkt_len) {
        return Err(io::Error::other(format!(
            "implausible TPKT length in CC: {tpkt_len} (expected {RDP_CC_MIN_LEN}..={RDP_CC_MAX_LEN})"
        )));
    }

    // --- Read the rest of the CC TPDU ------------------------------
    let mut body = vec![0u8; tpkt_len - 4];
    read_exact_with_timeout(&mut tcp, &mut body).await?;

    // body[0] = LI, body[1] = TPDU type. Validate type is CC.
    if body[1] != X224_CC_TPDU {
        return Err(io::Error::other(format!(
            "expected X.224 CC (0x{X224_CC_TPDU:02x}), got 0x{:02x}",
            body[1]
        )));
    }

    // The RDP_NEG_RSP / RDP_NEG_FAILURE is always the trailing 8 bytes
    // of the CC TPDU — independent of X.224 variable-part length.
    // Length sanity guaranteed by the TPKT lower bound check above.
    let neg_start = body.len() - 8;
    let neg = &body[neg_start..];
    let selected_or_code = u32::from_le_bytes([neg[4], neg[5], neg[6], neg[7]]);
    match neg[0] {
        RDP_NEG_RSP_TYPE => {
            if selected_or_code != RDP_PROTOCOL_SSL {
                return Err(io::Error::other(format!(
                    "server selected non-SSL protocol: 0x{selected_or_code:08x}"
                )));
            }
            Ok(tcp)
        }
        RDP_NEG_FAILURE_TYPE => Err(io::Error::other(format!(
            "RDP negotiation refused: failureCode=0x{selected_or_code:08x}"
        ))),
        other => {
            Err(io::Error::other(format!("unexpected RDP_NEG_* response type: 0x{other:02x}")))
        }
    }
}

/// Read exactly `buf.len()` bytes from `tcp`, bounded by
/// [`DEFAULT_PHASE_TIMEOUT`]. Mirrors the timeout discipline of
/// [`read_line_with_budget`] but for fixed-size binary reads (RDP
/// frames).
async fn read_exact_with_timeout(tcp: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    timeout(DEFAULT_PHASE_TIMEOUT, tcp.read_exact(buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out reading X.224 phase"))??;
    Ok(())
}

/// Read until `\n`, capped at [`STARTTLS_READ_BUDGET`] and
/// [`DEFAULT_PHASE_TIMEOUT`]. Returns the line bytes including the
/// terminating newline.
async fn read_line_with_budget(tcp: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    let mut buf = [0u8; 1];
    loop {
        let read = timeout(DEFAULT_PHASE_TIMEOUT, tcp.read(&mut buf)).await.map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "timed out reading STARTTLS phase")
        })??;
        if read == 0 {
            return Err(io::Error::other("peer closed before newline"));
        }
        out.push(buf[0]);
        if buf[0] == b'\n' {
            return Ok(out);
        }
        if out.len() >= STARTTLS_READ_BUDGET {
            return Err(io::Error::other("STARTTLS response exceeded read budget"));
        }
    }
}

/// Read an SMTP multi-line response until we see a line whose 4th
/// character is a space (final line per RFC 5321 §4.2).
async fn read_smtp_multiline(tcp: &mut TcpStream) -> io::Result<()> {
    loop {
        let line = read_line_with_budget(tcp).await?;
        // RFC 5321: `220-foo` continues; `220 foo` terminates.
        if line.len() >= 4 && line[3] == b' ' {
            return Ok(());
        }
        if line.len() < 4 {
            return Err(io::Error::other("SMTP line shorter than 4 bytes"));
        }
    }
}

/// Parse a DER-encoded certificate into a [`CertInfo`].
///
/// # Errors
///
/// Returns an error string when the DER is malformed or missing
/// required fields.
pub fn parse_certificate(cert_der: &[u8]) -> std::result::Result<CertInfo, String> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| format!("failed to parse certificate: {e}"))?;

    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap_or("unknown")
        .to_string();

    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap_or("unknown")
        .to_string();

    let mut san_names = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => san_names.push((*dns).to_string()),
                GeneralName::IPAddress(ip) => san_names.push(format!("{ip:?}")),
                _ => {}
            }
        }
    }

    let not_before =
        cert.validity().not_before.to_rfc2822().unwrap_or_else(|_| "unknown".to_string());
    let not_after =
        cert.validity().not_after.to_rfc2822().unwrap_or_else(|_| "unknown".to_string());

    let expiry_epoch = cert.validity().not_after.timestamp();
    let now_epoch = ::time::OffsetDateTime::now_utc().unix_timestamp();
    let days_until_expiry = (expiry_epoch - now_epoch) / 86400;
    let is_expired = days_until_expiry < 0;
    let is_self_signed = cert.subject() == cert.issuer();

    let oid = cert.signature_algorithm.algorithm.to_string();
    let signature_algorithm = map_signature_oid(&oid).to_string();

    Ok(CertInfo {
        subject_cn,
        issuer_cn,
        not_before,
        not_after,
        days_until_expiry,
        is_expired,
        is_self_signed,
        signature_algorithm,
        san_names,
    })
}

/// Map a signature-algorithm OID string to a human-readable label.
/// Appends `(WEAK)` for algorithms `ScorchKit` flags as insecure.
fn map_signature_oid(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.11" => "SHA-256 with RSA",
        "1.2.840.113549.1.1.12" => "SHA-384 with RSA",
        "1.2.840.113549.1.1.13" => "SHA-512 with RSA",
        "1.2.840.113549.1.1.5" => "SHA-1 with RSA (WEAK)",
        "1.2.840.113549.1.1.4" => "MD5 with RSA (WEAK)",
        "1.2.840.10045.4.3.2" => "ECDSA with SHA-256",
        "1.2.840.10045.4.3.3" => "ECDSA with SHA-384",
        "1.2.840.10045.4.3.4" => "ECDSA with SHA-512",
        "1.3.101.112" => "Ed25519",
        _ => "unknown",
    }
}

/// Run every standard certificate check and return accumulated findings.
///
/// `module_id` becomes the `Finding.module_id` so callers surface
/// consistent but caller-tagged results (e.g. `"ssl"` for DAST,
/// `"tls_infra"` for infra). `affected` is the affected-resource
/// string (URL, `host:port`, etc.). `hostname` is the domain we
/// expected the cert to cover.
#[must_use]
pub fn check_certificate(
    cert: &CertInfo,
    module_id: &'static str,
    hostname: &str,
    affected: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    check_expiration(cert, module_id, affected, &mut findings);
    check_self_signed(cert, module_id, affected, &mut findings);
    check_weak_signature(cert, module_id, affected, &mut findings);
    check_subject_mismatch(cert, module_id, hostname, affected, &mut findings);
    findings
}

fn check_expiration(
    cert: &CertInfo,
    module_id: &'static str,
    affected: &str,
    findings: &mut Vec<Finding>,
) {
    if cert.is_expired {
        findings.push(
            Finding::new(
                module_id,
                Severity::Critical,
                "TLS Certificate Expired",
                format!("The TLS certificate expired. Not After: {}", cert.not_after),
                affected,
            )
            .with_evidence(format!(
                "Subject: {} | Issuer: {} | Expired: {}",
                cert.subject_cn, cert.issuer_cn, cert.not_after
            ))
            .with_remediation("Renew the TLS certificate immediately")
            .with_owasp("A02:2021 Cryptographic Failures")
            .with_cwe(295)
            .with_confidence(0.9),
        );
    } else if cert.days_until_expiry < 30 {
        findings.push(
            Finding::new(
                module_id,
                Severity::Medium,
                "TLS Certificate Expiring Soon",
                format!(
                    "The TLS certificate expires in {} days ({})",
                    cert.days_until_expiry, cert.not_after
                ),
                affected,
            )
            .with_evidence(format!(
                "Subject: {} | Expires: {} | Days remaining: {}",
                cert.subject_cn, cert.not_after, cert.days_until_expiry
            ))
            .with_remediation("Renew the TLS certificate before it expires")
            .with_owasp("A02:2021 Cryptographic Failures")
            .with_confidence(0.9),
        );
    }
}

fn check_self_signed(
    cert: &CertInfo,
    module_id: &'static str,
    affected: &str,
    findings: &mut Vec<Finding>,
) {
    if cert.is_self_signed {
        findings.push(
            Finding::new(
                module_id,
                Severity::High,
                "Self-Signed TLS Certificate",
                "The server uses a self-signed certificate. Clients will show \
                 security warnings and users may be vulnerable to MITM attacks.",
                affected,
            )
            .with_evidence(format!(
                "Subject: {} | Issuer: {} (self-signed)",
                cert.subject_cn, cert.issuer_cn
            ))
            .with_remediation(
                "Use a certificate from a trusted Certificate Authority (e.g., Let's Encrypt)",
            )
            .with_owasp("A02:2021 Cryptographic Failures")
            .with_cwe(295)
            .with_confidence(0.9),
        );
    }
}

fn check_weak_signature(
    cert: &CertInfo,
    module_id: &'static str,
    affected: &str,
    findings: &mut Vec<Finding>,
) {
    if cert.signature_algorithm.contains("WEAK") {
        findings.push(
            Finding::new(
                module_id,
                Severity::High,
                "Weak Certificate Signature Algorithm",
                format!(
                    "The certificate uses a weak signature algorithm: {}. \
                     This is vulnerable to collision attacks.",
                    cert.signature_algorithm
                ),
                affected,
            )
            .with_evidence(format!("Signature Algorithm: {}", cert.signature_algorithm))
            .with_remediation("Reissue the certificate with SHA-256 or stronger")
            .with_owasp("A02:2021 Cryptographic Failures")
            .with_cwe(328)
            .with_confidence(0.9),
        );
    }
}

fn check_subject_mismatch(
    cert: &CertInfo,
    module_id: &'static str,
    hostname: &str,
    affected: &str,
    findings: &mut Vec<Finding>,
) {
    let hostname_lower = hostname.to_lowercase();
    let cn_matches = cert.subject_cn.to_lowercase() == hostname_lower
        || matches_wildcard(&cert.subject_cn.to_lowercase(), &hostname_lower);
    let san_matches = cert.san_names.iter().any(|san| {
        let san_lower = san.to_lowercase();
        san_lower == hostname_lower || matches_wildcard(&san_lower, &hostname_lower)
    });
    if !cn_matches && !san_matches && cert.subject_cn != "unknown" {
        let san_list =
            if cert.san_names.is_empty() { "none".to_string() } else { cert.san_names.join(", ") };
        findings.push(
            Finding::new(
                module_id,
                Severity::High,
                "Certificate Subject Mismatch",
                format!(
                    "The certificate does not match host '{hostname}'. CN='{}', SANs=[{san_list}]",
                    cert.subject_cn,
                ),
                affected,
            )
            .with_evidence(format!("Host: {hostname} | CN: {} | SANs: {san_list}", cert.subject_cn))
            .with_remediation("Obtain a certificate that includes this host name")
            .with_owasp("A02:2021 Cryptographic Failures")
            .with_cwe(295)
            .with_confidence(0.9),
        );
    }
}

fn matches_wildcard(cert_name: &str, host: &str) -> bool {
    cert_name.strip_prefix("*.").is_some_and(|suffix| {
        host.ends_with(suffix) && host.matches('.').count() == suffix.matches('.').count() + 1
    })
}

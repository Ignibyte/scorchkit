//! [`InfraModule`] that runs native DNS probes against a target zone.
//!
//! Fills [`InfraCategory::Dns`] with four checks — the last category
//! the v2.0 arc declared but left empty:
//!
//! 1. **Wildcard detection** — a random non-existent subdomain that
//!    resolves means the zone uses wildcard A/AAAA. Biases other
//!    recon modules into false-positive noise and is usually
//!    unintentional.
//! 2. **Missing DNSSEC** — no `DNSKEY` at the apex means the zone
//!    isn't signed. Clients can't distinguish spoofed answers from
//!    authentic ones.
//! 3. **Missing CAA** — no `CAA` record at the apex means any
//!    publicly-trusted CA can issue certs for the domain.
//! 4. **NS enumeration** — surface the authoritative servers as Info
//!    evidence for downstream tooling.
//!
//! The module is registered in [`crate::infra::register_modules`] and
//! runs as part of any infra scan whose target resolves to a
//! host/hostname (IP-only targets short-circuit — no zone to probe).
//!
//! ## Hardening extensions (WORK-145)
//!
//! - **Full DNSSEC chain validation.** `probe_dnssec` now does two
//!   passes: the existing presence check (Medium finding if the apex
//!   has no DNSKEY), then a validating-resolver pass that triggers
//!   hickory's parent-DS → DNSKEY → RRSIG chain walk. Failures map to
//!   severity-tiered findings via `classify_dnssec_error` — Critical
//!   for bogus signatures, High for expired RRSIGs, Medium for missing
//!   parent DS, Info for a validated chain.
//! - **Native AXFR zone-transfer probe.** `probe_axfr` fans across each
//!   NS returned for the zone and issues a raw-TCP AXFR query built via
//!   `hickory-proto`. A response whose header shows `NoError` + `AA` flag +
//!   `ANCOUNT>0` with an SOA among the answers means AXFR is open (one
//!   Critical finding per accepting NS). Rejections (every healthy
//!   server) are silent at `debug!`-level — they are the expected
//!   happy path.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hickory_resolver::config::ResolverOpts;
use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::{DNSClass, Name, Name as ProtoName, RData, RecordType};
use hickory_resolver::proto::ProtoError;
use hickory_resolver::TokioResolver;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::engine::error::Result;
use crate::engine::finding::Finding;
use crate::engine::infra_context::InfraContext;
use crate::engine::infra_module::{InfraCategory, InfraModule};
use crate::engine::infra_target::InfraTarget;
use crate::engine::severity::Severity;

/// Per-NS timeout budget for the AXFR probe. 2 seconds per server keeps
/// the total budget bounded even on zones with many NS records. TCP
/// connect + query + read of the first record should complete well
/// inside this window against any real server.
const AXFR_NS_TIMEOUT: Duration = Duration::from_secs(2);

/// Probe module for [`InfraCategory::Dns`].
#[derive(Debug)]
pub struct DnsInfraModule {
    resolver_override: Option<Arc<dyn DnsResolver>>,
    axfr_probe: Arc<dyn AxfrProbe>,
}

impl Default for DnsInfraModule {
    fn default() -> Self {
        Self { resolver_override: None, axfr_probe: Arc::new(SystemAxfrProbe) }
    }
}

impl DnsInfraModule {}

#[async_trait]
impl InfraModule for DnsInfraModule {
    fn name(&self) -> &'static str {
        "DNS Infra Probe"
    }

    fn id(&self) -> &'static str {
        "dns_infra"
    }

    fn category(&self) -> InfraCategory {
        InfraCategory::Dns
    }

    fn description(&self) -> &'static str {
        "Check DNS hygiene: wildcard A/AAAA, DNSSEC chain validation, CAA, NS enumeration, AXFR"
    }

    async fn run(&self, ctx: &InfraContext) -> Result<Vec<Finding>> {
        let Some(zone) = zone_from_target(&ctx.target) else {
            return Ok(Vec::new());
        };

        let resolver: Arc<dyn DnsResolver> = if let Some(resolver) = &self.resolver_override {
            Arc::clone(resolver)
        } else {
            let Some(resolver) = SystemDnsResolver::build() else {
                warn!("dns_infra: failed to build resolver from system config; skipping");
                return Ok(Vec::new());
            };
            Arc::new(resolver)
        };

        let mut findings = Vec::new();
        probe_wildcard(ctx, resolver.as_ref(), &zone, &mut findings).await?;
        probe_dnssec(ctx, resolver.as_ref(), &zone, &mut findings).await?;
        probe_caa(ctx, resolver.as_ref(), &zone, &mut findings).await?;
        probe_ns(ctx, resolver.as_ref(), &zone, &mut findings).await?;
        probe_axfr(ctx, resolver.as_ref(), self.axfr_probe.as_ref(), &zone, &mut findings).await?;
        Ok(findings)
    }
}

#[async_trait]
trait DnsResolver: std::fmt::Debug + Send + Sync {
    async fn lookup_ips(&self, name: Name) -> std::result::Result<Vec<String>, String>;
    async fn has_records(
        &self,
        name: Name,
        record_type: RecordType,
    ) -> std::result::Result<bool, String>;
    async fn nameservers(&self, name: Name) -> std::result::Result<Vec<String>, String>;
    async fn validate_soa(&self, name: Name) -> Option<std::result::Result<(), String>>;
}

#[derive(Debug)]
struct SystemDnsResolver {
    resolver: TokioResolver,
    validating_resolver: Option<TokioResolver>,
}

impl SystemDnsResolver {
    fn build() -> Option<Self> {
        let mut options = ResolverOpts::default();
        options.attempts = 2;
        let resolver = TokioResolver::builder_tokio().ok()?.with_options(options).build().ok()?;

        let mut validating_options = ResolverOpts::default();
        validating_options.attempts = 2;
        validating_options.validate = true;
        let validating_resolver = TokioResolver::builder_tokio()
            .ok()
            .and_then(|builder| builder.with_options(validating_options).build().ok());

        Some(Self { resolver, validating_resolver })
    }
}

#[async_trait]
impl DnsResolver for SystemDnsResolver {
    async fn lookup_ips(&self, name: Name) -> std::result::Result<Vec<String>, String> {
        self.resolver
            .lookup_ip(name)
            .await
            .map(|lookup| lookup.iter().map(|ip| ip.to_string()).collect())
            .map_err(|error| error.to_string())
    }

    async fn has_records(
        &self,
        name: Name,
        record_type: RecordType,
    ) -> std::result::Result<bool, String> {
        self.resolver
            .lookup(name, record_type)
            .await
            .map(|lookup| !lookup.answers().is_empty())
            .map_err(|error| error.to_string())
    }

    async fn nameservers(&self, name: Name) -> std::result::Result<Vec<String>, String> {
        self.resolver
            .lookup(name, RecordType::NS)
            .await
            .map(|lookup| {
                let records: Vec<RData> =
                    lookup.answers().iter().map(|record| record.data.clone()).collect();
                extract_nameservers(&records)
            })
            .map_err(|error| error.to_string())
    }

    async fn validate_soa(&self, name: Name) -> Option<std::result::Result<(), String>> {
        let resolver = self.validating_resolver.as_ref()?;
        Some(
            resolver
                .lookup(name, RecordType::SOA)
                .await
                .map(|_| ())
                .map_err(|error| error.to_string()),
        )
    }
}

#[async_trait]
trait AxfrProbe: std::fmt::Debug + Send + Sync {
    async fn attempt(&self, ctx: &InfraContext, zone: &ProtoName, nameserver: &str) -> AxfrOutcome;
}

#[derive(Debug)]
struct SystemAxfrProbe;

#[async_trait]
impl AxfrProbe for SystemAxfrProbe {
    async fn attempt(&self, ctx: &InfraContext, zone: &ProtoName, nameserver: &str) -> AxfrOutcome {
        axfr_attempt(ctx, zone, nameserver).await
    }
}

/// Extract a DNS-probeable zone string from an infra target.
///
/// - `Host(h)` / `Endpoint { host, .. }` → the host string
/// - `Ip(_)` / `Cidr(_)` / `Multi(_)` → `None` (no zone to probe)
fn zone_from_target(target: &InfraTarget) -> Option<String> {
    match target {
        InfraTarget::Host(h) => Some(h.clone()),
        InfraTarget::Endpoint { host, .. } => Some(host.clone()),
        InfraTarget::Ip(_) | InfraTarget::Cidr(_) | InfraTarget::Multi(_) => None,
    }
}

/// Generate a random subdomain label used for wildcard detection.
///
/// 16 hex chars (64 bits of entropy) drawn from a fresh UUID — the
/// probability a real subdomain collides with this is vanishing.
#[must_use]
pub fn random_wildcard_label() -> String {
    let uuid = Uuid::new_v4();
    let bytes = uuid.as_bytes();
    let mut s = String::with_capacity(16);
    for b in bytes.iter().take(8) {
        use std::fmt::Write as _;
        // JUSTIFICATION: write! into a String cannot fail.
        let _ = write!(s, "{b:02x}");
    }
    s
}

async fn probe_wildcard(
    ctx: &InfraContext,
    resolver: &dyn DnsResolver,
    zone: &str,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let label = random_wildcard_label();
    let probe = format!("{label}.{zone}");
    ctx.authorize_network_target(&probe)?;
    let Ok(name) = Name::from_ascii(&probe) else {
        return Ok(());
    };
    // NXDOMAIN is the expected healthy case — only act on a successful lookup.
    if let Ok(ips) = resolver.lookup_ips(name).await {
        for ip in &ips {
            ctx.authorize_network_target(ip)?;
        }
        if !ips.is_empty() {
            findings.push(
                Finding::new(
                    "dns_infra",
                    Severity::Medium,
                    "Wildcard DNS Records Configured",
                    format!(
                        "A random nonexistent subdomain `{probe}` resolved to {}. \
                         This means the zone uses wildcard A/AAAA records, which \
                         hides typos and misrouted traffic behind an authoritative \
                         response and can bias recon into false positives.",
                        ips.join(", ")
                    ),
                    zone.to_string(),
                )
                .with_evidence(format!("Probe: {probe} -> {}", ips.join(", ")))
                .with_remediation(
                    "Remove wildcard records unless explicitly required; prefer explicit \
                     per-subdomain records.",
                )
                .with_confidence(0.9),
            );
        }
    }
    Ok(())
}

async fn probe_dnssec(
    ctx: &InfraContext,
    resolver: &dyn DnsResolver,
    zone: &str,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    ctx.authorize_network_target(zone)?;
    let Ok(name) = Name::from_ascii(zone) else {
        return Ok(());
    };

    // Pass 1 — presence check against the non-validating resolver.
    let has_dnskey = resolver.has_records(name.clone(), RecordType::DNSKEY).await.unwrap_or(false);
    if !has_dnskey {
        findings.push(
            Finding::new(
                "dns_infra",
                Severity::Medium,
                "DNSSEC Not Configured",
                format!(
                    "No DNSKEY records returned for `{zone}`. The zone is not signed, \
                     so clients cannot verify the authenticity of answers — an attacker \
                     who can inject DNS responses can spoof records for this domain."
                ),
                zone.to_string(),
            )
            .with_evidence("No DNSKEY records at the zone apex")
            .with_remediation(
                "Enable DNSSEC at the registrar and your DNS provider; publish DS \
                 records at the parent and DNSKEY + RRSIG records in the zone.",
            )
            .with_owasp("A02:2021 Cryptographic Failures")
            .with_confidence(0.7),
        );
        return Ok(());
    }

    // Pass 2 — the production backend asks a validating resolver for the
    // apex SOA, triggering the parent-DS → DNSKEY → RRSIG chain walk.
    let Some(validation) = resolver.validate_soa(name).await else {
        return Ok(());
    };

    match validation {
        Ok(()) => findings.push(
            Finding::new(
                "dns_infra",
                Severity::Info,
                "DNSSEC Chain Validated",
                format!(
                    "The DNSSEC chain for `{zone}` was validated end-to-end: parent DS → \
                     child DNSKEY → RRSIG over the zone's SOA record. Clients that enforce \
                     DNSSEC validation can trust answers for this zone."
                ),
                zone.to_string(),
            )
            .with_evidence("Validating resolver accepted SOA at the apex")
            .with_confidence(0.9),
        ),
        Err(error) => {
            let outcome = classify_dnssec_error(&error);
            findings.push(dnssec_outcome_to_finding(zone, outcome, &error));
        }
    }
    Ok(())
}

/// Outcome of a validating-resolver DNSSEC lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnssecOutcome {
    /// Validator reported signature verification failure (bogus chain).
    Bogus,
    /// At least one RRSIG was outside its validity window.
    Expired,
    /// Parent zone lacks a DS record for this child (broken trust anchor).
    MissingDs,
    /// Validator error but the reason couldn't be classified — report
    /// conservatively at Medium.
    Indeterminate,
}

/// Classify an error from a validating resolver into a [`DnssecOutcome`].
/// Pure function — string-matches the text against the patterns hickory emits for the documented
/// DNSSEC failure modes.
///
/// Hickory's error surface for DNSSEC isn't a stable tagged enum, so
/// we match on the display string. Unmatched errors fall back to
/// [`DnssecOutcome::Indeterminate`] so we still report the probe, just
/// at lower fidelity. See WORK-145 design §Issues Found.
#[must_use]
pub(crate) fn classify_dnssec_error(error: &str) -> DnssecOutcome {
    let msg = error.to_ascii_lowercase();
    // Check expired first — hickory's expiry messages often mention
    // RRSIG by name (e.g. "RRSIG not valid yet"), which would otherwise
    // short-circuit into the Bogus branch.
    if msg.contains("expired") || msg.contains("not valid yet") || msg.contains("validity period") {
        DnssecOutcome::Expired
    } else if msg.contains("bogus")
        || msg.contains("signer name")
        || msg.contains("bad signature")
        || msg.contains("rrsig")
    {
        DnssecOutcome::Bogus
    } else if msg.contains("ds record") || msg.contains("no ds") || msg.contains("insecure") {
        DnssecOutcome::MissingDs
    } else {
        DnssecOutcome::Indeterminate
    }
}

/// Convert a [`DnssecOutcome`] into a finding. The base-case "validator
/// error we can't pin down" still produces a Medium finding so
/// operators see the probe ran, just without a precise cause.
fn dnssec_outcome_to_finding(zone: &str, outcome: DnssecOutcome, error: &str) -> Finding {
    let (severity, title, description) = match outcome {
        DnssecOutcome::Bogus => (
            Severity::Critical,
            "DNSSEC Chain Validation Failed",
            format!(
                "Validating resolver rejected records for `{zone}` — the chain from the \
                 parent DS through the zone's DNSKEY to an RRSIG is broken. A validating \
                 client will refuse answers from this zone until the signatures are fixed."
            ),
        ),
        DnssecOutcome::Expired => (
            Severity::High,
            "DNSSEC Signature Expired",
            format!(
                "At least one RRSIG protecting `{zone}` is outside its validity window. \
                 Expired signatures cause validating resolvers to treat the zone as bogus \
                 — rotate the zone's signing key(s) and re-sign immediately."
            ),
        ),
        DnssecOutcome::MissingDs => (
            Severity::Medium,
            "DNSSEC DS Record Missing at Parent",
            format!(
                "The zone `{zone}` publishes DNSKEY records but the parent zone has no \
                 corresponding DS record, breaking the chain of trust. Validating \
                 resolvers will treat the zone as insecure. Publish a DS record at the \
                 registrar matching one of the zone's KSK hashes."
            ),
        ),
        DnssecOutcome::Indeterminate => (
            Severity::Medium,
            "DNSSEC Validation Error",
            format!(
                "Validating resolver rejected records for `{zone}` but the specific \
                 failure mode couldn't be classified from the error text. Investigate \
                 the zone's DNSSEC configuration manually."
            ),
        ),
    };

    Finding::new("dns_infra", severity, title, description, zone.to_string())
        .with_evidence(format!("Validator error: {error}"))
        .with_remediation(
            "Inspect the zone's DNSSEC signing state (key expiry, DS publication \
             at the registrar, RRSIG coverage). `dig +dnssec <zone> SOA` + \
             `dig +trace <zone>` are the first debugging steps.",
        )
        .with_owasp("A02:2021 Cryptographic Failures")
        .with_confidence(0.8)
}

async fn probe_caa(
    ctx: &InfraContext,
    resolver: &dyn DnsResolver,
    zone: &str,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    ctx.authorize_network_target(zone)?;
    let Ok(name) = Name::from_ascii(zone) else {
        return Ok(());
    };
    let has_caa = resolver.has_records(name, RecordType::CAA).await.unwrap_or(false);
    if !has_caa {
        findings.push(
            Finding::new(
                "dns_infra",
                Severity::Low,
                "CAA Record Missing",
                format!(
                    "No CAA records returned for `{zone}`. Without CAA, any publicly-trusted \
                     CA will accept certificate issuance requests for this domain — raising \
                     the blast radius of a compromised CA or a social-engineered issuance."
                ),
                zone.to_string(),
            )
            .with_evidence("No CAA records at the zone apex")
            .with_remediation(
                "Publish CAA records naming the CAs authorised to issue certificates for \
                 this domain (e.g. `example.com. CAA 0 issue \"letsencrypt.org\"`).",
            )
            .with_confidence(0.7),
        );
    }
    Ok(())
}

fn extract_nameservers(records: &[RData]) -> Vec<String> {
    records
        .iter()
        .filter_map(|record| match record {
            RData::NS(name) => Some(name.to_string()),
            _ => None,
        })
        .collect()
}

async fn probe_ns(
    ctx: &InfraContext,
    resolver: &dyn DnsResolver,
    zone: &str,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    ctx.authorize_network_target(zone)?;
    let Ok(name) = Name::from_ascii(zone) else {
        return Ok(());
    };
    let Ok(servers) = resolver.nameservers(name).await else {
        return Ok(());
    };
    if servers.is_empty() {
        return Ok(());
    }
    findings.push(
        Finding::new(
            "dns_infra",
            Severity::Info,
            "Authoritative Nameservers",
            format!("Zone `{zone}` is served by {} nameserver(s).", servers.len()),
            zone.to_string(),
        )
        .with_evidence(format!("NS: {}", servers.join(", ")))
        .with_confidence(0.95),
    );
    Ok(())
}

// =============================================================
// AXFR zone-transfer probe
// =============================================================

/// Outcome of a single AXFR attempt against one NS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AxfrOutcome {
    /// Response indicates the NS is willing to transfer the zone —
    /// `NoError` RCODE, `AA` flag set, at least one answer, and an SOA
    /// among the answers.
    Accepted { record_count: usize },
    /// Response cleanly declined — any of: RCODE ≠ `NoError`, `ANCOUNT=0`,
    /// no SOA in the answers. Healthy default; surfaced only at
    /// `debug!` level.
    Rejected,
    /// Network error, truncated response, or otherwise indeterminate.
    /// Not surfaced as a finding.
    Unknown,
}

/// Enumerate the zone's NS `RRset` and run [`axfr_attempt`] against each,
/// emitting one Critical finding per accepting NS. Rejections and
/// errors are silent (`debug!`-level trace only).
async fn probe_axfr(
    ctx: &InfraContext,
    resolver: &dyn DnsResolver,
    axfr_probe: &dyn AxfrProbe,
    zone: &str,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    ctx.authorize_network_target(zone)?;
    let Ok(zone_name) = Name::from_ascii(zone) else {
        return Ok(());
    };
    let Ok(servers) = resolver.nameservers(zone_name.clone()).await else {
        return Ok(());
    };

    for ns in servers {
        ctx.authorize_network_target(ns.trim_end_matches('.'))?;
        match axfr_probe.attempt(ctx, &zone_name, &ns).await {
            AxfrOutcome::Accepted { record_count } => {
                findings.push(
                    Finding::new(
                        "dns_infra",
                        Severity::Critical,
                        "AXFR Zone Transfer Allowed",
                        format!(
                            "Authoritative server `{ns}` granted an AXFR zone transfer for \
                             `{zone}` — the entire zone's contents (every A, AAAA, MX, TXT, \
                             SPF, CNAME, and subdomain) are accessible to any client. This \
                             leaks the full attack surface of the domain."
                        ),
                        format!("{zone} @ {ns}"),
                    )
                    .with_evidence(format!(
                        "AXFR accepted by {ns}; first response contained {record_count} answer record(s) including an SOA."
                    ))
                    .with_remediation(
                        "Restrict AXFR on the authoritative server to the zone's \
                         secondaries by IP (BIND `allow-transfer`, NSD `provide-xfr`, \
                         Knot `acl`, etc.). Best practice is to require TSIG on any \
                         permitted transfer.",
                    )
                    .with_owasp("A01:2021 Broken Access Control")
                    .with_cwe(200)
                    .with_confidence(0.95),
                );
            }
            AxfrOutcome::Rejected => {
                debug!("dns_infra: AXFR for {zone} rejected by {ns} (expected)");
            }
            AxfrOutcome::Unknown => {
                debug!("dns_infra: AXFR probe for {zone} against {ns} was indeterminate");
            }
        }
    }
    Ok(())
}

/// Open a TCP connection to the NS, send an AXFR query, read the first
/// response, classify the outcome.
async fn axfr_attempt(ctx: &InfraContext, zone: &ProtoName, ns: &str) -> AxfrOutcome {
    // NS strings are FQDN-with-trailing-dot (`ns1.example.com.`). We
    // connect to port 53/TCP. Trailing dots and socket-addr parsing
    // don't mix; strip the dot before resolving.
    let host = ns.trim_end_matches('.');
    let Ok(query) = build_axfr_query(zone) else {
        return AxfrOutcome::Unknown;
    };

    let Ok(tcp) = ctx.network_policy().connect(host, 53, AXFR_NS_TIMEOUT).await else {
        return AxfrOutcome::Unknown;
    };
    let mut tcp = tcp;

    // TCP DNS framing: u16 big-endian length + message bytes.
    let Ok(len) = u16::try_from(query.len()) else {
        return AxfrOutcome::Unknown;
    };
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&query);

    if timeout(AXFR_NS_TIMEOUT, tcp.write_all(&framed)).await.is_err() {
        return AxfrOutcome::Unknown;
    }
    if timeout(AXFR_NS_TIMEOUT, tcp.flush()).await.is_err() {
        return AxfrOutcome::Unknown;
    }

    // Read response length prefix.
    let mut len_buf = [0u8; 2];
    if timeout(AXFR_NS_TIMEOUT, tcp.read_exact(&mut len_buf)).await.is_err() {
        return AxfrOutcome::Unknown;
    }
    let Some(resp_len) = dns_frame_length(len_buf) else {
        return AxfrOutcome::Unknown;
    };

    let mut resp = vec![0u8; resp_len];
    if timeout(AXFR_NS_TIMEOUT, tcp.read_exact(&mut resp)).await.is_err() {
        return AxfrOutcome::Unknown;
    }

    classify_axfr_response(&resp)
}

const fn dns_frame_length(length_prefix: [u8; 2]) -> Option<usize> {
    let length = u16::from_be_bytes(length_prefix) as usize;
    if length == 0 {
        None
    } else {
        Some(length)
    }
}

/// Build a DNS AXFR query message for `zone` and serialize to wire
/// bytes. Pure function — no network, no allocation outside the
/// returned Vec.
///
/// # Errors
///
/// Returns a `ProtoError` if the hickory encoder fails (should not
/// happen for a well-formed `Name`, but propagating the error lets the
/// caller classify as `Unknown` rather than panicking).
pub(crate) fn build_axfr_query(zone: &ProtoName) -> std::result::Result<Vec<u8>, ProtoError> {
    let mut query = Query::new();
    query.set_name(zone.clone());
    query.set_query_type(RecordType::AXFR);
    query.set_query_class(DNSClass::IN);

    // 16-bit transaction ID — DNS's `id` field. Truncating the UUID is
    // fine: we don't care which value, we only need it to vary between
    // concurrent probes so matched responses don't cross-talk.
    // JUSTIFICATION: intentional truncation — DNS ID is 16 bits and we
    // only need per-query uniqueness, not full UUID fidelity.
    #[allow(clippy::cast_possible_truncation)]
    let txid = Uuid::new_v4().as_u128() as u16;
    let mut msg = Message::new(txid, MessageType::Query, OpCode::Query);
    msg.add_query(query);
    msg.to_vec()
}

/// Classify the first TCP DNS response received from an AXFR probe.
///
/// The probe only reads the first response packet — full zone
/// enumeration is out of scope. A response whose DNS header shows
/// `NoError` RCODE, `AA` (authoritative) flag set, `ANCOUNT > 0`, and
/// an SOA record among the answers is a definitive "AXFR accepted"
/// signal. Anything else is a rejection (silent) or indeterminate
/// (also silent — just different log-level).
#[must_use]
pub(crate) fn classify_axfr_response(bytes: &[u8]) -> AxfrOutcome {
    // DNS header is exactly 12 bytes; anything shorter is malformed.
    if bytes.len() < 12 {
        return AxfrOutcome::Unknown;
    }
    let Ok(msg) = Message::from_vec(bytes) else {
        return AxfrOutcome::Unknown;
    };
    if msg.response_code != ResponseCode::NoError {
        return AxfrOutcome::Rejected;
    }
    if !msg.authoritative {
        return AxfrOutcome::Rejected;
    }
    let answers = &msg.answers;
    if answers.is_empty() {
        return AxfrOutcome::Rejected;
    }
    let has_soa = answers.iter().any(|r| r.record_type() == RecordType::SOA);
    if !has_soa {
        return AxfrOutcome::Rejected;
    }
    AxfrOutcome::Accepted { record_count: answers.len() }
}

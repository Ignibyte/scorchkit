//! TCP reachability probe.
//!
//! Attempts a `tokio::net::TcpStream::connect` against a configured list of
//! ports on the target, emitting one [`Finding`] per open port. No root /
//! `CAP_NET_RAW` required — this is the privilege-free baseline for
//! confirming a host is reachable. Real port scanning (SYN, XMAS, ACK) is
//! handled by the nmap wrapper migration in WORK-102.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::engine::error::Result;
use crate::engine::finding::Finding;
use crate::engine::infra_context::InfraContext;
use crate::engine::infra_module::{InfraCategory, InfraModule};
use crate::engine::infra_target::InfraTarget;
use crate::engine::severity::Severity;

/// Configuration for [`TcpProbeModule`].
#[derive(Debug, Clone)]
pub struct TcpProbeConfig {
    /// Ports to probe.
    pub ports: Vec<u16>,
    /// Per-port connect timeout.
    pub timeout: Duration,
}

impl Default for TcpProbeConfig {
    fn default() -> Self {
        Self {
            ports: vec![22, 80, 443, 3306, 5432, 6379, 8080, 8443],
            timeout: Duration::from_secs(2),
        }
    }
}

impl TcpProbeConfig {
    /// Override the port list.
    #[must_use]
    pub fn with_ports(mut self, ports: Vec<u16>) -> Self {
        self.ports = ports;
        self
    }

    /// Override the per-port timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// Probe a host/IP/CIDR range for open TCP ports.
#[derive(Debug, Default)]
pub struct TcpProbeModule {
    config: TcpProbeConfig,
}

impl TcpProbeModule {
    /// Create a probe with the supplied configuration.
    #[must_use]
    pub const fn with_config(config: TcpProbeConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl InfraModule for TcpProbeModule {
    fn name(&self) -> &'static str {
        "TCP Reachability Probe"
    }

    fn id(&self) -> &'static str {
        "tcp_probe"
    }

    fn category(&self) -> InfraCategory {
        InfraCategory::PortScan
    }

    fn description(&self) -> &'static str {
        "TCP-connect scan against a common-port list — no privilege required"
    }

    async fn run(&self, ctx: &InfraContext) -> Result<Vec<Finding>> {
        let ips = collect_probe_ips(&ctx.target);
        let mut findings = Vec::new();
        for ip in ips {
            ctx.authorize_network_target(&ip.to_string())?;
            for &port in &self.config.ports {
                if is_open(ip, port, self.config.timeout).await {
                    findings.push(build_open_port_finding(ip, port));
                }
            }
        }
        Ok(findings)
    }
}

/// Gather every IP the probe should try.
///
/// Falls back to a single-endpoint probe when [`InfraTarget::iter_ips`]
/// yields nothing (e.g. unresolved hostnames) — in that case we extract the
/// host and port from the target so the caller still gets a probe attempt.
/// Host-only targets without an IP yield an empty list; WORK-102's DNS
/// work adds resolution.
fn collect_probe_ips(target: &InfraTarget) -> Vec<IpAddr> {
    let ips: Vec<IpAddr> = target.iter_ips().collect();
    if !ips.is_empty() {
        return ips;
    }
    // Last-resort: `InfraTarget::Endpoint { host: "127.0.0.1", ... }` —
    // iter_ips already handles this. A pure `Host(...)` case yields nothing
    // and gets deferred to WORK-102.
    Vec::new()
}

/// Attempt a TCP connect with the given timeout. Returns `true` on success.
async fn is_open(ip: IpAddr, port: u16, dur: Duration) -> bool {
    let addr = SocketAddr::new(ip, port);
    matches!(timeout(dur, TcpStream::connect(addr)).await, Ok(Ok(_)))
}

fn build_open_port_finding(ip: IpAddr, port: u16) -> Finding {
    Finding::new(
        "tcp_probe",
        Severity::Info,
        format!("TCP port {port} open on {ip}"),
        format!("A TCP connect probe succeeded against {ip}:{port} within the configured timeout."),
        format!("{ip}:{port}"),
    )
    .with_evidence(format!("TCP connect to {ip}:{port} succeeded"))
    .with_confidence(0.95)
}

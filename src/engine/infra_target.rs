//! Target representation for infrastructure scanning.
//!
//! Unlike [`super::target::Target`] (URL-centric, used by DAST / `ScanModule`)
//! and the path-based targets used by SAST / `CodeModule`, infra scanning
//! operates on hosts, IP addresses, and CIDR ranges. [`InfraTarget`] is the
//! sum type that captures all five useful shapes.

use std::net::IpAddr;

use ipnet::IpNet;

use super::error::{Result, ScorchError};

/// A target for an infra scan.
///
/// The [`InfraTarget::parse`] constructor accepts any of the following string
/// forms:
///
/// - Bare IPv4/IPv6 address — `"192.0.2.1"`, `"::1"`
/// - CIDR range — `"10.0.0.0/24"`, `"2001:db8::/32"`
/// - Hostname — `"example.com"` (DNS resolution is a future concern — see
///   [`InfraTarget::iter_ips`])
/// - Host:port endpoint — `"example.com:22"`, `"[2001:db8::1]:443"`
///
/// The [`InfraTarget::Multi`] variant exists so a discovery step can emit a
/// list of targets from an earlier probe. The parser never returns `Multi`
/// directly — callers build it explicitly.
#[derive(Debug, Clone)]
pub enum InfraTarget {
    /// A single IPv4 or IPv6 address.
    Ip(IpAddr),
    /// A CIDR range.
    Cidr(IpNet),
    /// A hostname that may resolve to one or more IPs.
    Host(String),
    /// A host-plus-port endpoint.
    Endpoint {
        /// The host portion (hostname or IP string).
        host: String,
        /// The TCP/UDP port.
        port: u16,
    },
    /// A composite of multiple targets (typically produced by a discovery step).
    Multi(Vec<Self>),
}

impl InfraTarget {
    /// Parse an infra target from a string.
    ///
    /// Tries the recognized forms in order: CIDR → bare IP → host:port → host.
    /// The first that succeeds wins.
    ///
    /// # Errors
    ///
    /// Returns [`ScorchError::InvalidTarget`] if the input is empty or does
    /// not match any recognised form.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ScorchError::InvalidTarget {
                target: input.to_string(),
                reason: "empty infra target".to_string(),
            });
        }

        // CIDR first — "/" disambiguates before IP parsing.
        if trimmed.contains('/') {
            if let Ok(net) = trimmed.parse::<IpNet>() {
                return Ok(Self::Cidr(net));
            }
        }

        // Bare IP (IPv4 or IPv6).
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }

        // Host:port endpoint — bracketed IPv6 form `[::1]:443` or plain
        // `host:port`. Only treat as endpoint if there's exactly one `:`
        // (avoids misparsing IPv6 literals).
        if let Some(endpoint) = parse_endpoint(trimmed) {
            return Ok(endpoint);
        }

        // Fallback — treat as hostname. Basic sanity: non-empty, contains
        // only host-like characters.
        if is_hostname_shape(trimmed) {
            return Ok(Self::Host(trimmed.to_string()));
        }

        Err(ScorchError::InvalidTarget {
            target: input.to_string(),
            reason: "not a recognised infra target form".to_string(),
        })
    }

    /// Flatten this target into its individual IP addresses.
    ///
    /// - [`InfraTarget::Ip`] and [`InfraTarget::Endpoint`] yield a single IP
    ///   (the latter only if `host` parses as an IP).
    /// - [`InfraTarget::Cidr`] uses [`ipnet::IpNet::hosts`] semantics, which
    ///   skips the network and broadcast addresses for IPv4 `/31` and larger.
    /// - [`InfraTarget::Host`] returns an empty iterator — DNS resolution is
    ///   an explicit step the caller must perform (see WORK-102+).
    /// - [`InfraTarget::Multi`] chains its children.
    #[must_use]
    pub fn iter_ips(&self) -> Box<dyn Iterator<Item = IpAddr> + '_> {
        match self {
            Self::Ip(ip) => Box::new(std::iter::once(*ip)),
            Self::Cidr(net) => Box::new(net.hosts()),
            Self::Endpoint { host, .. } => host.parse::<IpAddr>().map_or_else(
                |_| Box::new(std::iter::empty()) as Box<dyn Iterator<Item = IpAddr>>,
                |ip| Box::new(std::iter::once(ip)) as Box<dyn Iterator<Item = IpAddr>>,
            ),
            Self::Host(_) => Box::new(std::iter::empty()),
            Self::Multi(children) => Box::new(children.iter().flat_map(Self::iter_ips)),
        }
    }

    /// Human-readable representation. Round-trips [`InfraTarget::parse`] for
    /// every variant except `Multi`, which joins children with `", "`.
    #[must_use]
    pub fn display_raw(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Cidr(net) => net.to_string(),
            Self::Host(host) => host.clone(),
            Self::Endpoint { host, port } => {
                if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                }
            }
            Self::Multi(children) => {
                children.iter().map(Self::display_raw).collect::<Vec<_>>().join(", ")
            }
        }
    }
}

impl std::fmt::Display for InfraTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.display_raw())
    }
}

/// Parse a `host:port` endpoint, supporting bracketed IPv6 form.
fn parse_endpoint(s: &str) -> Option<InfraTarget> {
    // Bracketed form: [::1]:443
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(idx) = rest.find(']') {
            let host = &rest[..idx];
            let after = &rest[idx + 1..];
            let port_str = after.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            // Validate the host is an IPv6 literal.
            host.parse::<IpAddr>().ok()?;
            return Some(InfraTarget::Endpoint { host: host.to_string(), port });
        }
        return None;
    }

    // Plain form: host:port — require exactly one ':' to avoid IPv6 literals.
    let parts: Vec<&str> = s.rsplitn(2, ':').collect();
    if parts.len() != 2 {
        return None;
    }
    let port: u16 = parts[0].parse().ok()?;
    let host = parts[1];
    if host.is_empty() || host.contains(':') {
        // Multi-colon → IPv6 or malformed; reject.
        return None;
    }
    Some(InfraTarget::Endpoint { host: host.to_string(), port })
}

/// Loose sanity check for hostnames: non-empty, made of letters, digits,
/// dots, hyphens, and underscores.
fn is_hostname_shape(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
        && !s.starts_with('-')
        && !s.ends_with('-')
}

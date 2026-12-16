//! Remote MCP transport configuration.
//!
//! Authentication values remain environment-indirect. This module owns only
//! serializable policy and bounds; the root transport adapter resolves and
//! hashes credentials at startup.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

/// Maximum configured principals for one remote host.
pub const MAX_REMOTE_MCP_BINDINGS: usize = 32;
/// Maximum accepted MCP request body.
pub const MAX_REMOTE_MCP_BODY_BYTES: usize = 1_048_576;
/// Maximum concurrent requests admitted to one remote host.
pub const MAX_REMOTE_MCP_CONCURRENT_REQUESTS: usize = 64;
/// Maximum live MCP sessions owned by one principal.
pub const MAX_REMOTE_MCP_SESSIONS_PER_PRINCIPAL: usize = 64;

const MAX_REMOTE_MCP_AUTHORITIES: usize = 32;
const DEFAULT_BODY_BYTES: usize = 262_144;
const DEFAULT_CONCURRENT_REQUESTS: usize = 16;
const DEFAULT_SESSIONS_PER_PRINCIPAL: usize = 8;

const fn default_body_bytes() -> usize {
    DEFAULT_BODY_BYTES
}

const fn default_concurrent_requests() -> usize {
    DEFAULT_CONCURRENT_REQUESTS
}

const fn default_sessions_per_principal() -> usize {
    DEFAULT_SESSIONS_PER_PRINCIPAL
}

/// MCP host configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpConfig {
    /// Optional authenticated remote transport. Local stdio is independent.
    pub remote: Option<RemoteMcpConfig>,
}

/// Supported TLS ownership for the remote backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteMcpTlsTermination {
    /// A same-host reverse proxy terminates TLS and connects to this loopback backend.
    TrustedReverseProxy,
}

/// One authenticated transport principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMcpPrincipalBinding {
    /// Stable transport-owned subject returned in MCP result envelopes.
    pub subject: String,
    /// Exact configured engagement that this principal may use.
    pub engagement_id: Uuid,
    /// Environment variable containing the bearer token value.
    pub token_env: String,
}

/// Authenticated Streamable HTTP MCP transport configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteMcpConfig {
    /// Explicit loopback socket used by the trusted same-host proxy.
    pub bind: Option<SocketAddr>,
    /// Explicit TLS termination ownership.
    pub tls_termination: Option<RemoteMcpTlsTermination>,
    /// Exact public authorities accepted in the HTTP `Host` header.
    pub allowed_hosts: Vec<String>,
    /// Exact HTTPS browser origins accepted when `Origin` is present.
    pub allowed_origins: Vec<String>,
    /// Maximum request body before MCP protocol parsing.
    #[serde(default = "default_body_bytes")]
    pub max_body_bytes: usize,
    /// Maximum admitted requests across all principals.
    #[serde(default = "default_concurrent_requests")]
    pub max_concurrent_requests: usize,
    /// Maximum live stateful sessions for each principal.
    #[serde(default = "default_sessions_per_principal")]
    pub max_sessions_per_principal: usize,
    /// Credential-to-principal bindings.
    pub bindings: Vec<RemoteMcpPrincipalBinding>,
}

impl Default for RemoteMcpConfig {
    fn default() -> Self {
        Self {
            bind: None,
            tls_termination: None,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            max_body_bytes: DEFAULT_BODY_BYTES,
            max_concurrent_requests: DEFAULT_CONCURRENT_REQUESTS,
            max_sessions_per_principal: DEFAULT_SESSIONS_PER_PRINCIPAL,
            bindings: Vec::new(),
        }
    }
}

impl RemoteMcpConfig {
    /// Validate the provider-neutral transport shape before credential lookup or listening.
    ///
    /// # Errors
    ///
    /// Returns a credential-safe error when any transport, authority, resource, or binding bound
    /// is absent or invalid.
    pub fn validate(&self) -> Result<(), String> {
        let bind = self
            .bind
            .ok_or_else(|| "remote MCP requires an explicit backend bind address".to_string())?;
        if !bind.ip().is_loopback() {
            return Err("remote MCP trusted-proxy backend must bind to loopback".to_string());
        }
        if self.tls_termination != Some(RemoteMcpTlsTermination::TrustedReverseProxy) {
            return Err("remote MCP requires tls_termination = 'trusted_reverse_proxy'".to_string());
        }
        validate_bounds(
            self.max_body_bytes,
            self.max_concurrent_requests,
            self.max_sessions_per_principal,
        )?;
        validate_hosts(&self.allowed_hosts)?;
        validate_origins(&self.allowed_origins)?;
        validate_bindings(&self.bindings)
    }
}

fn validate_bounds(body: usize, concurrent: usize, sessions: usize) -> Result<(), String> {
    if !(1..=MAX_REMOTE_MCP_BODY_BYTES).contains(&body) {
        return Err("remote MCP max_body_bytes must be 1-1048576".to_string());
    }
    if !(1..=MAX_REMOTE_MCP_CONCURRENT_REQUESTS).contains(&concurrent) {
        return Err("remote MCP max_concurrent_requests must be 1-64".to_string());
    }
    if !(1..=MAX_REMOTE_MCP_SESSIONS_PER_PRINCIPAL).contains(&sessions) {
        return Err("remote MCP max_sessions_per_principal must be 1-64".to_string());
    }
    Ok(())
}

fn validate_hosts(hosts: &[String]) -> Result<(), String> {
    if hosts.is_empty() || hosts.len() > MAX_REMOTE_MCP_AUTHORITIES {
        return Err("remote MCP allowed_hosts must contain 1-32 authorities".to_string());
    }
    let mut unique = BTreeSet::new();
    for host in hosts {
        let parsed = Url::parse(&format!("https://{host}/"));
        if host.is_empty()
            || host.len() > 255
            || !host.is_ascii()
            || host.trim() != host
            || host.ends_with(':')
            || host.contains("//")
            || host.bytes().any(|byte| {
                byte.is_ascii_whitespace()
                    || matches!(byte, b'/' | b'\\' | b'%' | b'@' | b'#' | b'?')
            })
            || !parsed.as_ref().is_ok_and(|parsed| parsed.host_str().is_some())
            || !unique.insert(host.to_ascii_lowercase())
        {
            return Err(
                "remote MCP allowed_hosts must be unique bounded ASCII authorities".to_string()
            );
        }
    }
    Ok(())
}

fn validate_origins(origins: &[String]) -> Result<(), String> {
    if origins.is_empty() || origins.len() > MAX_REMOTE_MCP_AUTHORITIES {
        return Err("remote MCP allowed_origins must contain 1-32 HTTPS origins".to_string());
    }
    let mut unique = BTreeSet::new();
    for origin in origins {
        let parsed = Url::parse(origin)
            .map_err(|_| "remote MCP allowed_origins contains an invalid origin".to_string())?;
        let canonical = parsed.origin().ascii_serialization();
        let canonical_with_slash = format!("{canonical}/");
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || (origin != &canonical && origin != &canonical_with_slash)
            || !unique.insert(canonical)
        {
            return Err(
                "remote MCP allowed_origins must be unique host-bearing HTTPS origins".to_string()
            );
        }
    }
    Ok(())
}

fn validate_bindings(bindings: &[RemoteMcpPrincipalBinding]) -> Result<(), String> {
    if bindings.is_empty() || bindings.len() > MAX_REMOTE_MCP_BINDINGS {
        return Err("remote MCP bindings must contain 1-32 principals".to_string());
    }
    let mut subjects = BTreeSet::new();
    let mut environments = BTreeSet::new();
    for binding in bindings {
        if !valid_subject(&binding.subject) || !subjects.insert(binding.subject.clone()) {
            return Err(
                "remote MCP binding subjects must be unique bounded identifiers".to_string()
            );
        }
        if !valid_token_environment(&binding.token_env)
            || !environments.insert(binding.token_env.clone())
        {
            return Err(
                "remote MCP token environment references must be unique SCORCHKIT_MCP_* names"
                    .to_string(),
            );
        }
    }
    Ok(())
}

fn valid_subject(subject: &str) -> bool {
    !subject.is_empty()
        && subject.len() <= 128
        && subject.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'@' | b'/')
        })
}

fn valid_token_environment(environment: &str) -> bool {
    environment.len() > "SCORCHKIT_MCP_".len()
        && environment.len() <= 128
        && environment.starts_with("SCORCHKIT_MCP_")
        && environment
            .bytes()
            .all(|byte| byte == b'_' || byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

//! Agent configuration for autonomous pentest operations.
//!
//! Defines safety constraints, authorized targets, and operational
//! parameters for `ScorchKit` agent integrations.

use serde::{Deserialize, Serialize};

/// Configuration for an autonomous pentest agent session.
///
/// Controls what the agent is allowed to scan, how deep to go,
/// and what safety constraints apply. Serialized to JSON for
/// consumption by MCP-capable agent hosts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Target patterns declared to the agent host (exact domains, wildcards, CIDRs).
    /// This is a preflight hint, not authorization. The engine's engagement
    /// policy is the authoritative, fail-closed enforcement boundary.
    pub authorized_targets: Vec<String>,
    /// Maximum scan depth: `quick`, `standard`, `thorough`, or `pentest`.
    /// Restricted credential and exploit modules require the `pentest`
    /// profile plus explicit engine engagement grants.
    #[serde(default = "default_depth")]
    pub max_depth: String,
    /// Whether to require project persistence for audit trails.
    #[serde(default = "default_true")]
    pub require_project: bool,
    /// Whether to enable AI analysis after scanning.
    #[serde(default = "default_true")]
    pub enable_analysis: bool,
    /// Maximum concurrent scan operations.
    #[serde(default = "default_max_scans")]
    pub max_concurrent_scans: usize,
    /// Delay in seconds between scan operations (rate limiting).
    #[serde(default)]
    pub scan_delay_seconds: u64,
    /// Project name to use (auto-generated if not specified).
    pub project_name: Option<String>,
    /// Database URL for project persistence.
    pub database_url: Option<String>,
}

fn default_depth() -> String {
    "standard".to_string()
}

const fn default_true() -> bool {
    true
}

const fn default_max_scans() -> usize {
    1
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            authorized_targets: Vec::new(),
            max_depth: default_depth(),
            require_project: default_true(),
            enable_analysis: default_true(),
            max_concurrent_scans: default_max_scans(),
            scan_delay_seconds: 0,
            project_name: None,
            database_url: None,
        }
    }
}

impl AgentConfig {
    /// Create a new agent config with the given authorized targets.
    #[must_use]
    pub fn new(targets: Vec<String>) -> Self {
        Self { authorized_targets: targets, ..Self::default() }
    }

    /// Set the maximum scan depth.
    #[must_use]
    pub fn with_depth(mut self, depth: impl Into<String>) -> Self {
        self.max_depth = depth.into();
        self
    }

    /// Set the project name.
    #[must_use]
    pub fn with_project(mut self, name: impl Into<String>) -> Self {
        self.project_name = Some(name.into());
        self
    }

    /// Set the database URL.
    #[must_use]
    pub fn with_database_url(mut self, url: impl Into<String>) -> Self {
        self.database_url = Some(url.into());
        self
    }
}

//! CVE backend configuration.
//!
//! [`CveConfig`] is the `[cve]` block of `config.toml`. It carries a
//! [`CveBackendKind`] discriminant plus a [`NvdConfig`] sub-block that
//! describes how to talk to the NIST NVD 2.0 API.
//!
//! Defaults: [`CveBackendKind::Disabled`]. Operators opt in by setting
//! `backend = "nvd"` (or `"mock"` for fixture-based testing) and, for
//! NVD, optionally an `api_key` and `cache_dir`. Without an API key the
//! NVD backend uses NVD's anonymous quota (5 requests / 30 seconds).
//!
//! The infrastructure lookup factory consumes this block to construct a boxed
//! [`scorchkit_core::cve::CveLookup`].

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Top-level CVE configuration block.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CveConfig {
    /// Which backend to use for CVE correlation.
    pub backend: CveBackendKind,
    /// NVD-specific configuration. Read only when `backend == Nvd`.
    pub nvd: NvdConfig,
    /// OSV-specific configuration. Read only when `backend == Osv`.
    pub osv: OsvConfig,
    /// Composite-backend configuration. Read only when
    /// `backend == Composite`. Lists the sub-backends to fan out to;
    /// each sub-backend reads its own `[cve.nvd]` / `[cve.osv]`
    /// sub-block at construction time.
    pub composite: CompositeConfig,
}

// (`OsvConfig` documented at its definition below.)

/// Discriminant for CVE backend selection.
///
/// `Disabled` is the default — no CVE module is wired into `assess` and
/// the `cve_match` module is not present in the orchestrator. `Mock`
/// returns a fixture-backed mock lookup (useful for examples and demos).
/// `Nvd` returns a live NVD lookup. `Composite` returns a multi-source lookup wrapping the
/// sub-backends listed in [`CompositeConfig::sources`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CveBackendKind {
    /// CVE correlation off. No module added.
    #[default]
    Disabled,
    /// Empty fixture-backed lookup. Used in examples and tests.
    Mock,
    /// NIST NVD 2.0 CPE search.
    Nvd,
    /// `OSV.dev` v1 query API. Best for language-package CVEs (`npm`,
    /// `PyPI`, `Maven`, ...). Requires CPE → ecosystem translation;
    /// system-software CPEs are skipped.
    Osv,
    /// Fan-out aggregator across multiple sub-backends with dedup by
    /// canonical CVE ID. Consults the `[cve.composite]` sub-block.
    Composite,
}

/// A single sub-backend selected inside [`CompositeConfig::sources`].
///
/// This enum is intentionally **flat** — there is no `Composite`
/// variant, which makes nested Composite construction structurally
/// impossible and removes the need for a runtime nesting check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompositeSource {
    /// Include an NVD lookup built from `[cve.nvd]`.
    Nvd,
    /// Include an OSV lookup built from `[cve.osv]`.
    Osv,
    /// Include an empty mock lookup (useful in tests).
    Mock,
}

/// Configuration for the Composite backend.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CompositeConfig {
    /// Sub-backends to fan out to. Order is preserved in the dedup
    /// pass — ties on canonical CVE ID + CVSS score go to whichever
    /// source appears first. Must be non-empty when
    /// `backend == Composite` (the factory enforces this).
    pub sources: Vec<CompositeSource>,
}

/// NVD-specific configuration.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NvdConfig {
    /// Optional NVD API key. Can be overridden by the
    /// `SCORCHKIT_NVD_API_KEY` environment variable, which takes
    /// precedence so operators can ship config files without leaking
    /// secrets. Without a key the anonymous quota (5 req/30s) applies.
    pub api_key: Option<String>,
    /// Override the NVD endpoint base URL. Used by the integration test
    /// suite to point at an `httpmock` server. Defaults to
    /// `https://services.nvd.nist.gov`.
    pub base_url: Option<String>,
    /// Override the cache directory. Defaults to
    /// `$XDG_CACHE_HOME/scorchkit/cve` (or `$HOME/.cache/scorchkit/cve`,
    /// or `./cve-cache` if neither environment variable is set).
    pub cache_dir: Option<PathBuf>,
    /// Cache TTL in seconds. Default: 86400 (24h). Negative caching uses
    /// the same TTL — empty result sets are persisted.
    pub cache_ttl_secs: u64,
    /// Enable delta-sync mode. When `true` and a cache entry exists
    /// for a CPE, subsequent queries fetch only records modified since
    /// the cache was written (`lastModStartDate = fetched_at − 1h`) and
    /// merge them with the cached set. Reduces NVD load + scan latency
    /// for operators running frequent scans. Default: `false`.
    pub delta_sync: bool,
}

impl fmt::Debug for NvdConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NvdConfig")
            .field("api_key", &self.api_key.as_ref().map(|_| "***"))
            .field("base_url", &self.base_url)
            .field("cache_dir", &self.cache_dir)
            .field("cache_ttl_secs", &self.cache_ttl_secs)
            .field("delta_sync", &self.delta_sync)
            .finish()
    }
}

impl Default for NvdConfig {
    fn default() -> Self {
        Self {
            api_key: None,
            base_url: None,
            cache_dir: None,
            cache_ttl_secs: 86_400,
            delta_sync: false,
        }
    }
}

/// OSV-specific configuration.
///
/// OSV is intentionally keyless (per their FAQ), so there is no
/// `api_key` field. The conservative `max_rps` default of 10 sits well
/// under OSV's documented ~25 QPS fair-use cap to leave headroom for
/// their hidden adaptive throttling.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OsvConfig {
    /// Override the OSV endpoint base URL. Used by the integration
    /// test suite to point at an `httpmock` server. Defaults to
    /// `https://api.osv.dev`.
    pub base_url: Option<String>,
    /// Override the cache directory. Defaults to
    /// `$XDG_CACHE_HOME/scorchkit/cve-osv` (or
    /// `$HOME/.cache/scorchkit/cve-osv`, or `./cve-osv-cache` if
    /// neither environment variable is set). Distinct from the NVD
    /// cache to prevent cross-contamination.
    pub cache_dir: Option<PathBuf>,
    /// Cache TTL in seconds. Default: 86400 (24h). Negative caching
    /// uses the same TTL — empty result sets and unmapped CPEs are
    /// persisted.
    pub cache_ttl_secs: u64,
    /// Maximum requests per second. Default: 10 (well under OSV's
    /// ~25 QPS fair-use cap).
    pub max_rps: u32,
}

impl Default for OsvConfig {
    fn default() -> Self {
        Self { base_url: None, cache_dir: None, cache_ttl_secs: 86_400, max_rps: 10 }
    }
}

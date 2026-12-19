use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Top-level application configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct AppConfig {
    /// Authorization context for every scan effect started from this configuration.
    ///
    /// Scans fail closed when this is absent. Callers embedding `ScorchKit` may
    /// instead supply an engagement explicitly through
    /// the `ScorchKit` `Engine::for_engagement` composition facade.
    #[serde(default)]
    pub engagement: Option<crate::engine::policy::Engagement>,
    pub scan: ScanConfig,
    pub auth: AuthConfig,
    /// Authenticated, schema-driven application DAST configuration.
    #[serde(default)]
    pub dast: DastConfig,
    /// Approved, digest-pinned Nuclei application-template runtime.
    #[serde(default)]
    pub nuclei: NucleiConfig,
    pub tools: ToolsConfig,
    /// Reproducible static-analysis configuration.
    #[serde(default)]
    pub sast: SastConfig,
    /// Offline application supply-chain scanner and provider-cache configuration.
    #[serde(default)]
    pub supply_chain: SupplyChainConfig,
    pub ai: AiConfig,
    /// Exact provider-neutral model-role bindings and evaluation evidence.
    #[serde(default)]
    pub model_analysis: crate::model_analysis::ModelAnalysisConfig,
    pub report: ReportConfig,
    pub database: DatabaseConfig,
    /// Optional bearer-authenticated loopback control API.
    #[serde(default)]
    pub control_api: crate::control_api::ControlApiConfig,
    /// Optional authenticated multi-user team-service profile.
    #[cfg(feature = "team")]
    #[serde(default)]
    pub team: Option<crate::team::TeamServiceConfig>,
    /// Explicit digest-bound isolated extension registrations.
    #[serde(default)]
    pub extensions: crate::extension::ExtensionConfig,
    /// Local and authenticated remote MCP transport configuration.
    #[serde(default)]
    pub mcp: crate::mcp::McpConfig,
    /// Custom wordlist paths for brute-force and enumeration modules.
    #[serde(default)]
    pub wordlists: WordlistConfig,
    /// Lifecycle hooks for scan extensibility.
    #[serde(default)]
    pub hooks: HookConfig,
    /// Webhook endpoints for scan lifecycle notifications.
    #[serde(default)]
    pub webhooks: Vec<crate::runner::hooks::WebhookConfig>,
    /// JSONL audit-log sink for scan-lifecycle events.
    #[serde(default)]
    pub audit_log: AuditLogConfig,
    /// CVE backend configuration (NVD or mock).
    #[serde(default)]
    pub cve: super::cve::CveConfig,
    /// Credentials for authenticated network scanning (SSH, SMB, SNMP,
    /// Kerberos). Defaults to all-`None` so scans run unauthenticated
    /// unless opted in. See
    /// [`crate::network_credentials::NetworkCredentials`] for
    /// the env-var precedence contract.
    #[serde(default)]
    pub network_credentials: crate::engine::network_credentials::NetworkCredentials,
    /// Cloud-API credentials — AWS profile / role / region, GCP
    /// service-account path and project, Azure subscription and
    /// tenant, Kubernetes context. Defaults to all-`None` so cloud
    /// scans use the underlying SDK / tool defaults (AWS CLI profile,
    /// `gcloud` ADC, `kubectl` current context) unless explicitly
    /// configured. See
    /// [`crate::cloud_credentials::CloudCredentials`] for the
    /// env-var precedence contract. Shipped in WORK-150.
    #[cfg(feature = "cloud")]
    #[serde(default)]
    pub cloud: crate::engine::cloud_credentials::CloudCredentials,
}

/// Configuration for the built-in JSONL audit-log event subscriber.
///
/// Disabled by default. When `enabled` is true and `path` is `Some`, the
/// orchestrator wires an audit-log handler that appends every published
/// [`scorchkit_core::events::ScanEvent`] to the file
/// as one JSON record per line.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AuditLogConfig {
    /// Turn the audit-log sink on. Defaults to `false`.
    pub enabled: bool,
    /// Destination file. Opened in append+create mode. Parent directory must exist.
    pub path: Option<PathBuf>,
}

/// Database connection configuration for persistent storage.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    /// `PostgreSQL` connection URL (e.g., `postgresql://user:pass@localhost/scorchkit`).
    /// If `None`, storage features are disabled.
    pub url: Option<String>,
    /// Maximum number of connections in the pool.
    pub max_connections: u32,
    /// Run migrations automatically on startup.
    pub migrate_on_startup: bool,
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DatabaseConfig")
            .field("url", &self.url.as_ref().map(|_| "<configured>"))
            .field("max_connections", &self.max_connections)
            .field("migrate_on_startup", &self.migrate_on_startup)
            .finish()
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self { url: None, max_connections: 5, migrate_on_startup: true }
    }
}

/// Scan behavior configuration.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    /// Global scan timeout in seconds.
    pub timeout_seconds: u64,
    /// Max modules to run concurrently.
    pub max_concurrent_modules: usize,
    /// HTTP User-Agent string.
    pub user_agent: String,
    /// Follow HTTP redirects.
    pub follow_redirects: bool,
    /// Maximum number of redirects to follow.
    pub max_redirects: usize,
    /// Additional headers to send with every request.
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Max requests per second (0 = unlimited).
    pub rate_limit: u32,
    /// Scan profile: quick, standard, thorough.
    pub profile: String,
    /// HTTP/HTTPS proxy URL (e.g., <http://127.0.0.1:8080> for Burp).
    pub proxy: Option<String>,
    /// Scope: only scan URLs matching these patterns (glob). Empty = target domain only.
    #[serde(default)]
    pub scope_include: Vec<String>,
    /// Exclude URLs matching these patterns from scanning.
    #[serde(default)]
    pub scope_exclude: Vec<String>,
    /// Directory containing plugin definition files (.toml).
    pub plugins_dir: Option<PathBuf>,
    /// Directory containing YAML rule definition files (.yaml/.yml).
    pub rules_dir: Option<PathBuf>,
    /// Skip TLS certificate verification (for self-signed certs in local dev).
    #[serde(default)]
    pub insecure: bool,
}

impl fmt::Debug for ScanConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut header_names: Vec<_> = self.headers.keys().collect();
        header_names.sort_unstable();
        formatter
            .debug_struct("ScanConfig")
            .field("timeout_seconds", &self.timeout_seconds)
            .field("max_concurrent_modules", &self.max_concurrent_modules)
            .field("user_agent", &self.user_agent)
            .field("follow_redirects", &self.follow_redirects)
            .field("max_redirects", &self.max_redirects)
            .field("header_names", &header_names)
            .field("rate_limit", &self.rate_limit)
            .field("profile", &self.profile)
            .field("proxy", &self.proxy.as_ref().map(|_| "<configured>"))
            .field("scope_include", &self.scope_include)
            .field("scope_exclude", &self.scope_exclude)
            .field("plugins_dir", &self.plugins_dir)
            .field("rules_dir", &self.rules_dir)
            .field("insecure", &self.insecure)
            .finish()
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            timeout_seconds: 300,
            max_concurrent_modules: 4,
            user_agent: format!("ScorchKit/{}", env!("CARGO_PKG_VERSION")),
            follow_redirects: true,
            max_redirects: 10,
            headers: HashMap::new(),
            rate_limit: 0,
            profile: "standard".to_string(),
            proxy: None,
            scope_include: Vec::new(),
            scope_exclude: Vec::new(),
            plugins_dir: None,
            rules_dir: None,
            insecure: false,
        }
    }
}

/// Authentication configuration for scanning behind login.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct AuthConfig {
    /// Bearer token for Authorization header.
    pub bearer_token: Option<String>,
    /// Raw cookie string to send with requests.
    pub cookies: Option<String>,
    /// Basic auth username.
    pub username: Option<String>,
    /// Basic auth password.
    pub password: Option<String>,
    /// Custom auth header name and value.
    pub custom_header: Option<String>,
    /// Custom auth header value.
    pub custom_header_value: Option<String>,
}

/// Authentication verification used for every named application DAST persona.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DastVerificationConfig {
    /// Same-origin URL used to prove the authenticated state.
    pub url: String,
    /// HTTP status expected from the authenticated verification request.
    pub expected_status: u16,
    /// Response regex that proves the user is logged in.
    pub logged_in_regex: String,
    /// Response regex that proves the user is logged out.
    pub logged_out_regex: String,
    /// Maximum tolerated logged-out observations before coverage fails.
    pub max_logged_out: u64,
}

impl Default for DastVerificationConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            expected_status: 200,
            logged_in_regex: String::new(),
            logged_out_regex: String::new(),
            max_logged_out: 0,
        }
    }
}

/// One named DAST authentication persona. Secret fields are environment references only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DastPersonaConfig {
    /// Pre-issued header or bearer token supplied through a clean process environment.
    Header { header_name: String, value_env: String, verification: DastVerificationConfig },
    /// Browser-based login with ZAP auto-detection and explicit verification.
    Browser {
        login_url: String,
        username_env: String,
        password_env: String,
        verification: DastVerificationConfig,
    },
}

/// Bounded OWASP ZAP Automation Framework configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DastConfig {
    /// Stable persona definitions selected by public requests.
    pub personas: BTreeMap<String, DastPersonaConfig>,
    /// Maximum named plus anonymous personas in one request.
    pub persona_limit_count: usize,
    /// Maximum accepted bytes for one local schema.
    pub schema_limit_bytes: usize,
    /// Maximum accepted schema count in one request.
    pub schema_limit_count: usize,
    /// Maximum captured ZAP stdout or stderr bytes.
    pub output_limit_bytes: usize,
    /// Maximum aggregate regular-file bytes in one persona workspace.
    pub artifact_limit_bytes: u64,
    /// Maximum filesystem entries in one persona workspace.
    pub artifact_limit_files: u64,
    /// Complete persona-process timeout in seconds.
    pub timeout_seconds: u64,
    /// Traditional spider duration in minutes.
    pub spider_minutes: u64,
    /// Client Spider duration in minutes.
    pub client_spider_minutes: u64,
    /// Active scan duration in minutes.
    pub active_scan_minutes: u64,
    /// Maximum Client Spider depth.
    pub client_spider_depth: u64,
    /// Maximum children per Client Spider node.
    pub client_spider_children: u64,
    /// Reviewed headless browser ID used by browser auth and Client Spider.
    pub browser_id: String,
}

impl Default for DastConfig {
    fn default() -> Self {
        Self {
            personas: BTreeMap::new(),
            persona_limit_count: 16,
            schema_limit_bytes: 8 * 1024 * 1024,
            schema_limit_count: 16,
            output_limit_bytes: 8 * 1024 * 1024,
            artifact_limit_bytes: 512 * 1024 * 1024,
            artifact_limit_files: 20_000,
            timeout_seconds: 30 * 60,
            spider_minutes: 5,
            client_spider_minutes: 10,
            active_scan_minutes: 20,
            client_spider_depth: 10,
            client_spider_children: 100,
            browser_id: "chrome-headless".to_string(),
        }
    }
}

/// Bounded trusted Nuclei collection and execution configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NucleiConfig {
    /// Path to one `scorchkit.nuclei-collection/v1` JSON manifest.
    pub collection_manifest: Option<PathBuf>,
    /// Maximum accepted manifest bytes.
    pub manifest_limit_bytes: usize,
    /// Maximum accepted certificate bytes.
    pub certificate_limit_bytes: usize,
    /// Maximum accepted bytes for one template.
    pub template_limit_bytes: usize,
    /// Maximum approved templates in one collection.
    pub template_limit_count: usize,
    /// Maximum captured bytes for each Nuclei output stream.
    pub output_limit_bytes: usize,
    /// Maximum aggregate regular-file bytes in the owned workspace.
    pub artifact_limit_bytes: u64,
    /// Maximum filesystem entries in the owned workspace.
    pub artifact_limit_files: u64,
    /// Complete validation or scan process timeout in seconds.
    pub timeout_seconds: u64,
    /// Maximum HTTP requests per second.
    pub rate_limit_per_second: u64,
    /// Maximum templates executed concurrently.
    pub concurrency: usize,
    /// Per-request timeout passed to Nuclei in seconds.
    pub request_timeout_seconds: u64,
}

impl Default for NucleiConfig {
    fn default() -> Self {
        Self {
            collection_manifest: None,
            manifest_limit_bytes: 1024 * 1024,
            certificate_limit_bytes: 64 * 1024,
            template_limit_bytes: 1024 * 1024,
            template_limit_count: 256,
            output_limit_bytes: 8 * 1024 * 1024,
            artifact_limit_bytes: 64 * 1024 * 1024,
            artifact_limit_files: 1024,
            timeout_seconds: 10 * 60,
            rate_limit_per_second: 20,
            concurrency: 4,
            request_timeout_seconds: 10,
        }
    }
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthConfig")
            .field("bearer_token", &self.bearer_token.as_ref().map(|_| "***"))
            .field("cookies", &self.cookies.as_ref().map(|_| "***"))
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("custom_header", &self.custom_header)
            .field("custom_header_value", &self.custom_header_value.as_ref().map(|_| "***"))
            .finish()
    }
}

/// External tool path overrides.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct ToolsConfig {
    // Network
    pub nmap: Option<String>,
    // Web scanners
    pub nikto: Option<String>,
    pub nuclei: Option<String>,
    pub zap: Option<String>,
    pub chromedriver: Option<String>,
    pub geckodriver: Option<String>,
    pub wpscan: Option<String>,
    pub droopescan: Option<String>,
    // Injection
    pub sqlmap: Option<String>,
    pub dalfox: Option<String>,
    // Discovery
    pub feroxbuster: Option<String>,
    pub ffuf: Option<String>,
    pub arjun: Option<String>,
    pub cewl: Option<String>,
    // TLS
    pub sslyze: Option<String>,
    pub testssl: Option<String>,
    // Subdomain
    pub amass: Option<String>,
    pub subfinder: Option<String>,
    // HTTP
    pub httpx: Option<String>,
    // OSINT
    pub theharvester: Option<String>,
    // WAF
    pub wafw00f: Option<String>,
    // Credentials
    pub hydra: Option<String>,
    // Exploit
    pub msfconsole: Option<String>,
    // Application supply-chain
    pub syft: Option<String>,
    pub osv_scanner: Option<String>,
    pub grype: Option<String>,
    pub trivy: Option<String>,
}

/// Offline application supply-chain configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SupplyChainConfig {
    /// Root containing immutable provider snapshots and per-run owned state.
    pub cache_root: PathBuf,
    /// Maximum retained SBOM or individual scanner report size.
    pub artifact_limit_bytes: usize,
    /// Maximum bytes accepted from one response and from the complete provider refresh.
    pub provider_download_limit_bytes: usize,
    /// Maximum age for an OSV snapshot.
    pub osv_maximum_age_seconds: u64,
    /// Maximum age for a Grype snapshot.
    pub grype_maximum_age_seconds: u64,
    /// Maximum age for a Trivy snapshot.
    pub trivy_maximum_age_seconds: u64,
}

impl Default for SupplyChainConfig {
    fn default() -> Self {
        Self {
            cache_root: PathBuf::from(".scorchkit/cache/supply-chain"),
            artifact_limit_bytes: 64 * 1024 * 1024,
            provider_download_limit_bytes: 1024 * 1024 * 1024,
            osv_maximum_age_seconds: 24 * 60 * 60,
            grype_maximum_age_seconds: 5 * 24 * 60 * 60,
            trivy_maximum_age_seconds: 24 * 60 * 60,
        }
    }
}

/// Reproducible static-analysis configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SastConfig {
    /// Semgrep rule-pack selection.
    pub semgrep: SemgrepConfig,
}

/// Semgrep rule source. The default uses the rule pack embedded in `ScorchKit`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SemgrepConfig {
    /// Absolute local rule file. Requires `local_rule_sha256`.
    pub local_rule_file: Option<PathBuf>,
    /// Expected lowercase SHA-256 for `local_rule_file`.
    pub local_rule_sha256: Option<String>,
}

impl ToolsConfig {
    /// Get the binary path for a tool, falling back to the tool name (PATH lookup).
    #[must_use]
    pub fn get_path(&self, tool: &str) -> String {
        let override_path = match tool {
            "nmap" => &self.nmap,
            "nikto" => &self.nikto,
            "nuclei" => &self.nuclei,
            "zap.sh" => &self.zap,
            "chromedriver" => &self.chromedriver,
            "geckodriver" => &self.geckodriver,
            "wpscan" => &self.wpscan,
            "droopescan" => &self.droopescan,
            "sqlmap" => &self.sqlmap,
            "dalfox" => &self.dalfox,
            "feroxbuster" => &self.feroxbuster,
            "ffuf" => &self.ffuf,
            "arjun" => &self.arjun,
            "cewl" => &self.cewl,
            "sslyze" => &self.sslyze,
            "testssl.sh" | "testssl" => &self.testssl,
            "amass" => &self.amass,
            "subfinder" => &self.subfinder,
            "httpx" => &self.httpx,
            "theHarvester" | "theharvester" => &self.theharvester,
            "wafw00f" => &self.wafw00f,
            "hydra" => &self.hydra,
            "msfconsole" => &self.msfconsole,
            "syft" => &self.syft,
            "osv-scanner" => &self.osv_scanner,
            "grype" => &self.grype,
            "trivy" => &self.trivy,
            _ => &None,
        };
        override_path.as_deref().unwrap_or(tool).to_string()
    }
}

/// Supported AI host adapters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    /// Host-managed review without a built-in inference process.
    #[default]
    Disabled,
    /// Compatibility adapter for the Claude CLI.
    Claude,
}

impl AiProviderKind {
    /// Default executable name for this adapter.
    #[must_use]
    pub const fn default_binary(self) -> &'static str {
        match self {
            Self::Disabled => "",
            Self::Claude => "claude",
        }
    }
}

/// AI analysis configuration.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AiConfig {
    pub enabled: bool,
    pub provider: AiProviderKind,
    /// Optional executable override. Defaults to the selected provider's CLI.
    pub binary: Option<String>,
    /// Optional provider model override. `None` uses the CLI's configured default.
    pub model: Option<String>,
    /// Optional Claude CLI cost ceiling. Ignored by other adapters.
    pub max_budget_usd: Option<f64>,
    pub auto_analyze: bool,
}

impl AiConfig {
    /// Executable selected for the configured provider.
    #[must_use]
    pub fn resolved_binary(&self) -> &str {
        self.binary.as_deref().unwrap_or_else(|| self.provider.default_binary())
    }
}

impl<'de> Deserialize<'de> for AiConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct WireConfig {
            enabled: bool,
            provider: Option<String>,
            binary: Option<String>,
            model: Option<String>,
            max_budget_usd: Option<f64>,
            auto_analyze: bool,
            claude_binary: Option<String>,
        }

        let wire = WireConfig::deserialize(deserializer)?;
        let migration = "Retired or ambiguous AI configuration. Remove [ai] for host-managed review or explicitly set provider = \"claude\" and enabled = true with a compatible binary.";
        for binary in wire.binary.iter().chain(&wire.claude_binary) {
            let name =
                binary.trim().rsplit(['/', '\\']).next().unwrap_or_default().to_ascii_lowercase();
            if matches!(name.as_str(), "codex" | "codex.exe" | "codex.cmd" | "codex.ps1") {
                return Err(serde::de::Error::custom(migration));
            }
        }
        let provider = match wire.provider.as_deref() {
            Some("claude") => AiProviderKind::Claude,
            None if wire.claude_binary.is_some() => AiProviderKind::Claude,
            None | Some("disabled")
                if !wire.enabled
                    && !wire.auto_analyze
                    && wire.binary.is_none()
                    && wire.claude_binary.is_none()
                    && wire.model.is_none() =>
            {
                AiProviderKind::Disabled
            }
            _ => return Err(serde::de::Error::custom(migration)),
        };
        Ok(Self {
            enabled: wire.enabled,
            provider,
            binary: wire.binary.or(wire.claude_binary),
            model: wire.model,
            max_budget_usd: wire.max_budget_usd,
            auto_analyze: wire.auto_analyze,
        })
    }
}

/// Report output configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ReportConfig {
    pub output_dir: PathBuf,
    pub include_evidence: bool,
    pub include_remediation: bool,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            output_dir: PathBuf::from("./reports"),
            include_evidence: true,
            include_remediation: true,
        }
    }
}

/// Configuration for scan lifecycle hooks.
///
/// Typed processors and legacy compatibility scripts that fire at scan lifecycle points.
/// Processor output is validated as a proposal and never replaces scanner evidence.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HookConfig {
    /// Explicit versioned typed lifecycle processors.
    #[serde(default)]
    pub processors: Vec<crate::run_pipeline::RunProcessorConfig>,
    /// Legacy scripts run before scanning. They may only propose a narrower module selection.
    #[serde(default)]
    pub pre_scan: Vec<PathBuf>,
    /// Legacy scripts run after each module. Their output becomes a non-destructive proposal.
    #[serde(default)]
    pub post_module: Vec<PathBuf>,
    /// Legacy scripts run after all modules. Non-empty output records completion metadata.
    #[serde(default)]
    pub post_scan: Vec<PathBuf>,
    /// Maximum time in seconds to wait for each hook script. Default: 30.
    pub timeout_seconds: u64,
    /// If true, hook failures log a warning but don't block the scan. Default: true.
    pub fail_open: bool,
}

impl Default for HookConfig {
    fn default() -> Self {
        Self {
            processors: Vec::new(),
            pre_scan: Vec::new(),
            post_module: Vec::new(),
            post_scan: Vec::new(),
            timeout_seconds: 30,
            fail_open: true,
        }
    }
}

impl HookConfig {
    /// Whether no lifecycle script is configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.processors.is_empty()
            && self.pre_scan.is_empty()
            && self.post_module.is_empty()
            && self.post_scan.is_empty()
    }

    /// Validate explicit processor uniqueness and legacy scalar bounds.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid processor contracts, duplicate identities or phase orders,
    /// empty legacy paths, or excessive processor/time bounds.
    pub fn validate(&self) -> Result<(), String> {
        use std::collections::BTreeSet;

        let total = self
            .processors
            .len()
            .saturating_add(self.pre_scan.len())
            .saturating_add(self.post_module.len())
            .saturating_add(self.post_scan.len());
        if total > scorchkit_core::run_pipeline::MAX_RUN_PROCESSORS {
            return Err(format!(
                "run processor count exceeds {}",
                scorchkit_core::run_pipeline::MAX_RUN_PROCESSORS
            ));
        }
        if !(1..=300).contains(&self.timeout_seconds) {
            return Err("legacy hook timeout_seconds must be 1-300".into());
        }
        if self
            .pre_scan
            .iter()
            .chain(&self.post_module)
            .chain(&self.post_scan)
            .any(|path| path.as_os_str().is_empty())
        {
            return Err("legacy hook path must not be empty".into());
        }
        let mut ids = BTreeSet::new();
        let mut positions = BTreeSet::new();
        for processor in &self.processors {
            let contract = processor.contract()?;
            if !ids.insert(contract.id.clone()) {
                return Err(format!("duplicate run processor id '{}'", contract.id));
            }
            if !positions.insert((contract.phase, contract.order)) {
                return Err(format!(
                    "duplicate run processor order {} in phase {:?}",
                    contract.order, contract.phase
                ));
            }
        }
        Ok(())
    }
}

/// Custom wordlist paths for brute-force and enumeration modules.
///
/// When a path is set, the corresponding module reads lines from that file
/// instead of using its built-in default wordlist. Paths that don't exist
/// cause a warning and fall back to built-in defaults.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WordlistConfig {
    /// Wordlist for directory brute-force (used by discovery, feroxbuster, ffuf, gobuster).
    pub directory: Option<PathBuf>,
    /// Wordlist for subdomain enumeration (one prefix per line).
    pub subdomain: Option<PathBuf>,
    /// Wordlist for virtual host discovery (one prefix per line).
    pub vhost: Option<PathBuf>,
    /// Wordlist for parameter fuzzing (one parameter name per line).
    pub params: Option<PathBuf>,
}

/// Load a wordlist from a file, returning one entry per non-empty, non-comment line.
///
/// Lines starting with `#` are treated as comments and skipped.
/// Leading/trailing whitespace is trimmed from each line.
///
/// # Errors
///
/// Returns an error if the file cannot be read.
pub fn load_wordlist(path: &std::path::Path) -> crate::engine::error::Result<Vec<String>> {
    let content = std::fs::read_to_string(path).map_err(|e| {
        crate::engine::error::ScorchError::Config(format!(
            "failed to read wordlist {}: {e}",
            path.display()
        ))
    })?;
    Ok(content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(String::from)
        .collect())
}

impl AppConfig {
    /// Load application configuration from an optional TOML file path.
    ///
    /// # Errors
    ///
    /// Returns an error if the config file cannot be read or contains invalid TOML.
    pub fn load(path: Option<&std::path::Path>) -> crate::engine::error::Result<Self> {
        let current_dir = std::env::current_dir().map_err(|error| {
            crate::engine::error::ScorchError::Config(format!(
                "failed to resolve current directory for config discovery: {error}"
            ))
        })?;
        let Some(path) = select_config_path(path, &current_dir)? else {
            return Ok(Self::default());
        };
        let content = std::fs::read_to_string(&path).map_err(|e| {
            crate::engine::error::ScorchError::Config(format!(
                "failed to read config file {}: {e}",
                path.display()
            ))
        })?;
        toml::from_str(&content).map_err(|e| {
            crate::engine::error::ScorchError::Config(format!(
                "failed to parse config file {}: {e}",
                path.display()
            ))
        })
    }

    /// Serialize the default configuration as a TOML string.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization to TOML fails.
    pub fn default_toml() -> crate::engine::error::Result<String> {
        toml::to_string_pretty(&Self::default()).map_err(|e| {
            crate::engine::error::ScorchError::Config(format!("failed to serialize config: {e}"))
        })
    }
}

fn select_config_path(
    explicit: Option<&std::path::Path>,
    current_dir: &std::path::Path,
) -> crate::engine::error::Result<Option<std::path::PathBuf>> {
    if let Some(path) = explicit {
        if !path.is_file() {
            return Err(crate::engine::error::ScorchError::Config(format!(
                "config file '{}' does not exist or is not a regular file",
                path.display()
            )));
        }
        return Ok(Some(path.to_path_buf()));
    }

    for filename in ["scorchkit.toml", "config.toml"] {
        let candidate = current_dir.join(filename);
        if candidate.is_file() {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

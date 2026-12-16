//! Code scanning context — path-based alternative to `ScanContext`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::config::AppConfig;
use crate::runner::subprocess::{SystemToolExecutor, ToolExecutor, ToolInvocation, ToolOutput};

use super::error::Result;
use super::events::{EventBus, ScanEvent};
use super::policy::{AuthorizationDecision, Capability, EffectClass, PolicyTarget};
use super::shared_data::SharedData;

/// Known manifest filenames and their associated languages.
const MANIFEST_MAP: &[(&str, &str)] = &[
    ("Cargo.toml", "rust"),
    ("Cargo.lock", "rust"),
    ("package.json", "javascript"),
    ("package-lock.json", "javascript"),
    ("yarn.lock", "javascript"),
    ("pnpm-lock.yaml", "javascript"),
    ("go.mod", "go"),
    ("go.sum", "go"),
    ("requirements.txt", "python"),
    ("poetry.lock", "python"),
    ("Pipfile.lock", "python"),
    ("pyproject.toml", "python"),
    ("pom.xml", "java"),
    ("build.gradle", "java"),
    ("Gemfile.lock", "ruby"),
    ("Gemfile", "ruby"),
    ("composer.lock", "php"),
    ("composer.json", "php"),
    ("Dockerfile", "docker"),
    ("Dockerfile", "dockerfile"),
    ("docker-compose.yml", "yaml"),
    ("docker-compose.yaml", "yaml"),
    ("Chart.yaml", "yaml"),
    ("kustomization.yaml", "kubernetes"),
    ("kustomization.yml", "kubernetes"),
    ("foundry.toml", "solidity"),
    ("hardhat.config.js", "solidity"),
];

const LANGUAGE_ORDER: &[&str] = &[
    "rust",
    "javascript",
    "typescript",
    "go",
    "python",
    "java",
    "ruby",
    "php",
    "solidity",
    "terraform",
    "hcl",
    "yaml",
    "kubernetes",
    "docker",
    "dockerfile",
    "json",
    "c",
    "cpp",
    "csharp",
    "kotlin",
    "swift",
    "shell",
    "scala",
    "lua",
    "perl",
    "r",
    "dart",
];

const MAX_DISCOVERY_ENTRIES: usize = 200_000;
const DISCOVERY_SKIP_DIRECTORIES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "vendor",
    "dist",
    "build",
    ".gradle",
];

/// Shared context passed to every code scanning module.
#[derive(Clone, Debug)]
pub struct CodeContext {
    /// Root directory or file to scan.
    pub path: PathBuf,
    /// Detected or user-specified primary language.
    pub language: Option<String>,
    /// All explicitly selected or recursively detected project languages.
    pub languages: Vec<String>,
    /// Discovered manifest files in the bounded project tree.
    pub manifests: Vec<PathBuf>,
    /// Application configuration.
    pub config: Arc<AppConfig>,
    /// Shared data store for inter-module communication.
    pub shared_data: Arc<SharedData>,
    /// In-process event bus for scan lifecycle events.
    pub events: EventBus,
    /// External-process boundary used by tool-backed code modules.
    tool_executor: Arc<dyn ToolExecutor>,
    /// Opaque proof that the context was created by the policy-gated engine.
    authorization: Vec<AuthorizationDecision>,
}

impl CodeContext {
    /// Build the proposal ceiling from the exact grants already sealed into this context.
    pub(crate) fn run_pipeline_authority<I, S>(
        &self,
        modules: I,
    ) -> scorchkit_core::run_pipeline::RunAuthority
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let target = PolicyTarget::Code(self.path.clone());
        let capabilities: BTreeSet<_> = self
            .authorization
            .iter()
            .filter(|decision| decision.allowed && decision.target == target)
            .map(|decision| decision.capability)
            .collect();
        scorchkit_core::run_pipeline::RunAuthority {
            target,
            modules: modules.into_iter().map(Into::into).collect(),
            credential_use: capabilities.contains(&Capability::CredentialUse),
            capabilities,
            max_effect: EffectClass::Passive,
        }
    }

    /// Create a new code context, auto-detecting language and manifests.
    #[must_use]
    pub(crate) fn new(
        path: PathBuf,
        language: Option<String>,
        config: Arc<AppConfig>,
        authorization: Vec<AuthorizationDecision>,
    ) -> Self {
        let manifests = discover_manifests(&path);
        let languages = language.map_or_else(|| detect_languages(&path), |value| vec![value]);
        let detected_language = languages.first().cloned();
        Self {
            path,
            language: detected_language,
            languages,
            manifests,
            config,
            shared_data: Arc::new(SharedData::new()),
            events: EventBus::default(),
            tool_executor: Arc::new(SystemToolExecutor),
            authorization,
        }
    }

    /// Replace the production process executor, primarily for contract tests.
    #[must_use]
    pub fn with_tool_executor(mut self, tool_executor: Arc<dyn ToolExecutor>) -> Self {
        self.tool_executor = tool_executor;
        self
    }

    /// Execute an external tool and require a successful exit status.
    ///
    /// # Errors
    ///
    /// Returns executor errors for resolution, spawn, exit, timeout, or output limits.
    pub async fn run_tool(
        &self,
        tool_name: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<ToolOutput> {
        self.run_invocation(ToolInvocation::strict(tool_name, args, timeout)).await
    }

    /// Execute an external tool while accepting normal non-zero finding exits.
    ///
    /// # Errors
    ///
    /// Returns executor errors for resolution, spawn, timeout, or output limits.
    pub async fn run_tool_lenient(
        &self,
        tool_name: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<ToolOutput> {
        self.run_invocation(ToolInvocation::lenient(tool_name, args, timeout)).await
    }

    /// Execute a fully owned external-tool invocation after the code-tool authorization check.
    ///
    /// File-producing and multi-step adapters use this seam to set working directories and other
    /// bounded invocation fields without gaining access to the underlying executor.
    pub(crate) async fn run_invocation(&self, invocation: ToolInvocation) -> Result<ToolOutput> {
        self.require_tool_authorization()?;
        self.events.publish(ScanEvent::Custom {
            kind: "effect.subprocess_started".to_string(),
            data: serde_json::json!({
                "target": self.path,
                "program": crate::engine::observation::redact_text(&invocation.program),
                "capability": "external-tool",
                "effect": "passive",
            }),
        });
        self.tool_executor.execute(invocation).await
    }

    /// Execute an authorized lifecycle processor with owned input and an exact stream ceiling.
    pub(crate) async fn run_pipeline_processor(
        &self,
        tool_name: &str,
        stdin: &[u8],
        timeout: Duration,
        output_limit_bytes: usize,
    ) -> Result<ToolOutput> {
        self.run_invocation(
            ToolInvocation::strict(tool_name, &[], timeout)
                .with_stdin(stdin)
                .with_output_limit(output_limit_bytes),
        )
        .await
    }

    /// Execute a passive code-family compatibility tool that consumes ambient credentials.
    ///
    /// # Errors
    ///
    /// Returns an authorization error unless the context carries exact external-tool and
    /// credential-use grants for the canonical code target.
    pub(crate) async fn run_credential_tool_lenient(
        &self,
        tool_name: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<ToolOutput> {
        self.require_tool_authorization()?;
        self.require_credential_authorization()?;
        self.tool_executor.execute(ToolInvocation::lenient(tool_name, args, timeout)).await
    }

    fn require_tool_authorization(&self) -> Result<()> {
        let target = PolicyTarget::Code(self.path.clone());
        if self.authorization.iter().any(|decision| {
            super::policy::decision_grants_exactly(
                decision,
                &target,
                Capability::ExternalTool,
                EffectClass::Passive,
            )
        }) {
            return Ok(());
        }
        Err(crate::engine::error::ScorchError::Config(format!(
            "code tool denied: context has no ExternalTool/Passive grant for {target}"
        )))
    }

    fn require_credential_authorization(&self) -> Result<()> {
        let target = PolicyTarget::Code(self.path.clone());
        if self.authorization.iter().any(|decision| {
            super::policy::decision_grants_exactly(
                decision,
                &target,
                Capability::CredentialUse,
                EffectClass::Passive,
            )
        }) {
            return Ok(());
        }
        Err(crate::engine::error::ScorchError::Config(format!(
            "credential-bearing code tool denied: context has no CredentialUse/Passive grant for {target}"
        )))
    }
}

/// Detect the primary language from manifests, source files, and application deployment files.
#[must_use]
pub fn detect_language(path: &Path) -> Option<String> {
    detect_languages(path).into_iter().next()
}

/// Detect every language represented by the bounded project tree, preserving stable order.
#[must_use]
pub fn detect_languages(path: &Path) -> Vec<String> {
    let files = discover_project_files(path);
    let mut detected = std::collections::BTreeSet::new();
    for file in &files {
        let name = file.file_name().and_then(std::ffi::OsStr::to_str).unwrap_or_default();
        let mut is_known_manifest = false;
        for &(manifest, language) in MANIFEST_MAP {
            if name == manifest {
                is_known_manifest = true;
                detected.insert(language);
            }
        }
        if !is_known_manifest {
            for language in source_languages(file) {
                detected.insert(language);
            }
        }
    }

    let mut languages: Vec<String> = LANGUAGE_ORDER
        .iter()
        .filter(|language| detected.contains(**language))
        .map(|language| (*language).to_string())
        .collect();
    languages.extend(
        detected
            .iter()
            .filter(|language| !LANGUAGE_ORDER.contains(language))
            .map(|language| (*language).to_string()),
    );
    languages
}

/// Discover known manifest files in the bounded project tree.
#[must_use]
pub fn discover_manifests(path: &Path) -> Vec<PathBuf> {
    discover_project_files(path)
        .into_iter()
        .filter(|candidate| {
            candidate
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| MANIFEST_MAP.iter().any(|(manifest, _)| name == *manifest))
        })
        .collect()
}

fn discover_project_files(path: &Path) -> Vec<PathBuf> {
    if path.is_file() {
        return vec![path.to_path_buf()];
    }
    if !path.is_dir() {
        return Vec::new();
    }

    let mut files = Vec::new();
    let mut pending = vec![path.to_path_buf()];
    let mut inspected_entries = 0;
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(directory) else {
            continue;
        };
        let mut entries: Vec<std::fs::DirEntry> =
            entries.filter_map(std::result::Result::ok).collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        let mut child_directories = Vec::new();
        for entry in entries {
            inspected_entries += 1;
            if inspected_entries > MAX_DISCOVERY_ENTRIES {
                return files;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if !DISCOVERY_SKIP_DIRECTORIES.contains(&name.as_ref()) {
                    child_directories.push(entry.path());
                }
            } else if file_type.is_file() {
                files.push(entry.path());
            }
        }
        pending.extend(child_directories.into_iter().rev());
    }
    files.sort();
    files
}

fn source_languages(path: &Path) -> &'static [&'static str] {
    let name = path.file_name().and_then(std::ffi::OsStr::to_str).unwrap_or_default();
    let lower_name = name.to_ascii_lowercase();
    if name == "Dockerfile" || lower_name.ends_with(".dockerfile") {
        return &["docker", "dockerfile"];
    }
    let extension =
        path.extension().and_then(std::ffi::OsStr::to_str).unwrap_or_default().to_ascii_lowercase();
    match extension.as_str() {
        "rs" => &["rust"],
        "js" | "jsx" | "mjs" | "cjs" => &["javascript"],
        "ts" | "tsx" | "mts" | "cts" => &["typescript"],
        "go" => &["go"],
        "py" | "pyw" => &["python"],
        "java" => &["java"],
        "rb" => &["ruby"],
        "php" | "phtml" => &["php"],
        "sol" => &["solidity"],
        "tf" | "tfvars" => &["terraform", "hcl"],
        "hcl" => &["hcl"],
        "yaml" | "yml" => &["yaml"],
        "json" => &["json"],
        "c" | "h" => &["c"],
        "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx" => &["cpp"],
        "cs" => &["csharp"],
        "kt" | "kts" => &["kotlin"],
        "swift" => &["swift"],
        "sh" | "bash" | "zsh" => &["shell"],
        "scala" => &["scala"],
        "lua" => &["lua"],
        "pl" | "pm" => &["perl"],
        "r" => &["r"],
        "dart" => &["dart"],
        _ => &[],
    }
}

//! Explicit policy-owned provider refresh outside scan-time execution.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::AppConfig;
use crate::engine::audit_log::subscribe_audit_log_if_enabled;
use crate::engine::error::{Result, ScorchError};
use crate::engine::events::{EventBus, ScanEvent};
use crate::engine::policy::{Capability, EffectClass, Engagement, PolicyTarget};
use crate::engine::policy_http::{build_service_client, download_to_staging, RedirectMode};
use crate::runner::subprocess::{SystemToolExecutor, ToolExecutor, ToolInvocation};

use super::adapters::{grype_config, version_output_matches};
use super::cache::{SnapshotArtifact, SnapshotManifest, SupplyChainSnapshotStore};
use super::orchestrator::GRYPE_VERSION;

const MAX_PROVIDER_DOWNLOADS: usize = 256;

/// Provider lifecycles supported by the policy-owned refresh operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SupplyChainProvider {
    Osv,
    Grype,
    /// Trivy remains explicit pre-provisioned local state until safe OCI import is implemented.
    Trivy,
}

impl SupplyChainProvider {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Osv => "osv",
            Self::Grype => "grype",
            Self::Trivy => "trivy",
        }
    }
}

/// One explicit provider artifact and its expected digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderDownload {
    pub url: Url,
    pub relative_path: PathBuf,
    pub sha256: String,
}

/// Complete, explicit refresh request. No scanner can derive or change these endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRefreshRequest {
    pub provider: SupplyChainProvider,
    pub snapshot_id: String,
    pub schema_version: String,
    pub downloads: Vec<ProviderDownload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_built_at: Option<UtcTimestamp>,
    /// Requested lifetime. Provider configuration is an absolute upper bound.
    pub maximum_age_seconds: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrypeDatabaseStatus {
    schema_version: String,
    path: PathBuf,
    valid: bool,
    #[serde(default)]
    error: Option<String>,
}

/// Refresh service bound to one engagement, cache root, and clean tool configuration.
#[derive(Debug)]
pub struct ProviderRefreshService {
    engagement: Arc<Engagement>,
    config: Arc<AppConfig>,
    snapshots: SupplyChainSnapshotStore,
    executor: Arc<dyn ToolExecutor>,
}

struct StagingCleanup {
    path: PathBuf,
    armed: bool,
}

impl StagingCleanup {
    const fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

impl ProviderRefreshService {
    #[must_use]
    pub fn new(
        engagement: Arc<Engagement>,
        config: Arc<AppConfig>,
        snapshots: SupplyChainSnapshotStore,
    ) -> Self {
        Self { engagement, config, snapshots, executor: Arc::new(SystemToolExecutor) }
    }

    /// Download, validate, optionally import, and atomically promote one provider snapshot.
    // JUSTIFICATION: Refresh is a single authorization and atomic-promotion transaction; keeping
    // its ordered staging, validation, import, and audit steps together preserves that boundary.
    #[allow(clippy::too_many_lines)]
    pub async fn refresh(
        &self,
        request: &ProviderRefreshRequest,
    ) -> Result<scorchkit_core::ProviderSnapshot> {
        validate_request(request)?;
        if request.provider == SupplyChainProvider::Trivy {
            return Err(ScorchError::Config(
                "Trivy provider refresh is unavailable; import a policy-owned pre-provisioned cache"
                    .to_string(),
            ));
        }
        let audit_events = EventBus::default();
        let _audit_log_handle =
            subscribe_audit_log_if_enabled(&self.config.audit_log, &audit_events);
        let local_state_decision = self.engagement.authorize(
            PolicyTarget::Code(self.snapshots.root().to_path_buf()),
            Capability::LocalState,
            EffectClass::Passive,
        );
        publish_authorization(&audit_events, "provider_cache_write", &local_state_decision);
        local_state_decision.require()?;

        let policy_maximum_age_seconds =
            provider_policy_maximum_age(&self.config, request.provider);
        let effective_maximum_age_seconds =
            request.maximum_age_seconds.min(policy_maximum_age_seconds);
        let stage = self.snapshots.create_staging(request.provider.id(), &request.snapshot_id)?;
        let mut staging_cleanup = StagingCleanup::new(stage.clone());
        create_private_directory(&stage.join("cache"))?;
        create_private_directory(&stage.join("downloads"))?;
        create_private_directory(&stage.join("work"))?;

        let mut total_downloaded_bytes = 0usize;
        for download in &request.downloads {
            let destination = stage.join(&download.relative_path);
            let parent = destination.parent().ok_or_else(|| {
                ScorchError::Config("provider download path has no parent".to_string())
            })?;
            fs::create_dir_all(parent)?;
            let provider_decision = self.engagement.authorize(
                PolicyTarget::Web(download.url.clone()),
                Capability::ProviderRefresh,
                EffectClass::Passive,
            );
            publish_authorization(&audit_events, "provider_download", &provider_decision);
            provider_decision.require()?;
            let client = build_service_client(
                Arc::clone(&self.engagement),
                &download.url,
                Capability::ProviderRefresh,
                EffectClass::Passive,
                &self.config.scan.user_agent,
                Duration::from_secs(self.config.scan.timeout_seconds),
                RedirectMode::Follow { max_redirects: 3 },
            )?;
            let downloaded = download_to_staging(
                &client,
                &download.url,
                &destination,
                self.config.supply_chain.provider_download_limit_bytes,
            )
            .await?;
            total_downloaded_bytes =
                total_downloaded_bytes.saturating_add(downloaded.bytes_written);
            if total_downloaded_bytes > self.config.supply_chain.provider_download_limit_bytes {
                return Err(ScorchError::ProviderDownloadLimit {
                    url: scorchkit_core::observation::redact_url(download.url.as_str()).0,
                    limit_bytes: self.config.supply_chain.provider_download_limit_bytes,
                });
            }
            if downloaded.sha256 != download.sha256.to_ascii_lowercase() {
                return Err(integrity_error(
                    request.provider,
                    format!("digest mismatch for {}", download.relative_path.display()),
                ));
            }
            validate_download_format(
                request.provider,
                &destination,
                self.config.supply_chain.provider_download_limit_bytes,
            )?;
        }

        if request.provider == SupplyChainProvider::Grype {
            self.import_grype_database(request, &stage, &audit_events).await?;
        }
        cleanup_refresh_state(&stage)?;
        let artifacts =
            inventory_artifacts(&stage, self.config.supply_chain.provider_download_limit_bytes)?;
        let manifest = SnapshotManifest {
            provider: request.provider.id().to_string(),
            snapshot_id: request.snapshot_id.clone(),
            schema_version: request.schema_version.clone(),
            consumer_relative_path: PathBuf::from("cache"),
            artifacts,
            upstream_built_at: request.upstream_built_at,
            checked_at: super::record_now()?,
            maximum_age_seconds: effective_maximum_age_seconds,
        };
        let snapshot = self.snapshots.promote(&stage, &manifest)?;
        staging_cleanup.disarm();
        audit_events.publish(ScanEvent::Custom {
            kind: "supply_chain.cache_promoted".to_string(),
            data: serde_json::json!({
                "provider": request.provider.id(),
                "snapshot_id": request.snapshot_id,
                "state": snapshot.state,
            }),
        });
        Ok(snapshot)
    }

    async fn import_grype_database(
        &self,
        request: &ProviderRefreshRequest,
        stage: &Path,
        audit_events: &EventBus,
    ) -> Result<()> {
        let tool_decision = self.engagement.authorize(
            PolicyTarget::Code(self.snapshots.root().to_path_buf()),
            Capability::ExternalTool,
            EffectClass::Passive,
        );
        publish_authorization(audit_events, "provider_database_import", &tool_decision);
        tool_decision.require()?;
        let program = self.config.tools.get_path("grype");
        let archive = stage.join(&request.downloads[0].relative_path);
        let cache = stage.join("cache");
        let work = stage.join("work");
        let config_path = stage.join("grype-import.yaml");
        let maximum_age_seconds = request
            .maximum_age_seconds
            .min(provider_policy_maximum_age(&self.config, request.provider));
        let config = grype_config(&cache, maximum_age_seconds)?;
        write_new_synced(&config_path, config.as_bytes())?;
        let base = |args: Vec<String>| {
            ToolInvocation::strict_owned(&program, args, Duration::from_mins(5))
                .with_clean_environment()
                .with_environment("HOME", work.join("home").display().to_string())
                .with_environment("XDG_CACHE_HOME", work.join("xdg-cache").display().to_string())
                .with_environment("XDG_CONFIG_HOME", work.join("xdg-config").display().to_string())
                .with_environment("TMPDIR", work.join("tmp").display().to_string())
                .with_working_directory(&work)
        };
        for directory in ["home", "xdg-cache", "xdg-config", "tmp"] {
            create_private_directory(&work.join(directory))?;
        }
        publish_subprocess(audit_events, &program, "grype_version");
        let version = self
            .executor
            .execute(base(vec!["--version".to_string()]).with_output_limit(16 * 1024))
            .await?;
        if !version_output_matches(&version.stdout, &version.stderr, GRYPE_VERSION) {
            return Err(integrity_error(
                request.provider,
                format!("Grype version does not match the pinned {GRYPE_VERSION} contract"),
            ));
        }
        publish_subprocess(audit_events, &program, "grype_database_import");
        self.executor
            .execute(base(vec![
                "--config".to_string(),
                config_path.display().to_string(),
                "--quiet".to_string(),
                "db".to_string(),
                "import".to_string(),
                archive.display().to_string(),
            ]))
            .await?;
        publish_subprocess(audit_events, &program, "grype_database_status");
        let status = self
            .executor
            .execute(base(vec![
                "--config".to_string(),
                config_path.display().to_string(),
                "--quiet".to_string(),
                "db".to_string(),
                "status".to_string(),
                "--output".to_string(),
                "json".to_string(),
            ]))
            .await?;
        validate_grype_status(&status.stdout, &cache)?;
        write_new_synced(&cache.join("scorchkit-grype-status.json"), status.stdout.as_bytes())?;
        Ok(())
    }
}

fn validate_grype_status(status: &str, cache: &Path) -> Result<()> {
    let parsed: GrypeDatabaseStatus = serde_json::from_str(status).map_err(|error| {
        integrity_error(SupplyChainProvider::Grype, format!("invalid Grype DB status: {error}"))
    })?;
    if !parsed.valid || parsed.schema_version.trim().is_empty() {
        return Err(integrity_error(
            SupplyChainProvider::Grype,
            parsed.error.as_deref().unwrap_or("Grype database status is not valid"),
        ));
    }
    if parsed.error.as_deref().is_some_and(|error| !error.trim().is_empty()) {
        return Err(integrity_error(
            SupplyChainProvider::Grype,
            "Grype reported an error for a nominally valid database",
        ));
    }
    let canonical_cache = cache.canonicalize()?;
    let canonical_database = parsed.path.canonicalize()?;
    if !canonical_database.is_file() || !canonical_database.starts_with(&canonical_cache) {
        return Err(integrity_error(
            SupplyChainProvider::Grype,
            "Grype database status points outside its owned cache",
        ));
    }
    Ok(())
}

fn publish_authorization(
    events: &EventBus,
    operation: &str,
    decision: &crate::engine::policy::AuthorizationDecision,
) {
    let target = match &decision.target {
        PolicyTarget::Web(url) => scorchkit_core::observation::redact_url(url.as_str()).0,
        PolicyTarget::Code(path) => path.display().to_string(),
        PolicyTarget::Network(value) | PolicyTarget::Cloud(value) => {
            scorchkit_core::observation::redact_text(value)
        }
    };
    events.publish(ScanEvent::Custom {
        kind: "supply_chain.authorization".to_string(),
        data: serde_json::json!({
            "operation": operation,
            "engagement_id": decision.engagement_id,
            "target": target,
            "capability": decision.capability,
            "effect": decision.effect,
            "allowed": decision.allowed,
            "denial": decision.denial,
        }),
    });
}

fn publish_subprocess(events: &EventBus, program: &str, operation: &str) {
    events.publish(ScanEvent::Custom {
        kind: "effect.subprocess_started".to_string(),
        data: serde_json::json!({
            "operation": operation,
            "program": scorchkit_core::observation::redact_text(program),
            "capability": "external-tool",
            "effect": "passive",
        }),
    });
}

fn cleanup_refresh_state(stage: &Path) -> Result<()> {
    for directory in ["downloads", "work"] {
        let path = stage.join(directory);
        if path.exists() {
            fs::remove_dir_all(path)?;
        }
    }
    let import_config = stage.join("grype-import.yaml");
    if import_config.exists() {
        fs::remove_file(import_config)?;
    }
    Ok(())
}

fn validate_request(request: &ProviderRefreshRequest) -> Result<()> {
    if request.snapshot_id.is_empty()
        || request.schema_version.is_empty()
        || request.downloads.is_empty()
        || request.downloads.len() > MAX_PROVIDER_DOWNLOADS
        || request.maximum_age_seconds == 0
    {
        return Err(ScorchError::Config(
            "provider refresh requires snapshot, schema, and downloads".to_string(),
        ));
    }
    if request.provider == SupplyChainProvider::Grype && request.downloads.len() != 1 {
        return Err(ScorchError::Config(
            "Grype refresh requires exactly one checked database archive".to_string(),
        ));
    }
    let mut relative_paths = std::collections::BTreeSet::new();
    for download in &request.downloads {
        if download.relative_path.is_absolute()
            || download
                .relative_path
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
            || download.sha256.len() != 64
            || !download.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(ScorchError::Config(
                "provider refresh contains an invalid artifact descriptor".to_string(),
            ));
        }
        if !relative_paths.insert(&download.relative_path) {
            return Err(ScorchError::Config(
                "provider refresh contains duplicate artifact paths".to_string(),
            ));
        }
        let expected_prefix = match request.provider {
            SupplyChainProvider::Osv => Path::new("cache/osv-scanner"),
            SupplyChainProvider::Grype => Path::new("downloads"),
            SupplyChainProvider::Trivy => Path::new("cache"),
        };
        if !download.relative_path.starts_with(expected_prefix) {
            return Err(ScorchError::Config(
                "provider artifact path is outside its owned layout".to_string(),
            ));
        }
        if request.provider == SupplyChainProvider::Osv {
            let relative = download
                .relative_path
                .strip_prefix(Path::new("cache/osv-scanner"))
                .map_err(|error| ScorchError::Config(error.to_string()))?;
            let components = relative.components().collect::<Vec<_>>();
            if components.len() != 2
                || !matches!(components[0], std::path::Component::Normal(_))
                || components[1].as_os_str() != "all.zip"
            {
                return Err(ScorchError::Config(
                    "OSV provider artifacts must use cache/osv-scanner/<ecosystem>/all.zip"
                        .to_string(),
                ));
            }
        }
    }
    Ok(())
}

const fn provider_policy_maximum_age(config: &AppConfig, provider: SupplyChainProvider) -> u64 {
    match provider {
        SupplyChainProvider::Osv => config.supply_chain.osv_maximum_age_seconds,
        SupplyChainProvider::Grype => config.supply_chain.grype_maximum_age_seconds,
        SupplyChainProvider::Trivy => config.supply_chain.trivy_maximum_age_seconds,
    }
}

fn validate_download_format(
    provider: SupplyChainProvider,
    path: &Path,
    maximum_archive_bytes: usize,
) -> Result<()> {
    let mut file = File::open(path)?;
    let mut prefix = [0_u8; 4];
    file.read_exact(&mut prefix).map_err(|error| {
        integrity_error(provider, format!("truncated provider artifact: {error}"))
    })?;
    let valid = match provider {
        SupplyChainProvider::Osv => {
            validate_osv_archive(path, maximum_archive_bytes)?;
            true
        }
        SupplyChainProvider::Grype => {
            if prefix == [0x28, 0xB5, 0x2F, 0xFD] {
                validate_grype_archive(path, maximum_archive_bytes)?;
                true
            } else {
                false
            }
        }
        SupplyChainProvider::Trivy => false,
    };
    if valid {
        Ok(())
    } else {
        Err(integrity_error(provider, "unexpected provider archive format"))
    }
}

fn validate_grype_archive(path: &Path, maximum_uncompressed_bytes: usize) -> Result<()> {
    const MAX_ENTRIES: usize = 4_096;

    let file = File::open(path)?;
    let decoder = zstd::stream::read::Decoder::new(file).map_err(|error| {
        integrity_error(SupplyChainProvider::Grype, format!("invalid Zstandard stream: {error}"))
    })?;
    let read_limit =
        u64::try_from(maximum_uncompressed_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let mut bounded = decoder.take(read_limit);
    let mut file_entries = 0usize;
    {
        let mut archive = tar::Archive::new(&mut bounded);
        let entries = archive.entries().map_err(|error| {
            integrity_error(SupplyChainProvider::Grype, format!("invalid tar archive: {error}"))
        })?;
        for entry in entries {
            let mut entry = entry.map_err(|error| {
                integrity_error(SupplyChainProvider::Grype, format!("invalid tar entry: {error}"))
            })?;
            let entry_type = entry.header().entry_type();
            if entry_type.is_dir() {
                continue;
            }
            if !entry_type.is_file() {
                return Err(integrity_error(
                    SupplyChainProvider::Grype,
                    "Grype database archive contains a link or unsupported entry",
                ));
            }
            let relative_path = entry.path().map_err(|error| {
                integrity_error(
                    SupplyChainProvider::Grype,
                    format!("invalid tar entry path: {error}"),
                )
            })?;
            if relative_path.is_absolute()
                || relative_path
                    .components()
                    .any(|component| !matches!(component, std::path::Component::Normal(_)))
            {
                return Err(integrity_error(
                    SupplyChainProvider::Grype,
                    "Grype database archive contains an escaping path",
                ));
            }
            file_entries = file_entries.saturating_add(1);
            if file_entries > MAX_ENTRIES {
                return Err(integrity_error(
                    SupplyChainProvider::Grype,
                    "Grype database archive contains too many files",
                ));
            }
            std::io::copy(&mut entry, &mut std::io::sink())?;
        }
    }
    std::io::copy(&mut bounded, &mut std::io::sink())?;
    if file_entries == 0 || bounded.limit() == 0 {
        return Err(integrity_error(
            SupplyChainProvider::Grype,
            "Grype database archive is empty or exceeds its expansion limit",
        ));
    }
    Ok(())
}

fn validate_osv_archive(path: &Path, maximum_archive_bytes: usize) -> Result<()> {
    const MAX_ENTRIES: usize = 500_000;
    const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_EXPANSION_MULTIPLIER: u64 = 16;

    let file = File::open(path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|error| integrity_error(SupplyChainProvider::Osv, error.to_string()))?;
    if archive.is_empty() || archive.len() > MAX_ENTRIES {
        return Err(integrity_error(
            SupplyChainProvider::Osv,
            "offline database has an invalid entry count",
        ));
    }
    let maximum_uncompressed = u64::try_from(maximum_archive_bytes)
        .unwrap_or(u64::MAX)
        .saturating_mul(MAX_EXPANSION_MULTIPLIER);
    let mut total_uncompressed = 0_u64;
    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|error| integrity_error(SupplyChainProvider::Osv, error.to_string()))?;
        let name = entry
            .name()
            .map_err(|error| integrity_error(SupplyChainProvider::Osv, error.to_string()))?
            .into_owned();
        if entry.is_dir() {
            continue;
        }
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || Path::new(&name).extension() != Some(std::ffi::OsStr::new("json"))
            || entry.size() > MAX_ENTRY_BYTES
        {
            return Err(integrity_error(
                SupplyChainProvider::Osv,
                "offline database contains an invalid advisory entry",
            ));
        }
        total_uncompressed = total_uncompressed.saturating_add(entry.size());
        if total_uncompressed > maximum_uncompressed {
            return Err(integrity_error(
                SupplyChainProvider::Osv,
                "offline database exceeds its bounded expansion limit",
            ));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(entry.size()).unwrap_or(0));
        Read::by_ref(&mut entry).take(MAX_ENTRY_BYTES.saturating_add(1)).read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_ENTRY_BYTES {
            return Err(integrity_error(
                SupplyChainProvider::Osv,
                "offline advisory exceeds its entry limit",
            ));
        }
        let advisory: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
            integrity_error(
                SupplyChainProvider::Osv,
                format!("offline advisory is not valid JSON: {error}"),
            )
        })?;
        let valid = advisory.get("id").and_then(serde_json::Value::as_str).is_some_and(|id| {
            !id.is_empty() && name.strip_suffix(".json").is_some_and(|stem| stem == id)
        }) && advisory
            .get("modified")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|modified| !modified.is_empty())
            && advisory.get("affected").and_then(serde_json::Value::as_array).is_some();
        if !valid {
            return Err(integrity_error(
                SupplyChainProvider::Osv,
                "offline advisory does not satisfy the OSV record contract",
            ));
        }
    }
    Ok(())
}

fn inventory_artifacts(root: &Path, maximum_total_bytes: usize) -> Result<Vec<SnapshotArtifact>> {
    let canonical_root = root.canonicalize()?;
    let mut pending = vec![canonical_root.join("cache")];
    let mut artifacts = Vec::new();
    let mut total = 0usize;
    while let Some(directory) = pending.pop() {
        let mut entries = fs::read_dir(directory)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries.into_iter().rev() {
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                return Err(ScorchError::Config(
                    "provider cache inventory must not contain symlinks".to_string(),
                ));
            }
            if file_type.is_dir() {
                pending.push(entry.path());
            } else if file_type.is_file() {
                let metadata = entry.metadata()?;
                total = total.saturating_add(usize::try_from(metadata.len()).unwrap_or(usize::MAX));
                if total > maximum_total_bytes {
                    return Err(ScorchError::Config(
                        "provider cache inventory exceeds its byte limit".to_string(),
                    ));
                }
                let canonical = entry.path().canonicalize()?;
                if !canonical.starts_with(&canonical_root) {
                    return Err(ScorchError::Config(
                        "provider cache artifact escaped staging".to_string(),
                    ));
                }
                artifacts.push(SnapshotArtifact {
                    relative_path: canonical
                        .strip_prefix(&canonical_root)
                        .map_err(|error| ScorchError::Config(error.to_string()))?
                        .to_path_buf(),
                    sha256: sha256_file(&canonical)?,
                });
            }
        }
    }
    artifacts.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    if artifacts.is_empty() {
        return Err(ScorchError::Config(
            "provider cache import produced no scanner artifacts".to_string(),
        ));
    }
    Ok(artifacts)
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    let mut hasher = Sha256::new();
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn write_new_synced(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn create_private_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

fn integrity_error(provider: SupplyChainProvider, reason: impl Into<String>) -> ScorchError {
    ScorchError::ProviderIntegrity {
        provider: provider.id().to_string(),
        reason: scorchkit_core::observation::redact_text(&reason.into()),
    }
}

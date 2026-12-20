//! Typed immutable provider snapshots with atomic current-pointer promotion.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::engine::error::{Result, ScorchError};
#[cfg(windows)]
use crate::windows_support::{ensure_same_filesystem, require_private_directory};
use scorchkit_core::{ProviderSnapshot, ProviderSnapshotState};

const METADATA_LIMIT_BYTES: usize = 64 * 1024;
const MAX_SNAPSHOT_ARTIFACTS: usize = 4_096;

/// Validated descriptor stored inside one immutable provider snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub provider: String,
    pub snapshot_id: String,
    pub schema_version: String,
    pub consumer_relative_path: PathBuf,
    pub artifacts: Vec<SnapshotArtifact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_built_at: Option<UtcTimestamp>,
    pub checked_at: UtcTimestamp,
    pub maximum_age_seconds: u64,
}

/// One provider file whose exact digest is revalidated before every scanner use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotArtifact {
    pub relative_path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CurrentPointer {
    snapshot_id: String,
    manifest_sha256: String,
}

/// Security-critical snapshot boundary rooted on one configured filesystem.
#[derive(Debug, Clone)]
pub struct SupplyChainSnapshotStore {
    root: PathBuf,
    artifact_limit_bytes: usize,
}

impl SupplyChainSnapshotStore {
    /// Bind a store to an existing canonical directory.
    pub fn open(root: &Path, artifact_limit_bytes: usize) -> Result<Self> {
        reject_symlink(root)?;
        let root = root.canonicalize().map_err(|error| {
            ScorchError::Config(format!(
                "cannot canonicalize supply-chain cache root '{}': {error}",
                root.display()
            ))
        })?;
        if !root.is_dir() {
            return Err(ScorchError::Config(format!(
                "supply-chain cache root '{}' is not a directory",
                root.display()
            )));
        }
        require_private_directory(&root)?;
        Ok(Self { root, artifact_limit_bytes })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return a typed snapshot state; corruption and staleness are never silent misses.
    #[must_use]
    pub fn status(
        &self,
        provider: &str,
        now: OffsetDateTime,
        policy_maximum_age_seconds: u64,
    ) -> ProviderSnapshot {
        match self.read_current(provider, now, policy_maximum_age_seconds) {
            Ok(snapshot) => snapshot,
            Err(error) => invalid_snapshot(provider, self.root.join(provider), &error.to_string()),
        }
    }

    /// Return a safe staging directory path without creating or mutating it.
    pub fn staging_path(&self, provider: &str, snapshot_id: &str) -> Result<PathBuf> {
        validate_component(provider, "provider")?;
        validate_component(snapshot_id, "snapshot id")?;
        Ok(self.root.join(provider).join("staging").join(snapshot_id))
    }

    /// Create a new private staging slot while refusing redirected cache ancestors.
    pub fn create_staging(&self, provider: &str, snapshot_id: &str) -> Result<PathBuf> {
        let stage = self.staging_path(provider, snapshot_id)?;
        let provider_root = self.root.join(provider);
        create_private_directory_if_missing(&provider_root)?;
        require_canonical_descendant(&self.root, &provider_root, "provider cache")?;
        let staging_root = provider_root.join("staging");
        create_private_directory_if_missing(&staging_root)?;
        require_canonical_descendant(&provider_root, &staging_root, "provider staging root")?;
        create_private_directory(&stage)?;
        require_canonical_descendant(&staging_root, &stage, "provider staging slot")?;
        Ok(stage)
    }

    /// Verify a staged snapshot, move it into immutable storage, and atomically select it.
    ///
    /// Replace the pointer only after verifying the complete snapshot and syncing its manifest.
    /// Unix also syncs publication directories. Windows uses write-through files and directory
    /// checks, which do not guarantee that a rename will survive a power loss.
    pub fn promote(
        &self,
        staged_directory: &Path,
        manifest: &SnapshotManifest,
    ) -> Result<ProviderSnapshot> {
        validate_manifest_shape(manifest)?;
        let expected_stage = self.staging_path(&manifest.provider, &manifest.snapshot_id)?;
        let provider_root = self.root.join(&manifest.provider);
        require_canonical_descendant(&self.root, &provider_root, "provider cache")?;
        let staging_root = provider_root.join("staging");
        let staging_root =
            require_canonical_descendant(&provider_root, &staging_root, "provider staging root")?;
        let canonical_stage =
            require_canonical_descendant(&staging_root, &expected_stage, "provider staging slot")?;
        if canonical_stage != staged_directory.canonicalize()?
            || !canonical_stage.starts_with(&self.root)
        {
            return Err(ScorchError::Config(
                "staged provider snapshot is outside its selected cache slot".to_string(),
            ));
        }
        ensure_same_filesystem(&self.root, &canonical_stage)?;
        validate_staged_artifacts(&canonical_stage, manifest, self.artifact_limit_bytes, false)?;

        let manifest_bytes = serde_json::to_vec_pretty(manifest)?;
        let manifest_path = canonical_stage.join("manifest.json");
        write_new_synced(&manifest_path, &manifest_bytes)?;
        finish_publication(&canonical_stage)?;

        let snapshots = provider_root.join("snapshots");
        create_private_directory_if_missing(&snapshots)?;
        require_canonical_descendant(&provider_root, &snapshots, "provider snapshot root")?;
        ensure_same_filesystem(&self.root, &snapshots)?;
        let final_directory = snapshots.join(&manifest.snapshot_id);
        if final_directory.exists() {
            return Err(ScorchError::Config(format!(
                "provider snapshot '{}' already exists",
                manifest.snapshot_id
            )));
        }
        fs::rename(&canonical_stage, &final_directory)?;
        finish_publication(&snapshots)?;

        let pointer = CurrentPointer {
            snapshot_id: manifest.snapshot_id.clone(),
            manifest_sha256: sha256_bytes(&manifest_bytes),
        };
        let pointer_bytes = serde_json::to_vec_pretty(&pointer)?;
        let pointer_path = provider_root.join("current.json");
        let temporary_pointer = provider_root.join(format!("current.{}.new", manifest.snapshot_id));
        write_new_synced(&temporary_pointer, &pointer_bytes)?;
        fs::rename(&temporary_pointer, &pointer_path)?;
        finish_publication(&provider_root)?;

        self.read_current(
            &manifest.provider,
            OffsetDateTime::now_utc(),
            manifest.maximum_age_seconds,
        )
    }

    fn read_current(
        &self,
        provider: &str,
        now: OffsetDateTime,
        policy_maximum_age_seconds: u64,
    ) -> Result<ProviderSnapshot> {
        validate_component(provider, "provider")?;
        let provider_root = self.root.join(provider);
        let pointer_path = provider_root.join("current.json");
        if !provider_root.exists() {
            if fs::symlink_metadata(&provider_root).is_ok() {
                return Err(ScorchError::Config(
                    "provider cache path is an invalid filesystem entry".to_string(),
                ));
            }
            return Ok(missing_snapshot(provider, pointer_path));
        }
        require_canonical_descendant(&self.root, &provider_root, "provider cache")?;
        if !pointer_path.exists() {
            return Ok(missing_snapshot(provider, pointer_path));
        }
        reject_symlink(&pointer_path)?;
        let pointer_bytes = read_bounded(&pointer_path, METADATA_LIMIT_BYTES)?;
        let pointer: CurrentPointer = serde_json::from_slice(&pointer_bytes)?;
        validate_component(&pointer.snapshot_id, "snapshot id")?;

        let snapshots_root = provider_root.join("snapshots");
        let canonical_snapshots = require_canonical_descendant(
            &provider_root,
            &snapshots_root,
            "provider snapshot root",
        )?;
        let snapshot_directory = snapshots_root.join(&pointer.snapshot_id);
        reject_symlink(&snapshot_directory)?;
        let canonical_snapshot = snapshot_directory.canonicalize()?;
        let canonical_provider = provider_root.canonicalize()?;
        if !canonical_provider.starts_with(&self.root)
            || !canonical_snapshot.starts_with(&canonical_snapshots)
            || !canonical_snapshot.starts_with(&canonical_provider)
            || !canonical_snapshot.starts_with(&self.root)
        {
            return Err(ScorchError::Config(
                "current provider snapshot escaped its cache root".to_string(),
            ));
        }
        let manifest_path = canonical_snapshot.join("manifest.json");
        reject_symlink(&manifest_path)?;
        let manifest_bytes = read_bounded(&manifest_path, METADATA_LIMIT_BYTES)?;
        if sha256_bytes(&manifest_bytes) != pointer.manifest_sha256 {
            return Err(ScorchError::Config(
                "provider snapshot manifest digest does not match current pointer".to_string(),
            ));
        }
        let manifest: SnapshotManifest = serde_json::from_slice(&manifest_bytes)?;
        validate_manifest_shape(&manifest)?;
        if manifest.provider != provider || manifest.snapshot_id != pointer.snapshot_id {
            return Err(ScorchError::Config(
                "provider snapshot identity does not match its cache slot".to_string(),
            ));
        }
        let consumer_path = canonical_snapshot.join(&manifest.consumer_relative_path);
        let canonical_consumer = consumer_path.canonicalize()?;
        if !canonical_consumer.starts_with(&canonical_snapshot) || !canonical_consumer.is_dir() {
            return Err(ScorchError::Config(
                "provider scanner cache escaped its immutable directory".to_string(),
            ));
        }
        reject_symlink(&consumer_path)?;
        validate_staged_artifacts(&canonical_snapshot, &manifest, self.artifact_limit_bytes, true)?;

        let freshness_timestamp = manifest.upstream_built_at.unwrap_or(manifest.checked_at);
        let effective_maximum_age_seconds =
            manifest.maximum_age_seconds.min(policy_maximum_age_seconds);
        let current =
            UtcTimestamp::try_from(now).map_err(|error| ScorchError::Config(error.into()))?;
        let age = current.duration_since(freshness_timestamp).whole_seconds();
        let state =
            if age < 0 || u64::try_from(age).unwrap_or(u64::MAX) > effective_maximum_age_seconds {
                ProviderSnapshotState::Stale
            } else {
                ProviderSnapshotState::Ready
            };
        Ok(ProviderSnapshot {
            provider: provider.to_string(),
            snapshot_id: manifest.snapshot_id,
            schema_version: manifest.schema_version,
            consumer_path: canonical_consumer,
            canonical_path: canonical_snapshot,
            state,
            expected_sha256: pointer.manifest_sha256.clone(),
            computed_sha256: Some(pointer.manifest_sha256),
            upstream_built_at: manifest.upstream_built_at,
            checked_at: Some(manifest.checked_at),
            maximum_age_seconds: effective_maximum_age_seconds,
            validation_error: None,
        })
    }
}

fn validate_manifest_shape(manifest: &SnapshotManifest) -> Result<()> {
    validate_component(&manifest.provider, "provider")?;
    validate_component(&manifest.snapshot_id, "snapshot id")?;
    if manifest.schema_version.trim().is_empty()
        || manifest.consumer_relative_path.is_absolute()
        || manifest.artifacts.is_empty()
        || manifest.artifacts.len() > MAX_SNAPSHOT_ARTIFACTS
        || manifest
            .consumer_relative_path
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
        || manifest.artifacts.iter().any(|artifact| {
            artifact.relative_path.is_absolute()
                || artifact
                    .relative_path
                    .components()
                    .any(|component| !matches!(component, std::path::Component::Normal(_)))
                || !is_sha256(&artifact.sha256)
        })
    {
        return Err(ScorchError::Config(
            "provider snapshot manifest contains an invalid field".to_string(),
        ));
    }
    if manifest
        .artifacts
        .iter()
        .map(|artifact| &artifact.relative_path)
        .collect::<BTreeSet<_>>()
        .len()
        != manifest.artifacts.len()
    {
        return Err(ScorchError::Config(
            "provider snapshot manifest contains duplicate artifact paths".to_string(),
        ));
    }
    Ok(())
}

fn validate_staged_artifacts(
    staged_directory: &Path,
    manifest: &SnapshotManifest,
    maximum_bytes: usize,
    includes_manifest: bool,
) -> Result<()> {
    let mut expected = manifest
        .artifacts
        .iter()
        .map(|artifact| artifact.relative_path.clone())
        .collect::<BTreeSet<_>>();
    if includes_manifest {
        expected.insert(PathBuf::from("manifest.json"));
    }
    let actual = inventory_regular_files(staged_directory)?;
    if actual != expected {
        return Err(ScorchError::Config(format!(
            "staged provider snapshot contains untracked or missing artifacts: expected {expected:?}, found {actual:?}"
        )));
    }
    for descriptor in &manifest.artifacts {
        let artifact = staged_directory.join(&descriptor.relative_path);
        reject_symlink(&artifact)?;
        let canonical_artifact = artifact.canonicalize()?;
        if !canonical_artifact.starts_with(staged_directory) || !canonical_artifact.is_file() {
            return Err(ScorchError::Config(
                "staged provider artifact escaped its snapshot directory".to_string(),
            ));
        }
        let computed = sha256_file(&canonical_artifact, maximum_bytes)?;
        if computed != descriptor.sha256 {
            return Err(ScorchError::Config(
                "staged provider artifact digest validation failed".to_string(),
            ));
        }
    }
    Ok(())
}

fn inventory_regular_files(root: &Path) -> Result<BTreeSet<PathBuf>> {
    let canonical_root = root.canonicalize()?;
    let mut pending = vec![canonical_root.clone()];
    let mut files = BTreeSet::new();
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                return Err(ScorchError::Config(
                    "provider snapshots must not contain symlinks".to_string(),
                ));
            }
            if file_type.is_dir() {
                pending.push(entry.path());
            } else if file_type.is_file() {
                if files.len() >= MAX_SNAPSHOT_ARTIFACTS.saturating_add(1) {
                    return Err(ScorchError::Config(
                        "provider snapshot contains too many artifacts".to_string(),
                    ));
                }
                let canonical = entry.path().canonicalize()?;
                if !canonical.starts_with(&canonical_root) {
                    return Err(ScorchError::Config(
                        "provider snapshot artifact escaped staging".to_string(),
                    ));
                }
                files.insert(
                    canonical
                        .strip_prefix(&canonical_root)
                        .map_err(|error| ScorchError::Config(error.to_string()))?
                        .to_path_buf(),
                );
            } else {
                return Err(ScorchError::Config(
                    "provider snapshot contains an unsupported filesystem entry".to_string(),
                ));
            }
        }
    }
    Ok(files)
}

fn validate_component(value: &str, label: &str) -> Result<()> {
    let valid = !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if valid {
        Ok(())
    } else {
        Err(ScorchError::Config(format!("invalid supply-chain {label}")))
    }
}

fn reject_symlink(path: &Path) -> Result<()> {
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(ScorchError::Config(format!(
            "supply-chain cache path '{}' must not be a symlink",
            path.display()
        )));
    }
    Ok(())
}

fn require_canonical_descendant(root: &Path, path: &Path, label: &str) -> Result<PathBuf> {
    reject_symlink(path)?;
    #[cfg(windows)]
    crate::windows_support::check_publication_directory(path)?;
    let canonical = path.canonicalize()?;
    if !canonical.is_dir() || !canonical.starts_with(root) {
        return Err(ScorchError::Config(format!(
            "{label} '{}' escaped its protected root",
            path.display()
        )));
    }
    Ok(canonical)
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

fn create_private_directory_if_missing(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(ScorchError::Config(format!(
                    "supply-chain cache path '{}' must be a directory, not a redirect",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_private_directory(path)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
// JUSTIFICATION: The octal mask directly expresses the security invariant that group and other
// permission bits are absent; a trailing-zero count would hide that filesystem meaning.
#[allow(clippy::verbose_bit_mask)]
fn require_private_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mode = fs::metadata(path)?.mode();
    if mode & 0o077 == 0 {
        Ok(())
    } else {
        Err(ScorchError::Config(format!(
            "supply-chain cache root '{}' must not grant group or other permissions",
            path.display()
        )))
    }
}

fn read_bounded(path: &Path, maximum_bytes: usize) -> Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let read_limit = u64::try_from(maximum_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let mut bytes = Vec::with_capacity(maximum_bytes.min(64 * 1024));
    Read::by_ref(&mut file).take(read_limit).read_to_end(&mut bytes)?;
    if bytes.len() > maximum_bytes {
        return Err(ScorchError::Config(format!(
            "supply-chain cache metadata '{}' exceeds {maximum_bytes} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

fn sha256_file(path: &Path, maximum_bytes: usize) -> Result<String> {
    let mut file = File::open(path)?;
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    let mut total = 0usize;
    let mut hasher = Sha256::new();
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read);
        if total > maximum_bytes {
            return Err(ScorchError::Config(format!(
                "provider artifact '{}' exceeds {maximum_bytes} bytes",
                path.display()
            )));
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn write_new_synced(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(windows)]
    crate::windows_support::write_through(&mut options);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn finish_publication(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(windows)]
    crate::windows_support::check_publication_directory(path)?;
    Ok(())
}

#[cfg(unix)]
fn ensure_same_filesystem(left: &Path, right: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if fs::metadata(left)?.dev() != fs::metadata(right)?.dev() {
        return Err(ScorchError::Config(
            "provider snapshot staging must use the cache filesystem".to_string(),
        ));
    }
    Ok(())
}

fn missing_snapshot(provider: &str, path: PathBuf) -> ProviderSnapshot {
    ProviderSnapshot {
        provider: provider.to_string(),
        snapshot_id: "missing".to_string(),
        schema_version: "unknown".to_string(),
        consumer_path: path.clone(),
        canonical_path: path,
        state: ProviderSnapshotState::Missing,
        expected_sha256: String::new(),
        computed_sha256: None,
        upstream_built_at: None,
        checked_at: None,
        maximum_age_seconds: 0,
        validation_error: None,
    }
}

fn invalid_snapshot(provider: &str, path: PathBuf, detail: &str) -> ProviderSnapshot {
    let safe_detail = scorchkit_core::observation::redact_text(detail);
    ProviderSnapshot {
        provider: provider.to_string(),
        snapshot_id: "invalid".to_string(),
        schema_version: "unknown".to_string(),
        consumer_path: path.clone(),
        canonical_path: path,
        state: ProviderSnapshotState::Invalid,
        expected_sha256: String::new(),
        computed_sha256: None,
        upstream_built_at: None,
        checked_at: None,
        maximum_age_seconds: 0,
        validation_error: Some(safe_detail),
    }
}

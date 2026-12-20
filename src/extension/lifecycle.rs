use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use scorchkit_core::sha256_hex;
use scorchkit_extension::{
    ExtensionApprovalV1, ExtensionCatalogCheckpointV1, ExtensionLifecycleStateV1,
    ExtensionLifecycleTransitionV1, ExtensionPermissionChangeV1, ExtensionPermissionsV1,
    EXTENSION_APPROVAL_SCHEMA_V1, EXTENSION_LIFECYCLE_STATE_SCHEMA_V1, MAX_EXTENSION_CATALOG_BYTES,
    MAX_EXTENSION_LIFECYCLE_TRANSITIONS,
};
use scorchkit_time::UtcTimestamp;
use serde::Serialize;

use crate::config::ExtensionConfig;
use crate::engine::error::{Result, ScorchError};
use crate::engine::policy::{Capability, EffectClass, Engagement, PolicyTarget};

use super::catalog_host::{
    catalog_error, catalog_is_present, permission_sha256, require_not_revoked,
    validate_module_health, verify_catalog, verify_release, CatalogExecutionIdentity,
    VerifiedRelease,
};
use super::loader::{open_bounded, LoadedExtension};

const STATE_FILE: &str = "state.json";
const APPROVALS_DIRECTORY: &str = "approvals";
const LOCK_FILE: &str = ".lifecycle.lock";

struct LifecycleLock {
    file: File,
}

impl Drop for LifecycleLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CatalogPreview {
    pub catalog_id: String,
    pub publisher_id: String,
    pub key_id: String,
    pub catalog_sequence: u64,
    pub payload_sha256: String,
    pub release_id: String,
    pub extension_id: String,
    pub version: String,
    pub manifest_sha256: String,
    pub module_sha256: String,
    pub minimum_engine_version: String,
    pub maximum_engine_version_exclusive: String,
    pub permissions_sha256: String,
    pub provenance: scorchkit_extension::ExtensionReleaseProvenanceV1,
    pub conformance: scorchkit_extension::ExtensionConformanceV1,
    pub permission_changes: Vec<ExtensionPermissionChangeV1>,
    pub permission_diff_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CatalogStatus {
    pub active: std::collections::BTreeMap<String, String>,
    pub transitions: Vec<ExtensionLifecycleTransitionV1>,
}

/// Policy-authorized local lifecycle controller for signed extension releases.
pub struct CatalogLifecycle<'a> {
    config: &'a ExtensionConfig,
    engagement: &'a Engagement,
}

impl<'a> CatalogLifecycle<'a> {
    #[must_use]
    pub const fn new(config: &'a ExtensionConfig, engagement: &'a Engagement) -> Self {
        Self { config, engagement }
    }

    /// Verify one signed release and return the exact review surface without writing state.
    ///
    /// # Errors
    ///
    /// Returns a bounded trust, signature, artifact, policy, or permission validation error.
    pub fn inspect(&self, catalog_path: &Path, release_id: &str) -> Result<CatalogPreview> {
        self.prepare(catalog_path, release_id).map(|(_, preview)| preview)
    }

    /// Create an immutable approval bound to the candidate and exact permission difference.
    ///
    /// # Errors
    ///
    /// Returns an error when verification, replay defense, authorization, or durable publication
    /// fails.
    pub fn approve(
        &self,
        catalog_path: &Path,
        release_id: &str,
        expected_payload_sha256: &str,
        expected_permission_diff_sha256: &str,
    ) -> Result<ExtensionApprovalV1> {
        let root = self.ensure_layout()?;
        let _lock = acquire_lifecycle_lock(self.engagement, &root)?;
        let (verified, preview) = self.prepare(catalog_path, release_id)?;
        if preview.payload_sha256 != expected_payload_sha256
            || preview.permission_diff_sha256 != expected_permission_diff_sha256
        {
            return Err(catalog_error(
                "approval does not match the inspected payload and permission difference",
            ));
        }
        let mut approval = ExtensionApprovalV1 {
            schema_version: EXTENSION_APPROVAL_SCHEMA_V1.to_string(),
            approval_id: String::new(),
            approved_at: UtcTimestamp::now().to_rfc3339(),
            catalog_path: verified.catalog_path.to_string_lossy().into_owned(),
            catalog_id: verified.payload.catalog_id.clone(),
            publisher_id: verified.payload.publisher_id.clone(),
            key_id: verified.key_id,
            catalog_sequence: verified.payload.sequence,
            payload_sha256: verified.payload_sha256,
            release: verified.release,
            manifest_path: verified.loaded.manifest_path.to_string_lossy().into_owned(),
            module_path: verified.loaded.module_path.to_string_lossy().into_owned(),
            permission_changes: preview.permission_changes,
            permission_diff_sha256: preview.permission_diff_sha256,
        };
        approval.approval_id = approval_digest(&approval)?;
        let mut state = self.read_state()?.unwrap_or_default();
        if let Some(checkpoint) = state.catalog_checkpoints.get(&approval.catalog_id) {
            match approval.catalog_sequence.cmp(&checkpoint.sequence) {
                std::cmp::Ordering::Less => {
                    return Err(catalog_error("catalog sequence replay was rejected"));
                }
                std::cmp::Ordering::Equal
                    if approval.payload_sha256 != checkpoint.payload_sha256 =>
                {
                    return Err(catalog_error(
                        "catalog sequence payload equivocation was rejected",
                    ));
                }
                std::cmp::Ordering::Equal | std::cmp::Ordering::Greater => {}
            }
        }
        let approval_path = approval_path(&root, &approval.approval_id)?;
        write_immutable_json(self.engagement, &approval_path, &approval)?;
        state.catalog_checkpoints.insert(
            approval.catalog_id.clone(),
            ExtensionCatalogCheckpointV1 {
                sequence: approval.catalog_sequence,
                payload_sha256: approval.payload_sha256.clone(),
            },
        );
        let active = state.active.get(&approval.release.extension_id).cloned();
        append_transition(
            &mut state,
            "approve",
            &approval.release.extension_id,
            active,
            Some(approval.approval_id.clone()),
        )?;
        self.write_state(&state)?;
        Ok(approval)
    }

    /// Atomically activate one exact approval after revalidation and structural startup health.
    ///
    /// # Errors
    ///
    /// Returns an error without changing the active pointer if any revalidation or write fails.
    pub fn activate(&self, approval_id: &str) -> Result<CatalogStatus> {
        self.change_active("activate", None, approval_id)
    }

    /// Explicitly reactivate one prior exact approval for the supplied extension identity.
    ///
    /// # Errors
    ///
    /// Returns an error without changing state if the approval is unavailable, mismatched,
    /// revoked, changed, or unhealthy.
    pub fn rollback(&self, extension_id: &str, approval_id: &str) -> Result<CatalogStatus> {
        self.change_active("rollback", Some(extension_id), approval_id)
    }

    /// Read the current pointers and append-preserved lifecycle transitions.
    ///
    /// # Errors
    ///
    /// Returns an authorization, I/O, schema, or state-integrity error.
    pub fn status(&self) -> Result<CatalogStatus> {
        let state = self.read_state()?.unwrap_or_default();
        Ok(CatalogStatus { active: state.active, transitions: state.transitions })
    }

    /// Load every active exact release without requiring its catalog to be online.
    /// Reopen all active exact artifacts for registration, retaining catalog provenance.
    ///
    /// # Errors
    ///
    /// Returns an error if state, approval, artifact, policy, or current revocation checks fail.
    pub fn load_active(&self) -> Result<Vec<LoadedExtension>> {
        let Some(state) = self.read_state()? else {
            return Ok(Vec::new());
        };
        let mut loaded = Vec::with_capacity(state.active.len());
        for (extension_id, approval_id) in state.active {
            let approval = self.read_approval(&approval_id)?;
            if approval.release.extension_id != extension_id {
                return Err(catalog_error("active extension pointer identity mismatch"));
            }
            let checkpoint =
                state.catalog_checkpoints.get(&approval.catalog_id).cloned().unwrap_or_else(|| {
                    ExtensionCatalogCheckpointV1 {
                        sequence: approval.catalog_sequence,
                        payload_sha256: approval.payload_sha256.clone(),
                    }
                });
            loaded.push(self.load_approved(&approval, &checkpoint)?);
        }
        Ok(loaded)
    }

    fn prepare(
        &self,
        catalog_path: &Path,
        release_id: &str,
    ) -> Result<(VerifiedRelease, CatalogPreview)> {
        let verified = verify_release(
            self.config,
            self.engagement,
            catalog_path,
            release_id,
            UtcTimestamp::now(),
        )?;
        let prior = self.active_permissions(&verified.release.extension_id)?;
        let changes = permission_changes(prior.as_ref(), &verified.release.permissions)?;
        let diff_bytes = serde_json::to_vec(&changes)
            .map_err(|_| catalog_error("permission difference cannot be encoded"))?;
        let preview = CatalogPreview {
            catalog_id: verified.payload.catalog_id.clone(),
            publisher_id: verified.payload.publisher_id.clone(),
            key_id: verified.key_id.clone(),
            catalog_sequence: verified.payload.sequence,
            payload_sha256: verified.payload_sha256.clone(),
            release_id: verified.release.release_id.clone(),
            extension_id: verified.release.extension_id.clone(),
            version: verified.release.version.clone(),
            manifest_sha256: verified.release.manifest_sha256.clone(),
            module_sha256: verified.release.module_sha256.clone(),
            minimum_engine_version: verified
                .loaded
                .manifest
                .compatibility
                .minimum_engine_version
                .clone(),
            maximum_engine_version_exclusive: verified
                .loaded
                .manifest
                .compatibility
                .maximum_engine_version_exclusive
                .clone(),
            permissions_sha256: verified.release.permissions_sha256.clone(),
            provenance: verified.release.provenance.clone(),
            conformance: verified.release.conformance.clone(),
            permission_changes: changes,
            permission_diff_sha256: sha256_hex(&diff_bytes),
        };
        Ok((verified, preview))
    }

    fn active_permissions(&self, extension_id: &str) -> Result<Option<ExtensionPermissionsV1>> {
        let Some(state) = self.read_state()? else {
            return Ok(None);
        };
        state
            .active
            .get(extension_id)
            .map(|approval_id| {
                self.read_approval(approval_id).map(|value| value.release.permissions)
            })
            .transpose()
    }

    fn change_active(
        &self,
        action: &str,
        required_extension_id: Option<&str>,
        approval_id: &str,
    ) -> Result<CatalogStatus> {
        let root = self.ensure_layout()?;
        let _lock = acquire_lifecycle_lock(self.engagement, &root)?;
        let approval = self.read_approval(approval_id)?;
        if required_extension_id.is_some_and(|value| value != approval.release.extension_id) {
            return Err(catalog_error("rollback extension identity does not match its approval"));
        }
        let mut state = self.read_state()?.unwrap_or_default();
        if !state.transitions.iter().any(|transition| {
            transition.action == "approve"
                && transition.extension_id == approval.release.extension_id
                && transition.to_approval_id.as_deref() == Some(approval_id)
        }) {
            return Err(catalog_error("approval is not committed in lifecycle history"));
        }
        let checkpoint =
            state.catalog_checkpoints.get(&approval.catalog_id).cloned().unwrap_or_else(|| {
                ExtensionCatalogCheckpointV1 {
                    sequence: approval.catalog_sequence,
                    payload_sha256: approval.payload_sha256.clone(),
                }
            });
        let loaded = self.load_approved(&approval, &checkpoint)?;
        validate_module_health(&loaded)?;
        let from = state.active.get(&approval.release.extension_id).cloned();
        append_transition(
            &mut state,
            action,
            &approval.release.extension_id,
            from,
            Some(approval.approval_id.clone()),
        )?;
        state.active.insert(approval.release.extension_id.clone(), approval.approval_id.clone());
        self.write_state(&state)?;
        Ok(CatalogStatus { active: state.active, transitions: state.transitions })
    }

    fn load_approved(
        &self,
        approval: &ExtensionApprovalV1,
        checkpoint: &ExtensionCatalogCheckpointV1,
    ) -> Result<LoadedExtension> {
        validate_approval(approval)?;
        let manifest_path = PathBuf::from(&approval.manifest_path);
        let mut loaded = LoadedExtension::load_authorized(self.config, &manifest_path, &|path| {
            authorize(self.engagement, path, EffectClass::Passive, true)
        })?;
        loaded.require_v1_web_adapter()?;
        if loaded.module_path.as_path() != Path::new(&approval.module_path)
            || sha256_hex(&loaded.manifest_bytes) != approval.release.manifest_sha256
            || loaded.manifest.module.sha256 != approval.release.module_sha256
            || loaded.manifest.id != approval.release.extension_id
            || loaded.manifest.version != approval.release.version
            || ExtensionPermissionsV1::from_manifest(
                &loaded.manifest,
                approval.release.permissions.network_endpoints.clone(),
            ) != approval.release.permissions
            || permission_sha256(&approval.release.permissions)?
                != approval.release.permissions_sha256
        {
            return Err(catalog_error("approved extension artifact changed after approval"));
        }
        let catalog_path = PathBuf::from(&approval.catalog_path);
        if catalog_is_present(&catalog_path)? {
            let catalog =
                verify_catalog(self.config, self.engagement, &catalog_path, UtcTimestamp::now())?;
            let sequence_is_valid = match catalog.payload.sequence.cmp(&checkpoint.sequence) {
                std::cmp::Ordering::Less => false,
                std::cmp::Ordering::Equal => catalog.payload_sha256 == checkpoint.payload_sha256,
                std::cmp::Ordering::Greater => true,
            };
            if catalog.payload.catalog_id != approval.catalog_id
                || catalog.payload.publisher_id != approval.publisher_id
                || !sequence_is_valid
            {
                return Err(catalog_error(
                    "current catalog regressed or changed publisher identity",
                ));
            }
            require_not_revoked(&catalog, &approval.release.release_id, &approval.key_id)?;
        }
        loaded.catalog_identity = Some(CatalogExecutionIdentity {
            approval_id: approval.approval_id.clone(),
            catalog_path,
            catalog_id: approval.catalog_id.clone(),
            publisher_id: approval.publisher_id.clone(),
            key_id: approval.key_id.clone(),
            catalog_sequence: checkpoint.sequence,
            catalog_checkpoint_sha256: checkpoint.payload_sha256.clone(),
            payload_sha256: approval.payload_sha256.clone(),
            release_id: approval.release.release_id.clone(),
            manifest_sha256: approval.release.manifest_sha256.clone(),
            permissions_sha256: approval.release.permissions_sha256.clone(),
            provenance_revision: approval.release.provenance.revision.clone(),
            provenance_build_sha256: approval.release.provenance.build_sha256.clone(),
            conformance_report_sha256: approval.release.conformance.report_sha256.clone(),
            network_endpoints: approval.release.permissions.network_endpoints.clone(),
        });
        Ok(loaded)
    }

    fn read_approval(&self, approval_id: &str) -> Result<ExtensionApprovalV1> {
        let root = self.root()?;
        let path = approval_path(&root, approval_id)?;
        require_private_regular_file(&path)?;
        let (_, bytes) = open_bounded(&path, MAX_EXTENSION_CATALOG_BYTES, &|path| {
            authorize(self.engagement, path, EffectClass::Passive, false)
        })?;
        let approval: ExtensionApprovalV1 = serde_json::from_slice(&bytes)
            .map_err(|_| catalog_error("approval record JSON is invalid"))?;
        validate_approval(&approval)?;
        if approval.approval_id != approval_id {
            return Err(catalog_error("approval filename and identity differ"));
        }
        Ok(approval)
    }

    fn read_state(&self) -> Result<Option<ExtensionLifecycleStateV1>> {
        let root = self.root()?;
        let path = root.join(STATE_FILE);
        if !path.exists() {
            return Ok(None);
        }
        require_private_regular_file(&path)?;
        let (_, bytes) = open_bounded(&path, MAX_EXTENSION_CATALOG_BYTES, &|path| {
            authorize(self.engagement, path, EffectClass::Passive, false)
        })?;
        let state: ExtensionLifecycleStateV1 = serde_json::from_slice(&bytes)
            .map_err(|_| catalog_error("extension lifecycle state JSON is invalid"))?;
        validate_state(&state)?;
        Ok(Some(state))
    }

    fn write_state(&self, state: &ExtensionLifecycleStateV1) -> Result<()> {
        validate_state(state)?;
        let root = self.ensure_layout()?;
        atomic_write_json(self.engagement, &root.join(STATE_FILE), state)
    }

    fn root(&self) -> Result<PathBuf> {
        self.config.validate().map_err(|reason| {
            ScorchError::Config(format!("invalid extension configuration: {reason}"))
        })?;
        let root = self
            .config
            .lifecycle_root
            .as_ref()
            .ok_or_else(|| catalog_error("extension lifecycle root is not configured"))?;
        if root.is_absolute() {
            Ok(root.clone())
        } else {
            std::env::current_dir().map(|current| current.join(root)).map_err(ScorchError::from)
        }
    }

    fn ensure_layout(&self) -> Result<PathBuf> {
        let root = self.root()?;
        ensure_private_directory(self.engagement, &root)?;
        ensure_private_directory(self.engagement, &root.join(APPROVALS_DIRECTORY))?;
        Ok(root)
    }
}

fn validate_approval(approval: &ExtensionApprovalV1) -> Result<()> {
    if approval.schema_version != EXTENSION_APPROVAL_SCHEMA_V1
        || approval.approval_id != approval_digest(approval)?
        || approval.release.permissions_sha256 != permission_sha256(&approval.release.permissions)?
        || approval.release.validate_shape().is_err()
        || !valid_id(&approval.catalog_id)
        || !valid_id(&approval.publisher_id)
        || !valid_id(&approval.key_id)
        || approval.catalog_sequence == 0
        || !Path::new(&approval.catalog_path).is_absolute()
        || !Path::new(&approval.manifest_path).is_absolute()
        || !Path::new(&approval.module_path).is_absolute()
        || UtcTimestamp::parse_from_rfc3339(&approval.approved_at).is_err()
    {
        return Err(catalog_error("approval record integrity check failed"));
    }
    let changes = serde_json::to_vec(&approval.permission_changes)
        .map_err(|_| catalog_error("approval permission difference cannot be encoded"))?;
    if sha256_hex(&changes) != approval.permission_diff_sha256 {
        return Err(catalog_error("approval permission difference digest mismatch"));
    }
    Ok(())
}

fn approval_digest(approval: &ExtensionApprovalV1) -> Result<String> {
    let mut subject = approval.clone();
    subject.approval_id.clear();
    serde_json::to_vec(&subject)
        .map(|bytes| sha256_hex(&bytes))
        .map_err(|_| catalog_error("approval subject cannot be encoded"))
}

fn validate_state(state: &ExtensionLifecycleStateV1) -> Result<()> {
    if state.schema_version != EXTENSION_LIFECYCLE_STATE_SCHEMA_V1
        || state.transitions.len() > MAX_EXTENSION_LIFECYCLE_TRANSITIONS
        || state.catalog_checkpoints.iter().any(|(catalog_id, checkpoint)| {
            !valid_id(catalog_id)
                || checkpoint.sequence == 0
                || !valid_sha256(&checkpoint.payload_sha256)
        })
        || state.active.iter().any(|(extension_id, approval_id)| {
            !valid_id(extension_id) || !valid_sha256(approval_id)
        })
        || !state.transitions.iter().enumerate().all(|(index, value)| {
            value.sequence == u64::try_from(index).unwrap_or(u64::MAX) + 1
                && matches!(value.action.as_str(), "approve" | "activate" | "rollback")
                && valid_id(&value.extension_id)
                && value.from_approval_id.as_deref().is_none_or(valid_sha256)
                && value.to_approval_id.as_deref().is_none_or(valid_sha256)
                && UtcTimestamp::parse_from_rfc3339(&value.occurred_at).is_ok()
        })
    {
        return Err(catalog_error("extension lifecycle state integrity check failed"));
    }
    let mut approved = std::collections::BTreeMap::<&str, std::collections::BTreeSet<&str>>::new();
    let mut approval_identities = std::collections::BTreeSet::<&str>::new();
    let mut reconstructed = std::collections::BTreeMap::<&str, &str>::new();
    for transition in &state.transitions {
        let current = reconstructed.get(transition.extension_id.as_str()).copied();
        if transition.from_approval_id.as_deref() != current {
            return Err(catalog_error("extension lifecycle state history is inconsistent"));
        }
        let Some(next) = transition.to_approval_id.as_deref() else {
            return Err(catalog_error("extension lifecycle transition has no approval subject"));
        };
        if transition.action == "approve" {
            if !approval_identities.insert(next)
                || !approved.entry(&transition.extension_id).or_default().insert(next)
            {
                return Err(catalog_error("extension lifecycle approval history is duplicated"));
            }
        } else {
            if !approved
                .get(transition.extension_id.as_str())
                .is_some_and(|values| values.contains(next))
            {
                return Err(catalog_error("active lifecycle pointer was never approved"));
            }
            reconstructed.insert(&transition.extension_id, next);
        }
    }
    if reconstructed.len() != state.active.len()
        || state.active.iter().any(|(extension_id, approval_id)| {
            reconstructed.get(extension_id.as_str()).copied() != Some(approval_id.as_str())
        })
    {
        return Err(catalog_error("active lifecycle pointers do not match their history"));
    }
    Ok(())
}

fn append_transition(
    state: &mut ExtensionLifecycleStateV1,
    action: &str,
    extension_id: &str,
    from_approval_id: Option<String>,
    to_approval_id: Option<String>,
) -> Result<()> {
    if state.transitions.len() >= MAX_EXTENSION_LIFECYCLE_TRANSITIONS {
        return Err(catalog_error("extension lifecycle transition boundary is exhausted"));
    }
    let sequence = u64::try_from(state.transitions.len())
        .map_err(|_| catalog_error("extension lifecycle sequence overflowed"))?
        + 1;
    state.transitions.push(ExtensionLifecycleTransitionV1 {
        sequence,
        occurred_at: UtcTimestamp::now().to_rfc3339(),
        action: action.to_string(),
        extension_id: extension_id.to_string(),
        from_approval_id,
        to_approval_id,
    });
    Ok(())
}

fn permission_changes(
    prior: Option<&ExtensionPermissionsV1>,
    candidate: &ExtensionPermissionsV1,
) -> Result<Vec<ExtensionPermissionChangeV1>> {
    let mut changes = Vec::new();
    let empty_targets = Vec::new();
    let empty_capabilities = Vec::new();
    let empty_endpoints = Vec::new();
    let before_targets =
        prior.map_or(empty_targets.as_slice(), |value| value.target_kinds.as_slice());
    let before_capabilities =
        prior.map_or(empty_capabilities.as_slice(), |value| value.capabilities.as_slice());
    let before_endpoints =
        prior.map_or(empty_endpoints.as_slice(), |value| value.network_endpoints.as_slice());
    push_set_change(&mut changes, "target_kinds", before_targets, &candidate.target_kinds)?;
    push_change(
        &mut changes,
        "strongest_effect",
        prior.map(|value| &value.strongest_effect),
        &candidate.strongest_effect,
        prior.is_none_or(|value| candidate.strongest_effect > value.strongest_effect),
    )?;
    push_set_change(&mut changes, "capabilities", before_capabilities, &candidate.capabilities)?;
    push_set_change(
        &mut changes,
        "network_endpoints",
        before_endpoints,
        &candidate.network_endpoints,
    )?;
    macro_rules! budget {
        ($field:ident) => {
            push_change(
                &mut changes,
                concat!("budgets.", stringify!($field)),
                prior.map(|value| &value.budgets.$field),
                &candidate.budgets.$field,
                prior.is_none_or(|value| candidate.budgets.$field > value.budgets.$field),
            )?;
        };
    }
    budget!(timeout_ms);
    budget!(fuel);
    budget!(memory_bytes);
    budget!(input_bytes);
    budget!(output_bytes);
    budget!(effects);
    budget!(artifact_bytes);
    budget!(artifacts);
    Ok(changes)
}

fn push_set_change<T: Serialize + PartialEq>(
    output: &mut Vec<ExtensionPermissionChangeV1>,
    field: &str,
    before: &[T],
    after: &[T],
) -> Result<()> {
    if before == after {
        return Ok(());
    }
    let widened = after.iter().any(|item| !before.contains(item));
    output.push(ExtensionPermissionChangeV1 {
        field: field.to_string(),
        before: json_string(before)?,
        after: json_string(after)?,
        widened,
    });
    Ok(())
}

fn push_change<T: Serialize + PartialEq>(
    output: &mut Vec<ExtensionPermissionChangeV1>,
    field: &str,
    before: Option<&T>,
    after: &T,
    widened: bool,
) -> Result<()> {
    if before == Some(after) {
        return Ok(());
    }
    output.push(ExtensionPermissionChangeV1 {
        field: field.to_string(),
        before: before.map_or_else(|| Ok("null".to_string()), json_string)?,
        after: json_string(after)?,
        widened,
    });
    Ok(())
}

fn json_string<T: Serialize + ?Sized>(value: &T) -> Result<String> {
    serde_json::to_string(value)
        .map_err(|_| catalog_error("permission difference value cannot be encoded"))
}

fn approval_path(root: &Path, approval_id: &str) -> Result<PathBuf> {
    if !valid_sha256(approval_id) {
        return Err(catalog_error("approval identity is invalid"));
    }
    Ok(root.join(APPROVALS_DIRECTORY).join(format!("{approval_id}.json")))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= scorchkit_extension::MAX_EXTENSION_ID_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'_' | b'.' | b'/')
        })
}

fn ensure_private_directory(engagement: &Engagement, path: &Path) -> Result<()> {
    authorize(engagement, path, EffectClass::ActiveSafe, false)?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => return require_private_directory_metadata(&metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        if let Err(error) = builder.create(path) {
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
        }
    }
    #[cfg(not(unix))]
    if let Err(error) = std::fs::create_dir(path) {
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(error.into());
        }
    }
    let metadata = std::fs::symlink_metadata(path)?;
    require_private_directory_metadata(&metadata)
}

fn require_private_directory_metadata(metadata: &std::fs::Metadata) -> Result<()> {
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(catalog_error("lifecycle path is not a regular directory"));
    }
    #[cfg(unix)]
    require_private_mode(metadata)?;
    #[cfg(windows)]
    crate::windows_support::check_directory_metadata(metadata)?;
    Ok(())
}

fn acquire_lifecycle_lock(engagement: &Engagement, root: &Path) -> Result<LifecycleLock> {
    let path = root.join(LOCK_FILE);
    authorize(engagement, &path, EffectClass::ActiveSafe, false)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(catalog_error("extension lifecycle lock is not a regular file"));
    }
    #[cfg(unix)]
    require_private_mode(&opened)?;
    fs2::FileExt::lock_exclusive(&file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let current = std::fs::metadata(&path)?;
        if opened.dev() != current.dev() || opened.ino() != current.ino() {
            return Err(catalog_error("extension lifecycle lock changed during acquisition"));
        }
    }
    Ok(LifecycleLock { file })
}

fn write_immutable_json<T: Serialize>(
    engagement: &Engagement,
    path: &Path,
    value: &T,
) -> Result<()> {
    authorize(engagement, path, EffectClass::ActiveSafe, false)?;
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|_| catalog_error("lifecycle record cannot be encoded"))?;
    match private_create_new(path) {
        Ok(mut file) => {
            file.write_all(&bytes)?;
            file.sync_all()?;
            finish_publication(path)?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            require_private_regular_file(path)?;
            let (_, existing) = open_bounded(path, MAX_EXTENSION_CATALOG_BYTES, &|path| {
                authorize(engagement, path, EffectClass::Passive, false)
            })?;
            if existing == bytes {
                Ok(())
            } else {
                Err(catalog_error("immutable approval already exists with different bytes"))
            }
        }
        Err(error) => Err(error.into()),
    }
}

fn atomic_write_json<T: Serialize>(engagement: &Engagement, path: &Path, value: &T) -> Result<()> {
    authorize(engagement, path, EffectClass::ActiveSafe, false)?;
    if path.exists() && std::fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(catalog_error("lifecycle state destination is a symlink"));
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|_| catalog_error("lifecycle state cannot be encoded"))?;
    let parent = path.parent().ok_or_else(|| catalog_error("lifecycle state has no parent"))?;
    let temporary = parent.join(format!(".state-{}.tmp", uuid::Uuid::new_v4()));
    authorize(engagement, &temporary, EffectClass::ActiveSafe, false)?;
    let mut file = private_create_new(&temporary)?;
    if let Err(error) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error.into());
    }
    drop(file);
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error.into());
    }
    finish_publication(path)
}

fn private_create_new(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(windows)]
    crate::windows_support::write_through(&mut options);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(0o400_000);
    }
    options.open(path)
}

fn require_private_regular_file(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(catalog_error("lifecycle record is not a regular file"));
    }
    #[cfg(unix)]
    require_private_mode(&metadata)?;
    Ok(())
}

#[cfg(unix)]
fn require_private_mode(metadata: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(catalog_error("lifecycle state permissions or owner are not private"));
    }
    Ok(())
}

fn finish_publication(path: &Path) -> Result<()> {
    let parent = path.parent().ok_or_else(|| catalog_error("lifecycle path has no parent"))?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    #[cfg(windows)]
    crate::windows_support::check_publication_directory(parent)?;
    Ok(())
}

fn authorize(
    engagement: &Engagement,
    path: &Path,
    effect: EffectClass,
    extension: bool,
) -> Result<()> {
    let policy_path = if path.exists() {
        path
    } else {
        path.parent().ok_or_else(|| catalog_error("new lifecycle path has no parent"))?
    };
    let target = PolicyTarget::Code(policy_path.to_path_buf());
    engagement.authorize(target.clone(), Capability::LocalState, effect).require()?;
    if extension {
        engagement.authorize(target, Capability::ExtensionExecute, effect).require()?;
    }
    Ok(())
}

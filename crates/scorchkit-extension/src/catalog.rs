use std::collections::BTreeSet;
use std::path::{Component, Path};

use scorchkit_core::AdapterTargetKind;
use scorchkit_policy::EffectClass;
use serde::{Deserialize, Serialize};

use crate::{
    ExtensionBudgetsV1, ExtensionCapabilityV1, ExtensionManifestV1, MAX_EXTENSION_ID_BYTES,
    MAX_EXTENSION_TEXT_BYTES,
};

pub const EXTENSION_CATALOG_ENVELOPE_SCHEMA_V1: &str = "scorchkit.extension-catalog-envelope/v1";
pub const EXTENSION_CATALOG_PAYLOAD_SCHEMA_V1: &str = "scorchkit.extension-catalog/v1";
pub const EXTENSION_APPROVAL_SCHEMA_V1: &str = "scorchkit.extension-approval/v1";
pub const EXTENSION_LIFECYCLE_STATE_SCHEMA_V1: &str = "scorchkit.extension-lifecycle-state/v1";
pub const EXTENSION_CATALOG_SIGNATURE_DOMAIN_V1: &[u8] =
    b"scorchkit.extension-catalog-signature/v1\0";
pub const MAX_EXTENSION_CATALOG_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_EXTENSION_CATALOG_PAYLOAD_BYTES: usize = 3 * 1024 * 1024;
pub const MAX_EXTENSION_CATALOG_RELEASES: usize = 256;
pub const MAX_EXTENSION_CATALOG_REVOCATIONS: usize = 512;
pub const MAX_EXTENSION_NETWORK_ENDPOINTS: usize = 64;
pub const MAX_EXTENSION_LIFECYCLE_TRANSITIONS: usize = 4096;

/// Raw-payload signed catalog envelope. The payload is decoded but never reserialized for
/// signature verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedExtensionCatalogV1 {
    pub schema_version: String,
    pub key_id: String,
    pub payload_sha256: String,
    pub payload_base64: String,
    pub signature_base64: String,
}

/// Signed catalog payload issued by exactly one publisher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionCatalogPayloadV1 {
    pub schema_version: String,
    pub catalog_id: String,
    pub publisher_id: String,
    pub sequence: u64,
    pub valid_from: String,
    pub valid_until: String,
    pub releases: Vec<ExtensionCatalogReleaseV1>,
    pub revocations: Vec<ExtensionCatalogRevocationV1>,
}

/// Exact release subject bound by a catalog signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionCatalogReleaseV1 {
    pub release_id: String,
    pub extension_id: String,
    pub version: String,
    /// Catalog-relative regular JSON file. Nested and absolute paths are rejected.
    pub manifest_file: String,
    pub manifest_sha256: String,
    pub module_sha256: String,
    pub permissions: ExtensionPermissionsV1,
    pub permissions_sha256: String,
    pub provenance: ExtensionReleaseProvenanceV1,
    pub conformance: ExtensionConformanceV1,
}

/// Signed, normalized upper bound on one release's requested authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionPermissionsV1 {
    pub target_kinds: Vec<AdapterTargetKind>,
    pub strongest_effect: EffectClass,
    pub capabilities: Vec<ExtensionCapabilityV1>,
    /// Exact HTTP(S) origins (`scheme://host[:port]`) the extension may request.
    pub network_endpoints: Vec<String>,
    pub budgets: ExtensionBudgetsV1,
}

/// Signed build/source attribution kept with every historical result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionReleaseProvenanceV1 {
    pub source: String,
    pub revision: String,
    pub build_sha256: String,
}

/// Signed conformance result for the exact release subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionConformanceV1 {
    pub suite: String,
    pub passed: bool,
    pub report_sha256: String,
}

/// Publisher assertion that an exact release or signing key must no longer execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionCatalogRevocationV1 {
    pub release_id: Option<String>,
    pub key_id: Option<String>,
    pub reason: String,
}

/// One reviewable normalized change between an active and candidate permission profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionPermissionChangeV1 {
    pub field: String,
    pub before: String,
    pub after: String,
    pub widened: bool,
}

/// Immutable content-addressed approval record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionApprovalV1 {
    pub schema_version: String,
    pub approval_id: String,
    pub approved_at: String,
    pub catalog_path: String,
    pub catalog_id: String,
    pub publisher_id: String,
    pub key_id: String,
    pub catalog_sequence: u64,
    pub payload_sha256: String,
    pub release: ExtensionCatalogReleaseV1,
    pub manifest_path: String,
    pub module_path: String,
    pub permission_changes: Vec<ExtensionPermissionChangeV1>,
    pub permission_diff_sha256: String,
}

/// One append-preserved local lifecycle decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionLifecycleTransitionV1 {
    pub sequence: u64,
    pub occurred_at: String,
    pub action: String,
    pub extension_id: String,
    pub from_approval_id: Option<String>,
    pub to_approval_id: Option<String>,
}

/// Atomic active pointers plus bounded append-preserved history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionLifecycleStateV1 {
    pub schema_version: String,
    /// Highest exact catalog checkpoint accepted into local approval state, keyed by catalog ID.
    #[serde(default)]
    pub catalog_checkpoints: std::collections::BTreeMap<String, ExtensionCatalogCheckpointV1>,
    pub active: std::collections::BTreeMap<String, String>,
    pub transitions: Vec<ExtensionLifecycleTransitionV1>,
}

/// Highest locally accepted sequence and the one payload allowed to own that sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionCatalogCheckpointV1 {
    pub sequence: u64,
    pub payload_sha256: String,
}

impl Default for ExtensionLifecycleStateV1 {
    fn default() -> Self {
        Self {
            schema_version: EXTENSION_LIFECYCLE_STATE_SCHEMA_V1.to_string(),
            catalog_checkpoints: std::collections::BTreeMap::new(),
            active: std::collections::BTreeMap::new(),
            transitions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExtensionCatalogContractError {
    #[error("unsupported extension catalog schema")]
    Schema,
    #[error("invalid extension catalog field: {0}")]
    Field(&'static str),
    #[error("extension catalog collection exceeds its boundary: {0}")]
    Boundary(&'static str),
    #[error("extension catalog contains duplicate identities")]
    Duplicate,
}

impl ExtensionCatalogPayloadV1 {
    /// Validate closed shape invariants that do not require trust or a clock.
    ///
    /// # Errors
    ///
    /// Returns the first schema, field, boundary, or duplicate-identity violation.
    pub fn validate_shape(&self) -> Result<(), ExtensionCatalogContractError> {
        if self.schema_version != EXTENSION_CATALOG_PAYLOAD_SCHEMA_V1 {
            return Err(ExtensionCatalogContractError::Schema);
        }
        validate_id(&self.catalog_id, "catalog_id")?;
        validate_id(&self.publisher_id, "publisher_id")?;
        if self.sequence == 0 || self.valid_from.is_empty() || self.valid_until.is_empty() {
            return Err(ExtensionCatalogContractError::Field("validity"));
        }
        if self.releases.len() > MAX_EXTENSION_CATALOG_RELEASES {
            return Err(ExtensionCatalogContractError::Boundary("releases"));
        }
        if self.revocations.len() > MAX_EXTENSION_CATALOG_REVOCATIONS {
            return Err(ExtensionCatalogContractError::Boundary("revocations"));
        }
        let mut releases = BTreeSet::new();
        let mut extension_versions = BTreeSet::new();
        for release in &self.releases {
            release.validate_shape()?;
            if !releases.insert(&release.release_id)
                || !extension_versions.insert((&release.extension_id, &release.version))
            {
                return Err(ExtensionCatalogContractError::Duplicate);
            }
        }
        for revocation in &self.revocations {
            revocation.validate_shape()?;
        }
        Ok(())
    }
}

impl ExtensionCatalogReleaseV1 {
    /// Validate one release's bounded identities and signed evidence shape.
    ///
    /// # Errors
    ///
    /// Returns the first malformed identity, digest, permission, or evidence field.
    pub fn validate_shape(&self) -> Result<(), ExtensionCatalogContractError> {
        validate_id(&self.release_id, "release_id")?;
        validate_id(&self.extension_id, "extension_id")?;
        validate_text(&self.version, "version")?;
        if !valid_single_file(&self.manifest_file, "json") {
            return Err(ExtensionCatalogContractError::Field("manifest_file"));
        }
        for (name, digest) in [
            ("manifest_sha256", &self.manifest_sha256),
            ("module_sha256", &self.module_sha256),
            ("permissions_sha256", &self.permissions_sha256),
            ("build_sha256", &self.provenance.build_sha256),
            ("report_sha256", &self.conformance.report_sha256),
        ] {
            if !is_lower_sha256(digest) {
                return Err(ExtensionCatalogContractError::Field(name));
            }
        }
        self.permissions.validate_shape()?;
        validate_text(&self.provenance.source, "provenance.source")?;
        validate_text(&self.provenance.revision, "provenance.revision")?;
        validate_id(&self.conformance.suite, "conformance.suite")?;
        if !self.conformance.passed {
            return Err(ExtensionCatalogContractError::Field("conformance.passed"));
        }
        Ok(())
    }
}

impl ExtensionPermissionsV1 {
    /// Normalize one manifest and its signed exact HTTP-origin allowances.
    #[must_use]
    pub fn from_manifest(
        manifest: &ExtensionManifestV1,
        mut network_endpoints: Vec<String>,
    ) -> Self {
        let mut target_kinds = manifest.adapter.target_kinds.clone();
        target_kinds.sort_by_key(|value| target_kind_rank(*value));
        network_endpoints.sort();
        network_endpoints.dedup();
        Self {
            target_kinds,
            strongest_effect: manifest.adapter.strongest_effect,
            capabilities: manifest.capabilities.clone(),
            network_endpoints,
            budgets: manifest.budgets.clone(),
        }
    }

    /// Validate canonical ordering and exact endpoint-origin syntax.
    ///
    /// # Errors
    ///
    /// Returns an error for duplicate, unordered, oversized, or malformed permission claims.
    pub fn validate_shape(&self) -> Result<(), ExtensionCatalogContractError> {
        if self.target_kinds.is_empty()
            || !canonical_target_kinds(&self.target_kinds)
            || !strictly_sorted(&self.capabilities)
            || self.network_endpoints.len() > MAX_EXTENSION_NETWORK_ENDPOINTS
            || !strictly_sorted(&self.network_endpoints)
        {
            return Err(ExtensionCatalogContractError::Field("permissions"));
        }
        if self.network_endpoints.iter().any(|endpoint| !valid_origin(endpoint)) {
            return Err(ExtensionCatalogContractError::Field("network_endpoints"));
        }
        Ok(())
    }
}

impl ExtensionCatalogRevocationV1 {
    fn validate_shape(&self) -> Result<(), ExtensionCatalogContractError> {
        if self.release_id.is_some() == self.key_id.is_some() {
            return Err(ExtensionCatalogContractError::Field("revocation_subject"));
        }
        if let Some(release_id) = &self.release_id {
            validate_id(release_id, "revocation.release_id")?;
        }
        if let Some(key_id) = &self.key_id {
            validate_id(key_id, "revocation.key_id")?;
        }
        validate_text(&self.reason, "revocation.reason")
    }
}

fn validate_id(value: &str, field: &'static str) -> Result<(), ExtensionCatalogContractError> {
    if value.is_empty()
        || value.len() > MAX_EXTENSION_ID_BYTES
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'_' | b'.' | b'/')
        })
    {
        return Err(ExtensionCatalogContractError::Field(field));
    }
    Ok(())
}

fn validate_text(value: &str, field: &'static str) -> Result<(), ExtensionCatalogContractError> {
    if value.trim().is_empty()
        || value.len() > MAX_EXTENSION_TEXT_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(ExtensionCatalogContractError::Field(field));
    }
    Ok(())
}

fn valid_single_file(value: &str, extension: &str) -> bool {
    let path = Path::new(value);
    path.extension().and_then(|value| value.to_str()) == Some(extension)
        && path.components().count() == 1
        && matches!(path.components().next(), Some(Component::Normal(_)))
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn strictly_sorted<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn canonical_target_kinds(values: &[AdapterTargetKind]) -> bool {
    values.windows(2).all(|pair| target_kind_rank(pair[0]) < target_kind_rank(pair[1]))
}

const fn target_kind_rank(value: AdapterTargetKind) -> u8 {
    match value {
        AdapterTargetKind::SourceTree => 0,
        AdapterTargetKind::DependencyManifest => 1,
        AdapterTargetKind::ApplicationArtifact => 2,
        AdapterTargetKind::WebApplication => 3,
        AdapterTargetKind::Api => 4,
        AdapterTargetKind::Network => 5,
        AdapterTargetKind::CloudAccount => 6,
    }
}

fn valid_origin(value: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && url.origin().ascii_serialization() == value
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

//! Agent-neutral application supply-chain evidence and coverage contracts.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::severity::Severity;

/// Versioned schema identifier for supply-chain assessment records.
pub const SUPPLY_CHAIN_ASSESSMENT_SCHEMA_V1: &str = "scorchkit.supply-chain-assessment.v1";

/// Explicit local target kinds accepted by the application supply-chain service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupplyChainTargetKind {
    SourceDirectory,
    DirectoryArtifact,
    FileArtifact,
    OciArchive,
    OciLayout,
    CycloneDxSbom,
}

/// Canonical identity of the local target assessed by supply-chain tooling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyChainTarget {
    pub kind: SupplyChainTargetKind,
    pub canonical_path: PathBuf,
    /// Caller-supplied revision when known (for example, a Git commit).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// Digest of the target artifact or deterministic inventory input when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Which application dependency question a tool observation answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyEvidenceKind {
    DeclaredSourceDependency,
    BuiltArtifactComponent,
}

/// Overall integrity of an application supply-chain assessment.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupplyChainCoverageStatus {
    #[default]
    Complete,
    /// An applicable prerequisite was absent or unusable before its phase could run.
    Incomplete,
    /// A phase started but its execution or evidence validation failed.
    Degraded,
}

impl SupplyChainCoverageStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
            Self::Degraded => "degraded",
        }
    }
}

/// Stable pipeline phase names used by coverage gaps and public projections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupplyChainPhase {
    TargetAuthorization,
    SourceDiscovery,
    SourceDependencyScan,
    SbomProduction,
    SbomValidation,
    ArtifactVulnerabilityScan,
    Correlation,
    ProviderRefresh,
}

impl SupplyChainPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TargetAuthorization => "target_authorization",
            Self::SourceDiscovery => "source_discovery",
            Self::SourceDependencyScan => "source_dependency_scan",
            Self::SbomProduction => "sbom_production",
            Self::SbomValidation => "sbom_validation",
            Self::ArtifactVulnerabilityScan => "artifact_vulnerability_scan",
            Self::Correlation => "correlation",
            Self::ProviderRefresh => "provider_refresh",
        }
    }
}

/// Machine-readable reason why applicable supply-chain coverage is not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupplyChainGapKind {
    LocalStateUnavailable,
    MissingTool,
    IncompatibleToolVersion,
    MissingProviderSnapshot,
    StaleProviderSnapshot,
    InvalidProviderSnapshot,
    UnsupportedTarget,
    NoSupportedManifest,
    ProducerFailed,
    ConsumerFailed,
    OutputInvalid,
    OutputLimitExceeded,
    UpstreamUnavailable,
    ArtifactUnavailable,
    InvalidPackageIdentity,
}

impl SupplyChainGapKind {
    /// Stable machine identifier shared by module outcomes and public projections.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalStateUnavailable => "local_state_unavailable",
            Self::MissingTool => "missing_tool",
            Self::IncompatibleToolVersion => "incompatible_tool_version",
            Self::MissingProviderSnapshot => "missing_provider_snapshot",
            Self::StaleProviderSnapshot => "stale_provider_snapshot",
            Self::InvalidProviderSnapshot => "invalid_provider_snapshot",
            Self::UnsupportedTarget => "unsupported_target",
            Self::NoSupportedManifest => "no_supported_manifest",
            Self::ProducerFailed => "producer_failed",
            Self::ConsumerFailed => "consumer_failed",
            Self::OutputInvalid => "output_invalid",
            Self::OutputLimitExceeded => "output_limit_exceeded",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::ArtifactUnavailable => "artifact_unavailable",
            Self::InvalidPackageIdentity => "invalid_package_identity",
        }
    }

    /// Return whether this gap means a phase attempted execution and failed.
    #[must_use]
    pub const fn is_degraded(self) -> bool {
        matches!(
            self,
            Self::ProducerFailed
                | Self::ConsumerFailed
                | Self::OutputInvalid
                | Self::OutputLimitExceeded
                | Self::ArtifactUnavailable
        )
    }
}

/// One explicit coverage gap. Human detail is redacted at every serde boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyChainCoverageGap {
    pub phase: SupplyChainPhase,
    pub kind: SupplyChainGapKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    #[serde(
        serialize_with = "serialize_redacted_detail",
        deserialize_with = "deserialize_redacted_detail"
    )]
    pub detail: String,
}

impl SupplyChainCoverageGap {
    #[must_use]
    pub fn new(
        phase: SupplyChainPhase,
        kind: SupplyChainGapKind,
        component: Option<String>,
        detail: impl AsRef<str>,
    ) -> Self {
        Self { phase, kind, component, detail: crate::observation::redact_text(detail.as_ref()) }
    }
}

fn serialize_redacted_detail<S>(detail: &str, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&crate::observation::redact_text(detail))
}

fn deserialize_redacted_detail<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(|detail| crate::observation::redact_text(&detail))
}

/// Health of an immutable local provider snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSnapshotState {
    Ready,
    Missing,
    Stale,
    Invalid,
}

/// Provenance and integrity metadata for one provider database snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSnapshot {
    pub provider: String,
    pub snapshot_id: String,
    pub schema_version: String,
    /// Immutable directory supplied to the external scanner as its cache root.
    pub consumer_path: PathBuf,
    /// Immutable snapshot root containing the validated provider manifest and artifacts.
    pub canonical_path: PathBuf,
    pub state: ProviderSnapshotState,
    pub expected_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub computed_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_built_at: Option<UtcTimestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<UtcTimestamp>,
    pub maximum_age_seconds: u64,
    /// Redacted integrity diagnostic when `state` is `Invalid`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_optional_redacted_detail",
        deserialize_with = "deserialize_optional_redacted_detail"
    )]
    pub validation_error: Option<String>,
}

// JUSTIFICATION: Serde's field serializer contract passes `&Option<String>`; accepting
// `Option<&String>` would make the function incompatible with `serialize_with`.
#[allow(clippy::ref_option)]
fn serialize_optional_redacted_detail<S>(
    detail: &Option<String>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    detail.as_deref().map(crate::observation::redact_text).serialize(serializer)
}

fn deserialize_optional_redacted_detail<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
        .map(|detail| detail.map(|value| crate::observation::redact_text(&value)))
}

/// Provenance for the exact `CycloneDX` document shared with all consumers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomArtifact {
    pub canonical_path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub format: String,
    pub specification_version: String,
    pub producer: String,
    pub producer_version: String,
    pub produced_at: UtcTimestamp,
}

/// Typed identity for a source dependency or built-artifact component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageIdentity {
    pub evidence_kind: DependencyEvidenceKind,
    pub package_type: String,
    pub name: String,
    pub installed_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    /// Canonical supplied PURL. `ScorchKit` never fabricates this value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Original invalid PURL retained as an explicit identity/coverage defect.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invalid_purl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct: Option<bool>,
}

/// Advisory identifier with the provider's primary ID and all known aliases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryIdentity {
    pub primary_id: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub aliases: BTreeSet<String>,
}

impl AdvisoryIdentity {
    /// Return primary ID and aliases in normalized, deterministic form.
    #[must_use]
    pub fn normalized_ids(&self) -> BTreeSet<String> {
        let mut ids = self
            .aliases
            .iter()
            .map(|identifier| identifier.trim().to_ascii_uppercase())
            .collect::<BTreeSet<_>>();
        ids.insert(self.primary_id.trim().to_ascii_uppercase());
        ids.retain(|identifier| !identifier.is_empty());
        ids
    }
}

/// One tool-specific vulnerability observation. Raw evidence remains a separate retained artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyChainObservation {
    pub tool: String,
    pub tool_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_snapshot_id: Option<String>,
    pub target_revision: String,
    pub package: PackageIdentity,
    pub advisory: AdvisoryIdentity,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_source: Option<String>,
    pub raw_evidence_sha256: String,
    pub raw_evidence_path: PathBuf,
}

/// A correlation cluster referencing tool observations without replacing them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyChainCorrelation {
    pub target_revision: String,
    pub purl: String,
    pub advisory_ids: BTreeSet<String>,
    pub observation_indexes: Vec<usize>,
}

/// Canonical supply-chain result shared by every application-facing projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyChainAssessment {
    pub schema: String,
    pub target: SupplyChainTarget,
    pub coverage_status: SupplyChainCoverageStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<SupplyChainCoverageGap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_snapshots: Vec<ProviderSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbom: Option<SbomArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<SupplyChainObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub correlations: Vec<SupplyChainCorrelation>,
}

impl SupplyChainAssessment {
    #[must_use]
    pub fn new(target: SupplyChainTarget) -> Self {
        Self {
            schema: SUPPLY_CHAIN_ASSESSMENT_SCHEMA_V1.to_string(),
            target,
            coverage_status: SupplyChainCoverageStatus::Complete,
            gaps: Vec::new(),
            provider_snapshots: Vec::new(),
            sbom: None,
            observations: Vec::new(),
            correlations: Vec::new(),
        }
    }

    /// Add a gap and recompute assessment integrity.
    pub fn record_gap(&mut self, gap: SupplyChainCoverageGap) {
        self.gaps.push(gap);
        self.refresh_coverage_status();
    }

    /// Recompute coverage from all gaps, with degraded taking precedence over incomplete.
    pub fn refresh_coverage_status(&mut self) {
        self.coverage_status = if self.gaps.iter().any(|gap| gap.kind.is_degraded()) {
            SupplyChainCoverageStatus::Degraded
        } else if self.gaps.is_empty() {
            SupplyChainCoverageStatus::Complete
        } else {
            SupplyChainCoverageStatus::Incomplete
        };
    }

    /// Rebuild deterministic cross-tool correlations from retained observations.
    pub fn correlate(&mut self) {
        self.correlations = correlate_observations(&self.observations);
    }

    /// Merge compatible evidence while retaining the first target identity as canonical.
    pub fn merge(&mut self, other: Self) {
        if self.target != other.target {
            self.record_gap(SupplyChainCoverageGap::new(
                SupplyChainPhase::Correlation,
                SupplyChainGapKind::UnsupportedTarget,
                Some("assessment_merge".to_string()),
                "refused to merge supply-chain evidence from a different target identity",
            ));
            return;
        }
        if self.sbom.is_none() {
            self.sbom = other.sbom;
        }
        self.gaps.extend(other.gaps);
        self.provider_snapshots.extend(other.provider_snapshots);
        self.observations.extend(other.observations);
        self.refresh_coverage_status();
        self.correlate();
    }
}

/// Correlate observations only when target revision, supplied PURL, and advisory identity overlap.
#[must_use]
pub fn correlate_observations(
    observations: &[SupplyChainObservation],
) -> Vec<SupplyChainCorrelation> {
    let mut clusters: Vec<SupplyChainCorrelation> = Vec::new();

    for (index, observation) in observations.iter().enumerate() {
        let Some(purl) = observation.package.purl.as_ref() else {
            continue;
        };
        let advisory_ids = observation.advisory.normalized_ids();
        if advisory_ids.is_empty() {
            continue;
        }

        let matching = clusters.iter().position(|cluster| {
            cluster.target_revision == observation.target_revision
                && cluster.purl == *purl
                && !cluster.advisory_ids.is_disjoint(&advisory_ids)
        });
        if let Some(cluster_index) = matching {
            let cluster = &mut clusters[cluster_index];
            cluster.advisory_ids.extend(advisory_ids);
            cluster.observation_indexes.push(index);
        } else {
            clusters.push(SupplyChainCorrelation {
                target_revision: observation.target_revision.clone(),
                purl: purl.clone(),
                advisory_ids,
                observation_indexes: vec![index],
            });
        }
    }

    // Fold clusters that became transitively connected after aliases were merged.
    let mut cursor = 0;
    while cursor < clusters.len() {
        let mut candidate = cursor + 1;
        while candidate < clusters.len() {
            let same_identity = clusters[cursor].target_revision
                == clusters[candidate].target_revision
                && clusters[cursor].purl == clusters[candidate].purl
                && !clusters[cursor].advisory_ids.is_disjoint(&clusters[candidate].advisory_ids);
            if same_identity {
                let removed = clusters.remove(candidate);
                clusters[cursor].advisory_ids.extend(removed.advisory_ids);
                clusters[cursor].observation_indexes.extend(removed.observation_indexes);
                clusters[cursor].observation_indexes.sort_unstable();
                clusters[cursor].observation_indexes.dedup();
            } else {
                candidate += 1;
            }
        }
        cursor += 1;
    }

    clusters.sort_by(|left, right| {
        (&left.target_revision, &left.purl, &left.advisory_ids).cmp(&(
            &right.target_revision,
            &right.purl,
            &right.advisory_ids,
        ))
    });
    clusters
}

/// Count retained observations by tool without changing their canonical ordering.
#[must_use]
pub fn observation_counts_by_tool(
    observations: &[SupplyChainObservation],
) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for observation in observations {
        *counts.entry(observation.tool.clone()).or_insert(0) += 1;
    }
    counts
}

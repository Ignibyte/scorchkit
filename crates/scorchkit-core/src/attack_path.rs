//! Versioned source-to-runtime attack-path correlation contracts.
//!
//! Canonical attack paths are derived only from typed finding-v2 locations, scanner provenance,
//! correlation keys, code flows, and redacted scanner evidence. Legacy title/module heuristics and
//! agent analysis are deliberately outside this boundary.

use std::collections::{BTreeMap, BTreeSet};

use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::evidence::HttpEvidence;
use crate::finding::Finding;
use crate::observation::{
    redact_text, CorrelationKey, EvidencePayload, FindingRecordV2, HttpParameterIdentity,
    ObservationLocation, ScannerProvenance,
};
use crate::severity::Severity;

/// Canonical attack-path record schema.
pub const ATTACK_PATH_SCHEMA_V1: &str = "scorchkit.attack-path/v1";
/// Deterministic attack-path identity schema.
pub const ATTACK_PATH_IDENTITY_SCHEMA_V1: &str = "scorchkit.attack-path-identity/v1";
/// Correlation response schema.
pub const ATTACK_PATH_CORRELATION_SCHEMA_V1: &str = "scorchkit.attack-path-correlation/v1";
/// Focused verification selection schema.
pub const FOCUSED_VERIFICATION_SCHEMA_V1: &str = "scorchkit.focused-verification/v1";
/// Verification attempt schema.
pub const VERIFICATION_ATTEMPT_SCHEMA_V1: &str = "scorchkit.verification-attempt/v1";
/// Attack-path transition schema.
pub const ATTACK_PATH_TRANSITION_SCHEMA_V1: &str = "scorchkit.attack-path-transition/v1";

/// Hard ceiling for one correlation operation.
pub const MAX_CORRELATION_FINDINGS: usize = 4_096;
/// Hard ceiling for paths returned by one correlation operation.
pub const MAX_CORRELATED_PATHS: usize = 1_024;
/// Hard ceiling for one normalized facet value.
pub const MAX_CORRELATION_FACET_BYTES: usize = 512;
/// Hard ceiling for correlation-relevant keys, evidence records, flows, and nested flows on one
/// finding.
pub const MAX_CORRELATION_DETAILS_PER_FINDING: usize = 256;
/// Hard ceiling for source/runtime candidate-pair evaluations in one operation.
pub const MAX_CORRELATION_PAIR_EVALUATIONS: usize = 65_536;
/// Hard ceiling for append-preserved evidence records reconstructed by one project adapter call.
pub const MAX_CORRELATION_PROJECT_EVIDENCE: usize = 16_384;

/// Correlation completion state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackPathCorrelationStatus {
    /// Every supplied finding was considered within the resource ceilings.
    Complete,
    /// At least one input or output ceiling prevented complete consideration.
    Incomplete,
}

/// A typed reason the correlation inventory is incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackPathCorrelationGapKind {
    /// The supplied finding inventory exceeds the hard ceiling.
    FindingLimitExceeded,
    /// The candidate path inventory exceeds the hard ceiling.
    PathLimitExceeded,
    /// A correlation key was empty or exceeded the value ceiling.
    InvalidFacet,
    /// A legacy location could not participate in typed correlation.
    UnsupportedLocation,
    /// A durable finding could not be decoded as its declared canonical record.
    MalformedFindingRecord,
    /// One finding exceeded a correlation-relevant detail ceiling.
    FindingDetailLimitExceeded,
    /// A finding had a non-finite confidence or another invalid canonical field.
    InvalidFindingRecord,
    /// The source/runtime cross-product exceeded the CPU-work ceiling.
    PairEvaluationLimitExceeded,
    /// The project adapter truncated append-preserved evidence at its read ceiling.
    ProjectEvidenceLimitExceeded,
}

/// One bounded correlation-coverage gap.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AttackPathCorrelationGap {
    /// Stable reason code.
    pub kind: AttackPathCorrelationGapKind,
    /// Finding identity involved, when the gap is finding-specific.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding_identity: Option<String>,
}

/// Canonical result of one project-scoped correlation operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttackPathCorrelation {
    /// Record schema.
    pub schema: String,
    /// Completion status.
    pub status: AttackPathCorrelationStatus,
    /// Deterministically ordered canonical paths.
    pub paths: Vec<AttackPath>,
    /// Deterministically ordered coverage gaps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<AttackPathCorrelationGap>,
}

/// Typed correlation facet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationFacetKind {
    /// Application identity or runtime origin.
    Application,
    /// Deployment or source-revision identity.
    Deployment,
    /// Normalized HTTP route.
    Route,
    /// Schema operation identity.
    Operation,
    /// HTTP method.
    Method,
    /// HTTP parameter name and carrier.
    Parameter,
    /// Package, service, or application component identity.
    Component,
    /// CWE, OWASP, or equivalent weakness identity.
    Weakness,
    /// Explicit test identity for later focused verification.
    Test,
    /// Other exact scanner-supplied correlation identity.
    Explicit,
}

impl CorrelationFacetKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Deployment => "deployment",
            Self::Route => "route",
            Self::Operation => "operation",
            Self::Method => "method",
            Self::Parameter => "parameter",
            Self::Component => "component",
            Self::Weakness => "weakness",
            Self::Test => "test",
            Self::Explicit => "explicit",
        }
    }
}

/// One normalized cross-observation identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CorrelationFacet {
    /// Facet class.
    pub kind: CorrelationFacetKind,
    /// Lowercase namespace.
    pub namespace: String,
    /// Namespace-local normalized value.
    pub value: String,
}

impl CorrelationFacet {
    fn from_parts(
        kind: CorrelationFacetKind,
        namespace: impl Into<String>,
        value: impl Into<String>,
    ) -> Option<Self> {
        let supplied_namespace = namespace.into().trim().to_lowercase();
        if supplied_namespace.is_empty() || supplied_namespace.len() > MAX_CORRELATION_FACET_BYTES {
            return None;
        }
        let namespace = match kind {
            CorrelationFacetKind::Application => "application".to_string(),
            CorrelationFacetKind::Deployment => "deployment".to_string(),
            CorrelationFacetKind::Route => "http-route".to_string(),
            CorrelationFacetKind::Operation => "operation".to_string(),
            CorrelationFacetKind::Method => "http-method".to_string(),
            CorrelationFacetKind::Parameter => "http-parameter".to_string(),
            CorrelationFacetKind::Test => "test".to_string(),
            CorrelationFacetKind::Component
            | CorrelationFacetKind::Weakness
            | CorrelationFacetKind::Explicit => supplied_namespace,
        };
        let value = normalize_facet_value(kind, &value.into())?;
        if namespace.is_empty()
            || namespace.len() > MAX_CORRELATION_FACET_BYTES
            || value.len() > MAX_CORRELATION_FACET_BYTES
        {
            return None;
        }
        Some(Self { kind, namespace, value })
    }

    fn identity_part(&self) -> String {
        format!("{}\0{}\0{}", self.kind.as_str(), self.namespace, self.value)
    }
}

/// Evidence-supported path state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackPathState {
    /// Static and runtime evidence share only a weak identity.
    Suspected,
    /// A precise application surface is shared, but complete reproduction proof is absent.
    Reachable,
    /// Comparable source flow and runtime HTTP evidence reproduce the same deployed weakness.
    Reproduced,
    /// Complete comparable verification no longer reproduces a previously reproduced path.
    Mitigated,
    /// Later comparable evidence reproduced a mitigated path.
    Regressed,
}

impl AttackPathState {
    /// Stable public label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Suspected => "suspected",
            Self::Reachable => "reachable",
            Self::Reproduced => "reproduced",
            Self::Mitigated => "mitigated",
            Self::Regressed => "regressed",
        }
    }
}

/// Role of one finding in a canonical path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackPathMemberRole {
    /// Static source hypothesis.
    SourceHypothesis,
    /// Package or artifact component hypothesis.
    ComponentHypothesis,
    /// Runtime application surface and proof.
    RuntimeObservation,
}

impl AttackPathMemberRole {
    /// Stable public label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceHypothesis => "source_hypothesis",
            Self::ComponentHypothesis => "component_hypothesis",
            Self::RuntimeObservation => "runtime_observation",
        }
    }
}

/// Reference to one immutable finding and its evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttackPathMember {
    /// Stable finding-v2 identity.
    pub finding_identity: String,
    /// Producing module identifier.
    pub module_id: String,
    /// Path role.
    pub role: AttackPathMemberRole,
    /// Typed location snapshot.
    pub location: ObservationLocation,
    /// Scanner provenance snapshot.
    pub provenance: ScannerProvenance,
    /// Sorted evidence identities referenced by this member.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<String>,
    /// Original scanner confidence. Correlation never changes it.
    pub scanner_confidence: f64,
}

/// Reason a candidate could not reach a stronger state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackPathGapKind {
    /// No shared CWE, OWASP, or explicit weakness identity.
    MissingSharedWeakness,
    /// No shared route, operation, parameter, component, or application identity.
    MissingPreciseApplicationFacet,
    /// Static analysis did not supply an ordered source-to-sink flow.
    MissingSourceFlow,
    /// Runtime analysis did not supply redacted HTTP request/response proof.
    MissingRuntimeHttpProof,
    /// Source and runtime evidence have no shared deployment or revision identity.
    RevisionUnbound,
    /// Source and runtime deployment or revision identities conflict.
    RevisionConflict,
    /// Runtime HTTP proof exists but is not bound to the shared deployment/revision.
    RuntimeProofRevisionUnbound,
}

/// One typed path-strength gap.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AttackPathGap {
    /// Stable reason code.
    pub kind: AttackPathGapKind,
}

/// Stable identity assigned to a canonical path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPathIdentity {
    /// Identity algorithm schema.
    pub schema: String,
    /// Lowercase hexadecimal SHA-256 digest.
    pub value: String,
}

/// Exact static or runtime scanner input for focused verification.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ScannerVerificationSelector {
    /// Scanner or module identifier.
    pub scanner_id: String,
    /// Exact rule, query, check, or template identifier.
    pub rule_id: String,
    /// Exact rule/template digest, when supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_digest: Option<String>,
    /// Exact rule pack, template collection, or configuration identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_identity: Option<String>,
}

/// Redacted request selector for focused runtime verification.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RequestVerificationSelector {
    /// HTTP method.
    pub method: String,
    /// Normalized application route.
    pub route: String,
    /// Parameter identity without a value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter: Option<HttpParameterIdentity>,
    /// Authentication persona label without credentials.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication_persona: Option<String>,
}

impl PartialOrd for HttpParameterIdentity {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HttpParameterIdentity {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (&self.location, &self.name).cmp(&(&other.location, &other.name))
    }
}

/// Minimal inert follow-up selection for one path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FocusedVerificationSelection {
    /// Record schema.
    pub schema: String,
    /// Deterministic selection identity.
    pub identity: String,
    /// Parent path identity.
    pub path_identity: String,
    /// Exact static-analysis rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_rules: Vec<ScannerVerificationSelector>,
    /// Exact runtime probes or templates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_probes: Vec<ScannerVerificationSelector>,
    /// Redacted runtime requests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<RequestVerificationSelector>,
    /// Explicit test identities.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<String>,
}

/// Validate one focused selection restored or supplied independently of its parent attack path.
///
/// # Errors
///
/// Returns a typed error when the schema, identity, ordering, or nested selector normalization is
/// inconsistent. This does not authorize or execute the selection.
pub fn validate_focused_verification_selection(
    selection: &FocusedVerificationSelection,
) -> Result<(), AttackPathValidationError> {
    if selection.schema != FOCUSED_VERIFICATION_SCHEMA_V1 {
        return Err(AttackPathValidationError::Schema);
    }
    if !is_lower_hex_digest(&selection.path_identity)
        || selection.identity != focused_selection_identity(selection)
    {
        return Err(AttackPathValidationError::Identity);
    }
    if selection.static_rules.len() > MAX_CORRELATION_DETAILS_PER_FINDING
        || selection.runtime_probes.len() > MAX_CORRELATION_DETAILS_PER_FINDING
        || selection.requests.len() > MAX_CORRELATION_DETAILS_PER_FINDING
        || selection.tests.len() > MAX_CORRELATION_DETAILS_PER_FINDING
        || !is_strictly_ordered(&selection.static_rules)
        || !is_strictly_ordered(&selection.runtime_probes)
        || !is_strictly_ordered(&selection.requests)
        || normalized_strings(selection.tests.clone()) != selection.tests
        || !selection
            .static_rules
            .iter()
            .chain(&selection.runtime_probes)
            .all(scanner_selector_is_normalized)
        || !selection.requests.iter().all(request_selector_is_normalized)
    {
        return Err(AttackPathValidationError::Normalization);
    }
    Ok(())
}

fn is_lower_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Verification coverage state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationCoverage {
    /// Same path, deployment, selector, and relevant conditions were fully exercised.
    CompleteComparable,
    /// At least one required condition was not exercised.
    Incomplete,
    /// Verification failed before a coverage verdict was possible.
    Failed,
}

impl VerificationCoverage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::CompleteComparable => "complete_comparable",
            Self::Incomplete => "incomplete",
            Self::Failed => "failed",
        }
    }
}

/// Verification observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationOutcome {
    /// The path reproduced.
    Reproduced,
    /// The path did not reproduce under the recorded conditions.
    NotReproduced,
}

impl VerificationOutcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Reproduced => "reproduced",
            Self::NotReproduced => "not_reproduced",
        }
    }
}

/// Comparable conditions for one verification attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationConditions {
    /// Deployment/revision identity exercised by the attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_identity: Option<String>,
    /// Exact scanner configuration identities used by the attempt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_identities: Vec<String>,
}

/// One immutable focused verification attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationAttempt {
    /// Record schema.
    pub schema: String,
    /// Deterministic attempt identity.
    pub identity: String,
    /// Path being verified.
    pub path_identity: String,
    /// Exact focused selection exercised.
    pub selection_identity: String,
    /// Coverage state.
    pub coverage: VerificationCoverage,
    /// Observed result.
    pub outcome: VerificationOutcome,
    /// Comparable conditions.
    pub conditions: VerificationConditions,
    /// Sorted evidence identities produced by the attempt.
    pub evidence_ids: Vec<String>,
    /// Observation time.
    pub observed_at: UtcTimestamp,
}

impl VerificationAttempt {
    /// Construct a canonical immutable attempt.
    #[must_use]
    pub fn new(
        path_identity: impl Into<String>,
        selection_identity: impl Into<String>,
        coverage: VerificationCoverage,
        outcome: VerificationOutcome,
        mut conditions: VerificationConditions,
        mut evidence_ids: Vec<String>,
        observed_at: UtcTimestamp,
    ) -> Self {
        let path_identity = path_identity.into();
        let selection_identity = selection_identity.into();
        conditions.deployment_identity = conditions
            .deployment_identity
            .map(|value| redact_text(value.trim()))
            .filter(|value| bounded_nonempty(value));
        conditions.config_identities = normalized_strings(conditions.config_identities);
        evidence_ids = normalized_strings(evidence_ids);
        let identity = verification_attempt_identity(
            &path_identity,
            &selection_identity,
            coverage,
            outcome,
            &conditions,
            &evidence_ids,
            observed_at,
        );
        Self {
            schema: VERIFICATION_ATTEMPT_SCHEMA_V1.to_string(),
            identity,
            path_identity,
            selection_identity,
            coverage,
            outcome,
            conditions,
            evidence_ids,
            observed_at,
        }
    }

    fn is_canonical(&self) -> bool {
        let rebuilt = Self::new(
            &self.path_identity,
            &self.selection_identity,
            self.coverage,
            self.outcome,
            self.conditions.clone(),
            self.evidence_ids.clone(),
            self.observed_at,
        );
        self == &rebuilt
    }
}

/// Why a transition record exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackPathTransitionReason {
    /// Initial deterministic correlation.
    Correlated,
    /// Focused verification attempt.
    Verification,
}

impl AttackPathTransitionReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Correlated => "correlated",
            Self::Verification => "verification",
        }
    }
}

/// Append-only attack-path state history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPathTransition {
    /// Record schema.
    pub schema: String,
    /// Deterministic transition identity.
    pub identity: String,
    /// Previous state, absent for initial correlation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<AttackPathState>,
    /// State after applying the evidence or attempt.
    pub to: AttackPathState,
    /// Transition cause.
    pub reason: AttackPathTransitionReason,
    /// Attempt identity for verification transitions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt_identity: Option<String>,
    /// Coverage for verification transitions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<VerificationCoverage>,
    /// Observed outcome for verification transitions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<VerificationOutcome>,
    /// Comparable deployment and scanner conditions for verification transitions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conditions: Option<VerificationConditions>,
    /// Evidence referenced by this transition.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_ids: Vec<String>,
    /// Path confidence after the transition, separate from scanner confidence.
    pub path_confidence: u8,
    /// Observation time.
    pub observed_at: UtcTimestamp,
}

/// Canonical application attack path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttackPath {
    /// Record schema.
    pub schema: String,
    /// Stable identity.
    pub identity: AttackPathIdentity,
    /// Evidence-supported state.
    pub state: AttackPathState,
    /// Path confidence from 0 to 100, separate from every scanner confidence.
    pub path_confidence: u8,
    /// Highest member severity.
    pub severity: Severity,
    /// Exact shared facets that created the candidate.
    pub shared_facets: Vec<CorrelationFacet>,
    /// Ordered source/component and runtime members.
    pub members: Vec<AttackPathMember>,
    /// Typed reasons the path could not reach a stronger state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<AttackPathGap>,
    /// Minimal inert verification selection.
    pub focused_verification: FocusedVerificationSelection,
    /// Append-only state history.
    pub transitions: Vec<AttackPathTransition>,
}

/// Validation error for a supplied verification attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationAttemptError {
    /// Attempt schema, identity, or normalized fields are invalid.
    NonCanonical,
    /// Attempt names a different path.
    PathMismatch,
    /// Attempt names a different focused selection.
    SelectionMismatch,
    /// Attempt predates the current path history.
    Stale,
    /// Complete-comparable coverage does not bind the shared deployment.
    DeploymentMismatch,
    /// Complete-comparable coverage does not use the exact selected scanner configurations.
    ConfigurationMismatch,
    /// Reproduction lacks source-flow, weakness, or precise application prerequisites.
    MissingProofPrerequisite,
    /// A complete attempt has no scanner evidence identity.
    MissingEvidence,
}

/// Validation error for a supplied or restored attack path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttackPathValidationError {
    /// A record or nested record uses a different schema.
    Schema,
    /// Path, selection, or transition identity does not match canonical content.
    Identity,
    /// A facet, member, selector, gap, or evidence reference is not normalized and ordered.
    Normalization,
    /// Transition history is empty, unordered, discontinuous, or has an invalid reason shape.
    History,
    /// Current state or confidence disagrees with the final transition.
    State,
}

impl AttackPath {
    /// Validate a path restored across an adapter boundary.
    ///
    /// # Errors
    ///
    /// Returns a typed error if schema, identity, normalization, history, or current-state
    /// invariants do not match the canonical v1 contract.
    pub fn validate(&self) -> Result<(), AttackPathValidationError> {
        if self.schema != ATTACK_PATH_SCHEMA_V1
            || self.identity.schema != ATTACK_PATH_IDENTITY_SCHEMA_V1
            || self.focused_verification.schema != FOCUSED_VERIFICATION_SCHEMA_V1
            || self
                .transitions
                .iter()
                .any(|transition| transition.schema != ATTACK_PATH_TRANSITION_SCHEMA_V1)
        {
            return Err(AttackPathValidationError::Schema);
        }
        if self.identity != attack_path_identity(&self.members, &self.shared_facets)
            || self.focused_verification.path_identity != self.identity.value
        {
            return Err(AttackPathValidationError::Identity);
        }
        validate_focused_verification_selection(&self.focused_verification)?;
        if self.shared_facets.is_empty()
            || !is_strictly_ordered(&self.shared_facets)
            || self.shared_facets.iter().any(|facet| {
                CorrelationFacet::from_parts(facet.kind, &facet.namespace, &facet.value).as_ref()
                    != Some(facet)
            })
            || !is_strictly_ordered(&self.gaps)
            || !self.members_are_normalized()
            || !self.selection_is_normalized()
        {
            return Err(AttackPathValidationError::Normalization);
        }
        self.validate_history()
    }

    fn members_are_normalized(&self) -> bool {
        if self.members.len() != 2
            || !matches!(
                self.members[0].role,
                AttackPathMemberRole::SourceHypothesis | AttackPathMemberRole::ComponentHypothesis
            )
            || self.members[1].role != AttackPathMemberRole::RuntimeObservation
        {
            return false;
        }
        self.members.iter().all(|member| {
            !member.finding_identity.is_empty()
                && !member.module_id.is_empty()
                && member.scanner_confidence.is_finite()
                && (0.0..=1.0).contains(&member.scanner_confidence)
                && member.location.clone().redacted() == member.location
                && normalized_strings(member.evidence_ids.clone()) == member.evidence_ids
        })
    }

    fn selection_is_normalized(&self) -> bool {
        let selection = &self.focused_verification;
        is_strictly_ordered(&selection.static_rules)
            && is_strictly_ordered(&selection.runtime_probes)
            && is_strictly_ordered(&selection.requests)
            && normalized_strings(selection.tests.clone()) == selection.tests
            && selection
                .static_rules
                .iter()
                .chain(&selection.runtime_probes)
                .all(scanner_selector_is_normalized)
            && selection.requests.iter().all(request_selector_is_normalized)
    }

    fn validate_history(&self) -> Result<(), AttackPathValidationError> {
        let Some(initial) = self.transitions.first() else {
            return Err(AttackPathValidationError::History);
        };
        if initial.from.is_some()
            || initial.reason != AttackPathTransitionReason::Correlated
            || initial.attempt_identity.is_some()
            || initial.coverage.is_some()
            || initial.outcome.is_some()
            || initial.conditions.is_some()
            || matches!(initial.to, AttackPathState::Mitigated | AttackPathState::Regressed)
        {
            return Err(AttackPathValidationError::History);
        }
        self.validate_initial_transition(initial)?;

        let mut identities = BTreeSet::new();
        let mut prior_state = None;
        let mut prior_confidence = None;
        let mut prior_time = None;
        for (index, transition) in self.transitions.iter().enumerate() {
            let reason_shape_valid = index == 0
                || (transition.reason == AttackPathTransitionReason::Verification
                    && transition.attempt_identity.as_ref().is_some_and(|value| !value.is_empty())
                    && transition.coverage.is_some()
                    && transition.outcome.is_some()
                    && transition.conditions.is_some());
            let rebuilt = build_transition(TransitionInput {
                path_identity: &self.identity.value,
                from: transition.from,
                to: transition.to,
                reason: transition.reason,
                attempt_identity: transition.attempt_identity.as_deref(),
                coverage: transition.coverage,
                outcome: transition.outcome,
                conditions: transition.conditions.clone(),
                evidence_ids: transition.evidence_ids.clone(),
                path_confidence: transition.path_confidence,
                observed_at: transition.observed_at,
            });
            if !reason_shape_valid
                || transition.from != prior_state
                || prior_time.is_some_and(|time| transition.observed_at < time)
                || !identities.insert(transition.identity.as_str())
                || transition.path_confidence > 100
                || transition.evidence_ids != normalized_strings(transition.evidence_ids.clone())
            {
                return Err(AttackPathValidationError::History);
            }
            if transition.identity != rebuilt.identity {
                return Err(AttackPathValidationError::Identity);
            }
            if index > 0 {
                self.validate_verification_transition(
                    transition,
                    prior_state.ok_or(AttackPathValidationError::History)?,
                    prior_confidence.ok_or(AttackPathValidationError::History)?,
                )?;
            } else if transition.path_confidence != initial_path_confidence(transition.to) {
                return Err(AttackPathValidationError::State);
            }
            prior_state = Some(transition.to);
            prior_confidence = Some(transition.path_confidence);
            prior_time = Some(transition.observed_at);
        }
        if prior_state != Some(self.state)
            || self.path_confidence > 100
            || self.transitions.last().map(|transition| transition.path_confidence)
                != Some(self.path_confidence)
        {
            return Err(AttackPathValidationError::State);
        }
        Ok(())
    }

    fn validate_initial_transition(
        &self,
        initial: &AttackPathTransition,
    ) -> Result<(), AttackPathValidationError> {
        let expected_evidence = normalized_strings(
            self.members.iter().flat_map(|member| member.evidence_ids.iter().cloned()).collect(),
        );
        let expected_time = self
            .members
            .iter()
            .map(|member| member.provenance.collected_at)
            .max()
            .ok_or(AttackPathValidationError::History)?;
        let state_matches_gaps = match initial.to {
            AttackPathState::Suspected => self
                .gaps
                .iter()
                .any(|gap| gap.kind == AttackPathGapKind::MissingPreciseApplicationFacet),
            AttackPathState::Reachable => {
                !self.gaps.is_empty()
                    && !self
                        .gaps
                        .iter()
                        .any(|gap| gap.kind == AttackPathGapKind::MissingPreciseApplicationFacet)
            }
            AttackPathState::Reproduced => self.gaps.is_empty(),
            AttackPathState::Mitigated | AttackPathState::Regressed => false,
        };
        if initial.evidence_ids != expected_evidence
            || initial.observed_at != expected_time
            || !state_matches_gaps
        {
            return Err(AttackPathValidationError::State);
        }
        Ok(())
    }

    fn validate_verification_transition(
        &self,
        transition: &AttackPathTransition,
        from: AttackPathState,
        confidence: u8,
    ) -> Result<(), AttackPathValidationError> {
        let coverage = transition.coverage.ok_or(AttackPathValidationError::History)?;
        let outcome = transition.outcome.ok_or(AttackPathValidationError::History)?;
        let conditions = transition.conditions.clone().ok_or(AttackPathValidationError::History)?;
        let rebuilt_attempt = VerificationAttempt::new(
            &self.identity.value,
            &self.focused_verification.identity,
            coverage,
            outcome,
            conditions.clone(),
            transition.evidence_ids.clone(),
            transition.observed_at,
        );
        if transition.attempt_identity.as_deref() != Some(rebuilt_attempt.identity.as_str()) {
            return Err(AttackPathValidationError::Identity);
        }
        let (expected_state, expected_confidence) =
            verification_transition_state(coverage, outcome, from, confidence);
        if transition.to != expected_state || transition.path_confidence != expected_confidence {
            return Err(AttackPathValidationError::State);
        }
        if coverage == VerificationCoverage::CompleteComparable {
            let deployment_matches = conditions.deployment_identity.as_ref().is_some_and(|value| {
                self.shared_facets.iter().any(|facet| {
                    facet.kind == CorrelationFacetKind::Deployment && facet.value == *value
                })
            });
            if transition.evidence_ids.is_empty()
                || !deployment_matches
                || conditions.config_identities
                    != required_config_identities(&self.focused_verification)
            {
                return Err(AttackPathValidationError::History);
            }
        }
        Ok(())
    }

    /// Append one canonical attempt and apply the strict state machine.
    ///
    /// Returns `Ok(false)` for an already-recorded attempt.
    ///
    /// # Errors
    ///
    /// Returns a typed validation error when the attempt is non-canonical, names another path or
    /// selection, is stale, lacks comparable deployment/evidence, or cannot prove reproduction.
    pub fn apply_verification(
        &mut self,
        attempt: VerificationAttempt,
    ) -> Result<bool, VerificationAttemptError> {
        if !attempt.is_canonical() {
            return Err(VerificationAttemptError::NonCanonical);
        }
        if attempt.path_identity != self.identity.value {
            return Err(VerificationAttemptError::PathMismatch);
        }
        if attempt.selection_identity != self.focused_verification.identity {
            return Err(VerificationAttemptError::SelectionMismatch);
        }
        if self.transitions.iter().any(|transition| {
            transition.attempt_identity.as_deref() == Some(attempt.identity.as_str())
        }) {
            return Ok(false);
        }
        if self
            .transitions
            .last()
            .is_some_and(|transition| attempt.observed_at < transition.observed_at)
        {
            return Err(VerificationAttemptError::Stale);
        }
        if attempt.coverage == VerificationCoverage::CompleteComparable {
            if attempt.evidence_ids.is_empty() {
                return Err(VerificationAttemptError::MissingEvidence);
            }
            let comparable = attempt.conditions.deployment_identity.as_ref().is_some_and(|value| {
                self.shared_facets.iter().any(|facet| {
                    facet.kind == CorrelationFacetKind::Deployment && facet.value == *value
                })
            });
            if !comparable {
                return Err(VerificationAttemptError::DeploymentMismatch);
            }
            if attempt.conditions.config_identities
                != required_config_identities(&self.focused_verification)
            {
                return Err(VerificationAttemptError::ConfigurationMismatch);
            }
        }
        if attempt.coverage == VerificationCoverage::CompleteComparable
            && attempt.outcome == VerificationOutcome::Reproduced
            && !self.has_reproduction_prerequisites()
        {
            return Err(VerificationAttemptError::MissingProofPrerequisite);
        }

        let from = self.state;
        let (to, confidence) = verification_transition_state(
            attempt.coverage,
            attempt.outcome,
            self.state,
            self.path_confidence,
        );
        self.state = to;
        self.path_confidence = confidence;
        if matches!(to, AttackPathState::Reproduced | AttackPathState::Regressed) {
            self.gaps.retain(|gap| {
                !matches!(
                    gap.kind,
                    AttackPathGapKind::MissingRuntimeHttpProof
                        | AttackPathGapKind::RuntimeProofRevisionUnbound
                )
            });
        }
        let transition = build_transition(TransitionInput {
            path_identity: &self.identity.value,
            from: Some(from),
            to,
            reason: AttackPathTransitionReason::Verification,
            attempt_identity: Some(&attempt.identity),
            coverage: Some(attempt.coverage),
            outcome: Some(attempt.outcome),
            conditions: Some(attempt.conditions),
            evidence_ids: attempt.evidence_ids,
            path_confidence: confidence,
            observed_at: attempt.observed_at,
        });
        self.transitions.push(transition);
        Ok(true)
    }

    fn has_reproduction_prerequisites(&self) -> bool {
        !self.gaps.iter().any(|gap| {
            matches!(
                gap.kind,
                AttackPathGapKind::MissingSharedWeakness
                    | AttackPathGapKind::MissingPreciseApplicationFacet
                    | AttackPathGapKind::MissingSourceFlow
                    | AttackPathGapKind::RevisionUnbound
                    | AttackPathGapKind::RevisionConflict
            )
        })
    }
}

const fn initial_path_confidence(state: AttackPathState) -> u8 {
    match state {
        AttackPathState::Suspected => 30,
        AttackPathState::Reachable => 60,
        AttackPathState::Reproduced => 95,
        AttackPathState::Mitigated | AttackPathState::Regressed => 0,
    }
}

fn required_config_identities(selection: &FocusedVerificationSelection) -> Vec<String> {
    normalized_strings(
        selection
            .static_rules
            .iter()
            .chain(&selection.runtime_probes)
            .filter_map(|selector| selector.config_identity.clone())
            .collect(),
    )
}

const fn verification_transition_state(
    coverage: VerificationCoverage,
    outcome: VerificationOutcome,
    current: AttackPathState,
    current_confidence: u8,
) -> (AttackPathState, u8) {
    match (coverage, outcome, current) {
        (
            VerificationCoverage::CompleteComparable,
            VerificationOutcome::Reproduced,
            AttackPathState::Mitigated,
        ) => (AttackPathState::Regressed, 100),
        (VerificationCoverage::CompleteComparable, VerificationOutcome::Reproduced, _) => {
            (AttackPathState::Reproduced, 95)
        }
        (
            VerificationCoverage::CompleteComparable,
            VerificationOutcome::NotReproduced,
            AttackPathState::Reproduced | AttackPathState::Regressed,
        ) => (AttackPathState::Mitigated, 90),
        _ => (current, current_confidence),
    }
}

fn is_strictly_ordered<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|window| window[0] < window[1])
}

fn scanner_selector_is_normalized(selector: &ScannerVerificationSelector) -> bool {
    bounded_nonempty(&selector.scanner_id)
        && bounded_nonempty(&selector.rule_id)
        && redact_text(&selector.scanner_id) == selector.scanner_id
        && redact_text(&selector.rule_id) == selector.rule_id
        && selector
            .rule_digest
            .as_deref()
            .is_none_or(|value| bounded_nonempty(value) && redact_text(value) == value)
        && selector
            .config_identity
            .as_deref()
            .is_none_or(|value| bounded_nonempty(value) && redact_text(value) == value)
}

fn request_selector_is_normalized(selector: &RequestVerificationSelector) -> bool {
    normalize_method(&selector.method) == selector.method
        && normalize_route(&selector.route).as_deref() == Some(selector.route.as_str())
        && selector.parameter.as_ref().is_none_or(|parameter| {
            bounded_nonempty(&parameter.name)
                && bounded_nonempty(&parameter.location)
                && normalized_parameter(parameter) == *parameter
        })
        && selector
            .authentication_persona
            .as_deref()
            .is_none_or(|persona| bounded_nonempty(persona) && redact_text(persona) == persona)
}

const fn bounded_nonempty(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_CORRELATION_FACET_BYTES
}

struct Candidate<'a> {
    finding: &'a Finding,
    record: FindingRecordV2,
    role: AttackPathMemberRole,
    facets: BTreeSet<CorrelationFacet>,
    has_source_flow: bool,
    http_evidence: Vec<RuntimeHttpProof>,
}

struct RuntimeHttpProof {
    exchange: HttpEvidence,
    target_revision: Option<String>,
}

/// Correlate one project-scoped finding inventory into canonical application attack paths.
#[must_use]
pub fn correlate_attack_paths(findings: &[Finding]) -> AttackPathCorrelation {
    if findings.len() > MAX_CORRELATION_FINDINGS {
        return AttackPathCorrelation {
            schema: ATTACK_PATH_CORRELATION_SCHEMA_V1.to_string(),
            status: AttackPathCorrelationStatus::Incomplete,
            paths: Vec::new(),
            gaps: vec![AttackPathCorrelationGap {
                kind: AttackPathCorrelationGapKind::FindingLimitExceeded,
                finding_identity: None,
            }],
        };
    }

    let mut gaps = BTreeSet::new();
    let candidates: Vec<Candidate<'_>> =
        findings.iter().filter_map(|finding| candidate(finding, &mut gaps)).collect();
    let mut paths = BTreeMap::new();
    let mut path_limit_hit = false;
    let mut pair_limit_hit = false;
    let mut pairs_evaluated = 0_usize;

    'source: for source in candidates.iter().filter(|candidate| {
        matches!(
            candidate.role,
            AttackPathMemberRole::SourceHypothesis | AttackPathMemberRole::ComponentHypothesis
        )
    }) {
        for runtime in candidates
            .iter()
            .filter(|candidate| candidate.role == AttackPathMemberRole::RuntimeObservation)
        {
            if pairs_evaluated == MAX_CORRELATION_PAIR_EVALUATIONS {
                pair_limit_hit = true;
                break 'source;
            }
            pairs_evaluated += 1;
            let shared: Vec<CorrelationFacet> =
                source.facets.intersection(&runtime.facets).cloned().collect();
            if shared.is_empty()
                || shared.iter().all(|facet| facet.kind == CorrelationFacetKind::Method)
            {
                continue;
            }
            let path = build_path(source, runtime, shared);
            if let Some(existing) = paths.get_mut(&path.identity.value) {
                if path_is_preferred(&path, existing) {
                    *existing = path;
                }
                continue;
            }
            if paths.len() == MAX_CORRELATED_PATHS {
                path_limit_hit = true;
                break 'source;
            }
            paths.insert(path.identity.value.clone(), path);
        }
    }

    if path_limit_hit {
        gaps.insert(AttackPathCorrelationGap {
            kind: AttackPathCorrelationGapKind::PathLimitExceeded,
            finding_identity: None,
        });
    }
    if pair_limit_hit {
        gaps.insert(AttackPathCorrelationGap {
            kind: AttackPathCorrelationGapKind::PairEvaluationLimitExceeded,
            finding_identity: None,
        });
    }
    let paths = paths.into_values().collect();
    let gaps: Vec<AttackPathCorrelationGap> = gaps.into_iter().collect();
    AttackPathCorrelation {
        schema: ATTACK_PATH_CORRELATION_SCHEMA_V1.to_string(),
        status: if gaps.is_empty() {
            AttackPathCorrelationStatus::Complete
        } else {
            AttackPathCorrelationStatus::Incomplete
        },
        paths,
        gaps,
    }
}

fn candidate<'a>(
    finding: &'a Finding,
    gaps: &mut BTreeSet<AttackPathCorrelationGap>,
) -> Option<Candidate<'a>> {
    let record = finding.canonical_appsec();
    if !finding.confidence.is_finite() || !(0.0..=1.0).contains(&finding.confidence) {
        gaps.insert(AttackPathCorrelationGap {
            kind: AttackPathCorrelationGapKind::InvalidFindingRecord,
            finding_identity: Some(record.identity.value),
        });
        return None;
    }
    if finding_detail_limit_exceeded(&record) {
        gaps.insert(AttackPathCorrelationGap {
            kind: AttackPathCorrelationGapKind::FindingDetailLimitExceeded,
            finding_identity: Some(record.identity.value),
        });
        return None;
    }
    let role = match record.location {
        ObservationLocation::Source { .. } => AttackPathMemberRole::SourceHypothesis,
        ObservationLocation::Runtime { .. } => AttackPathMemberRole::RuntimeObservation,
        ObservationLocation::Package { .. } | ObservationLocation::Artifact { .. } => {
            AttackPathMemberRole::ComponentHypothesis
        }
        ObservationLocation::Legacy { .. } => {
            gaps.insert(AttackPathCorrelationGap {
                kind: AttackPathCorrelationGapKind::UnsupportedLocation,
                finding_identity: Some(record.identity.value),
            });
            return None;
        }
    };
    let (facets, invalid_facet) = finding_facets(finding, &record);
    if invalid_facet {
        gaps.insert(AttackPathCorrelationGap {
            kind: AttackPathCorrelationGapKind::InvalidFacet,
            finding_identity: Some(record.identity.value.clone()),
        });
    }
    let has_source_flow = record
        .code_flows
        .iter()
        .flat_map(|flow| &flow.thread_flows)
        .any(|flow| flow.steps.len() >= 2);
    let http_evidence = record
        .evidence
        .iter()
        .filter_map(|evidence| match &evidence.payload {
            EvidencePayload::Http { exchange } => Some(RuntimeHttpProof {
                exchange: (**exchange).clone().redacted(),
                target_revision: evidence.provenance.target_revision.clone(),
            }),
            EvidencePayload::Text { .. } | EvidencePayload::Structured { .. } => None,
        })
        .collect();
    Some(Candidate { finding, record, role, facets, has_source_flow, http_evidence })
}

fn path_is_preferred(candidate: &AttackPath, existing: &AttackPath) -> bool {
    let candidate_rank = path_state_rank(candidate.state);
    let existing_rank = path_state_rank(existing.state);
    candidate_rank > existing_rank
        || (candidate_rank == existing_rank
            && serde_json::to_string(candidate)
                .unwrap_or_else(|_| candidate.identity.value.clone())
                > serde_json::to_string(existing)
                    .unwrap_or_else(|_| existing.identity.value.clone()))
}

const fn path_state_rank(state: AttackPathState) -> u8 {
    match state {
        AttackPathState::Suspected => 0,
        AttackPathState::Reachable => 1,
        AttackPathState::Reproduced => 2,
        AttackPathState::Mitigated => 3,
        AttackPathState::Regressed => 4,
    }
}

fn finding_detail_limit_exceeded(record: &FindingRecordV2) -> bool {
    record.correlation_keys.len() > MAX_CORRELATION_DETAILS_PER_FINDING
        || record.evidence.len() > MAX_CORRELATION_DETAILS_PER_FINDING
        || record.code_flows.len() > MAX_CORRELATION_DETAILS_PER_FINDING
        || record.code_flows.iter().any(|flow| {
            flow.thread_flows.len() > MAX_CORRELATION_DETAILS_PER_FINDING
                || flow
                    .thread_flows
                    .iter()
                    .any(|thread| thread.steps.len() > MAX_CORRELATION_DETAILS_PER_FINDING)
        })
}

fn finding_facets(
    finding: &Finding,
    record: &FindingRecordV2,
) -> (BTreeSet<CorrelationFacet>, bool) {
    let mut facets = BTreeSet::new();
    let mut invalid = false;

    if let Some(cwe) = finding.cwe_id {
        insert_facet(
            &mut facets,
            &mut invalid,
            CorrelationFacetKind::Weakness,
            "cwe",
            format!("CWE-{cwe}"),
        );
    }
    if let Some(owasp) = &finding.owasp_category {
        insert_facet(
            &mut facets,
            &mut invalid,
            CorrelationFacetKind::Weakness,
            "owasp",
            owasp.clone(),
        );
    }
    if let Some(revision) = &record.provenance.target_revision {
        insert_facet(
            &mut facets,
            &mut invalid,
            CorrelationFacetKind::Deployment,
            "target-revision",
            revision.clone(),
        );
    }
    match &record.location {
        ObservationLocation::Runtime { uri, route, parameter } => {
            if let Ok(url) = Url::parse(uri) {
                let host = url.host_str().unwrap_or_default().to_lowercase();
                let port = url.port().map_or_else(String::new, |value| format!(":{value}"));
                insert_facet(
                    &mut facets,
                    &mut invalid,
                    CorrelationFacetKind::Application,
                    "runtime-origin",
                    format!("{}://{host}{port}", url.scheme()),
                );
            }
            if let Some(route) = route {
                insert_facet(
                    &mut facets,
                    &mut invalid,
                    CorrelationFacetKind::Route,
                    "http-route",
                    route.clone(),
                );
            }
            if let Some(parameter) = parameter {
                insert_parameter_facet(&mut facets, &mut invalid, parameter);
            }
        }
        ObservationLocation::Package { ecosystem, name, .. } => insert_facet(
            &mut facets,
            &mut invalid,
            CorrelationFacetKind::Component,
            ecosystem,
            name.clone(),
        ),
        ObservationLocation::Artifact { uri, digest } => insert_facet(
            &mut facets,
            &mut invalid,
            CorrelationFacetKind::Component,
            "artifact",
            digest.clone().unwrap_or_else(|| uri.clone()),
        ),
        ObservationLocation::Source { .. } | ObservationLocation::Legacy { .. } => {}
    }
    for evidence in &record.evidence {
        if let EvidencePayload::Http { exchange } = &evidence.payload {
            insert_facet(
                &mut facets,
                &mut invalid,
                CorrelationFacetKind::Method,
                "http-method",
                exchange.method.clone(),
            );
            if let Some(route) = &exchange.route {
                insert_facet(
                    &mut facets,
                    &mut invalid,
                    CorrelationFacetKind::Route,
                    "http-route",
                    route.clone(),
                );
            }
            if let Some(parameter) = &exchange.parameter {
                insert_parameter_facet(&mut facets, &mut invalid, parameter);
            }
        }
    }
    for key in &record.correlation_keys {
        let kind = facet_kind_for_key(key);
        insert_facet(&mut facets, &mut invalid, kind, &key.namespace, key.value.clone());
    }
    (facets, invalid)
}

fn facet_kind_for_key(key: &CorrelationKey) -> CorrelationFacetKind {
    match key.namespace.as_str() {
        "application" | "app" | "service" => CorrelationFacetKind::Application,
        "deployment" | "revision" | "target-revision" => CorrelationFacetKind::Deployment,
        "route" | "http-route" => CorrelationFacetKind::Route,
        "operation" | "dast-operation" => CorrelationFacetKind::Operation,
        "method" | "http-method" => CorrelationFacetKind::Method,
        "parameter" | "http-parameter" => CorrelationFacetKind::Parameter,
        "component" | "package" | "purl" => CorrelationFacetKind::Component,
        "cwe" | "owasp" | "weakness" => CorrelationFacetKind::Weakness,
        "test" | "test-case" => CorrelationFacetKind::Test,
        _ => CorrelationFacetKind::Explicit,
    }
}

fn insert_parameter_facet(
    facets: &mut BTreeSet<CorrelationFacet>,
    invalid: &mut bool,
    parameter: &HttpParameterIdentity,
) {
    insert_facet(
        facets,
        invalid,
        CorrelationFacetKind::Parameter,
        "http-parameter",
        format!("{}:{}", parameter.location, parameter.name),
    );
}

fn insert_facet(
    facets: &mut BTreeSet<CorrelationFacet>,
    invalid: &mut bool,
    kind: CorrelationFacetKind,
    namespace: impl Into<String>,
    value: impl Into<String>,
) {
    if let Some(facet) = CorrelationFacet::from_parts(kind, namespace, value) {
        facets.insert(facet);
    } else {
        *invalid = true;
    }
}

fn build_path(
    source: &Candidate<'_>,
    runtime: &Candidate<'_>,
    mut shared_facets: Vec<CorrelationFacet>,
) -> AttackPath {
    shared_facets.sort();
    shared_facets.dedup();
    let assessment = assess_path_proof(source, runtime, &shared_facets);
    let state = assessment.state;
    let path_confidence = assessment.path_confidence;
    let members = vec![path_member(source), path_member(runtime)];
    let identity = attack_path_identity(&members, &shared_facets);
    let focused_verification = derive_selection(&identity.value, source, runtime, &shared_facets);
    let evidence_ids = normalized_strings(
        members.iter().flat_map(|member| member.evidence_ids.iter().cloned()).collect(),
    );
    let observed_at =
        source.record.provenance.collected_at.max(runtime.record.provenance.collected_at);
    let transition = build_transition(TransitionInput {
        path_identity: &identity.value,
        from: None,
        to: state,
        reason: AttackPathTransitionReason::Correlated,
        attempt_identity: None,
        coverage: None,
        outcome: None,
        conditions: None,
        evidence_ids,
        path_confidence,
        observed_at,
    });
    AttackPath {
        schema: ATTACK_PATH_SCHEMA_V1.to_string(),
        identity,
        state,
        path_confidence,
        severity: source.finding.severity.max(runtime.finding.severity),
        shared_facets,
        members,
        gaps: assessment.gaps,
        focused_verification,
        transitions: vec![transition],
    }
}

struct PathProofAssessment {
    state: AttackPathState,
    path_confidence: u8,
    gaps: Vec<AttackPathGap>,
}

fn assess_path_proof(
    source: &Candidate<'_>,
    runtime: &Candidate<'_>,
    shared_facets: &[CorrelationFacet],
) -> PathProofAssessment {
    let has_weakness =
        shared_facets.iter().any(|facet| facet.kind == CorrelationFacetKind::Weakness);
    let has_precise = shared_facets.iter().any(|facet| {
        matches!(
            facet.kind,
            CorrelationFacetKind::Application
                | CorrelationFacetKind::Route
                | CorrelationFacetKind::Operation
                | CorrelationFacetKind::Parameter
                | CorrelationFacetKind::Component
        )
    });
    let source_deployments: BTreeSet<&CorrelationFacet> = source
        .facets
        .iter()
        .filter(|facet| facet.kind == CorrelationFacetKind::Deployment)
        .collect();
    let runtime_deployments: BTreeSet<&CorrelationFacet> = runtime
        .facets
        .iter()
        .filter(|facet| facet.kind == CorrelationFacetKind::Deployment)
        .collect();
    let has_shared_deployment =
        source_deployments.iter().any(|facet| runtime_deployments.contains(facet));
    let deployment_conflict =
        !source_deployments.is_empty() && !runtime_deployments.is_empty() && !has_shared_deployment;
    let has_http_evidence = !runtime.http_evidence.is_empty();
    let has_http_proof = runtime.http_evidence.iter().any(|proof| {
        proof.target_revision.as_ref().is_some_and(|revision| {
            source_deployments
                .iter()
                .any(|facet| facet.value == *revision && runtime_deployments.contains(facet))
        })
    });
    let reproduced = has_weakness
        && has_precise
        && source.has_source_flow
        && has_http_proof
        && has_shared_deployment;
    let state = if reproduced {
        AttackPathState::Reproduced
    } else if has_precise {
        AttackPathState::Reachable
    } else {
        AttackPathState::Suspected
    };
    let path_confidence = match state {
        AttackPathState::Suspected => 30,
        AttackPathState::Reachable => 60,
        AttackPathState::Reproduced => 95,
        AttackPathState::Mitigated | AttackPathState::Regressed => unreachable!(),
    };
    let mut gaps = BTreeSet::new();
    if !has_weakness {
        gaps.insert(AttackPathGap { kind: AttackPathGapKind::MissingSharedWeakness });
    }
    if !has_precise {
        gaps.insert(AttackPathGap { kind: AttackPathGapKind::MissingPreciseApplicationFacet });
    }
    if !source.has_source_flow {
        gaps.insert(AttackPathGap { kind: AttackPathGapKind::MissingSourceFlow });
    }
    if !has_http_evidence {
        gaps.insert(AttackPathGap { kind: AttackPathGapKind::MissingRuntimeHttpProof });
    } else if has_shared_deployment && !has_http_proof {
        gaps.insert(AttackPathGap { kind: AttackPathGapKind::RuntimeProofRevisionUnbound });
    }
    if deployment_conflict {
        gaps.insert(AttackPathGap { kind: AttackPathGapKind::RevisionConflict });
    } else if !has_shared_deployment {
        gaps.insert(AttackPathGap { kind: AttackPathGapKind::RevisionUnbound });
    }
    PathProofAssessment { state, path_confidence, gaps: gaps.into_iter().collect() }
}

fn path_member(candidate: &Candidate<'_>) -> AttackPathMember {
    let mut evidence_ids: Vec<String> =
        candidate.record.evidence.iter().map(|evidence| evidence.identity.clone()).collect();
    evidence_ids = normalized_strings(evidence_ids);
    AttackPathMember {
        finding_identity: candidate.record.identity.value.clone(),
        module_id: candidate.finding.module_id.clone(),
        role: candidate.role,
        location: candidate.record.location.clone(),
        provenance: candidate.record.provenance.clone(),
        evidence_ids,
        scanner_confidence: candidate.finding.confidence,
    }
}

fn attack_path_identity(
    members: &[AttackPathMember],
    shared_facets: &[CorrelationFacet],
) -> AttackPathIdentity {
    let mut parts = vec![ATTACK_PATH_SCHEMA_V1.to_string()];
    parts.extend(
        members
            .iter()
            .map(|member| format!("{}\0{}", member.role.as_str(), member.finding_identity)),
    );
    parts.extend(shared_facets.iter().map(CorrelationFacet::identity_part));
    AttackPathIdentity {
        schema: ATTACK_PATH_IDENTITY_SCHEMA_V1.to_string(),
        value: digest_parts(ATTACK_PATH_IDENTITY_SCHEMA_V1, &parts),
    }
}

fn derive_selection(
    path_identity: &str,
    source: &Candidate<'_>,
    runtime: &Candidate<'_>,
    shared_facets: &[CorrelationFacet],
) -> FocusedVerificationSelection {
    let static_rules = scanner_selectors(&source.record.provenance);
    let runtime_probes = scanner_selectors(&runtime.record.provenance);
    let mut requests = BTreeSet::new();
    for proof in &runtime.http_evidence {
        let evidence = &proof.exchange;
        let route = evidence
            .route
            .clone()
            .or_else(|| Url::parse(&evidence.url).ok().map(|url| url.path().to_string()));
        let Some(route) = route.and_then(|value| normalize_route(&value)) else {
            continue;
        };
        let method = normalize_method(&evidence.method);
        if method.is_empty() {
            continue;
        }
        requests.insert(RequestVerificationSelector {
            method,
            route,
            parameter: evidence.parameter.as_ref().map(normalized_parameter).filter(|parameter| {
                bounded_nonempty(&parameter.name) && bounded_nonempty(&parameter.location)
            }),
            authentication_persona: evidence
                .authentication_persona
                .as_deref()
                .map(redact_text)
                .filter(|value| bounded_nonempty(value)),
        });
    }
    let tests: Vec<String> = shared_facets
        .iter()
        .filter(|facet| facet.kind == CorrelationFacetKind::Test)
        .map(|facet| facet.value.clone())
        .collect();
    let requests: Vec<RequestVerificationSelector> = requests.into_iter().collect();
    let mut selection = FocusedVerificationSelection {
        schema: FOCUSED_VERIFICATION_SCHEMA_V1.to_string(),
        identity: String::new(),
        path_identity: path_identity.to_string(),
        static_rules,
        runtime_probes,
        requests,
        tests: normalized_strings(tests),
    };
    selection.identity = focused_selection_identity(&selection);
    selection
}

fn scanner_selectors(provenance: &ScannerProvenance) -> Vec<ScannerVerificationSelector> {
    let scanner_id = redact_text(&provenance.scanner_id);
    let Some(rule_id) = provenance.rule_id.as_deref().map(redact_text) else {
        return Vec::new();
    };
    if !bounded_nonempty(&scanner_id) || !bounded_nonempty(&rule_id) {
        return Vec::new();
    }
    vec![ScannerVerificationSelector {
        scanner_id,
        rule_id,
        rule_digest: provenance
            .rule_digest
            .as_deref()
            .map(redact_text)
            .filter(|value| bounded_nonempty(value)),
        config_identity: provenance
            .config_identity
            .as_deref()
            .map(redact_text)
            .filter(|value| bounded_nonempty(value)),
    }]
}

fn focused_selection_identity(selection: &FocusedVerificationSelection) -> String {
    let mut parts = vec![selection.path_identity.clone()];
    for selector in &selection.static_rules {
        parts.push(scanner_selector_identity_part("static", selector));
    }
    for selector in &selection.runtime_probes {
        parts.push(scanner_selector_identity_part("runtime", selector));
    }
    for request in &selection.requests {
        parts.push(format!(
            "request\0{}\0{}\0{}\0{}",
            request.method,
            request.route,
            request.parameter.as_ref().map_or_else(String::new, |parameter| {
                format!("{}:{}", parameter.location, parameter.name)
            }),
            request.authentication_persona.as_deref().unwrap_or_default()
        ));
    }
    parts.extend(selection.tests.iter().map(|test| format!("test\0{test}")));
    digest_parts(FOCUSED_VERIFICATION_SCHEMA_V1, &parts)
}

fn scanner_selector_identity_part(kind: &str, selector: &ScannerVerificationSelector) -> String {
    format!(
        "{kind}\0{}\0{}\0{}\0{}",
        selector.scanner_id,
        selector.rule_id,
        selector.rule_digest.as_deref().unwrap_or_default(),
        selector.config_identity.as_deref().unwrap_or_default()
    )
}

struct TransitionInput<'a> {
    path_identity: &'a str,
    from: Option<AttackPathState>,
    to: AttackPathState,
    reason: AttackPathTransitionReason,
    attempt_identity: Option<&'a str>,
    coverage: Option<VerificationCoverage>,
    outcome: Option<VerificationOutcome>,
    conditions: Option<VerificationConditions>,
    evidence_ids: Vec<String>,
    path_confidence: u8,
    observed_at: UtcTimestamp,
}

fn build_transition(input: TransitionInput<'_>) -> AttackPathTransition {
    let TransitionInput {
        path_identity,
        from,
        to,
        reason,
        attempt_identity,
        coverage,
        outcome,
        conditions,
        evidence_ids,
        path_confidence,
        observed_at,
    } = input;
    let evidence_ids = normalized_strings(evidence_ids);
    let mut parts = vec![
        path_identity.to_string(),
        from.map_or_else(String::new, |state| state.as_str().to_string()),
        to.as_str().to_string(),
        reason.as_str().to_string(),
        attempt_identity.unwrap_or_default().to_string(),
        coverage.map_or_else(String::new, |value| value.as_str().to_string()),
        outcome.map_or_else(String::new, |value| value.as_str().to_string()),
        conditions.as_ref().and_then(|value| value.deployment_identity.clone()).unwrap_or_default(),
        path_confidence.to_string(),
        observed_at.to_rfc3339(),
    ];
    if let Some(conditions) = &conditions {
        parts.extend(conditions.config_identities.iter().cloned());
    }
    parts.extend(evidence_ids.iter().cloned());
    AttackPathTransition {
        schema: ATTACK_PATH_TRANSITION_SCHEMA_V1.to_string(),
        identity: digest_parts(ATTACK_PATH_TRANSITION_SCHEMA_V1, &parts),
        from,
        to,
        reason,
        attempt_identity: attempt_identity.map(str::to_string),
        coverage,
        outcome,
        conditions,
        evidence_ids,
        path_confidence,
        observed_at,
    }
}

fn verification_attempt_identity(
    path_identity: &str,
    selection_identity: &str,
    coverage: VerificationCoverage,
    outcome: VerificationOutcome,
    conditions: &VerificationConditions,
    evidence_ids: &[String],
    observed_at: UtcTimestamp,
) -> String {
    let mut parts = vec![
        path_identity.to_string(),
        selection_identity.to_string(),
        coverage.as_str().to_string(),
        outcome.as_str().to_string(),
        conditions.deployment_identity.clone().unwrap_or_default(),
        observed_at.to_rfc3339(),
    ];
    parts.extend(conditions.config_identities.iter().cloned());
    parts.extend(evidence_ids.iter().cloned());
    digest_parts(VERIFICATION_ATTEMPT_SCHEMA_V1, &parts)
}

fn digest_parts(domain: &str, parts: &[String]) -> String {
    let mut hasher = Sha256::new();
    add_hash_part(&mut hasher, domain);
    for part in parts {
        add_hash_part(&mut hasher, part);
    }
    format!("{:x}", hasher.finalize())
}

fn add_hash_part(hasher: &mut Sha256, value: &str) {
    let length = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(length.to_be_bytes());
    hasher.update(value.as_bytes());
}

fn normalize_facet_value(kind: CorrelationFacetKind, value: &str) -> Option<String> {
    let value = redact_text(value.trim());
    if value.is_empty() || value.len() > MAX_CORRELATION_FACET_BYTES {
        return None;
    }
    let normalized = match kind {
        CorrelationFacetKind::Route => normalize_route(&value)?,
        CorrelationFacetKind::Method => normalize_method(&value),
        CorrelationFacetKind::Parameter
        | CorrelationFacetKind::Component
        | CorrelationFacetKind::Weakness
        | CorrelationFacetKind::Application => value.to_lowercase(),
        CorrelationFacetKind::Deployment
        | CorrelationFacetKind::Operation
        | CorrelationFacetKind::Test
        | CorrelationFacetKind::Explicit => value,
    };
    (!normalized.is_empty()).then_some(normalized)
}

fn normalize_route(value: &str) -> Option<String> {
    let route = Url::parse(value).map_or_else(
        |_| value.split(['?', '#']).next().unwrap_or_default().trim().to_string(),
        |url| url.path().to_string(),
    );
    if !route.starts_with('/') || route.len() > MAX_CORRELATION_FACET_BYTES {
        return None;
    }
    Some(route)
}

fn normalize_method(value: &str) -> String {
    let method = value.trim().to_ascii_uppercase();
    if method.bytes().all(|byte| byte.is_ascii_uppercase() || byte == b'-') {
        method
    } else {
        String::new()
    }
}

fn normalized_parameter(parameter: &HttpParameterIdentity) -> HttpParameterIdentity {
    HttpParameterIdentity::new(
        redact_text(parameter.name.trim()).to_lowercase(),
        redact_text(parameter.location.trim()).to_lowercase(),
    )
}

fn normalized_strings(values: Vec<String>) -> Vec<String> {
    let mut values: Vec<String> = values
        .into_iter()
        .map(|value| redact_text(value.trim()))
        .filter(|value| !value.is_empty() && value.len() <= MAX_CORRELATION_FACET_BYTES)
        .collect();
    values.sort();
    values.dedup();
    values
}

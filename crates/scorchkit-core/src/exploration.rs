//! Provider-neutral exploration planning, lineage, coverage, and frontier contracts.
//!
//! An exploration ledger records reasoning around `ScorchKit` effects. It never authorizes or
//! executes those effects and it never promotes analysis into scanner evidence.

pub mod review;
mod run;

pub use run::{InvestigationPurpose, InvestigationRun, InvestigationTask};

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use scorchkit_policy::policy::{Capability, EffectClass};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::observation::{canonical_json_sha256, redact_text};

/// Schema for one canonical exploration ledger.
pub const EXPLORATION_LEDGER_SCHEMA_V1: &str = "scorchkit.exploration-ledger/v1";
/// Maximum nodes accepted in one ledger snapshot.
pub const MAX_EXPLORATION_NODES: usize = 4_096;
/// Maximum relationships accepted in one ledger snapshot.
pub const MAX_EXPLORATION_EDGES: usize = 8_192;
/// Maximum typed references accepted on one record.
pub const MAX_EXPLORATION_REFERENCES: usize = 64;
/// Maximum explicit dependencies accepted on one intent.
pub const MAX_EXPLORATION_DEPENDENCIES: usize = 64;
/// Maximum coverage requirements or current entries accepted in one snapshot.
pub const MAX_EXPLORATION_COVERAGE_ENTRIES: usize = 2_048;
/// Maximum intents that may be ready in one derived frontier.
pub const MAX_EXPLORATION_FRONTIER: usize = 128;
/// Maximum bytes accepted in one free-text value after normalization and redaction.
pub const MAX_EXPLORATION_TEXT_BYTES: usize = 1_024;
/// Maximum bytes accepted in one stable identifier or operation label.
pub const MAX_EXPLORATION_ID_BYTES: usize = 192;

/// A typed identity already owned by another `ScorchKit` contract or host layer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationReference {
    /// Kind of referenced record.
    pub kind: ExplorationReferenceKind,
    /// Stable opaque identity of that record.
    pub identity: String,
}

/// Closed reference kinds accepted by the exploration contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationReferenceKind {
    /// Canonical registered or policy target identity.
    Target,
    /// Immutable scanner evidence identity.
    Evidence,
    /// Canonical finding identity.
    Finding,
    /// Canonical application attack-path identity.
    AttackPath,
    /// Typed module-outcome identity.
    ModuleOutcome,
    /// Deterministic test identity.
    Test,
    /// Labeled model-analysis identity; never scanner proof.
    ModelAnalysis,
    /// Labeled host-analysis identity; never scanner proof.
    HostAnalysis,
}

impl ExplorationReferenceKind {
    const fn is_scanner_proof(self) -> bool {
        matches!(
            self,
            Self::Evidence | Self::Finding | Self::AttackPath | Self::ModuleOutcome | Self::Test
        )
    }
}

/// Current lifecycle of the exploration run represented by a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationRunState {
    /// Work may enter the ready frontier.
    Running,
    /// An operator paused the run.
    Paused,
    /// The run finished normally.
    Succeeded,
    /// The run failed.
    Failed,
    /// The run was cancelled.
    Cancelled,
    /// The run exhausted its declared budget.
    BudgetExhausted,
    /// The run exceeded its deadline.
    TimedOut,
}

/// State of one investigation goal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationGoalState {
    /// The goal still needs proof.
    Open,
    /// Exact referenced proof satisfied the goal.
    Proven,
}

/// One bounded goal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationGoal {
    /// Stable ledger-local identity.
    pub id: String,
    /// Canonically redacted goal statement.
    pub statement: String,
    /// Current goal state.
    pub state: ExplorationGoalState,
    /// Exact proof references when the goal is proven.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proof: Vec<ExplorationReference>,
}

/// State of one testable hypothesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationHypothesisState {
    /// New intents may test the hypothesis.
    Open,
    /// The hypothesis is closed until an evidence-backed reopen transition.
    Closed,
}

/// One append-preserved hypothesis transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationHypothesisTransition {
    /// Zero-based sequence within this hypothesis.
    pub sequence: u32,
    /// Prior state; absent only for the initial transition.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<ExplorationHypothesisState>,
    /// State after this transition.
    pub to: ExplorationHypothesisState,
    /// Canonically redacted explanation.
    pub reason: String,
    /// Exact records supporting close or reopen decisions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<ExplorationReference>,
}

/// One bounded hypothesis tied to an existing goal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationHypothesis {
    /// Stable ledger-local identity.
    pub id: String,
    /// Owning goal identity.
    pub goal_id: String,
    /// Canonically redacted testable statement.
    pub statement: String,
    /// Current state, reconstructed from `transitions`.
    pub state: ExplorationHypothesisState,
    /// Complete ordered transition history.
    pub transitions: Vec<ExplorationHypothesisTransition>,
}

/// Current lifecycle of an inert exploration intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationIntentState {
    /// Proposed but not yet admitted to the ready frontier.
    Proposed,
    /// Eligible for frontier assessment.
    Ready,
    /// An external authorized host is currently executing it.
    Running,
    /// The intent completed successfully.
    Succeeded,
    /// The intent is blocked by an explicit prerequisite.
    Blocked,
    /// The intent failed.
    Failed,
    /// The intent was cancelled.
    Cancelled,
}

/// One inert unit of proposed work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationIntent {
    /// Stable ledger-local identity.
    pub id: String,
    /// Hypothesis this intent tests.
    pub hypothesis_id: String,
    /// Canonically redacted work summary.
    pub summary: String,
    /// Stable provider-neutral operation identifier, never a command or payload.
    pub operation_id: String,
    /// Current external lifecycle state.
    pub state: ExplorationIntentState,
    /// Higher values enter the deterministic frontier first.
    pub priority: i16,
    /// Intent identities that must have succeeded first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    /// Target identities this intent proposes to use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<ExplorationReference>,
    /// Evidence classes expected from successful execution.
    pub expected_evidence: Vec<ExplorationReferenceKind>,
    /// Capabilities a future executor must independently authorize.
    pub required_capabilities: Vec<Capability>,
    /// Strongest effect a future executor must independently authorize.
    pub strongest_effect: EffectClass,
}

/// One evidence-backed fact produced by an intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationFact {
    /// Stable ledger-local identity.
    pub id: String,
    /// Producing intent identity.
    pub intent_id: String,
    /// Canonically redacted fact statement.
    pub statement: String,
    /// Exact scanner-proof references supporting the fact.
    pub references: Vec<ExplorationReference>,
}

/// One link from exploration lineage to an immutable canonical finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationFindingReference {
    /// Stable ledger-local identity.
    pub id: String,
    /// Producing intent identity.
    pub intent_id: String,
    /// Canonical finding reference.
    pub finding: ExplorationReference,
}

/// Provenance label for non-authoritative hints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationHintSource {
    /// Explicit operator context.
    Operator,
    /// Scanner-supplied contextual hint.
    Scanner,
    /// Labeled model interpretation.
    ModelAnalysis,
    /// Labeled agent-host interpretation.
    HostAnalysis,
}

/// One non-authoritative hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationHint {
    /// Stable ledger-local identity.
    pub id: String,
    /// Goal receiving the hint.
    pub goal_id: String,
    /// Canonically redacted hint text.
    pub text: String,
    /// Explicit provenance class.
    pub source: ExplorationHintSource,
    /// Optional source identities. These do not become proof through this record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<ExplorationReference>,
}

/// One typed node in an exploration snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "record", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExplorationNode {
    /// Goal node.
    Goal(ExplorationGoal),
    /// Hypothesis node.
    Hypothesis(ExplorationHypothesis),
    /// Inert intent node.
    Intent(ExplorationIntent),
    /// Evidence-backed fact node.
    Fact(ExplorationFact),
    /// Canonical finding-reference node.
    FindingReference(ExplorationFindingReference),
    /// Non-authoritative hint node.
    Hint(ExplorationHint),
}

impl ExplorationNode {
    fn id(&self) -> &str {
        match self {
            Self::Goal(value) => &value.id,
            Self::Hypothesis(value) => &value.id,
            Self::Intent(value) => &value.id,
            Self::Fact(value) => &value.id,
            Self::FindingReference(value) => &value.id,
            Self::Hint(value) => &value.id,
        }
    }

    const fn kind(&self) -> ExplorationNodeKind {
        match self {
            Self::Goal(_) => ExplorationNodeKind::Goal,
            Self::Hypothesis(_) => ExplorationNodeKind::Hypothesis,
            Self::Intent(_) => ExplorationNodeKind::Intent,
            Self::Fact(_) => ExplorationNodeKind::Fact,
            Self::FindingReference(_) => ExplorationNodeKind::FindingReference,
            Self::Hint(_) => ExplorationNodeKind::Hint,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ExplorationNodeKind {
    Goal,
    Hypothesis,
    Intent,
    Fact,
    FindingReference,
    Hint,
}

/// Closed relationship vocabulary for exploration lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationRelation {
    /// A goal produced a hypothesis.
    Spawns,
    /// An intent tests a hypothesis.
    Tests,
    /// An intent produced a fact or finding reference.
    Yields,
    /// Evidence-backed output supports a goal or hypothesis.
    Supports,
    /// Evidence-backed output refutes a hypothesis.
    Refutes,
    /// A hint suggests a goal or hypothesis direction without proving it.
    Suggests,
}

/// One typed relationship between existing ledger nodes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationEdge {
    /// Source node identity.
    pub from: String,
    /// Relationship kind.
    pub relation: ExplorationRelation,
    /// Destination node identity.
    pub to: String,
}

/// Exact coverage key that must be addressed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationCoverageRequirement {
    /// Canonical application surface label.
    pub surface: String,
    /// Canonical risk-area label.
    pub risk_area: String,
}

/// Outcome recorded for one exact coverage key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationCoverageOutcome {
    /// A positive issue or relevant observation was reported.
    Reported,
    /// Explicit work found no issue in the bounded tested surface.
    NoIssueFound,
    /// Exact proof ruled the risk out for the bounded tested surface.
    RuledOut,
    /// The risk does not apply for a reason.
    NotApplicable,
    /// More work is required.
    NeedsFollowUp,
}

/// One current coverage entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationCoverageEntry {
    /// Canonical application surface label.
    pub surface: String,
    /// Canonical risk-area label.
    pub risk_area: String,
    /// Explicit result of the bounded work.
    pub outcome: ExplorationCoverageOutcome,
    /// Exact source records; only scanner-proof kinds satisfy proof-required outcomes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<ExplorationReference>,
    /// Canonically redacted explanation where required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Machine-readable coverage gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationCoverageGapKind {
    /// A required exact coverage key has no current entry.
    Unexamined,
    /// The outcome requires scanner proof but none was supplied.
    MissingEvidence,
    /// The outcome requires a reason but none was supplied.
    MissingReason,
    /// The entry explicitly requests follow-up work.
    NeedsFollowUp,
}

/// One exact open coverage gap.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationCoverageGap {
    /// Gap class.
    pub kind: ExplorationCoverageGapKind,
    /// Exact affected surface.
    pub surface: String,
    /// Exact affected risk area.
    pub risk_area: String,
}

/// Aggregate coverage state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationCoverageState {
    /// The run succeeded and every requirement has sufficient explicit coverage.
    Complete,
    /// The run or its explicit coverage remains incomplete.
    Incomplete,
}

/// Derived exact coverage document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationCoverageLedger {
    /// Canonical current entries.
    pub entries: Vec<ExplorationCoverageEntry>,
    /// Canonical open gaps.
    pub gaps: Vec<ExplorationCoverageGap>,
    /// Required exact keys with no entry.
    pub unexamined: Vec<ExplorationCoverageRequirement>,
    /// Aggregate state.
    pub state: ExplorationCoverageState,
    /// Safe invariant explaining the aggregate state.
    pub caveat: String,
}

/// Reason an otherwise current proposed/ready intent is absent from the ready frontier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplorationFrontierGapKind {
    /// The run is not active.
    RunInactive,
    /// The owning goal is already proven.
    GoalClosed,
    /// The owning hypothesis is closed.
    HypothesisClosed,
    /// At least one dependency has not completed.
    DependencyPending,
    /// At least one dependency ended without success.
    DependencyFailed,
    /// The intent remains proposed rather than ready.
    IntentNotReady,
}

/// One excluded proposed/ready intent and the exact reason.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationFrontierGap {
    /// Intent identity.
    pub intent_id: String,
    /// Exclusion reason.
    pub kind: ExplorationFrontierGapKind,
    /// Dependency identities relevant to the gap.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_ids: Vec<String>,
}

/// One inert ready-frontier item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationFrontierItem {
    /// Intent identity.
    pub intent_id: String,
    /// Stable provider-neutral operation identifier.
    pub operation_id: String,
    /// Stable priority copied from the intent.
    pub priority: i16,
    /// Target identities requiring independent authorization.
    pub targets: Vec<ExplorationReference>,
    /// Capabilities requiring independent authorization.
    pub required_capabilities: Vec<Capability>,
    /// Strongest effect requiring independent authorization.
    pub strongest_effect: EffectClass,
    /// Evidence kinds expected from successful execution.
    pub expected_evidence: Vec<ExplorationReferenceKind>,
}

/// Deterministically derived frontier and explicit gaps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationFrontier {
    /// Inert intents ready for a later independently authorized dispatcher.
    pub ready: Vec<ExplorationFrontierItem>,
    /// Proposed or ready intents excluded from `ready`.
    pub gaps: Vec<ExplorationFrontierGap>,
}

/// Untrusted input to canonical exploration-ledger compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationLedgerInput {
    /// Current run lifecycle.
    pub run_state: ExplorationRunState,
    /// Typed graph nodes.
    pub nodes: Vec<ExplorationNode>,
    /// Typed graph relationships.
    pub edges: Vec<ExplorationEdge>,
    /// Exact coverage keys required by this run.
    pub coverage_requirements: Vec<ExplorationCoverageRequirement>,
    /// Current explicit coverage rows.
    pub coverage_entries: Vec<ExplorationCoverageEntry>,
}

/// One canonical immutable exploration snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationLedger {
    /// Exact contract version.
    pub schema: String,
    /// Stable SHA-256 identity of the complete canonical snapshot.
    pub identity: String,
    /// Current run lifecycle.
    pub run_state: ExplorationRunState,
    /// Canonical typed nodes sorted by identity.
    pub nodes: Vec<ExplorationNode>,
    /// Canonical typed relationships.
    pub edges: Vec<ExplorationEdge>,
    /// Canonical exact coverage requirements.
    pub coverage_requirements: Vec<ExplorationCoverageRequirement>,
    /// Derived coverage document.
    pub coverage: ExplorationCoverageLedger,
    /// Derived inert frontier.
    pub frontier: ExplorationFrontier,
}

/// Editable review data paired with the validated snapshot it came from.
#[derive(Debug)]
#[must_use = "finish the revision to obtain a checked snapshot"]
pub struct ExplorationRevision<'a> {
    parent: &'a ExplorationLedger,
    /// Proposed source records. Derived coverage, frontier and identity are rebuilt at finish.
    pub input: ExplorationLedgerInput,
}

impl ExplorationRevision<'_> {
    /// Compile the edit and check its history against the original snapshot.
    ///
    /// # Errors
    ///
    /// Returns the same errors as fresh compilation and revision history validation.
    pub fn finish(self) -> Result<ExplorationLedger, ExplorationValidationError> {
        let candidate = compile_exploration_ledger(self.input)?;
        candidate.check_parent_history(self.parent)?;
        Ok(candidate)
    }
}

/// Typed failure from exploration compilation or validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ExplorationValidationError {
    /// A schema label does not match the supported contract.
    #[error("unsupported exploration schema")]
    Schema,
    /// An independent resource ceiling was exceeded.
    #[error("exploration limit exceeded")]
    Limit,
    /// A required value is empty or malformed.
    #[error("invalid exploration value")]
    Value,
    /// A supposedly unique identity or relationship is duplicated.
    #[error("duplicate exploration identity")]
    Duplicate,
    /// A referenced identity is missing or has the wrong record kind.
    #[error("invalid exploration reference")]
    Reference,
    /// A relationship is not allowed for its source and destination kinds.
    #[error("invalid exploration relationship")]
    Relation,
    /// Hypothesis history is malformed or disagrees with current state.
    #[error("invalid hypothesis history")]
    History,
    /// Intent dependencies contain a cycle.
    #[error("cyclic intent dependency")]
    Cycle,
    /// Coverage is inconsistent or a revision drops a previously declared requirement.
    #[error("invalid exploration coverage")]
    Coverage,
    /// Frontier state does not match its deterministic derivation.
    #[error("invalid exploration frontier")]
    Frontier,
    /// A public or deserialized record is not in canonical form.
    #[error("noncanonical exploration record")]
    NonCanonical,
    /// The stable identity does not match the canonical document.
    #[error("invalid exploration identity")]
    Identity,
    /// Canonical serialization failed.
    #[error("exploration serialization failed")]
    Serialization,
}

/// Compile an untrusted exploration snapshot into one canonical immutable ledger.
///
/// # Errors
///
/// Returns [`ExplorationValidationError`] when any value, relationship, lifecycle, resource
/// ceiling, coverage row, dependency, or derived projection violates the v1 contract.
pub fn compile_exploration_ledger(
    mut input: ExplorationLedgerInput,
) -> Result<ExplorationLedger, ExplorationValidationError> {
    enforce_input_limits(&input)?;
    for node in &mut input.nodes {
        normalize_node(node)?;
    }
    input.nodes.sort_by(|left, right| left.id().cmp(right.id()));
    reject_duplicate_node_ids(&input.nodes)?;

    for edge in &mut input.edges {
        edge.from = normalized_id(&edge.from)?;
        edge.to = normalized_id(&edge.to)?;
    }
    input.edges.sort();
    if has_adjacent_duplicate(&input.edges) {
        return Err(ExplorationValidationError::Duplicate);
    }

    normalize_coverage_requirements(&mut input.coverage_requirements)?;
    normalize_coverage_entries(&mut input.coverage_entries)?;

    let index = node_index(&input.nodes);
    validate_node_links(&input.nodes, &index)?;
    validate_edges(&input.edges, &index)?;
    validate_structural_edges(&input.nodes, &input.edges, &index)?;
    validate_dependency_graph(&input.nodes, &index)?;

    let coverage =
        derive_coverage(input.run_state, &input.coverage_requirements, &input.coverage_entries);
    let frontier = derive_frontier(input.run_state, &input.nodes, &index)?;
    let mut ledger = ExplorationLedger {
        schema: EXPLORATION_LEDGER_SCHEMA_V1.to_string(),
        identity: String::new(),
        run_state: input.run_state,
        nodes: input.nodes,
        edges: input.edges,
        coverage_requirements: input.coverage_requirements,
        coverage,
        frontier,
    };
    ledger.identity = ledger_identity(&ledger)?;
    Ok(ledger)
}

impl ExplorationLedger {
    /// Restore a review from JSON bytes, rejecting repeated fields at any level.
    ///
    /// The caller checks the transport digest and supplies separately recorded review metadata.
    ///
    /// # Errors
    ///
    /// Returns a validation error for malformed or inconsistent reviews.
    pub fn from_json_bytes(
        bytes: &[u8],
        expected_schema: &str,
        expected_identity: &str,
    ) -> Result<Self, ExplorationValidationError> {
        let document =
            serde_json::from_slice(bytes).map_err(|_| ExplorationValidationError::NonCanonical)?;
        // Typed decoding must see the original tokens to catch repeated field names.
        Self::restore_checked(&document, expected_schema, expected_identity, || {
            serde_json::from_slice(bytes)
        })
    }

    /// Restore a canonical review from its JSON document and separately recorded schema and identity.
    ///
    /// Object key order may change in storage. Array order, field presence and values must survive.
    /// The caller resolves the document and its references within the authorized project and run.
    ///
    /// # Errors
    ///
    /// Returns a validation error for mismatched metadata, a noncanonical document, or an invalid review.
    pub fn from_document(
        document: &serde_json::Value,
        expected_schema: &str,
        expected_identity: &str,
    ) -> Result<Self, ExplorationValidationError> {
        Self::restore_checked(document, expected_schema, expected_identity, || {
            Self::deserialize(document)
        })
    }

    fn restore_checked(
        document: &serde_json::Value,
        expected_schema: &str,
        expected_identity: &str,
        decode: impl FnOnce() -> Result<Self, serde_json::Error>,
    ) -> Result<Self, ExplorationValidationError> {
        if expected_schema != EXPLORATION_LEDGER_SCHEMA_V1
            || document.get("schema").and_then(serde_json::Value::as_str) != Some(expected_schema)
        {
            return Err(ExplorationValidationError::Schema);
        }
        if document.get("identity").and_then(serde_json::Value::as_str) != Some(expected_identity) {
            return Err(ExplorationValidationError::Identity);
        }
        let ledger = decode().map_err(|_| ExplorationValidationError::NonCanonical)?;
        ledger.validate()?;
        let canonical =
            serde_json::to_value(&ledger).map_err(|_| ExplorationValidationError::Serialization)?;
        if &canonical != document {
            return Err(ExplorationValidationError::NonCanonical);
        }
        Ok(ledger)
    }

    /// Revalidate a compiled or deserialized ledger and every derived projection.
    ///
    /// # Errors
    ///
    /// Returns [`ExplorationValidationError`] when the ledger is unsupported, noncanonical,
    /// malformed, or inconsistent with its identity, coverage, or frontier.
    pub fn validate(&self) -> Result<(), ExplorationValidationError> {
        self.recompile_checked().map(drop)
    }

    /// Start a human-reviewed revision from the saved snapshot. Edit its input and call
    /// [`ExplorationRevision::finish`] to obtain a new canonical snapshot.
    ///
    /// # Errors
    ///
    /// Returns the validation error if the starting snapshot is inconsistent.
    pub fn begin_revision(&self) -> Result<ExplorationRevision<'_>, ExplorationValidationError> {
        let parent = self.recompile_checked()?;
        let input = ExplorationLedgerInput {
            run_state: parent.run_state,
            nodes: parent.nodes,
            edges: parent.edges,
            coverage_requirements: parent.coverage_requirements,
            coverage_entries: parent.coverage.entries,
        };
        Ok(ExplorationRevision { parent: self, input })
    }

    fn recompile_checked(&self) -> Result<Self, ExplorationValidationError> {
        if self.schema != EXPLORATION_LEDGER_SCHEMA_V1 {
            return Err(ExplorationValidationError::Schema);
        }
        let input = ExplorationLedgerInput {
            run_state: self.run_state,
            nodes: self.nodes.clone(),
            edges: self.edges.clone(),
            coverage_requirements: self.coverage_requirements.clone(),
            coverage_entries: self.coverage.entries.clone(),
        };
        let expected = compile_exploration_ledger(input)?;
        if self.identity != expected.identity {
            return Err(ExplorationValidationError::Identity);
        }
        if self.nodes != expected.nodes
            || self.edges != expected.edges
            || self.coverage_requirements != expected.coverage_requirements
        {
            return Err(ExplorationValidationError::NonCanonical);
        }
        if self.coverage != expected.coverage {
            return Err(ExplorationValidationError::Coverage);
        }
        if self.frontier != expected.frontier {
            return Err(ExplorationValidationError::Frontier);
        }
        Ok(expected)
    }

    /// Check a proposed review against a prior snapshot from the same project and run.
    ///
    /// Both snapshots are independently validated. Every recorded goal keeps its ID and
    /// objective, including before its first hypothesis. Every existing hypothesis keeps its
    /// question and owning goal. Prior transitions must retain
    /// their reasons and proof references.
    /// Every previously declared coverage key must remain in scope.
    /// The caller supplies the authoritative prior revision and verifies reference ownership.
    ///
    /// # Errors
    ///
    /// Returns a validation error for an invalid snapshot and [`ExplorationValidationError::History`]
    /// when the proposed review removes or rewrites a goal or hypothesis history. Dropping a declared
    /// coverage key returns [`ExplorationValidationError::Coverage`].
    pub fn validate_history_since(
        &self,
        previous: &Self,
    ) -> Result<(), ExplorationValidationError> {
        previous.validate()?;
        self.validate()?;
        self.check_parent_history(previous)
    }

    fn check_parent_history(&self, previous: &Self) -> Result<(), ExplorationValidationError> {
        if previous
            .coverage_requirements
            .iter()
            .any(|key| self.coverage_requirements.binary_search(key).is_err())
        {
            return Err(ExplorationValidationError::Coverage);
        }
        for node in &previous.nodes {
            match node {
                ExplorationNode::Goal(prior) => {
                    if self.goal_statement(&prior.id)? != prior.statement {
                        return Err(ExplorationValidationError::History);
                    }
                }
                ExplorationNode::Hypothesis(prior) => {
                    let ExplorationNode::Hypothesis(current) = self.history_node(&prior.id)? else {
                        return Err(ExplorationValidationError::History);
                    };
                    if current.goal_id != prior.goal_id
                        || current.statement != prior.statement
                        || !current.transitions.starts_with(&prior.transitions)
                    {
                        return Err(ExplorationValidationError::History);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn history_node(&self, id: &str) -> Result<&ExplorationNode, ExplorationValidationError> {
        let index = self
            .nodes
            .binary_search_by(|node| node.id().cmp(id))
            .map_err(|_| ExplorationValidationError::History)?;
        Ok(&self.nodes[index])
    }

    fn goal_statement(&self, id: &str) -> Result<&str, ExplorationValidationError> {
        match self.history_node(id)? {
            ExplorationNode::Goal(goal) => Ok(&goal.statement),
            _ => Err(ExplorationValidationError::History),
        }
    }
}

const fn enforce_input_limits(
    input: &ExplorationLedgerInput,
) -> Result<(), ExplorationValidationError> {
    if input.nodes.is_empty() {
        return Err(ExplorationValidationError::Value);
    }
    if input.nodes.len() > MAX_EXPLORATION_NODES
        || input.edges.len() > MAX_EXPLORATION_EDGES
        || input.coverage_requirements.len() > MAX_EXPLORATION_COVERAGE_ENTRIES
        || input.coverage_entries.len() > MAX_EXPLORATION_COVERAGE_ENTRIES
    {
        return Err(ExplorationValidationError::Limit);
    }
    Ok(())
}

fn normalize_node(node: &mut ExplorationNode) -> Result<(), ExplorationValidationError> {
    match node {
        ExplorationNode::Goal(value) => {
            value.id = normalized_id(&value.id)?;
            value.statement = normalized_text(&value.statement)?;
            normalize_references(&mut value.proof)?;
            match value.state {
                ExplorationGoalState::Open if !value.proof.is_empty() => {
                    return Err(ExplorationValidationError::Value);
                }
                ExplorationGoalState::Proven if !has_scanner_proof(&value.proof) => {
                    return Err(ExplorationValidationError::Reference);
                }
                ExplorationGoalState::Open | ExplorationGoalState::Proven => {}
            }
        }
        ExplorationNode::Hypothesis(value) => {
            value.id = normalized_id(&value.id)?;
            value.goal_id = normalized_id(&value.goal_id)?;
            value.statement = normalized_text(&value.statement)?;
            normalize_hypothesis_history(value)?;
        }
        ExplorationNode::Intent(value) => {
            value.id = normalized_id(&value.id)?;
            value.hypothesis_id = normalized_id(&value.hypothesis_id)?;
            value.summary = normalized_text(&value.summary)?;
            value.operation_id = normalized_id(&value.operation_id)?;
            if value.dependencies.len() > MAX_EXPLORATION_DEPENDENCIES
                || value.targets.len() > MAX_EXPLORATION_REFERENCES
                || value.expected_evidence.len() > MAX_EXPLORATION_REFERENCES
                || value.required_capabilities.len() > MAX_EXPLORATION_REFERENCES
            {
                return Err(ExplorationValidationError::Limit);
            }
            for dependency in &mut value.dependencies {
                *dependency = normalized_id(dependency)?;
            }
            value.dependencies.sort();
            if has_adjacent_duplicate(&value.dependencies) {
                return Err(ExplorationValidationError::Duplicate);
            }
            normalize_references(&mut value.targets)?;
            if value.targets.is_empty()
                || value.targets.iter().any(|item| item.kind != ExplorationReferenceKind::Target)
            {
                return Err(ExplorationValidationError::Reference);
            }
            value.expected_evidence.sort();
            if has_adjacent_duplicate(&value.expected_evidence) {
                return Err(ExplorationValidationError::Duplicate);
            }
            if value.expected_evidence.iter().any(|kind| !kind.is_scanner_proof()) {
                return Err(ExplorationValidationError::Reference);
            }
            value.required_capabilities.sort();
            if has_adjacent_duplicate(&value.required_capabilities) {
                return Err(ExplorationValidationError::Duplicate);
            }
            if value.expected_evidence.is_empty() || value.required_capabilities.is_empty() {
                return Err(ExplorationValidationError::Value);
            }
        }
        ExplorationNode::Fact(value) => {
            value.id = normalized_id(&value.id)?;
            value.intent_id = normalized_id(&value.intent_id)?;
            value.statement = normalized_text(&value.statement)?;
            normalize_references(&mut value.references)?;
            if !has_scanner_proof(&value.references) {
                return Err(ExplorationValidationError::Reference);
            }
        }
        ExplorationNode::FindingReference(value) => {
            value.id = normalized_id(&value.id)?;
            value.intent_id = normalized_id(&value.intent_id)?;
            normalize_reference(&mut value.finding)?;
            if value.finding.kind != ExplorationReferenceKind::Finding {
                return Err(ExplorationValidationError::Reference);
            }
        }
        ExplorationNode::Hint(value) => {
            value.id = normalized_id(&value.id)?;
            value.goal_id = normalized_id(&value.goal_id)?;
            value.text = normalized_text(&value.text)?;
            normalize_references(&mut value.references)?;
        }
    }
    Ok(())
}

fn normalize_hypothesis_history(
    hypothesis: &mut ExplorationHypothesis,
) -> Result<(), ExplorationValidationError> {
    if hypothesis.transitions.is_empty()
        || hypothesis.transitions.len() > MAX_EXPLORATION_REFERENCES
    {
        return Err(ExplorationValidationError::History);
    }
    hypothesis.transitions.sort_by_key(|transition| transition.sequence);
    let mut prior = None;
    let mut cited_proof: BTreeSet<&ExplorationReference> = BTreeSet::new();
    for (index, transition) in hypothesis.transitions.iter_mut().enumerate() {
        if usize::try_from(transition.sequence).ok() != Some(index)
            || transition.from != prior
            || (index == 0 && transition.to != ExplorationHypothesisState::Open)
            || (index > 0 && transition.to == prior.unwrap_or(transition.to))
        {
            return Err(ExplorationValidationError::History);
        }
        transition.reason = normalized_text(&transition.reason)?;
        normalize_references(&mut transition.references)?;
        if index > 0 && !has_scanner_proof(&transition.references) {
            return Err(ExplorationValidationError::History);
        }
        let previously_cited = cited_proof.len();
        cited_proof
            .extend(transition.references.iter().filter(|item| item.kind.is_scanner_proof()));
        if prior == Some(ExplorationHypothesisState::Closed)
            && cited_proof.len() == previously_cited
        {
            return Err(ExplorationValidationError::History);
        }
        prior = Some(transition.to);
    }
    if prior != Some(hypothesis.state) {
        return Err(ExplorationValidationError::History);
    }
    Ok(())
}

fn normalize_reference(
    reference: &mut ExplorationReference,
) -> Result<(), ExplorationValidationError> {
    reference.identity = normalized_id(&reference.identity)?;
    Ok(())
}

fn normalize_references(
    references: &mut Vec<ExplorationReference>,
) -> Result<(), ExplorationValidationError> {
    if references.len() > MAX_EXPLORATION_REFERENCES {
        return Err(ExplorationValidationError::Limit);
    }
    for reference in &mut *references {
        normalize_reference(reference)?;
    }
    references.sort();
    if has_adjacent_duplicate(references) {
        return Err(ExplorationValidationError::Duplicate);
    }
    Ok(())
}

fn normalize_coverage_requirements(
    requirements: &mut Vec<ExplorationCoverageRequirement>,
) -> Result<(), ExplorationValidationError> {
    if requirements.is_empty() {
        return Err(ExplorationValidationError::Value);
    }
    for requirement in &mut *requirements {
        requirement.surface = normalized_text(&requirement.surface)?;
        requirement.risk_area = normalized_risk_area(&requirement.risk_area)?;
    }
    requirements.sort();
    if has_adjacent_duplicate(requirements) {
        return Err(ExplorationValidationError::Duplicate);
    }
    Ok(())
}

fn normalize_coverage_entries(
    entries: &mut Vec<ExplorationCoverageEntry>,
) -> Result<(), ExplorationValidationError> {
    for entry in &mut *entries {
        entry.surface = normalized_text(&entry.surface)?;
        entry.risk_area = normalized_risk_area(&entry.risk_area)?;
        normalize_references(&mut entry.references)?;
        entry.reason = entry.reason.take().map(|reason| normalized_text(&reason)).transpose()?;
    }
    entries.sort_by(|left, right| {
        (&left.surface, &left.risk_area).cmp(&(&right.surface, &right.risk_area))
    });
    if entries
        .windows(2)
        .any(|pair| pair[0].surface == pair[1].surface && pair[0].risk_area == pair[1].risk_area)
    {
        return Err(ExplorationValidationError::Duplicate);
    }
    Ok(())
}

fn normalized_id(value: &str) -> Result<String, ExplorationValidationError> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > MAX_EXPLORATION_ID_BYTES
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
        // A colon is also the only credential-assignment separator in this alphabet.
        || (value.contains(':') && redact_text(value) != value)
    {
        return Err(ExplorationValidationError::Value);
    }
    Ok(value.to_string())
}

fn normalized_text(value: &str) -> Result<String, ExplorationValidationError> {
    let redacted = redact_text(value);
    let controls_removed: String = redacted
        .chars()
        .map(|character| if character.is_control() { ' ' } else { character })
        .collect();
    let normalized = controls_removed.split_whitespace().collect::<Vec<_>>().join(" ");
    // Folding a separator can make an assignment recognizable only in the stored text.
    let normalized = if normalized == redacted { normalized } else { redact_text(&normalized) };
    if normalized.is_empty() || normalized.len() > MAX_EXPLORATION_TEXT_BYTES {
        return Err(ExplorationValidationError::Value);
    }
    Ok(normalized)
}

fn normalized_risk_area(value: &str) -> Result<String, ExplorationValidationError> {
    let text = normalized_text(value)?;
    let key = text.to_lowercase();
    // Unicode lowercasing can also turn a label into an ASCII credential key.
    let key = if key == text { key } else { redact_text(&key).to_lowercase() };
    if key.len() > MAX_EXPLORATION_TEXT_BYTES {
        return Err(ExplorationValidationError::Value);
    }
    Ok(key)
}

fn reject_duplicate_node_ids(nodes: &[ExplorationNode]) -> Result<(), ExplorationValidationError> {
    if nodes.windows(2).any(|pair| pair[0].id() == pair[1].id()) {
        return Err(ExplorationValidationError::Duplicate);
    }
    if !nodes.iter().any(|node| matches!(node, ExplorationNode::Goal(_))) {
        return Err(ExplorationValidationError::Value);
    }
    Ok(())
}

fn node_index(nodes: &[ExplorationNode]) -> BTreeMap<String, usize> {
    nodes.iter().enumerate().map(|(index, node)| (node.id().to_string(), index)).collect()
}

fn validate_node_links(
    nodes: &[ExplorationNode],
    index: &BTreeMap<String, usize>,
) -> Result<(), ExplorationValidationError> {
    for node in nodes {
        match node {
            ExplorationNode::Hypothesis(value) => {
                require_kind(&value.goal_id, ExplorationNodeKind::Goal, nodes, index)?;
            }
            ExplorationNode::Intent(value) => {
                require_kind(&value.hypothesis_id, ExplorationNodeKind::Hypothesis, nodes, index)?;
                for dependency in &value.dependencies {
                    if dependency == &value.id {
                        return Err(ExplorationValidationError::Cycle);
                    }
                    require_kind(dependency, ExplorationNodeKind::Intent, nodes, index)?;
                }
            }
            ExplorationNode::Fact(value) => {
                require_kind(&value.intent_id, ExplorationNodeKind::Intent, nodes, index)?;
            }
            ExplorationNode::FindingReference(value) => {
                require_kind(&value.intent_id, ExplorationNodeKind::Intent, nodes, index)?;
            }
            ExplorationNode::Hint(value) => {
                require_kind(&value.goal_id, ExplorationNodeKind::Goal, nodes, index)?;
            }
            ExplorationNode::Goal(_) => {}
        }
    }
    Ok(())
}

fn require_kind(
    id: &str,
    expected: ExplorationNodeKind,
    nodes: &[ExplorationNode],
    index: &BTreeMap<String, usize>,
) -> Result<(), ExplorationValidationError> {
    let Some(node) = index.get(id).and_then(|node_index| nodes.get(*node_index)) else {
        return Err(ExplorationValidationError::Reference);
    };
    if node.kind() != expected {
        return Err(ExplorationValidationError::Reference);
    }
    Ok(())
}

fn validate_edges(
    edges: &[ExplorationEdge],
    index: &BTreeMap<String, usize>,
) -> Result<(), ExplorationValidationError> {
    for edge in edges {
        if !index.contains_key(&edge.from) || !index.contains_key(&edge.to) {
            return Err(ExplorationValidationError::Reference);
        }
    }
    Ok(())
}

fn validate_edge(
    edge: &ExplorationEdge,
    nodes: &[ExplorationNode],
    index: &BTreeMap<String, usize>,
) -> Result<(), ExplorationValidationError> {
    use ExplorationNode::{Fact, FindingReference, Goal, Hint, Hypothesis, Intent};
    use ExplorationRelation::{Refutes, Spawns, Suggests, Supports, Tests, Yields};

    let lookup = |id: &str| {
        index
            .get(id)
            .and_then(|index| nodes.get(*index))
            .ok_or(ExplorationValidationError::Reference)
    };
    let from = lookup(&edge.from)?;
    let to = lookup(&edge.to)?;
    let allowed = match (edge.relation, from, to) {
        (Spawns, Goal(goal), Hypothesis(hypothesis)) => hypothesis.goal_id == goal.id,
        (Tests, Hypothesis(hypothesis), Intent(intent)) => intent.hypothesis_id == hypothesis.id,
        (Yields, Intent(intent), Fact(fact)) => fact.intent_id == intent.id,
        (Yields, Intent(intent), FindingReference(finding)) => finding.intent_id == intent.id,
        (Supports, Fact(_) | FindingReference(_), Goal(_) | Hypothesis(_))
        | (Refutes, Fact(_) | FindingReference(_), Hypothesis(_))
        | (Suggests, Hint(_), Goal(_) | Hypothesis(_)) => true,
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(ExplorationValidationError::Relation)
    }
}

fn validate_structural_edges(
    nodes: &[ExplorationNode],
    edges: &[ExplorationEdge],
    index: &BTreeMap<String, usize>,
) -> Result<(), ExplorationValidationError> {
    for edge in edges {
        validate_edge(edge, nodes, index)?;
    }
    for node in nodes {
        let required = match node {
            ExplorationNode::Hypothesis(value) => Some(ExplorationEdge {
                from: value.goal_id.clone(),
                relation: ExplorationRelation::Spawns,
                to: value.id.clone(),
            }),
            ExplorationNode::Intent(value) => Some(ExplorationEdge {
                from: value.hypothesis_id.clone(),
                relation: ExplorationRelation::Tests,
                to: value.id.clone(),
            }),
            ExplorationNode::Fact(value) => Some(ExplorationEdge {
                from: value.intent_id.clone(),
                relation: ExplorationRelation::Yields,
                to: value.id.clone(),
            }),
            ExplorationNode::FindingReference(value) => Some(ExplorationEdge {
                from: value.intent_id.clone(),
                relation: ExplorationRelation::Yields,
                to: value.id.clone(),
            }),
            ExplorationNode::Hint(value) => Some(ExplorationEdge {
                from: value.id.clone(),
                relation: ExplorationRelation::Suggests,
                to: value.goal_id.clone(),
            }),
            ExplorationNode::Goal(_) => None,
        };
        if required.is_some_and(|edge| edges.binary_search(&edge).is_err()) {
            return Err(ExplorationValidationError::Relation);
        }
    }
    Ok(())
}

fn validate_dependency_graph(
    nodes: &[ExplorationNode],
    index: &BTreeMap<String, usize>,
) -> Result<(), ExplorationValidationError> {
    let intents: Vec<_> = nodes
        .iter()
        .filter_map(|node| match node {
            ExplorationNode::Intent(value) => Some(value),
            _ => None,
        })
        .collect();
    let mut incoming: BTreeMap<&str, usize> =
        intents.iter().map(|intent| (intent.id.as_str(), 0)).collect();
    let mut outgoing: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for intent in &intents {
        for dependency in &intent.dependencies {
            require_kind(dependency, ExplorationNodeKind::Intent, nodes, index)?;
            *incoming
                .get_mut(intent.id.as_str())
                .ok_or(ExplorationValidationError::Reference)? += 1;
            outgoing.entry(dependency.as_str()).or_default().push(intent.id.as_str());
        }
    }
    let mut queue: VecDeque<_> =
        incoming.iter().filter_map(|(id, count)| (*count == 0).then_some(*id)).collect();
    let mut visited = 0;
    while let Some(id) = queue.pop_front() {
        visited += 1;
        for dependent in outgoing.get(id).into_iter().flatten() {
            let count = incoming.get_mut(dependent).ok_or(ExplorationValidationError::Reference)?;
            *count -= 1;
            if *count == 0 {
                queue.push_back(dependent);
            }
        }
    }
    if visited == intents.len() {
        Ok(())
    } else {
        Err(ExplorationValidationError::Cycle)
    }
}

fn derive_coverage(
    run_state: ExplorationRunState,
    requirements: &[ExplorationCoverageRequirement],
    entries: &[ExplorationCoverageEntry],
) -> ExplorationCoverageLedger {
    let entry_keys: BTreeSet<_> =
        entries.iter().map(|entry| (entry.surface.as_str(), entry.risk_area.as_str())).collect();
    let unexamined: Vec<_> = requirements
        .iter()
        .filter(|requirement| {
            !entry_keys.contains(&(requirement.surface.as_str(), requirement.risk_area.as_str()))
        })
        .cloned()
        .collect();
    let mut gaps: Vec<_> = unexamined
        .iter()
        .map(|requirement| ExplorationCoverageGap {
            kind: ExplorationCoverageGapKind::Unexamined,
            surface: requirement.surface.clone(),
            risk_area: requirement.risk_area.clone(),
        })
        .collect();
    for entry in entries {
        let has_proof = has_scanner_proof(&entry.references);
        if matches!(
            entry.outcome,
            ExplorationCoverageOutcome::Reported
                | ExplorationCoverageOutcome::NoIssueFound
                | ExplorationCoverageOutcome::RuledOut
        ) && !has_proof
        {
            gaps.push(ExplorationCoverageGap {
                kind: ExplorationCoverageGapKind::MissingEvidence,
                surface: entry.surface.clone(),
                risk_area: entry.risk_area.clone(),
            });
        }
        if matches!(
            entry.outcome,
            ExplorationCoverageOutcome::RuledOut
                | ExplorationCoverageOutcome::NotApplicable
                | ExplorationCoverageOutcome::NeedsFollowUp
        ) && entry.reason.is_none()
        {
            gaps.push(ExplorationCoverageGap {
                kind: ExplorationCoverageGapKind::MissingReason,
                surface: entry.surface.clone(),
                risk_area: entry.risk_area.clone(),
            });
        }
        if entry.outcome == ExplorationCoverageOutcome::NeedsFollowUp {
            gaps.push(ExplorationCoverageGap {
                kind: ExplorationCoverageGapKind::NeedsFollowUp,
                surface: entry.surface.clone(),
                risk_area: entry.risk_area.clone(),
            });
        }
    }
    gaps.sort();
    gaps.dedup();
    let complete = run_state == ExplorationRunState::Succeeded && gaps.is_empty();
    let state = if complete {
        ExplorationCoverageState::Complete
    } else {
        ExplorationCoverageState::Incomplete
    };
    let caveat = if complete {
        "The run succeeded and every declared coverage key has explicit sufficient evidence or a reasoned non-applicability decision."
    } else {
        "Incomplete exploration: absent findings are not clean coverage; open gaps and unexamined keys remain unverified."
    };
    ExplorationCoverageLedger {
        entries: entries.to_vec(),
        gaps,
        unexamined,
        state,
        caveat: caveat.to_string(),
    }
}

fn derive_frontier(
    run_state: ExplorationRunState,
    nodes: &[ExplorationNode],
    index: &BTreeMap<String, usize>,
) -> Result<ExplorationFrontier, ExplorationValidationError> {
    let mut ready = Vec::new();
    let mut gaps = Vec::new();
    for node in nodes {
        let ExplorationNode::Intent(intent) = node else {
            continue;
        };
        if !matches!(intent.state, ExplorationIntentState::Proposed | ExplorationIntentState::Ready)
        {
            continue;
        }
        let hypothesis = hypothesis_for(intent, nodes, index)?;
        let goal = goal_for(hypothesis, nodes, index)?;
        let dependency_states: Vec<_> = intent
            .dependencies
            .iter()
            .map(|dependency| {
                intent_for_id(dependency, nodes, index).map(|value| (dependency, value.state))
            })
            .collect::<Result<_, _>>()?;
        let failed: Vec<_> = dependency_states
            .iter()
            .filter(|(_, state)| {
                matches!(
                    state,
                    ExplorationIntentState::Blocked
                        | ExplorationIntentState::Failed
                        | ExplorationIntentState::Cancelled
                )
            })
            .map(|(id, _)| (*id).clone())
            .collect();
        let pending: Vec<_> = dependency_states
            .iter()
            .filter(|(_, state)| *state != ExplorationIntentState::Succeeded)
            .map(|(id, _)| (*id).clone())
            .collect();
        let gap = if run_state != ExplorationRunState::Running {
            Some((ExplorationFrontierGapKind::RunInactive, Vec::new()))
        } else if goal.state != ExplorationGoalState::Open {
            Some((ExplorationFrontierGapKind::GoalClosed, Vec::new()))
        } else if hypothesis.state != ExplorationHypothesisState::Open {
            Some((ExplorationFrontierGapKind::HypothesisClosed, Vec::new()))
        } else if !failed.is_empty() {
            Some((ExplorationFrontierGapKind::DependencyFailed, failed))
        } else if !pending.is_empty() {
            Some((ExplorationFrontierGapKind::DependencyPending, pending))
        } else if intent.state != ExplorationIntentState::Ready {
            Some((ExplorationFrontierGapKind::IntentNotReady, Vec::new()))
        } else {
            None
        };
        if let Some((kind, related_ids)) = gap {
            gaps.push(ExplorationFrontierGap { intent_id: intent.id.clone(), kind, related_ids });
        } else {
            ready.push(ExplorationFrontierItem {
                intent_id: intent.id.clone(),
                operation_id: intent.operation_id.clone(),
                priority: intent.priority,
                targets: intent.targets.clone(),
                required_capabilities: intent.required_capabilities.clone(),
                strongest_effect: intent.strongest_effect,
                expected_evidence: intent.expected_evidence.clone(),
            });
        }
    }
    ready.sort_by(|left, right| {
        right.priority.cmp(&left.priority).then_with(|| left.intent_id.cmp(&right.intent_id))
    });
    gaps.sort();
    if ready.len() > MAX_EXPLORATION_FRONTIER {
        return Err(ExplorationValidationError::Limit);
    }
    Ok(ExplorationFrontier { ready, gaps })
}

fn hypothesis_for<'a>(
    intent: &ExplorationIntent,
    nodes: &'a [ExplorationNode],
    index: &BTreeMap<String, usize>,
) -> Result<&'a ExplorationHypothesis, ExplorationValidationError> {
    match index.get(&intent.hypothesis_id).and_then(|node_index| nodes.get(*node_index)) {
        Some(ExplorationNode::Hypothesis(value)) => Ok(value),
        _ => Err(ExplorationValidationError::Reference),
    }
}

fn goal_for<'a>(
    hypothesis: &ExplorationHypothesis,
    nodes: &'a [ExplorationNode],
    index: &BTreeMap<String, usize>,
) -> Result<&'a ExplorationGoal, ExplorationValidationError> {
    match index.get(&hypothesis.goal_id).and_then(|node_index| nodes.get(*node_index)) {
        Some(ExplorationNode::Goal(value)) => Ok(value),
        _ => Err(ExplorationValidationError::Reference),
    }
}

fn intent_for_id<'a>(
    id: &str,
    nodes: &'a [ExplorationNode],
    index: &BTreeMap<String, usize>,
) -> Result<&'a ExplorationIntent, ExplorationValidationError> {
    match index.get(id).and_then(|node_index| nodes.get(*node_index)) {
        Some(ExplorationNode::Intent(value)) => Ok(value),
        _ => Err(ExplorationValidationError::Reference),
    }
}

fn has_scanner_proof(references: &[ExplorationReference]) -> bool {
    references.iter().any(|reference| reference.kind.is_scanner_proof())
}

fn has_adjacent_duplicate<T: PartialEq>(values: &[T]) -> bool {
    values.windows(2).any(|pair| pair[0] == pair[1])
}

fn ledger_identity(ledger: &ExplorationLedger) -> Result<String, ExplorationValidationError> {
    #[derive(Serialize)]
    struct IdentityDocument<'a> {
        schema: &'a str,
        run_state: ExplorationRunState,
        nodes: &'a [ExplorationNode],
        edges: &'a [ExplorationEdge],
        coverage_requirements: &'a [ExplorationCoverageRequirement],
        coverage: &'a ExplorationCoverageLedger,
        frontier: &'a ExplorationFrontier,
    }
    let value = serde_json::to_value(IdentityDocument {
        schema: &ledger.schema,
        run_state: ledger.run_state,
        nodes: &ledger.nodes,
        edges: &ledger.edges,
        coverage_requirements: &ledger.coverage_requirements,
        coverage: &ledger.coverage,
        frontier: &ledger.frontier,
    })
    .map_err(|_| ExplorationValidationError::Serialization)?;
    Ok(canonical_json_sha256(&value))
}

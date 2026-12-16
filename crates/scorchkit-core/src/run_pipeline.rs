//! Provider-neutral contracts for typed scan lifecycle processors.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::observation::redact_text;
use crate::severity::Severity;
use scorchkit_policy::policy::{Capability, EffectClass, PolicyTarget};

pub const PROCESSOR_CONTRACT_SCHEMA_V1: &str = "scorchkit.run-processor/v1";
pub const PROCESSOR_REQUEST_SCHEMA_V1: &str = "scorchkit.run-processor-request/v1";
pub const PROCESSOR_RESPONSE_SCHEMA_V1: &str = "scorchkit.run-processor-response/v1";
pub const PROCESSOR_OUTCOME_SCHEMA_V1: &str = "scorchkit.run-processor-outcome/v1";
pub const PREPROCESS_INPUT_SCHEMA_V1: &str = "scorchkit.run-preprocess-input/v1";
pub const PREPROCESS_PROPOSAL_SCHEMA_V1: &str = "scorchkit.run-preprocess-proposal/v1";
pub const FINDING_INPUT_SCHEMA_V1: &str = "scorchkit.run-finding-input/v1";
pub const FINDING_PROPOSAL_SCHEMA_V1: &str = "scorchkit.run-finding-proposal/v1";
pub const REPORT_INPUT_SCHEMA_V1: &str = "scorchkit.run-report-input/v1";
pub const REPORT_PROPOSAL_SCHEMA_V1: &str = "scorchkit.run-report-proposal/v1";

pub const MAX_RUN_PROCESSORS: usize = 64;
pub const MAX_RUN_OUTCOMES: usize = MAX_RUN_PROCESSORS * (MAX_RUN_MODULES + 2);
pub const MAX_RUN_PROCESSOR_ID_BYTES: usize = 64;
pub const MAX_RUN_MODULES: usize = 512;
pub const MAX_RUN_FINDINGS: usize = 10_000;
pub const MAX_RUN_PROPOSALS: usize = 10_000;
pub const MAX_RUN_ANNOTATIONS: usize = 64;
pub const MAX_RUN_TEXT_BYTES: usize = 4_096;
pub const MAX_RUN_INPUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_RUN_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_RUN_TIMEOUT_MILLIS: u64 = 300_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPipelineValidationError(pub String);

impl fmt::Display for RunPipelineValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for RunPipelineValidationError {}

type ValidationResult<T> = Result<T, RunPipelineValidationError>;

/// Canonical order of a complete `ScorchKit` run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunPhase {
    IntakeValidation,
    Preprocessing,
    PlanProposal,
    Authorization,
    Execution,
    Normalization,
    Enrichment,
    Correlation,
    AnalysisAttachment,
    Reporting,
    Notification,
}

impl RunPhase {
    #[must_use]
    pub const fn input_schema(self) -> &'static str {
        match self {
            Self::Preprocessing => PREPROCESS_INPUT_SCHEMA_V1,
            Self::Enrichment => FINDING_INPUT_SCHEMA_V1,
            Self::Reporting => REPORT_INPUT_SCHEMA_V1,
            Self::IntakeValidation
            | Self::PlanProposal
            | Self::Authorization
            | Self::Execution
            | Self::Normalization
            | Self::Correlation
            | Self::AnalysisAttachment
            | Self::Notification => "scorchkit.run-system-phase-input/v1",
        }
    }

    #[must_use]
    pub const fn output_schema(self) -> &'static str {
        match self {
            Self::Preprocessing => PREPROCESS_PROPOSAL_SCHEMA_V1,
            Self::Enrichment => FINDING_PROPOSAL_SCHEMA_V1,
            Self::Reporting => REPORT_PROPOSAL_SCHEMA_V1,
            Self::IntakeValidation
            | Self::PlanProposal
            | Self::Authorization
            | Self::Execution
            | Self::Normalization
            | Self::Correlation
            | Self::AnalysisAttachment
            | Self::Notification => "scorchkit.run-system-phase-output/v1",
        }
    }

    #[must_use]
    pub const fn supports_local_processor(self) -> bool {
        matches!(self, Self::Preprocessing | Self::Enrichment | Self::Reporting)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessorFailureMode {
    Required,
    Optional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessorBudget {
    pub timeout_millis: u64,
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
}

impl ProcessorBudget {
    /// Validate nonzero upper-bounded time and byte ceilings.
    ///
    /// # Errors
    ///
    /// Returns an error when any ceiling is zero or exceeds its protocol maximum.
    pub fn validate(self) -> ValidationResult<()> {
        if !(1..=MAX_RUN_TIMEOUT_MILLIS).contains(&self.timeout_millis) {
            return invalid(format!("processor timeout_millis must be 1-{MAX_RUN_TIMEOUT_MILLIS}"));
        }
        if !(1..=MAX_RUN_INPUT_BYTES).contains(&self.max_input_bytes) {
            return invalid(format!("processor max_input_bytes must be 1-{MAX_RUN_INPUT_BYTES}"));
        }
        if !(1..=MAX_RUN_OUTPUT_BYTES).contains(&self.max_output_bytes) {
            return invalid(format!("processor max_output_bytes must be 1-{MAX_RUN_OUTPUT_BYTES}"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunProcessorContract {
    pub schema: String,
    pub id: String,
    pub phase: RunPhase,
    pub input_schema: String,
    pub output_schema: String,
    #[serde(default)]
    pub capabilities: BTreeSet<Capability>,
    pub failure_mode: ProcessorFailureMode,
    pub order: u16,
    pub budget: ProcessorBudget,
}

impl RunProcessorContract {
    /// Validate the processor identity, schemas, phase, capabilities, and budgets.
    ///
    /// # Errors
    ///
    /// Returns an error when any contract field violates the v1 protocol.
    pub fn validate(&self) -> ValidationResult<()> {
        if self.schema != PROCESSOR_CONTRACT_SCHEMA_V1 {
            return invalid("unsupported run processor contract schema");
        }
        validate_identifier("processor id", &self.id)?;
        if !self.phase.supports_local_processor() {
            return invalid(format!("phase {:?} does not accept a local processor", self.phase));
        }
        if self.input_schema != self.phase.input_schema()
            || self.output_schema != self.phase.output_schema()
        {
            return invalid("processor phase and input/output schemas do not match");
        }
        if self.capabilities.len() > 16 {
            return invalid("processor capability count exceeds 16");
        }
        self.budget.validate()
    }
}

/// Policy-sealed maxima supplied by the host, never by a processor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunAuthority {
    pub target: PolicyTarget,
    pub modules: BTreeSet<String>,
    pub capabilities: BTreeSet<Capability>,
    pub max_effect: EffectClass,
    pub credential_use: bool,
}

impl RunAuthority {
    /// Validate the host-built authorization ceiling.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid module identities, excessive counts, or inconsistent grants.
    pub fn validate(&self) -> ValidationResult<()> {
        validate_policy_target(&self.target)?;
        if self.modules.len() > MAX_RUN_MODULES {
            return invalid(format!("run authority module count exceeds {MAX_RUN_MODULES}"));
        }
        for module in &self.modules {
            validate_identifier("module id", module)?;
        }
        if self.capabilities.len() > 16 {
            return invalid("run authority capability count exceeds 16");
        }
        if self.credential_use && !self.capabilities.contains(&Capability::CredentialUse) {
            return invalid("credential_use requires the credential-use capability");
        }
        Ok(())
    }

    /// Clamp a preprocessing proposal to this host-built ceiling.
    ///
    /// # Errors
    ///
    /// Returns an error when the proposal changes the target or expands any authority dimension.
    pub fn clamp(&self, proposal: &PreprocessProposal) -> ValidationResult<AcceptedPreprocess> {
        self.validate()?;
        if proposal.schema != PREPROCESS_PROPOSAL_SCHEMA_V1 {
            return invalid("unsupported preprocessing proposal schema");
        }
        if proposal.target.as_ref().is_some_and(|target| target != &self.target) {
            return invalid("preprocessing proposal cannot change the authorized target");
        }
        if proposal.modules.len() > MAX_RUN_MODULES {
            return invalid(format!("proposed module count exceeds {MAX_RUN_MODULES}"));
        }
        let modules: BTreeSet<_> = proposal.modules.iter().cloned().collect();
        if modules.len() != proposal.modules.len() {
            return invalid("proposed modules must be unique");
        }
        for module in &modules {
            validate_identifier("module id", module)?;
        }
        if !modules.is_subset(&self.modules) {
            return invalid("preprocessing proposal cannot add an unavailable module");
        }
        if !proposal.capabilities.is_subset(&self.capabilities) {
            return invalid("preprocessing proposal cannot expand capabilities");
        }
        if proposal.effect > self.max_effect {
            return invalid("preprocessing proposal cannot increase the authorized effect");
        }
        if proposal.credential_use && !self.credential_use {
            return invalid("preprocessing proposal cannot enable credential use");
        }
        if proposal.credential_use && !proposal.capabilities.contains(&Capability::CredentialUse) {
            return invalid("credential use requires the proposed credential-use capability");
        }
        Ok(AcceptedPreprocess {
            target: self.target.clone(),
            modules,
            capabilities: proposal.capabilities.clone(),
            effect: proposal.effect,
            credential_use: proposal.credential_use,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreprocessProposal {
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<PolicyTarget>,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub capabilities: BTreeSet<Capability>,
    pub effect: EffectClass,
    #[serde(default)]
    pub credential_use: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedPreprocess {
    pub target: PolicyTarget,
    pub modules: BTreeSet<String>,
    pub capabilities: BTreeSet<Capability>,
    pub effect: EffectClass,
    pub credential_use: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingSnapshot {
    pub finding_id: String,
    pub module_id: String,
    pub severity: Severity,
    pub title: String,
    pub affected_target: String,
}

impl FindingSnapshot {
    /// Validate the bounded immutable finding projection.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identities or unbounded text.
    pub fn validate(&self) -> ValidationResult<()> {
        validate_identity("finding id", &self.finding_id)?;
        validate_identifier("module id", &self.module_id)?;
        validate_text("finding title", &self.title)?;
        validate_text("finding target", &self.affected_target)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingProposalKind {
    Retain,
    Filter,
    Duplicate,
    Enrich,
    Correlate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingProposal {
    pub source_finding_id: String,
    pub kind: FindingProposalKind,
    #[serde(default)]
    pub related_finding_ids: Vec<String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

impl FindingProposal {
    fn validate(&mut self, source_ids: &BTreeSet<String>) -> ValidationResult<()> {
        validate_identity("source finding id", &self.source_finding_id)?;
        if !source_ids.contains(&self.source_finding_id) {
            return invalid("finding proposal references an unknown source finding");
        }
        if self.related_finding_ids.len() > MAX_RUN_PROPOSALS {
            return invalid("finding proposal has too many related identities");
        }
        let mut related = BTreeSet::new();
        for identity in &self.related_finding_ids {
            validate_identity("related finding id", identity)?;
            if identity == &self.source_finding_id {
                return invalid("related finding identity must differ from its source");
            }
            if !source_ids.contains(identity) {
                return invalid("finding proposal references an unknown related finding");
            }
            if !related.insert(identity.clone()) {
                return invalid("related finding identities must be unique");
            }
        }
        if self.annotations.len() > MAX_RUN_ANNOTATIONS {
            return invalid(format!("finding annotations exceed {MAX_RUN_ANNOTATIONS}"));
        }
        for (name, value) in &mut self.annotations {
            validate_identifier("annotation name", name)?;
            validate_text("annotation value", value)?;
            *value = redact_text(value);
        }
        match self.kind {
            FindingProposalKind::Retain | FindingProposalKind::Filter
                if !self.related_finding_ids.is_empty() || !self.annotations.is_empty() =>
            {
                return invalid("retain/filter proposals cannot carry relations or annotations");
            }
            FindingProposalKind::Duplicate if self.related_finding_ids.is_empty() => {
                return invalid("duplicate proposals require a related finding identity");
            }
            FindingProposalKind::Duplicate if !self.annotations.is_empty() => {
                return invalid("duplicate proposals cannot carry annotations");
            }
            FindingProposalKind::Enrich if self.annotations.is_empty() => {
                return invalid("enrichment proposals require at least one annotation");
            }
            FindingProposalKind::Enrich if !self.related_finding_ids.is_empty() => {
                return invalid("enrichment proposals cannot carry related finding identities");
            }
            FindingProposalKind::Correlate if self.related_finding_ids.is_empty() => {
                return invalid("correlation proposals require a related finding identity");
            }
            FindingProposalKind::Retain
            | FindingProposalKind::Filter
            | FindingProposalKind::Duplicate
            | FindingProposalKind::Enrich
            | FindingProposalKind::Correlate => {}
        }
        self.related_finding_ids.sort();
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RunProcessorInput {
    Preprocess {
        target: PolicyTarget,
        modules: Vec<String>,
        capabilities: BTreeSet<Capability>,
        max_effect: EffectClass,
        credential_use: bool,
    },
    Findings {
        module_id: String,
        module_name: String,
        findings: Vec<FindingSnapshot>,
    },
    Report {
        scan_id: String,
        target: PolicyTarget,
        total_findings: usize,
        severity_counts: BTreeMap<String, usize>,
    },
}

impl RunProcessorInput {
    #[must_use]
    pub const fn phase(&self) -> RunPhase {
        match self {
            Self::Preprocess { .. } => RunPhase::Preprocessing,
            Self::Findings { .. } => RunPhase::Enrichment,
            Self::Report { .. } => RunPhase::Reporting,
        }
    }

    /// Validate phase-specific input counts, identities, and consistency.
    ///
    /// # Errors
    ///
    /// Returns an error when nested input exceeds a bound or contradicts its enclosing record.
    pub fn validate(&self) -> ValidationResult<()> {
        match self {
            Self::Preprocess { target, modules, capabilities, credential_use, .. } => {
                validate_policy_target(target)?;
                if modules.len() > MAX_RUN_MODULES {
                    return invalid(format!(
                        "processor input module count exceeds {MAX_RUN_MODULES}"
                    ));
                }
                let mut unique = BTreeSet::new();
                for module in modules {
                    validate_identifier("module id", module)?;
                    if !unique.insert(module) {
                        return invalid("processor input modules must be unique");
                    }
                }
                if capabilities.len() > 16 {
                    return invalid("processor input capability count exceeds 16");
                }
                if *credential_use && !capabilities.contains(&Capability::CredentialUse) {
                    return invalid(
                        "processor input credential_use requires the credential-use capability",
                    );
                }
            }
            Self::Findings { module_id, module_name, findings } => {
                validate_identifier("module id", module_id)?;
                validate_text("module name", module_name)?;
                if findings.len() > MAX_RUN_FINDINGS {
                    return invalid(format!(
                        "processor input finding count exceeds {MAX_RUN_FINDINGS}"
                    ));
                }
                let mut identities = BTreeSet::new();
                for finding in findings {
                    finding.validate()?;
                    if finding.module_id != *module_id {
                        return invalid(
                            "processor input finding module does not match the enclosing module",
                        );
                    }
                    if !identities.insert(&finding.finding_id) {
                        return invalid("processor input finding identities must be unique");
                    }
                }
            }
            Self::Report { scan_id, target, total_findings, severity_counts } => {
                validate_identifier("scan id", scan_id)?;
                validate_policy_target(target)?;
                if *total_findings > MAX_RUN_FINDINGS {
                    return invalid(format!("report finding count exceeds {MAX_RUN_FINDINGS}"));
                }
                let expected: BTreeSet<_> =
                    ["critical", "high", "medium", "low", "info"].into_iter().collect();
                if severity_counts.keys().map(String::as_str).collect::<BTreeSet<_>>() != expected {
                    return invalid("report severity counts must contain the five canonical keys");
                }
                let sum = severity_counts
                    .values()
                    .try_fold(0_usize, |total, count| total.checked_add(*count));
                if sum != Some(*total_findings) {
                    return invalid("report severity counts must sum to total_findings");
                }
            }
        }
        Ok(())
    }

    fn source_finding_ids(&self) -> BTreeSet<String> {
        match self {
            Self::Findings { findings, .. } => {
                findings.iter().map(|finding| finding.finding_id.clone()).collect()
            }
            Self::Preprocess { .. } | Self::Report { .. } => BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunProcessorRequest {
    pub schema: String,
    pub processor_id: String,
    pub phase: RunPhase,
    pub input: RunProcessorInput,
}

impl RunProcessorRequest {
    /// Build a typed request after validating its contract and phase input.
    ///
    /// # Errors
    ///
    /// Returns an error when the contract or input is invalid or their phases do not match.
    pub fn new(
        contract: &RunProcessorContract,
        input: RunProcessorInput,
    ) -> ValidationResult<Self> {
        contract.validate()?;
        input.validate()?;
        if input.phase() != contract.phase {
            return invalid("processor input phase does not match its contract");
        }
        Ok(Self {
            schema: PROCESSOR_REQUEST_SCHEMA_V1.to_string(),
            processor_id: contract.id.clone(),
            phase: contract.phase,
            input,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RunProposal {
    Passthrough,
    Preprocess(PreprocessProposal),
    Findings(Vec<FindingProposal>),
    Report(BTreeMap<String, String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunProcessorResponse {
    pub schema: String,
    pub processor_id: String,
    pub phase: RunPhase,
    pub proposal: RunProposal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

impl RunProcessorResponse {
    /// Validate one response against its registered contract, exact input, and optional authority.
    ///
    /// # Errors
    ///
    /// Returns an error for a schema, identity, phase, proposal, source, or authority mismatch.
    pub fn validate(
        &mut self,
        contract: &RunProcessorContract,
        input: &RunProcessorInput,
        authority: Option<&RunAuthority>,
    ) -> ValidationResult<Option<AcceptedPreprocess>> {
        contract.validate()?;
        input.validate()?;
        if self.schema != PROCESSOR_RESPONSE_SCHEMA_V1 {
            return invalid("unsupported run processor response schema");
        }
        if self.processor_id != contract.id {
            return invalid("processor response identity or phase does not match its contract");
        }
        if self.phase != contract.phase {
            return invalid("processor response identity or phase does not match its contract");
        }
        if input.phase() != contract.phase {
            return invalid("processor response does not match its input phase");
        }
        if let Some(diagnostic) = &mut self.diagnostic {
            validate_text("processor diagnostic", diagnostic)?;
            *diagnostic = redact_text(diagnostic);
        }
        match (&mut self.proposal, contract.phase) {
            (RunProposal::Passthrough, _) => Ok(None),
            (RunProposal::Preprocess(proposal), RunPhase::Preprocessing) => {
                if !proposal.capabilities.is_subset(&contract.capabilities) {
                    return invalid(
                        "preprocessing proposal exceeds the processor's declared capabilities",
                    );
                }
                let accepted = authority
                    .ok_or_else(|| {
                        RunPipelineValidationError("preprocessing authority is missing".into())
                    })
                    .and_then(|authority| authority.clamp(proposal))
                    .map(Some)?;
                proposal.target = None;
                Ok(accepted)
            }
            (RunProposal::Findings(proposals), RunPhase::Enrichment) => {
                if proposals.len() > MAX_RUN_PROPOSALS {
                    return invalid(format!("finding proposal count exceeds {MAX_RUN_PROPOSALS}"));
                }
                let source_ids = input.source_finding_ids();
                validate_finding_proposals(proposals, &source_ids)?;
                Ok(None)
            }
            (RunProposal::Report(annotations), RunPhase::Reporting) => {
                if annotations.len() > MAX_RUN_ANNOTATIONS {
                    return invalid(format!("report annotations exceed {MAX_RUN_ANNOTATIONS}"));
                }
                for (name, value) in annotations {
                    validate_identifier("report annotation name", name)?;
                    validate_text("report annotation value", value)?;
                    *value = redact_text(value);
                }
                Ok(None)
            }
            _ => invalid("processor proposal kind does not match its phase"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessorDisposition {
    Applied,
    NoChange,
    Rejected,
    Degraded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunProcessorOutcome {
    pub schema: String,
    pub processor_id: String,
    pub phase: RunPhase,
    pub disposition: ProcessorDisposition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<RunProposal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

impl RunProcessorOutcome {
    #[must_use]
    pub fn success(response: RunProcessorResponse) -> Self {
        let disposition = if matches!(response.proposal, RunProposal::Passthrough) {
            ProcessorDisposition::NoChange
        } else {
            ProcessorDisposition::Applied
        };
        Self {
            schema: PROCESSOR_OUTCOME_SCHEMA_V1.to_string(),
            processor_id: response.processor_id,
            phase: response.phase,
            disposition,
            proposal: (!matches!(response.proposal, RunProposal::Passthrough))
                .then_some(response.proposal),
            diagnostic: response.diagnostic,
        }
    }

    #[must_use]
    pub fn degraded(contract: &RunProcessorContract, diagnostic: impl AsRef<str>) -> Self {
        Self {
            schema: PROCESSOR_OUTCOME_SCHEMA_V1.to_string(),
            processor_id: contract.id.clone(),
            phase: contract.phase,
            disposition: ProcessorDisposition::Degraded,
            proposal: None,
            diagnostic: Some(redact_text(diagnostic.as_ref())),
        }
    }

    /// Record a validated proposal rejection without retaining processor output bytes.
    #[must_use]
    pub fn rejected(contract: &RunProcessorContract, diagnostic: impl AsRef<str>) -> Self {
        Self {
            schema: PROCESSOR_OUTCOME_SCHEMA_V1.to_string(),
            processor_id: contract.id.clone(),
            phase: contract.phase,
            disposition: ProcessorDisposition::Rejected,
            proposal: None,
            diagnostic: Some(redact_text(diagnostic.as_ref())),
        }
    }

    /// Revalidate and redact an outcome at a public or durable boundary.
    ///
    /// # Errors
    ///
    /// Returns an error when the outcome is malformed, unbounded, or inconsistent.
    pub fn normalized(mut self) -> ValidationResult<Self> {
        if self.schema != PROCESSOR_OUTCOME_SCHEMA_V1 {
            return invalid("unsupported run processor outcome schema");
        }
        validate_identifier("processor id", &self.processor_id)?;
        if let Some(diagnostic) = &mut self.diagnostic {
            validate_text("processor diagnostic", diagnostic)?;
            *diagnostic = redact_text(diagnostic);
        }
        if let Some(proposal) = &mut self.proposal {
            match proposal {
                RunProposal::Passthrough => {
                    return invalid("passthrough outcomes must omit their proposal")
                }
                RunProposal::Preprocess(proposal) => {
                    if self.phase != RunPhase::Preprocessing
                        || proposal.schema != PREPROCESS_PROPOSAL_SCHEMA_V1
                        || proposal.modules.len() > MAX_RUN_MODULES
                        || proposal.capabilities.len() > 16
                        || proposal.target.is_some()
                        || (proposal.credential_use
                            && !proposal.capabilities.contains(&Capability::CredentialUse))
                    {
                        return invalid("invalid preprocessing outcome proposal");
                    }
                    let mut modules = BTreeSet::new();
                    for module in &proposal.modules {
                        validate_identifier("module id", module)?;
                        if !modules.insert(module) {
                            return invalid("preprocessing outcome modules must be unique");
                        }
                    }
                }
                RunProposal::Findings(proposals) => {
                    if self.phase != RunPhase::Enrichment || proposals.len() > MAX_RUN_PROPOSALS {
                        return invalid("invalid finding outcome proposal");
                    }
                    let source_ids: BTreeSet<_> = proposals
                        .iter()
                        .flat_map(|proposal| {
                            std::iter::once(proposal.source_finding_id.clone())
                                .chain(proposal.related_finding_ids.iter().cloned())
                        })
                        .collect();
                    validate_finding_proposals(proposals, &source_ids)?;
                }
                RunProposal::Report(annotations) => {
                    if self.phase != RunPhase::Reporting || annotations.len() > MAX_RUN_ANNOTATIONS
                    {
                        return invalid("invalid report outcome proposal");
                    }
                    for (name, value) in annotations {
                        validate_identifier("report annotation name", name)?;
                        validate_text("report annotation value", value)?;
                        *value = redact_text(value);
                    }
                }
            }
        }
        if self.disposition == ProcessorDisposition::NoChange && self.proposal.is_some() {
            return invalid("no-change outcome must not contain a proposal");
        }
        if self.disposition == ProcessorDisposition::Applied && self.proposal.is_none() {
            return invalid("applied outcome must contain a proposal");
        }
        if matches!(
            self.disposition,
            ProcessorDisposition::Rejected | ProcessorDisposition::Degraded
        ) && self.proposal.is_some()
        {
            return invalid("rejected or degraded outcome must not contain a proposal");
        }
        Ok(self)
    }
}

/// Revalidate a bounded collection of outcomes at a public or durable boundary.
///
/// # Errors
///
/// Returns an error when the collection is too large or any outcome is invalid.
pub fn normalize_run_outcomes(
    outcomes: Vec<RunProcessorOutcome>,
) -> ValidationResult<Vec<RunProcessorOutcome>> {
    if outcomes.len() > MAX_RUN_OUTCOMES {
        return invalid(format!("run processor outcomes exceed {MAX_RUN_OUTCOMES}"));
    }
    outcomes.into_iter().map(RunProcessorOutcome::normalized).collect()
}

fn validate_identifier(label: &str, value: &str) -> ValidationResult<()> {
    if value.is_empty()
        || value.len() > MAX_RUN_PROCESSOR_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return invalid(format!(
            "{label} must be 1-{MAX_RUN_PROCESSOR_ID_BYTES} ASCII letters, digits, '-', '_', or '.'"
        ));
    }
    Ok(())
}

fn validate_finding_proposals(
    proposals: &mut [FindingProposal],
    source_ids: &BTreeSet<String>,
) -> ValidationResult<()> {
    let mut keys = BTreeSet::new();
    let mut terminal_sources = BTreeSet::new();
    for proposal in proposals {
        proposal.validate(source_ids)?;
        let key = (proposal.source_finding_id.clone(), proposal.kind);
        if !keys.insert(key) {
            return invalid("finding proposals must have unique source/kind pairs");
        }
        if matches!(
            proposal.kind,
            FindingProposalKind::Retain
                | FindingProposalKind::Filter
                | FindingProposalKind::Duplicate
        ) && !terminal_sources.insert(proposal.source_finding_id.clone())
        {
            return invalid("finding proposals conflict on a terminal source disposition");
        }
    }
    Ok(())
}

fn validate_policy_target(target: &PolicyTarget) -> ValidationResult<()> {
    match target {
        PolicyTarget::Web(url) => {
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                return invalid("web policy target must be a host-bearing HTTP(S) URL");
            }
            if !url.username().is_empty() || url.password().is_some() {
                return invalid("web policy target must not contain embedded credentials");
            }
            validate_text("web policy target", url.as_str())
        }
        PolicyTarget::Network(value) => validate_text("network policy target", value),
        PolicyTarget::Cloud(value) => validate_text("cloud policy target", value),
        PolicyTarget::Code(path) => {
            validate_text("code policy target", &path.as_os_str().to_string_lossy())
        }
    }
}

fn validate_identity(label: &str, value: &str) -> ValidationResult<()> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return invalid(format!("{label} must be a 64-character hexadecimal digest"));
    }
    Ok(())
}

fn validate_text(label: &str, value: &str) -> ValidationResult<()> {
    if value.is_empty() || value.len() > MAX_RUN_TEXT_BYTES || value.contains('\0') {
        return invalid(format!("{label} must be 1-{MAX_RUN_TEXT_BYTES} bytes without NUL"));
    }
    Ok(())
}

fn invalid<T>(message: impl Into<String>) -> ValidationResult<T> {
    Err(RunPipelineValidationError(message.into()))
}

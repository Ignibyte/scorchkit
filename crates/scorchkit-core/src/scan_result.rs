use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::adapter_execution::{AdapterExecutionAssessment, AdapterExecutionStatus};
use super::application_dast::{ApplicationDastAssessment, ApplicationDastCoverageStatus};
use super::application_pentest::{
    ApplicationPentestAssessment, ApplicationPentestCoverageStatus,
    ApplicationPentestValidationError,
};
use super::finding::Finding;
use super::run_pipeline::RunProcessorOutcome;
use super::severity::Severity;
use super::supply_chain::{SupplyChainAssessment, SupplyChainCoverageStatus};
use super::target::Target;

/// Overall execution integrity of a scan result.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanExecutionStatus {
    /// Every selected module either ran or had a non-failure coverage disposition.
    #[default]
    Complete,
    /// At least one applicable prerequisite was absent or unusable before execution.
    Incomplete,
    /// At least one selected module failed during execution or output validation.
    Degraded,
}

/// Typed execution state for one selected scan module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleOutcomeStatus {
    /// The module ran to completion, with or without findings.
    Ran,
    /// The module does not apply to the detected target or language.
    NotApplicable,
    /// The module was eligible but could not start, such as when a tool is absent.
    Skipped,
    /// The module started but execution or output validation failed.
    Failed,
}

/// Machine-readable reason for a module that did not produce a normal run outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ModuleOutcomeReason {
    /// None of the detected languages is supported by the selected analyzer.
    UnsupportedLanguage {
        /// Explicitly selected or detected project languages.
        detected: Vec<String>,
        /// Languages declared by the analyzer.
        supported: Vec<String>,
    },
    /// No project language could be determined for a language-specific analyzer.
    LanguageUndetected {
        /// Languages declared by the analyzer.
        supported: Vec<String>,
    },
    /// The declared external tool could not be resolved.
    MissingTool {
        /// Executable name declared by the adapter.
        tool: String,
    },
    /// A non-tool prerequisite was absent or unusable before execution.
    CoverageUnavailable {
        /// Stable coverage-gap kind.
        gap: String,
        /// Provider, producer, consumer, or artifact name.
        component: String,
    },
    /// The module failed during execution or output validation.
    ExecutionFailed {
        /// Existing human-readable failure detail.
        #[serde(
            serialize_with = "serialize_redacted_message",
            deserialize_with = "deserialize_redacted_message"
        )]
        message: String,
    },
}

fn serialize_redacted_message<S>(message: &str, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&crate::observation::redact_text(message))
}

fn deserialize_redacted_message<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(|message| crate::observation::redact_text(&message))
}

fn serialize_redacted_skips<S>(
    skipped: &[(String, String)],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let redacted: Vec<(&str, String)> = skipped
        .iter()
        .map(|(module_id, reason)| (module_id.as_str(), crate::observation::redact_text(reason)))
        .collect();
    redacted.serialize(serializer)
}

fn deserialize_redacted_skips<'de, D>(deserializer: D) -> Result<Vec<(String, String)>, D::Error>
where
    D: Deserializer<'de>,
{
    Vec::<(String, String)>::deserialize(deserializer).map(|skipped| {
        skipped
            .into_iter()
            .map(|(module_id, reason)| (module_id, crate::observation::redact_text(&reason)))
            .collect()
    })
}

/// Typed coverage and execution result for one selected module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleOutcome {
    /// Stable module identifier.
    pub module_id: String,
    /// Terminal execution state.
    pub status: ModuleOutcomeStatus,
    /// Finding count for successful runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings_count: Option<usize>,
    /// Machine-readable reason for non-run states.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<ModuleOutcomeReason>,
}

impl ModuleOutcome {
    /// Record one completed module run.
    #[must_use]
    pub fn ran(module_id: impl Into<String>, findings_count: usize) -> Self {
        Self {
            module_id: module_id.into(),
            status: ModuleOutcomeStatus::Ran,
            findings_count: Some(findings_count),
            reason: None,
        }
    }

    /// Record one module that was not applicable to the target.
    #[must_use]
    pub fn not_applicable(module_id: impl Into<String>, reason: ModuleOutcomeReason) -> Self {
        Self {
            module_id: module_id.into(),
            status: ModuleOutcomeStatus::NotApplicable,
            findings_count: None,
            reason: Some(reason),
        }
    }

    /// Record one eligible module whose external prerequisite was absent.
    #[must_use]
    pub fn skipped(module_id: impl Into<String>, reason: ModuleOutcomeReason) -> Self {
        Self {
            module_id: module_id.into(),
            status: ModuleOutcomeStatus::Skipped,
            findings_count: None,
            reason: Some(reason),
        }
    }

    /// Record one module execution or parser failure.
    #[must_use]
    pub fn failed(module_id: impl Into<String>, reason: ModuleOutcomeReason) -> Self {
        let reason = match reason {
            ModuleOutcomeReason::ExecutionFailed { message } => {
                ModuleOutcomeReason::ExecutionFailed {
                    message: crate::observation::redact_text(&message),
                }
            }
            other => other,
        };
        Self {
            module_id: module_id.into(),
            status: ModuleOutcomeStatus::Failed,
            findings_count: None,
            reason: Some(reason),
        }
    }
}

/// Aggregated results from a complete scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    /// Unique scan identifier.
    pub scan_id: String,
    /// The target that was scanned.
    pub target: Target,
    /// When the scan started.
    pub started_at: UtcTimestamp,
    /// When the scan completed.
    pub completed_at: UtcTimestamp,
    /// All findings from all modules.
    pub findings: Vec<Finding>,
    /// Which modules were run.
    pub modules_run: Vec<String>,
    /// Which modules were skipped (`module_id`, reason).
    #[serde(
        serialize_with = "serialize_redacted_skips",
        deserialize_with = "deserialize_redacted_skips"
    )]
    pub modules_skipped: Vec<(String, String)>,
    /// Typed per-module coverage and execution outcomes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub module_outcomes: Vec<ModuleOutcome>,
    /// Overall status derived from the typed module outcomes.
    #[serde(default)]
    pub execution_status: ScanExecutionStatus,
    /// Canonical application supply-chain evidence when this scan selected that family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supply_chain: Option<SupplyChainAssessment>,
    /// Canonical authenticated application DAST evidence when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_dast: Option<ApplicationDastAssessment>,
    /// Canonical code-informed application-pentest evidence when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_pentest: Option<ApplicationPentestAssessment>,
    /// Reproducible external-adapter execution and coverage evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adapter_executions: Vec<AdapterExecutionAssessment>,
    /// Validated, bounded lifecycle processor proposals and dispositions.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "serialize_pipeline_outcomes",
        deserialize_with = "deserialize_pipeline_outcomes"
    )]
    pub pipeline_outcomes: Vec<RunProcessorOutcome>,
    /// Summary statistics.
    pub summary: ScanSummary,
}

/// Summary statistics for a scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

fn serialize_pipeline_outcomes<S>(
    outcomes: &[RunProcessorOutcome],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    super::run_pipeline::normalize_run_outcomes(outcomes.to_vec())
        .map_err(serde::ser::Error::custom)?
        .serialize(serializer)
}

fn deserialize_pipeline_outcomes<'de, D>(
    deserializer: D,
) -> Result<Vec<RunProcessorOutcome>, D::Error>
where
    D: Deserializer<'de>,
{
    let outcomes = Vec::<RunProcessorOutcome>::deserialize(deserializer)?;
    super::run_pipeline::normalize_run_outcomes(outcomes).map_err(serde::de::Error::custom)
}

impl ScanSummary {
    /// Build a summary from a list of findings.
    #[must_use]
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut summary = Self {
            total_findings: findings.len(),
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
        };
        for f in findings {
            match f.severity {
                Severity::Critical => summary.critical += 1,
                Severity::High => summary.high += 1,
                Severity::Medium => summary.medium += 1,
                Severity::Low => summary.low += 1,
                Severity::Info => summary.info += 1,
            }
        }
        summary
    }
}

impl ScanResult {
    /// Create a new `ScanResult` with computed summary.
    #[must_use]
    pub fn new(
        scan_id: String,
        target: Target,
        started_at: UtcTimestamp,
        findings: Vec<Finding>,
        modules_run: Vec<String>,
        modules_skipped: Vec<(String, String)>,
    ) -> Self {
        let summary = ScanSummary::from_findings(&findings);
        Self {
            scan_id,
            target,
            started_at,
            completed_at: UtcTimestamp::now(),
            findings,
            modules_run,
            modules_skipped,
            module_outcomes: Vec::new(),
            execution_status: ScanExecutionStatus::Complete,
            supply_chain: None,
            application_dast: None,
            application_pentest: None,
            adapter_executions: Vec::new(),
            pipeline_outcomes: Vec::new(),
            summary,
        }
    }

    /// Replace typed outcomes and derive the overall execution status from them.
    #[must_use]
    pub fn with_module_outcomes(mut self, module_outcomes: Vec<ModuleOutcome>) -> Self {
        self.module_outcomes = module_outcomes;
        self.refresh_execution_status();
        self
    }

    /// Attach lifecycle processor outcomes without changing scanner findings.
    ///
    /// Runners normalize these before attachment; serialization and deserialization revalidate the
    /// complete collection again at public boundaries.
    #[must_use]
    pub fn with_pipeline_outcomes(mut self, outcomes: Vec<RunProcessorOutcome>) -> Self {
        self.pipeline_outcomes = outcomes;
        self
    }

    /// Return whether at least one selected module failed to execute or validate its output.
    #[must_use]
    pub fn has_failed_modules(&self) -> bool {
        self.module_outcomes.iter().any(|outcome| outcome.status == ModuleOutcomeStatus::Failed)
    }

    /// Return whether at least one selected module was applicable but could not start.
    #[must_use]
    pub fn has_incomplete_modules(&self) -> bool {
        self.module_outcomes.iter().any(|outcome| outcome.status == ModuleOutcomeStatus::Skipped)
    }

    /// Return the SARIF-compatible execution-success value for this result.
    #[must_use]
    pub fn execution_successful(&self) -> bool {
        !self.has_failed_modules() && self.execution_status == ScanExecutionStatus::Complete
    }

    /// Recompute the top-level status after outcome collection or merge.
    pub fn refresh_execution_status(&mut self) {
        let supply_chain_status =
            self.supply_chain.as_ref().map(|assessment| assessment.coverage_status);
        let dast_status =
            self.application_dast.as_ref().map(|assessment| assessment.coverage_status);
        let pentest_status =
            self.application_pentest.as_ref().map(|assessment| assessment.coverage_status);
        let adapter_degraded = self
            .adapter_executions
            .iter()
            .any(|assessment| assessment.status == AdapterExecutionStatus::Degraded);
        let adapter_incomplete = self
            .adapter_executions
            .iter()
            .any(|assessment| assessment.status == AdapterExecutionStatus::Incomplete);
        self.execution_status = if self.has_failed_modules()
            || supply_chain_status == Some(SupplyChainCoverageStatus::Degraded)
            || dast_status == Some(ApplicationDastCoverageStatus::Degraded)
            || pentest_status == Some(ApplicationPentestCoverageStatus::Degraded)
            || adapter_degraded
        {
            ScanExecutionStatus::Degraded
        } else if self.has_incomplete_modules()
            || supply_chain_status == Some(SupplyChainCoverageStatus::Incomplete)
            || dast_status == Some(ApplicationDastCoverageStatus::Incomplete)
            || pentest_status == Some(ApplicationPentestCoverageStatus::Incomplete)
            || adapter_incomplete
        {
            ScanExecutionStatus::Incomplete
        } else {
            ScanExecutionStatus::Complete
        };
    }

    /// Attach canonical supply-chain evidence and derive the combined execution status.
    #[must_use]
    pub fn with_supply_chain(mut self, assessment: SupplyChainAssessment) -> Self {
        self.supply_chain = Some(assessment);
        self.refresh_execution_status();
        self
    }

    /// Attach canonical application DAST evidence and derive combined execution status.
    #[must_use]
    pub fn with_application_dast(mut self, assessment: ApplicationDastAssessment) -> Self {
        self.application_dast = Some(assessment);
        self.refresh_execution_status();
        self
    }

    /// Attach canonical application-pentest evidence after proving all finding references.
    ///
    /// # Errors
    ///
    /// Returns an error when the assessment is noncanonical or its finding identities do not
    /// exactly match the findings carried by this result.
    pub fn with_application_pentest(
        mut self,
        assessment: ApplicationPentestAssessment,
    ) -> Result<Self, ApplicationPentestValidationError> {
        assessment.validate_against_findings(&self.findings)?;
        self.application_pentest = Some(assessment);
        self.refresh_execution_status();
        Ok(self)
    }

    /// Attach canonical external-adapter assessments and derive combined execution status.
    #[must_use]
    pub fn with_adapter_executions(mut self, assessments: Vec<AdapterExecutionAssessment>) -> Self {
        self.adapter_executions = assessments;
        self.refresh_execution_status();
        self
    }

    /// Preserve a fatal module or scan-family failure in a partial result.
    ///
    /// The diagnostic is redacted before it reaches either the legacy skipped-module field or the
    /// typed outcome. This keeps partial findings available while making incomplete coverage
    /// explicit to JSON, MCP, CLI, and report consumers.
    pub fn record_execution_failure(
        &mut self,
        module_id: impl Into<String>,
        message: impl AsRef<str>,
    ) {
        let module_id = module_id.into();
        let message = crate::observation::redact_text(message.as_ref());
        self.modules_skipped.push((module_id.clone(), message.clone()));
        self.module_outcomes.push(ModuleOutcome::failed(
            module_id,
            ModuleOutcomeReason::ExecutionFailed { message },
        ));
        self.refresh_execution_status();
    }

    /// Remove findings below the given confidence threshold and recompute the summary.
    ///
    /// Findings with confidence >= `min_confidence` are kept.
    pub fn filter_by_confidence(&mut self, min_confidence: f64) {
        self.findings.retain(|f| f.confidence >= min_confidence);
        self.summary = ScanSummary::from_findings(&self.findings);
    }

    /// Merge another scan result into this one.
    ///
    /// Combines findings, modules run, and modules skipped from `other`
    /// into `self`. The target, scan ID, and timing from `self` are preserved.
    /// The summary is recomputed from the merged findings.
    ///
    /// This is used to combine DAST and SAST results into a single report.
    pub fn merge(&mut self, other: Self) {
        if self.supply_chain.is_none() {
            self.supply_chain = other.supply_chain;
        } else if let (Some(current), Some(additional)) =
            (self.supply_chain.as_mut(), other.supply_chain)
        {
            current.merge(additional);
        }
        if self.application_dast.is_none() {
            self.application_dast = other.application_dast;
        } else if let (Some(current), Some(additional)) =
            (self.application_dast.as_mut(), other.application_dast)
        {
            current.merge(additional);
        }
        let incoming_application_pentest = other.application_pentest;
        let application_pentest_conflict =
            match (self.application_pentest.as_ref(), incoming_application_pentest) {
                (None, Some(additional)) => {
                    self.application_pentest = Some(additional);
                    false
                }
                (Some(current), Some(additional)) => current != &additional,
                (None | Some(_), None) => false,
            };
        self.findings.extend(other.findings);
        self.modules_run.extend(other.modules_run);
        self.modules_skipped.extend(other.modules_skipped);
        self.module_outcomes.extend(other.module_outcomes);
        self.adapter_executions.extend(other.adapter_executions);
        self.pipeline_outcomes.extend(other.pipeline_outcomes);
        if application_pentest_conflict {
            let detail =
                "cannot merge distinct application-pentest assessments into one scan result";
            self.modules_skipped
                .push(("application-pentest-merge".to_string(), detail.to_string()));
            self.module_outcomes.push(ModuleOutcome::failed(
                "application-pentest-merge",
                ModuleOutcomeReason::ExecutionFailed { message: detail.to_string() },
            ));
        }
        self.refresh_execution_status();
        self.summary = ScanSummary::from_findings(&self.findings);
    }
}

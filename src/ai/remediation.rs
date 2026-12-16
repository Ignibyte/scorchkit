//! LLM-mediated remediation walks (WORK-141).
//!
//! Generates step-by-step remediation guidance for findings using
//! an AI provider. Produces ordered fix sequences prioritized by risk score
//! and dependency relationships (fix X before Y).

use std::fmt::Write;

use crate::ai::contracts::{AiProviderResponse, AiTask, RemediationRequest};
use crate::ai::provider::AiProvider;
use crate::ai::types::RemediationAnalysis;
use crate::engine::finding::Finding;
use crate::engine::risk_score::compute_risk_score;

/// A remediation step in a guided fix sequence.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RemediationStep {
    /// Step number (1-based).
    pub step: usize,
    /// Finding title being remediated.
    pub finding_title: String,
    /// Module that found the issue.
    pub module_id: String,
    /// Risk score of the finding.
    pub risk_score: f64,
    /// Remediation guidance.
    pub guidance: String,
    /// Estimated effort level.
    pub effort: &'static str,
}

/// Build a remediation walk — ordered steps to fix findings.
///
/// Prioritizes by risk score (highest first) and provides
/// the finding's built-in remediation guidance.
#[must_use]
pub fn build_remediation_walk(findings: &[Finding]) -> Vec<RemediationStep> {
    let mut scored: Vec<(usize, f64)> =
        findings.iter().enumerate().map(|(i, f)| (i, compute_risk_score(f))).collect();
    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    scored
        .iter()
        .enumerate()
        .map(|(step_num, (idx, score))| {
            let f = &findings[*idx];
            RemediationStep {
                step: step_num + 1,
                finding_title: crate::engine::observation::redact_text(&f.title),
                module_id: f.module_id.clone(),
                risk_score: *score,
                guidance: f.remediation.as_deref().map_or_else(
                    || "Review and remediate this finding.".into(),
                    crate::engine::observation::redact_text,
                ),
                effort: estimate_effort(f),
            }
        })
        .collect()
}

/// Provider guidance or the deterministic local fallback.
#[derive(Debug, Clone)]
pub enum RemediationOutcome {
    /// Valid typed provider guidance with labeled metadata.
    Provider(AiProviderResponse<RemediationAnalysis>),
    /// Risk-ordered scanner guidance used when AI cannot run or decode.
    Deterministic(Vec<RemediationStep>),
}

/// Request typed provider remediation with a deterministic fallback.
///
/// Callers that use a process-backed provider must authorize its external-tool
/// effect before calling this function.
pub async fn remediate_with_provider(
    provider: &dyn AiProvider,
    findings: &[Finding],
) -> RemediationOutcome {
    if provider.is_available() {
        let request = RemediationRequest::new(findings);
        match provider.remediate(&request).await {
            Ok(response) if response.validate_envelope(AiTask::Remediate).is_ok() => {
                return RemediationOutcome::Provider(response);
            }
            Ok(_) | Err(_) => {}
        }
    }
    RemediationOutcome::Deterministic(build_remediation_walk(findings))
}

/// Format a remediation walk as readable text.
#[must_use]
pub fn format_remediation_walk(steps: &[RemediationStep]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== Remediation Walk ({} steps) ===\n", steps.len());

    for step in steps {
        let _ = writeln!(
            out,
            "Step {} [Risk: {:.0}, Effort: {}]",
            step.step, step.risk_score, step.effort
        );
        let _ = writeln!(out, "  Finding: {} ({})", step.finding_title, step.module_id);
        let _ = writeln!(out, "  Action:  {}", step.guidance);
        out.push('\n');
    }

    out
}

/// Estimate effort based on finding characteristics.
fn estimate_effort(finding: &Finding) -> &'static str {
    if finding.module_id.contains("header") || finding.module_id == "misconfig" {
        "quick"
    } else if finding.module_id.contains("cloud")
        || finding.module_id.starts_with("aws-")
        || finding.module_id.starts_with("gcp-")
        || finding.module_id.starts_with("azure-")
    {
        "medium"
    } else {
        "significant"
    }
}

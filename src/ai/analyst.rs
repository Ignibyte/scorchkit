//! Provider-neutral AI security finding analysis.
//!
//! Provides the internal `AiAnalyst` for running AI analysis of scan findings
//! with typed JSON responses, and [`render_analysis`] for host-owned presentation
//! of structured results.

use std::fmt::{self, Write};
use std::sync::Arc;

use colored::Colorize;

use crate::ai::contracts::{
    validate_analysis_payload, AiTask, AnalysisRequest, RemediationRequest,
};
use crate::ai::prompts::AnalysisFocus;
use crate::ai::provider::{provider_from_config, AiProvider};
use crate::ai::types::{
    AiAnalysis, EffortLevel, ExploitabilityRating, FilterAnalysis, FindingClassification,
    PrioritizedAnalysis, ProjectContext, RemediationAnalysis, StructuredAnalysis, SummaryAnalysis,
};
use crate::config::AiConfig;
use crate::engine::error::{Result, ScorchError};
use crate::engine::scan_result::ScanResult;
use crate::report::terminal::escape_terminal_text;

/// AI analyst backed by a configured provider adapter.
#[derive(Debug)]
pub(crate) struct AiAnalyst {
    provider: Arc<dyn AiProvider>,
}

impl AiAnalyst {
    /// Create a new analyst from config.
    #[must_use]
    pub fn from_config(config: &AiConfig) -> Self {
        Self { provider: provider_from_config(config) }
    }

    /// Check if the configured provider is available.
    #[must_use]
    pub fn is_available(&self) -> bool {
        self.provider.is_available()
    }

    /// Human-readable configured provider name.
    #[must_use]
    pub fn provider_name(&self) -> &'static str {
        self.provider.name()
    }

    /// Analyze scan findings using the configured provider with optional project context.
    ///
    /// When `project_context` is provided, trend data and finding lifecycle
    /// statistics are injected into the prompt for more contextual analysis.
    ///
    /// # Errors
    ///
    /// Returns an error if the configured provider fails.
    pub async fn analyze(
        &self,
        result: &ScanResult,
        focus: AnalysisFocus,
        project_context: Option<&ProjectContext>,
    ) -> Result<AiAnalysis> {
        if result.findings.is_empty() {
            return Ok(AiAnalysis {
                focus,
                analysis: StructuredAnalysis::Raw {
                    content: "No findings to analyze. The scan produced no results.".to_string(),
                },
                raw_response: String::new(),
                cost_usd: None,
                model: None,
            });
        }

        if focus == AnalysisFocus::Remediate {
            let request = RemediationRequest::new(&result.findings);
            let generated = self
                .provider
                .remediate(&request)
                .await
                .map_err(|error| ScorchError::AiAnalysis(error.to_string()))?;
            generated
                .validate_envelope(AiTask::Remediate)
                .map_err(|error| ScorchError::AiAnalysis(error.to_string()))?;
            return Ok(AiAnalysis {
                focus,
                analysis: StructuredAnalysis::Remediation(generated.payload),
                raw_response: generated.raw_response,
                cost_usd: generated.metadata.cost_usd,
                model: generated.metadata.model,
            });
        }

        let request = AnalysisRequest::from_scan(result, focus, project_context);
        let generated = self
            .provider
            .analyze(&request)
            .await
            .map_err(|error| ScorchError::AiAnalysis(error.to_string()))?;
        generated
            .validate_envelope(AiTask::Analyze)
            .and_then(|()| validate_analysis_payload(focus, &generated.payload))
            .map_err(|error| ScorchError::AiAnalysis(error.to_string()))?;
        Ok(AiAnalysis {
            focus,
            analysis: generated.payload,
            raw_response: generated.raw_response,
            cost_usd: generated.metadata.cost_usd,
            model: generated.metadata.model,
        })
    }
}

/// Render an AI analysis with structured terminal formatting.
///
/// Dispatches to mode-specific renderers for structured results, or includes
/// escaped raw text for the fallback variant. The caller owns the output sink.
#[must_use]
pub fn render_analysis(analysis: &AiAnalysis) -> String {
    let mut output = String::new();
    match render_analysis_into(analysis, &mut output) {
        Ok(()) => output,
        Err(_) => String::new(),
    }
}

fn render_analysis_into(analysis: &AiAnalysis, output: &mut String) -> fmt::Result {
    writeln!(output)?;
    writeln!(output, "{}", "\u{2501}".repeat(60).dimmed())?;
    writeln!(
        output,
        " {} {}",
        "AI ANALYSIS".bold(),
        format!("({})", analysis.focus.label()).dimmed()
    )?;
    writeln!(output, "{}", "\u{2501}".repeat(60).dimmed())?;
    writeln!(output)?;

    match &analysis.analysis {
        StructuredAnalysis::Summary(summary) => render_summary(summary, output)?,
        StructuredAnalysis::Prioritized(prioritized) => render_prioritized(prioritized, output)?,
        StructuredAnalysis::Remediation(remediation) => {
            render_remediation(remediation, output)?;
        }
        StructuredAnalysis::Filter(filter) => render_filter(filter, output)?,
        StructuredAnalysis::Raw { content } => {
            writeln!(output, "{}", escape_terminal_text(content))?;
        }
    }

    writeln!(output)?;

    if let Some(cost) = analysis.cost_usd {
        write!(output, "  {}", format!("Cost: ${cost:.4}").dimmed())?;
    }
    if let Some(ref model) = analysis.model {
        write!(output, "  {}", format!("Model: {}", escape_terminal_text(model)).dimmed())?;
    }
    if analysis.cost_usd.is_some() || analysis.model.is_some() {
        writeln!(output)?;
    }

    writeln!(output, "{}", "\u{2501}".repeat(60).dimmed())?;
    writeln!(output)
}

/// Render a structured executive summary.
fn render_summary(summary: &SummaryAnalysis, output: &mut String) -> fmt::Result {
    let score_color = colorize_risk_score(summary.risk_score);

    writeln!(output, "  {} {}", "Risk Score:".bold(), score_color)?;
    writeln!(output)?;
    writeln!(output, "{}", escape_terminal_text(&summary.executive_summary))?;
    writeln!(output)?;

    if !summary.key_findings.is_empty() {
        writeln!(output, "  {}", "Key Findings:".bold().underline())?;
        for finding in &summary.key_findings {
            writeln!(
                output,
                "    #{} [{}] {} \u{2014} {}",
                finding.finding_index,
                colorize_severity(&finding.severity),
                escape_terminal_text(&finding.title),
                escape_terminal_text(&finding.business_impact).dimmed(),
            )?;
        }
        writeln!(output)?;
    }

    writeln!(output, "  {}", "Attack Surface:".bold())?;
    writeln!(output, "    {}", escape_terminal_text(&summary.attack_surface))?;
    writeln!(output)?;
    writeln!(output, "  {}", "Business Impact:".bold())?;
    writeln!(output, "    {}", escape_terminal_text(&summary.business_impact))
}

fn colorize_risk_score(score: f64) -> colored::ColoredString {
    if score >= 7.0 {
        format!("{score:.1}/10").red().bold()
    } else if score >= 4.0 {
        format!("{score:.1}/10").yellow().bold()
    } else {
        format!("{score:.1}/10").green().bold()
    }
}

/// Render a prioritized risk assessment.
fn render_prioritized(prioritized: &PrioritizedAnalysis, output: &mut String) -> fmt::Result {
    writeln!(output, "  {}", "Prioritized Findings:".bold().underline())?;
    for (rank, finding) in prioritized.prioritized_findings.iter().enumerate() {
        writeln!(
            output,
            "    {}. #{} [{}] {} (impact: {:.1}, exploit: {})",
            rank + 1,
            finding.finding_index,
            colorize_severity(&finding.severity),
            escape_terminal_text(&finding.title),
            finding.business_impact_score,
            format_exploitability(finding.exploitability),
        )?;
        writeln!(output, "       {}", escape_terminal_text(&finding.rationale).dimmed())?;
    }

    if !prioritized.attack_chains.is_empty() {
        writeln!(output)?;
        writeln!(output, "  {}", "Attack Chains:".bold().underline())?;
        for chain in &prioritized.attack_chains {
            let indices: Vec<String> =
                chain.finding_indices.iter().map(|i| format!("#{i}")).collect();
            writeln!(
                output,
                "    {} [{}] \u{2014} {}",
                escape_terminal_text(&chain.name).bold(),
                indices.join(" \u{2192} "),
                escape_terminal_text(&chain.combined_impact),
            )?;
        }
    }

    if !prioritized.recommended_fix_order.is_empty() {
        writeln!(output)?;
        let order: Vec<String> =
            prioritized.recommended_fix_order.iter().map(|i| format!("#{i}")).collect();
        writeln!(output, "  {} {}", "Fix Order:".bold(), order.join(" \u{2192} "))?;
    }
    Ok(())
}

/// Render a remediation guide.
fn render_remediation(remediation: &RemediationAnalysis, output: &mut String) -> fmt::Result {
    writeln!(
        output,
        "  {} {}",
        "Total Effort:".bold(),
        escape_terminal_text(&remediation.total_estimated_effort)
    )?;
    writeln!(output)?;

    if !remediation.quick_wins.is_empty() {
        let wins: Vec<String> = remediation.quick_wins.iter().map(|i| format!("#{i}")).collect();
        writeln!(output, "  {} {}", "Quick Wins:".green().bold(), wins.join(", "))?;
        writeln!(output)?;
    }

    for step in &remediation.remediations {
        writeln!(
            output,
            "  {}. #{} [{}] {}",
            step.priority,
            step.finding_index,
            colorize_severity(&step.severity),
            escape_terminal_text(&step.title).bold(),
        )?;
        writeln!(output, "     {}", escape_terminal_text(&step.fix_description))?;
        if let Some(ref code) = step.code_example {
            writeln!(output, "     {}", "Example:".dimmed())?;
            for line in code.lines() {
                writeln!(output, "       {}", escape_terminal_text(line).cyan())?;
            }
        }
        writeln!(output, "     {} {}", "Effort:".dimmed(), format_effort(step.effort))?;
        if !step.verification_steps.is_empty() {
            writeln!(output, "     {}", "Verify:".dimmed())?;
            for verification in &step.verification_steps {
                writeln!(output, "       \u{2022} {}", escape_terminal_text(verification))?;
            }
        }
        writeln!(output)?;
    }
    Ok(())
}

/// Render a false positive analysis.
fn render_filter(filter: &FilterAnalysis, output: &mut String) -> fmt::Result {
    writeln!(
        output,
        "  {} confirmed, {} false positive{}, {} uncertain",
        filter.confirmed_count.to_string().green().bold(),
        filter.false_positive_count.to_string().yellow().bold(),
        if filter.false_positive_count == 1 { "" } else { "s" },
        filter.uncertain_count.to_string().dimmed(),
    )?;
    writeln!(output)?;

    for finding in &filter.findings {
        let badge = match finding.classification {
            FindingClassification::Confirmed => "CONFIRMED".green(),
            FindingClassification::LikelyTrue => "LIKELY TRUE".green(),
            FindingClassification::Uncertain => "UNCERTAIN".yellow(),
            FindingClassification::LikelyFalsePositive => "LIKELY FP".red(),
            FindingClassification::FalsePositive => "FALSE POS".red(),
        };
        writeln!(
            output,
            "  #{} [{}] {} ({:.0}% confidence)",
            finding.finding_index,
            badge,
            escape_terminal_text(&finding.title),
            finding.confidence * 100.0,
        )?;
        writeln!(output, "     {}", escape_terminal_text(&finding.rationale).dimmed())?;
    }
    Ok(())
}

/// Colorize a severity string for terminal output.
fn colorize_severity(severity: &str) -> colored::ColoredString {
    let safe = escape_terminal_text(severity).to_uppercase();
    match severity.to_ascii_lowercase().as_str() {
        "critical" => safe.red().bold(),
        "high" => safe.red(),
        "medium" => safe.yellow(),
        "low" => safe.blue(),
        _ => safe.dimmed(),
    }
}

/// Format an exploitability rating for display.
fn format_exploitability(rating: ExploitabilityRating) -> colored::ColoredString {
    match rating {
        ExploitabilityRating::Critical => "critical".red().bold(),
        ExploitabilityRating::High => "high".red(),
        ExploitabilityRating::Medium => "medium".yellow(),
        ExploitabilityRating::Low => "low".blue(),
        ExploitabilityRating::Theoretical => "theoretical".dimmed(),
    }
}

/// Format an effort level for display.
fn format_effort(effort: EffortLevel) -> colored::ColoredString {
    match effort {
        EffortLevel::Trivial => "trivial (<1h)".green(),
        EffortLevel::Low => "low (1-4h)".green(),
        EffortLevel::Medium => "medium (1-2d)".yellow(),
        EffortLevel::High => "high (1-2w)".red(),
        EffortLevel::Major => "major (2w+)".red().bold(),
    }
}

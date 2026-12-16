//! Finding query and lifecycle management CLI handlers.
//!
//! Provides `finding list/show/status` commands for querying tracked
//! vulnerability findings and updating their lifecycle status.

use colored::{ColoredString, Colorize};
use sqlx::PgPool;
use uuid::Uuid;

use super::control_adapter::LocalControlClient;
use crate::engine::error::{Result, ScorchError};
use crate::engine::finding::Finding;
use crate::report::terminal::escape_terminal_text;
use crate::storage::findings;
use crate::storage::models::{TrackedFinding, VulnStatus};
use scorchkit_control::{ControlCommandV1, ControlQueryV1, ControlResultV1, FindingViewV1};

#[derive(Debug, PartialEq, Eq)]
enum FindingFilter<'a> {
    Severity(&'a str),
    Status(VulnStatus),
    All,
}

fn parse_finding_filter<'a>(
    severity: Option<&'a str>,
    status: Option<&str>,
) -> Result<FindingFilter<'a>> {
    if let Some(severity) = severity {
        return Ok(FindingFilter::Severity(severity));
    }
    if let Some(status) = status {
        return VulnStatus::from_db(status).map(FindingFilter::Status).ok_or_else(|| {
            ScorchError::Config(format!(
                "invalid status '{status}'. Valid: new, acknowledged, false_positive, \
                 wont_fix, accepted_risk, remediated, verified"
            ))
        });
    }
    Ok(FindingFilter::All)
}

async fn load_filtered_findings(
    pool: &PgPool,
    project_id: Uuid,
    filter: FindingFilter<'_>,
) -> Result<Vec<TrackedFinding>> {
    match filter {
        FindingFilter::Severity(severity) => {
            findings::find_by_severity(pool, project_id, severity).await
        }
        FindingFilter::Status(status) => findings::find_by_status(pool, project_id, status).await,
        FindingFilter::All => findings::list_findings(pool, project_id).await,
    }
}

fn decoded_finding(view: &FindingViewV1) -> Result<Finding> {
    serde_json::from_value(view.canonical.clone()).map_err(|error| {
        ScorchError::Config(format!("validated control finding could not be decoded: {error}"))
    })
}

/// List canonical findings through the shared control service.
///
/// # Errors
///
/// Returns an error when lookup, filtering, canonical validation, or pagination fails.
pub(super) async fn control_list(
    control: &LocalControlClient,
    project_ref: &str,
    severity: Option<&str>,
    status: Option<&str>,
) -> Result<()> {
    let project = control.project(project_ref).await?;
    let filter = parse_finding_filter(severity, status)?;
    let mut values = control.findings(project.id).await?;
    match filter {
        FindingFilter::Severity(severity) => {
            values.retain(|view| {
                view.canonical.get("severity").and_then(serde_json::Value::as_str) == Some(severity)
            });
        }
        FindingFilter::Status(status) => {
            values.retain(|view| view.status == status.as_db_str());
        }
        FindingFilter::All => {}
    }
    if values.is_empty() {
        println!("{} No findings for '{}'.", "note:".dimmed(), escape_terminal_text(&project.name));
        return Ok(());
    }
    println!(
        "{} for '{}' ({} total)\n",
        "Findings".bold().underline(),
        escape_terminal_text(&project.name).cyan(),
        values.len(),
    );
    for view in values {
        let finding = decoded_finding(&view)?;
        println!(
            "  {} {} {} [{}; triage {}] ({})",
            view.id.to_string().dimmed(),
            colorize_severity(&finding.severity.to_string()),
            escape_terminal_text(&finding.title),
            colorize_status(&view.status),
            escape_terminal_text(&view.triage.current_state),
            format!("seen {}x", view.seen_count).dimmed(),
        );
        println!("    {}", escape_terminal_text(&finding.affected_target).dimmed());
    }
    println!();
    Ok(())
}

/// Show one canonical finding through the shared control service.
///
/// # Errors
///
/// Returns an error when the ID is invalid, absent, or fails canonical validation.
pub(super) async fn control_show(control: &LocalControlClient, id_str: &str) -> Result<()> {
    let id = Uuid::parse_str(id_str).map_err(|error| {
        ScorchError::Config(format!("invalid finding UUID '{id_str}': {error}"))
    })?;
    let result = control.query(ControlQueryV1::GetFinding { id }).await?;
    let ControlResultV1::Finding(view) = result else {
        return Err(ScorchError::Config(
            "control service returned an unexpected finding result".to_string(),
        ));
    };
    let finding = decoded_finding(&view)?;
    println!("{}\n", "Finding Details".bold().underline());
    println!("          ID: {}", view.id.to_string().dimmed());
    println!("       Title: {}", escape_terminal_text(&finding.title).bold());
    println!("    Severity: {}", colorize_severity(&finding.severity.to_string()));
    println!("      Status: {}", colorize_status(&view.status));
    println!("      Triage: {}", escape_terminal_text(&view.triage.current_state));
    println!("      Module: {}", escape_terminal_text(&finding.module_id).cyan());
    println!("      Target: {}", escape_terminal_text(&finding.affected_target));
    println!("  First seen: {}", super::format_utc_minute(view.first_seen)?);
    println!("   Last seen: {}", super::format_utc_minute(view.last_seen)?);
    println!("  Seen count: {}", view.seen_count);
    println!("\n  {}\n  {}", "Description".bold(), escape_terminal_text(&finding.description));
    if let Some(evidence) = finding.evidence.as_deref() {
        println!("\n  {}\n  {}", "Evidence".bold(), escape_terminal_text(evidence));
    }
    if let Some(remediation) = finding.remediation.as_deref() {
        println!("\n  {}\n  {}", "Remediation".bold(), escape_terminal_text(remediation));
    }
    if let Some(owasp) = finding.owasp_category.as_deref() {
        println!("\n  OWASP: {}", escape_terminal_text(owasp));
    }
    if let Some(cwe) = finding.cwe_id {
        println!("     CWE: CWE-{cwe}");
    }
    if let Some(note) = view.status_note.as_deref() {
        println!("\n  {}\n  {}", "Status Note".bold(), escape_terminal_text(note));
    }
    println!("  Transitions: {}", view.triage.transitions.len());
    println!(" Correlations: {}", view.triage.correlations.len());
    println!(" Active suppressions: {}", view.triage.active_suppression_ids.len());
    println!();
    Ok(())
}

/// List findings for a project with optional filters.
///
/// # Errors
///
/// Returns an error if the project is not found, the filter values are
/// invalid, or the database query fails.
pub async fn list(
    pool: &PgPool,
    project_ref: &str,
    severity: Option<&str>,
    status: Option<&str>,
) -> Result<()> {
    let project = super::project::resolve_project(pool, project_ref).await?;

    let filter = parse_finding_filter(severity, status)?;
    let finding_list = load_filtered_findings(pool, project.id, filter).await?;

    if finding_list.is_empty() {
        println!("{} No findings for '{}'.", "note:".dimmed(), escape_terminal_text(&project.name));
        return Ok(());
    }

    println!(
        "{} for '{}' ({} total)",
        "Findings".bold().underline(),
        escape_terminal_text(&project.name).cyan(),
        finding_list.len(),
    );
    println!();

    for f in &finding_list {
        let severity_colored = colorize_severity(&f.severity);
        let status_colored = colorize_status(&f.status);
        println!(
            "  {} {} {} [{}] ({})",
            f.id.to_string().dimmed(),
            severity_colored,
            escape_terminal_text(&f.title),
            status_colored,
            format!("seen {}x", f.seen_count).dimmed(),
        );
        println!("    {}", escape_terminal_text(&f.affected_target).dimmed());
    }
    println!();
    Ok(())
}

/// Show details for a single finding.
///
/// # Errors
///
/// Returns an error if the finding UUID is invalid, the finding is not
/// found, or the database query fails.
pub async fn show(pool: &PgPool, id_str: &str) -> Result<()> {
    let id = Uuid::parse_str(id_str)
        .map_err(|e| ScorchError::Config(format!("invalid finding UUID '{id_str}': {e}")))?;

    let finding = findings::get_finding(pool, id)
        .await?
        .ok_or_else(|| ScorchError::Config(format!("finding '{id_str}' not found")))?;

    println!("{}", "Finding Details".bold().underline());
    println!();
    println!("          ID: {}", finding.id.to_string().dimmed());
    println!("       Title: {}", escape_terminal_text(&finding.title).bold());
    println!("    Severity: {}", colorize_severity(&finding.severity));
    println!("      Status: {}", colorize_status(&finding.status));
    println!("      Module: {}", escape_terminal_text(&finding.module_id).cyan());
    println!("      Target: {}", escape_terminal_text(&finding.affected_target));
    println!("  First seen: {}", super::format_utc_minute(finding.first_seen)?);
    println!("   Last seen: {}", super::format_utc_minute(finding.last_seen)?);
    println!("  Seen count: {}", finding.seen_count);

    println!();
    println!("  {}", "Description".bold());
    println!("  {}", escape_terminal_text(&finding.description));

    if let Some(ref evidence) = finding.evidence {
        println!();
        println!("  {}", "Evidence".bold());
        println!("  {}", escape_terminal_text(evidence));
    }

    if let Some(ref remediation) = finding.remediation {
        println!();
        println!("  {}", "Remediation".bold());
        println!("  {}", escape_terminal_text(remediation));
    }

    if let Some(ref owasp) = finding.owasp_category {
        println!();
        println!("  OWASP: {}", escape_terminal_text(owasp));
    }
    if let Some(cwe) = finding.cwe_id {
        println!("     CWE: CWE-{cwe}");
    }

    if let Some(ref note) = finding.status_note {
        println!();
        println!("  {}", "Status Note".bold());
        println!("  {}", escape_terminal_text(note));
    }

    println!();
    Ok(())
}

/// Update the lifecycle status of a finding.
///
/// # Errors
///
/// Returns an error if the finding UUID is invalid, the status string
/// is not a valid lifecycle status, or the database query fails.
pub(super) async fn update_status(
    control: &LocalControlClient,
    id_str: &str,
    status_str: &str,
    note: Option<&str>,
) -> Result<()> {
    let id = Uuid::parse_str(id_str)
        .map_err(|e| ScorchError::Config(format!("invalid finding UUID '{id_str}': {e}")))?;

    let status = VulnStatus::from_db(status_str).ok_or_else(|| {
        ScorchError::Config(format!(
            "invalid status '{status_str}'. \
             Valid: new, acknowledged, false_positive, wont_fix, accepted_risk, remediated, verified"
        ))
    })?;

    let state = scorchkit_core::triage_state_from_legacy(status.as_db_str())
        .ok_or_else(|| ScorchError::Config("legacy finding status has no triage mapping".into()))?;
    let reason = note
        .map_or_else(|| format!("Legacy status update to {}", status.as_db_str()), str::to_string);
    let result = control
        .command(ControlCommandV1::TransitionFinding {
            finding_id: id,
            state: state.as_str().to_string(),
            reason,
            evidence_ids: Vec::new(),
            model_analysis_identity: None,
        })
        .await?;
    let ControlResultV1::Finding(finding) = result else {
        return Err(ScorchError::Config(
            "control service returned an unexpected finding transition result".to_string(),
        ));
    };
    println!(
        "{} Finding status updated to '{}'.",
        "success:".green().bold(),
        colorize_status(&finding.status),
    );
    if let Some(n) = note {
        println!("  Note: {}", escape_terminal_text(n));
    }
    Ok(())
}

/// Colorize a severity string for terminal output.
fn colorize_severity(severity: &str) -> ColoredString {
    let safe = escape_terminal_text(severity);
    match severity {
        "critical" => safe.to_uppercase().red().bold(),
        "high" => safe.to_uppercase().red(),
        "medium" => safe.to_uppercase().yellow(),
        "low" => safe.to_uppercase().blue(),
        "info" => safe.to_uppercase().dimmed(),
        _ => safe.normal(),
    }
}

/// Colorize a vulnerability status string for terminal output.
fn colorize_status(status: &str) -> ColoredString {
    let safe = escape_terminal_text(status);
    match status {
        "new" => safe.red(),
        "acknowledged" => safe.yellow(),
        "false_positive" => safe.dimmed(),
        "remediated" => safe.cyan(),
        "verified" => safe.green(),
        _ => safe.normal(),
    }
}

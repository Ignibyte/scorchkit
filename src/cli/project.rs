//! Project and target management CLI handlers.
//!
//! Provides `project create/list/show/delete` and `project target add/remove/list`
//! commands for managing security assessment projects and their associated targets.

use colored::{ColoredString, Colorize};
use sqlx::PgPool;
use uuid::Uuid;

use super::control_adapter::LocalControlClient;
use crate::engine::error::{Result, ScorchError};
use crate::report::terminal::escape_terminal_text;
use crate::storage::intelligence::TargetProfile;
use crate::storage::{findings, projects, scans};
use scorchkit_control::{ControlCommandV1, ControlQueryV1, ControlResultV1};
use scorchkit_time::UtcTimestamp;

#[derive(Debug, Default, PartialEq, Eq)]
struct TargetProfileDisplay {
    server: Option<String>,
    cms: Option<String>,
    technologies: Option<String>,
    waf: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ProjectShowSections {
    targets: bool,
    recent_scans: bool,
}

impl ProjectShowSections {
    const fn from_counts(targets: usize, scans: usize) -> Self {
        Self { targets: targets > 0, recent_scans: scans > 0 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProjectStatusSection {
    Severity,
    Status,
    Regressions,
    TopUnresolved,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ProjectStatusSections(Vec<ProjectStatusSection>);

impl ProjectStatusSections {
    fn from_counts(
        severity: usize,
        status: usize,
        regressions: usize,
        top_unresolved: usize,
    ) -> Self {
        let mut sections = Vec::with_capacity(4);
        if severity > 0 {
            sections.push(ProjectStatusSection::Severity);
        }
        if status > 0 {
            sections.push(ProjectStatusSection::Status);
        }
        if regressions > 0 {
            sections.push(ProjectStatusSection::Regressions);
        }
        if top_unresolved > 0 {
            sections.push(ProjectStatusSection::TopUnresolved);
        }
        Self(sections)
    }

    fn from_metrics(metrics: &crate::storage::metrics::PostureMetrics) -> Self {
        Self::from_counts(
            metrics.severity_breakdown.len(),
            metrics.status_breakdown.len(),
            metrics.regressions.len(),
            metrics.top_unresolved.len(),
        )
    }

    fn contains(&self, section: ProjectStatusSection) -> bool {
        self.0.contains(&section)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ScanDetailSections {
    modules_skipped: bool,
}

impl ScanDetailSections {
    const fn from_skipped_count(modules_skipped: usize) -> Self {
        Self { modules_skipped: modules_skipped > 0 }
    }
}

fn project_description_line(description: &str) -> Option<String> {
    (!description.is_empty()).then(|| format!("    Desc: {}", escape_terminal_text(description)))
}

fn target_profile_display(profile: &TargetProfile) -> TargetProfileDisplay {
    TargetProfileDisplay {
        server: profile.server.as_deref().map(escape_terminal_text),
        cms: profile.cms.as_deref().map(escape_terminal_text),
        technologies: (!profile.technologies.is_empty())
            .then(|| escape_terminal_text(&profile.technologies.join(", "))),
        waf: profile.waf.as_deref().map(escape_terminal_text),
    }
}

/// Create a project through the shared control application service.
///
/// # Errors
///
/// Returns an error when authorization, validation, or durable creation fails.
pub(super) async fn control_create(
    control: &LocalControlClient,
    name: &str,
    description: Option<&str>,
) -> Result<()> {
    let result = control
        .command(ControlCommandV1::CreateProject {
            name: name.to_string(),
            description: description.unwrap_or("").to_string(),
        })
        .await?;
    let ControlResultV1::Project(project) = result else {
        return Err(ScorchError::Config(
            "control service returned an unexpected project result".to_string(),
        ));
    };
    println!("{} Project created.", "success:".green().bold());
    println!("      ID: {}", project.id.to_string().dimmed());
    println!("    Name: {}", escape_terminal_text(&project.name).cyan());
    if let Some(description) = project_description_line(&project.description) {
        println!("{description}");
    }
    Ok(())
}

/// List projects through bounded control queries.
///
/// # Errors
///
/// Returns an error when a bounded control query or report projection fails.
pub(super) async fn control_list(control: &LocalControlClient) -> Result<()> {
    let projects = control.projects().await?;
    if projects.is_empty() {
        println!("{}", "No projects found.".dimmed());
        return Ok(());
    }
    println!("{}", "Projects".bold().underline());
    println!();
    for project in projects {
        let result =
            control.query(ControlQueryV1::GetProjectReport { project_id: project.id }).await?;
        let ControlResultV1::Report(report) = result else {
            return Err(ScorchError::Config(
                "control service returned an unexpected report result".to_string(),
            ));
        };
        println!(
            "  {} {} ({} scan{}, {} finding{})",
            escape_terminal_text(&project.name).cyan().bold(),
            project.id.to_string().dimmed(),
            report.scan_count,
            if report.scan_count == 1 { "" } else { "s" },
            report.finding_count,
            if report.finding_count == 1 { "" } else { "s" },
        );
        if !project.description.is_empty() {
            println!("    {}", escape_terminal_text(&project.description).dimmed());
        }
    }
    println!();
    Ok(())
}

/// Show project control state without exposing a storage handle.
///
/// # Errors
///
/// Returns an error when the project is absent or a canonical control read fails.
pub(super) async fn control_show(control: &LocalControlClient, project_ref: &str) -> Result<()> {
    let project = control.project(project_ref).await?;
    let targets = control.targets(project.id).await?;
    let result = control.query(ControlQueryV1::GetProjectReport { project_id: project.id }).await?;
    let ControlResultV1::Report(report) = result else {
        return Err(ScorchError::Config(
            "control service returned an unexpected report result".to_string(),
        ));
    };
    println!("{}\n", "Project Details".bold().underline());
    println!("        ID: {}", project.id.to_string().dimmed());
    println!("      Name: {}", escape_terminal_text(&project.name).cyan().bold());
    println!(
        "      Desc: {}",
        if project.description.is_empty() {
            "-".to_string()
        } else {
            escape_terminal_text(&project.description)
        }
    );
    println!("   Created: {}", super::format_utc_minute(project.created_at)?);
    println!("   Updated: {}", super::format_utc_minute(project.updated_at)?);
    println!("   Targets: {}", report.target_count);
    println!("     Scans: {}", report.scan_count);
    println!("  Findings: {}", report.finding_count);
    if !targets.is_empty() {
        println!("\n  {}", "Targets".bold());
        for target in targets {
            let label = if target.label.is_empty() {
                String::new()
            } else {
                format!(" ({})", escape_terminal_text(&target.label))
            };
            println!(
                "    {} {}{}",
                target.id.to_string().dimmed(),
                escape_terminal_text(&target.url).cyan(),
                label
            );
        }
    }
    println!();
    Ok(())
}

/// Delete a project through the shared control command.
///
/// # Errors
///
/// Returns an error when lookup, policy authorization, or durable deletion fails.
pub(super) async fn control_delete(
    control: &LocalControlClient,
    project_ref: &str,
    force: bool,
) -> Result<()> {
    let project = control.project(project_ref).await?;
    if !force {
        println!(
            "{} This will delete project '{}' and ALL associated data (targets, scans, findings).",
            "warning:".yellow().bold(),
            escape_terminal_text(&project.name),
        );
        println!("Re-run with --force to confirm.");
        return Ok(());
    }
    let result = control.command(ControlCommandV1::DeleteProject { id: project.id }).await?;
    if matches!(result, ControlResultV1::Acknowledged { changed: true, .. }) {
        println!(
            "{} Project '{}' deleted.",
            "success:".green().bold(),
            escape_terminal_text(&project.name)
        );
    }
    Ok(())
}

/// Add a target through the policy-authorized control command.
///
/// # Errors
///
/// Returns an error when project lookup, target authorization, or storage fails.
pub(super) async fn control_target_add(
    control: &LocalControlClient,
    project_ref: &str,
    url: &str,
    label: Option<&str>,
) -> Result<()> {
    let project = control.project(project_ref).await?;
    let result = control
        .command(ControlCommandV1::AddTarget {
            project_id: project.id,
            url: url.to_string(),
            label: label.unwrap_or("").to_string(),
        })
        .await?;
    let ControlResultV1::Target(target) = result else {
        return Err(ScorchError::Config(
            "control service returned an unexpected target result".to_string(),
        ));
    };
    println!(
        "{} Target added to '{}'.",
        "success:".green().bold(),
        escape_terminal_text(&project.name)
    );
    println!("    ID: {}", target.id.to_string().dimmed());
    println!("   URL: {}", escape_terminal_text(&target.url).cyan());
    Ok(())
}

/// Remove a target through the policy-authorized control command.
///
/// # Errors
///
/// Returns an error when IDs, policy authorization, ownership, or storage are invalid.
pub(super) async fn control_target_remove(
    control: &LocalControlClient,
    project_ref: &str,
    target_id_str: &str,
) -> Result<()> {
    let project = control.project(project_ref).await?;
    let target_id = Uuid::parse_str(target_id_str).map_err(|error| {
        ScorchError::Config(format!("invalid target UUID '{target_id_str}': {error}"))
    })?;
    let result = control
        .command(ControlCommandV1::RemoveTarget { project_id: project.id, target_id })
        .await?;
    if matches!(result, ControlResultV1::Acknowledged { changed: true, .. }) {
        println!("{} Target removed.", "success:".green().bold());
    } else {
        println!("{} Target not found.", "warning:".yellow().bold());
    }
    Ok(())
}

/// List project targets through bounded control queries.
///
/// # Errors
///
/// Returns an error when project lookup or a bounded target query fails.
pub(super) async fn control_target_list(
    control: &LocalControlClient,
    project_ref: &str,
) -> Result<()> {
    let project = control.project(project_ref).await?;
    let targets = control.targets(project.id).await?;
    if targets.is_empty() {
        println!("{} No targets for '{}'.", "note:".dimmed(), escape_terminal_text(&project.name));
        return Ok(());
    }
    println!(
        "{} for '{}'\n",
        "Targets".bold().underline(),
        escape_terminal_text(&project.name).cyan()
    );
    for target in targets {
        let label = if target.label.is_empty() {
            String::new()
        } else {
            format!(" ({})", escape_terminal_text(&target.label))
        };
        println!(
            "  {} {}{}",
            target.id.to_string().dimmed(),
            escape_terminal_text(&target.url).cyan(),
            label
        );
    }
    println!();
    Ok(())
}

/// Create a new project.
///
/// # Errors
///
/// Returns an error if the project name already exists or the database query fails.
pub async fn create(pool: &PgPool, name: &str, description: Option<&str>) -> Result<()> {
    let desc = description.unwrap_or("");
    let project = projects::create_project(pool, name, desc).await?;

    println!("{} Project created.", "success:".green().bold());
    println!("      ID: {}", project.id.to_string().dimmed());
    println!("    Name: {}", escape_terminal_text(&project.name).cyan());
    if let Some(description) = project_description_line(&project.description) {
        println!("{description}");
    }
    Ok(())
}

/// List all projects.
///
/// # Errors
///
/// Returns an error if the database query fails.
pub async fn list(pool: &PgPool) -> Result<()> {
    let projects = projects::list_projects(pool).await?;

    if projects.is_empty() {
        println!("{}", "No projects found.".dimmed());
        return Ok(());
    }

    println!("{}", "Projects".bold().underline());
    println!();
    for p in &projects {
        let scan_count = scans::list_scans(pool, p.id).await?.len();
        let finding_count = findings::list_findings(pool, p.id).await?.len();
        println!(
            "  {} {} ({} scan{}, {} finding{})",
            escape_terminal_text(&p.name).cyan().bold(),
            p.id.to_string().dimmed(),
            scan_count,
            if scan_count == 1 { "" } else { "s" },
            finding_count,
            if finding_count == 1 { "" } else { "s" },
        );
        if !p.description.is_empty() {
            println!("    {}", escape_terminal_text(&p.description).dimmed());
        }
    }
    println!();
    Ok(())
}

/// Show details for a single project.
///
/// # Errors
///
/// Returns an error if the project is not found or the database query fails.
pub async fn show(pool: &PgPool, project_ref: &str) -> Result<()> {
    let project = resolve_project(pool, project_ref).await?;

    let targets = projects::list_targets(pool, project.id).await?;
    let scan_list = scans::list_scans(pool, project.id).await?;
    let finding_list = findings::list_findings(pool, project.id).await?;
    let sections = ProjectShowSections::from_counts(targets.len(), scan_list.len());

    println!("{}", "Project Details".bold().underline());
    println!();
    println!("        ID: {}", project.id.to_string().dimmed());
    println!("      Name: {}", escape_terminal_text(&project.name).cyan().bold());
    println!(
        "      Desc: {}",
        if project.description.is_empty() {
            "-".to_string()
        } else {
            escape_terminal_text(&project.description)
        }
    );
    println!("   Created: {}", super::format_utc_minute(project.created_at)?);
    println!("   Updated: {}", super::format_utc_minute(project.updated_at)?);
    println!("   Targets: {}", targets.len());
    println!("     Scans: {}", scan_list.len());
    println!("  Findings: {}", finding_list.len());

    if sections.targets {
        println!();
        println!("  {}", "Targets".bold());
        for t in &targets {
            let label_part = if t.label.is_empty() {
                String::new()
            } else {
                format!(" ({})", escape_terminal_text(&t.label))
            };
            println!(
                "    {} {}{}",
                t.id.to_string().dimmed(),
                escape_terminal_text(&t.url).cyan(),
                label_part
            );
        }
    }

    if sections.recent_scans {
        println!();
        println!("  {} (last 5)", "Recent Scans".bold());
        for s in scan_list.iter().take(5) {
            let status = if s.completed_at.is_some() { "done".green() } else { "running".yellow() };
            println!(
                "    {} {} → {} [{}]",
                s.id.to_string().dimmed(),
                crate::report::report_minute(s.started_at),
                escape_terminal_text(&s.target_url).cyan(),
                status,
            );
        }
    }

    println!();
    Ok(())
}

/// Delete a project.
///
/// # Errors
///
/// Returns an error if the project is not found or the database query fails.
pub async fn delete(pool: &PgPool, project_ref: &str, force: bool) -> Result<()> {
    let project = resolve_project(pool, project_ref).await?;

    if !force {
        println!(
            "{} This will delete project '{}' and ALL associated data (targets, scans, findings).",
            "warning:".yellow().bold(),
            escape_terminal_text(&project.name),
        );
        println!("Re-run with --force to confirm.");
        return Ok(());
    }

    let deleted = projects::delete_project(pool, project.id).await?;
    if deleted {
        println!(
            "{} Project '{}' deleted.",
            "success:".green().bold(),
            escape_terminal_text(&project.name)
        );
    }
    Ok(())
}

/// Add a target to a project.
///
/// # Errors
///
/// Returns an error if the project is not found, the target URL is a
/// duplicate, or the database query fails.
pub async fn target_add(
    pool: &PgPool,
    project_ref: &str,
    url: &str,
    label: Option<&str>,
) -> Result<()> {
    let project = resolve_project(pool, project_ref).await?;
    let target = projects::add_target(pool, project.id, url, label.unwrap_or("")).await?;

    println!(
        "{} Target added to '{}'.",
        "success:".green().bold(),
        escape_terminal_text(&project.name)
    );
    println!("    ID: {}", target.id.to_string().dimmed());
    println!("   URL: {}", escape_terminal_text(&target.url).cyan());
    Ok(())
}

/// Remove a target from a project.
///
/// # Errors
///
/// Returns an error if the project is not found, the target UUID is invalid,
/// or the database query fails.
pub async fn target_remove(pool: &PgPool, project_ref: &str, target_id_str: &str) -> Result<()> {
    // Verify project exists
    let project = resolve_project(pool, project_ref).await?;

    let target_id = Uuid::parse_str(target_id_str)
        .map_err(|e| ScorchError::Config(format!("invalid target UUID '{target_id_str}': {e}")))?;

    let removed = projects::remove_target(pool, project.id, target_id).await?;
    if removed {
        println!("{} Target removed.", "success:".green().bold());
    } else {
        println!("{} Target not found.", "warning:".yellow().bold());
    }
    Ok(())
}

/// List targets for a project.
///
/// # Errors
///
/// Returns an error if the project is not found or the database query fails.
pub async fn target_list(pool: &PgPool, project_ref: &str) -> Result<()> {
    let project = resolve_project(pool, project_ref).await?;
    let targets = projects::list_targets(pool, project.id).await?;

    if targets.is_empty() {
        println!("{} No targets for '{}'.", "note:".dimmed(), escape_terminal_text(&project.name));
        return Ok(());
    }

    println!(
        "{} for '{}'",
        "Targets".bold().underline(),
        escape_terminal_text(&project.name).cyan()
    );
    println!();
    for t in &targets {
        let label_part = if t.label.is_empty() {
            String::new()
        } else {
            format!(" ({})", escape_terminal_text(&t.label))
        };
        println!(
            "  {} {}{}",
            t.id.to_string().dimmed(),
            escape_terminal_text(&t.url).cyan(),
            label_part
        );
    }
    println!();
    Ok(())
}

/// Show posture metrics and trend analysis for a project.
///
/// Renders a colored terminal dashboard showing scan summary, finding
/// breakdown by severity and status, regression alerts, trend direction,
/// and top unresolved findings.
///
/// # Errors
///
/// Returns an error if the project is not found or the database query fails.
pub async fn status(pool: &PgPool, project_ref: &str) -> Result<()> {
    let project = resolve_project(pool, project_ref).await?;
    let metrics =
        crate::storage::metrics::build_posture_metrics(pool, project.id, &project.name).await?;
    let sections = ProjectStatusSections::from_metrics(&metrics);

    println!();
    println!(
        "{}  {}",
        "Security Posture".bold().underline(),
        escape_terminal_text(&metrics.project_name).cyan().bold()
    );
    println!("{}", "━".repeat(60).dimmed());

    // Scan summary
    println!();
    println!("  {}", "Scan History".bold());
    println!("    Total scans:   {}", metrics.scan_summary.total_scans.to_string().cyan());
    println!("    Last 30 days:  {}", metrics.scan_summary.scans_last_30_days.to_string().cyan());
    if let Some(ref date) = metrics.scan_summary.latest_scan_date {
        println!("    Latest scan:   {}", escape_terminal_text(date).cyan());
    } else {
        println!("    Latest scan:   {}", "none".dimmed());
    }

    // Finding summary
    println!();
    println!("  {}", "Finding Summary".bold());
    println!("    Total:    {}", metrics.finding_summary.total_findings.to_string().cyan());
    println!(
        "    Active:   {}",
        format_count_colored(metrics.finding_summary.active_findings, true)
    );
    println!(
        "    Resolved: {}",
        format_count_colored(metrics.finding_summary.resolved_findings, false)
    );

    // Severity breakdown
    if sections.contains(ProjectStatusSection::Severity) {
        println!();
        println!("  {}", "By Severity".bold());
        for sc in &metrics.severity_breakdown {
            let label = format_severity_colored(&sc.severity);
            println!("    {:<12} {}", label, sc.count);
        }
    }

    // Status breakdown
    if sections.contains(ProjectStatusSection::Status) {
        println!();
        println!("  {}", "By Status".bold());
        for sc in &metrics.status_breakdown {
            println!("    {:<16} {}", escape_terminal_text(&sc.status), sc.count);
        }
    }

    // Trend
    println!();
    println!("  {}", "Trend".bold());
    let trend_display = match metrics.trend {
        crate::storage::metrics::TrendDirection::Improving => {
            metrics.trend.label().green().bold().to_string()
        }
        crate::storage::metrics::TrendDirection::Declining => {
            metrics.trend.label().red().bold().to_string()
        }
        crate::storage::metrics::TrendDirection::Stable => {
            metrics.trend.label().yellow().bold().to_string()
        }
    };
    println!("    Direction: {trend_display}");
    println!(
        "    MTTR:      {}",
        metrics.mttr_days.map_or_else(
            || "n/a (requires status change tracking)".dimmed().to_string(),
            |d| format!("{d:.1} days"),
        )
    );

    // Regressions
    if sections.contains(ProjectStatusSection::Regressions) {
        println!();
        println!("  {} ({})", "Regressions".red().bold(), metrics.regressions.len());
        for r in &metrics.regressions {
            println!(
                "    {} {} [{}] was {}",
                format_severity_colored(&r.severity),
                escape_terminal_text(&r.title),
                escape_terminal_text(&r.module_id).dimmed(),
                escape_terminal_text(&r.previous_status).yellow()
            );
        }
    }

    // Top unresolved
    if sections.contains(ProjectStatusSection::TopUnresolved) {
        println!();
        println!("  {}", "Top Unresolved".bold());
        for f in &metrics.top_unresolved {
            println!(
                "    {} {} ({}, seen {}x, since {})",
                format_severity_colored(&f.severity),
                escape_terminal_text(&f.title),
                escape_terminal_text(&f.status).dimmed(),
                f.seen_count,
                f.first_seen.dimmed(),
            );
        }
    }

    println!();
    Ok(())
}

/// Show module effectiveness intelligence for a project.
///
/// Displays per-module statistics: run count, findings, severity
/// breakdown, and effectiveness score — sorted by total findings.
///
/// # Errors
///
/// Returns an error if the project is not found or the database query fails.
pub async fn intelligence(pool: &PgPool, project_ref: &str) -> Result<()> {
    let project = resolve_project(pool, project_ref).await?;
    let intel = crate::storage::intelligence::get_intelligence(pool, project.id).await?;

    println!();
    println!(
        "{}  {}",
        "Module Intelligence".bold().underline(),
        escape_terminal_text(&project.name).cyan().bold()
    );
    println!("{}", "━".repeat(60).dimmed());

    if let Some(ref profile) = intel.target_profile {
        let display = target_profile_display(profile);
        println!();
        println!("  {}", "Target Profile".bold());
        if let Some(server) = display.server {
            println!("    Server:  {}", server.cyan());
        }
        if let Some(cms) = display.cms {
            println!("    CMS:     {}", cms.green());
        }
        if let Some(technologies) = display.technologies {
            println!("    Tech:    {technologies}");
        }
        if let Some(waf) = display.waf {
            println!("    WAF:     {}", waf.yellow());
        }
    }

    println!();
    println!("  Total scans: {}", intel.total_scans.to_string().cyan());
    if let Some(ref updated) = intel.last_updated {
        println!("  Last updated: {}", escape_terminal_text(updated).dimmed());
    }

    if intel.modules.is_empty() {
        println!();
        println!("  {} No module data yet. Run a scan with --project first.", "note:".dimmed());
        println!();
        return Ok(());
    }

    // Sort by total_findings descending
    let mut sorted: Vec<_> = intel.modules.iter().collect();
    sorted.sort_by(|a, b| b.1.total_findings.cmp(&a.1.total_findings).then_with(|| a.0.cmp(b.0)));

    println!();
    println!(
        "  {:<20} {:>5} {:>8} {:>4} {:>4} {:>4} {:>4} {:>4} {:>6}",
        "Module".bold(),
        "Runs".bold(),
        "Findings".bold(),
        "C".red().bold(),
        "H".red(),
        "M".yellow(),
        "L".green(),
        "I".blue(),
        "Score".bold(),
    );
    println!("  {}", "─".repeat(58).dimmed());

    for (id, stats) in &sorted {
        println!(
            "  {:<20} {:>5} {:>8} {:>4} {:>4} {:>4} {:>4} {:>4} {:>6.1}",
            escape_terminal_text(id).cyan(),
            stats.total_runs,
            stats.total_findings,
            stats.critical,
            stats.high,
            stats.medium,
            stats.low,
            stats.info,
            stats.effectiveness_score,
        );
    }

    println!();
    Ok(())
}

/// Format a severity label with appropriate color.
fn format_severity_colored(severity: &str) -> ColoredString {
    let safe = escape_terminal_text(severity);
    match severity {
        "critical" => safe.red().bold(),
        "high" => safe.red(),
        "medium" => safe.yellow(),
        "low" => safe.green(),
        "info" => safe.blue(),
        _ => safe.dimmed(),
    }
}

/// Format a count with color based on whether high values are bad.
fn format_count_colored(count: usize, high_is_bad: bool) -> ColoredString {
    let s = count.to_string();
    if count == 0 {
        if high_is_bad {
            s.green()
        } else {
            s.dimmed()
        }
    } else if high_is_bad {
        s.yellow()
    } else {
        s.green()
    }
}

fn format_scan_duration(started_at: UtcTimestamp, completed_at: Option<UtcTimestamp>) -> String {
    completed_at.map_or_else(
        || "running".to_string(),
        |end| crate::report::format_duration(started_at, end),
    )
}

const fn visible_summary_count(count: u64) -> Option<u64> {
    if count > 0 {
        Some(count)
    } else {
        None
    }
}

/// Resolve a project reference (name or UUID) to a `Project`.
///
/// # Errors
///
/// Returns an error if the project is not found by name or UUID,
/// or if the database query fails.
pub async fn resolve_project(
    pool: &PgPool,
    project_ref: &str,
) -> Result<crate::storage::models::Project> {
    // Try as UUID first
    if let Ok(uuid) = Uuid::parse_str(project_ref) {
        if let Some(project) = projects::get_project(pool, uuid).await? {
            return Ok(project);
        }
    }

    // Fall back to name lookup
    projects::get_project_by_name(pool, project_ref)
        .await?
        .ok_or_else(|| ScorchError::Config(format!("project '{project_ref}' not found")))
}

/// List scan history for a project.
///
/// # Errors
///
/// Returns an error if the project is not found or the database query fails.
pub async fn list_scans(pool: &PgPool, project_ref: &str) -> Result<()> {
    let project = resolve_project(pool, project_ref).await?;
    let scan_list = scans::list_scans(pool, project.id).await?;

    if scan_list.is_empty() {
        println!("No scans found for project '{}'.", escape_terminal_text(&project.name));
        return Ok(());
    }

    println!(
        "Scan history for '{}' ({} scan{})\n",
        escape_terminal_text(&project.name).cyan().bold(),
        scan_list.len(),
        if scan_list.len() == 1 { "" } else { "s" }
    );

    for scan in &scan_list {
        let started = scan.started_at;
        let completed = scan.completed_at;
        let duration = format_scan_duration(started, completed);

        let summary: serde_json::Value = scan.summary.clone();
        let total = summary.get("total_findings").and_then(serde_json::Value::as_u64).unwrap_or(0);

        println!(
            "  {} {} | {} | {} modules | {} findings | {}",
            scan.id.to_string().dimmed(),
            crate::report::report_minute(started).dimmed(),
            escape_terminal_text(&scan.profile).cyan(),
            scan.modules_run.len(),
            total,
            duration.dimmed(),
        );
    }

    println!();
    println!("  Use {} to see details for a specific scan.", "project scan-show <id>".dimmed());
    Ok(())
}

/// Show detailed information for a specific scan.
///
/// # Errors
///
/// Returns an error if the scan is not found or the database query fails.
pub async fn show_scan(pool: &PgPool, id_str: &str) -> Result<()> {
    let id = Uuid::parse_str(id_str)
        .map_err(|e| ScorchError::Config(format!("invalid scan UUID '{id_str}': {e}")))?;

    let scan = scans::get_scan(pool, id)
        .await?
        .ok_or_else(|| ScorchError::Config(format!("scan '{id_str}' not found")))?;

    println!("{}", "Scan Details".bold().underline());
    println!();
    println!("        ID: {}", scan.id.to_string().dimmed());
    println!("    Target: {}", escape_terminal_text(&scan.target_url).cyan());
    println!("   Profile: {}", escape_terminal_text(&scan.profile).cyan());
    let started = scan.started_at;
    println!("   Started: {}", crate::report::report_date(started));
    if let Some(end) = scan.completed_at {
        let secs = end.duration_since(started).whole_seconds();
        println!("  Duration: {secs}s");
    }

    let summary: serde_json::Value = scan.summary.clone();
    let sections = ScanDetailSections::from_skipped_count(scan.modules_skipped.len());
    println!();
    println!("  {}", "Summary".bold());
    if let Some(total) = summary.get("total_findings").and_then(serde_json::Value::as_u64) {
        println!("    Total findings: {}", total.to_string().bold());
    }
    for (key, label) in [
        ("critical", "Critical"),
        ("high", "High"),
        ("medium", "Medium"),
        ("low", "Low"),
        ("info", "Info"),
    ] {
        if let Some(count) =
            summary.get(key).and_then(serde_json::Value::as_u64).and_then(visible_summary_count)
        {
            println!("    {label}: {count}");
        }
    }

    println!();
    println!("  {} ({})", "Modules Run".bold(), scan.modules_run.len());
    for m in &scan.modules_run {
        println!("    {}", escape_terminal_text(m).cyan());
    }

    if sections.modules_skipped {
        println!();
        println!("  {} ({})", "Modules Skipped".bold(), scan.modules_skipped.len());
        for m in &scan.modules_skipped {
            println!("    {}", escape_terminal_text(m).dimmed());
        }
    }

    println!();
    Ok(())
}

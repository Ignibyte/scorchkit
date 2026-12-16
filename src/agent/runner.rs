//! Autonomous scan agent — drives the full recon→plan→scan→analyze loop.
//!
//! Orchestrates existing subsystems (`Orchestrator`, `ScanPlanner`, `AiAnalyst`)
//! into a single autonomous command. Each phase prints progress and handles
//! failures gracefully — AI failures fall back to profile-based scanning,
//! analysis failures are non-fatal.

use std::sync::Arc;

use colored::Colorize;

use crate::ai::analyst::AiAnalyst;
use crate::ai::planner::ScanPlanner;
use crate::ai::prompts::AnalysisFocus;
use crate::config::AppConfig;
use crate::engine::error::Result;
#[cfg(feature = "storage")]
use crate::engine::error::ScorchError;
use crate::engine::module_trait::ModuleCategory;
use crate::engine::policy::{Capability, EffectClass, PolicyTarget};
use crate::engine::scan_result::ScanResult;
use crate::engine::target::Target;
use crate::report::terminal::escape_terminal_text;
use crate::runner::orchestrator::Orchestrator;

/// Phase status for terminal display.
#[derive(Debug, PartialEq, Eq)]
enum PhaseResult {
    Pass(String),
    Warn(String),
    Skip(String),
}

#[derive(Debug, PartialEq, Eq)]
struct AiPlanningOutcome {
    module_ids: Option<Vec<String>>,
    phase: PhaseResult,
}

#[derive(Debug, PartialEq, Eq)]
struct AiAnalysisOutcome {
    rendered_analysis: Option<String>,
    phase: PhaseResult,
}

/// Render a phase header for a host-owned terminal sink.
fn render_phase_header(num: u8, name: &str) -> String {
    format!(
        "\n  {} {} {}\n",
        format!("[{num}/6]").dimmed(),
        ">>".cyan().bold(),
        escape_terminal_text(name).bold()
    )
}

/// Render a phase result for a host-owned terminal sink.
fn render_phase_result(result: &PhaseResult) -> String {
    match result {
        PhaseResult::Pass(message) => {
            format!("     {} {}\n", "PASS".green().bold(), escape_terminal_text(message))
        }
        PhaseResult::Warn(message) => {
            format!("     {} {}\n", "WARN".yellow().bold(), escape_terminal_text(message))
        }
        PhaseResult::Skip(message) => {
            format!("     {} {}\n", "SKIP".dimmed(), escape_terminal_text(message).dimmed())
        }
    }
}

fn rate_limit_notice(rate_limit: u32) -> Option<String> {
    (rate_limit > 0).then(|| format!("Rate limit: {} req/s", rate_limit.to_string().yellow()))
}

#[cfg(feature = "storage")]
fn updated_finding_count(total: usize, new_count: usize) -> Result<usize> {
    total.checked_sub(new_count).ok_or_else(|| {
        ScorchError::Database(format!(
            "finding persistence reported {new_count} new rows for only {total} findings"
        ))
    })
}

/// Run the autonomous scan agent loop.
///
/// Executes a full pentest engagement: recon → plan → scan → analyze → report.
/// Each phase is independent — AI failures are non-fatal and fall back to
/// profile-based scanning.
///
/// # Errors
///
/// Returns an error if target parsing fails, the scan itself fails, or
/// database persistence fails (when `--project` is specified).
pub async fn run_autonomous(
    config: &Arc<AppConfig>,
    target_str: &str,
    depth: &str,
    project_name: Option<&str>,
    database_url: Option<&str>,
) -> Result<()> {
    println!();
    println!("{}", "ScorchKit Autonomous Agent".bold().underline());
    println!("{}", "━".repeat(50).dimmed());

    // ── Phase 1: Setup ──────────────────────────────────────────────
    print!("{}", render_phase_header(1, "Setup"));

    let target = Target::parse(target_str)?;
    println!("     Target: {}", escape_terminal_text(target.url.as_str()).cyan());
    println!("     Depth:  {}", escape_terminal_text(depth).cyan());
    if let Some(name) = project_name {
        println!("     Project: {}", escape_terminal_text(name).cyan());
    }
    print!("{}", render_phase_result(&PhaseResult::Pass("Target validated".to_string())));

    // ── Phase 2: Reconnaissance ─────────────────────────────────────
    print!("{}", render_phase_header(2, "Reconnaissance"));

    let engine = crate::facade::Engine::new(Arc::clone(config));
    let ctx = engine.dast_context_for_target(target.clone(), "quick")?;
    let mut recon_orchestrator = Orchestrator::new(ctx);
    recon_orchestrator.register_default_modules();
    recon_orchestrator.apply_profile("quick");
    recon_orchestrator.filter_by_category(ModuleCategory::Recon);

    let recon_result = recon_orchestrator.run(true).await?;
    let recon_findings = recon_result.findings.len();
    let recon_modules = recon_result.modules_run.len();
    print!(
        "{}",
        render_phase_result(&PhaseResult::Pass(format!(
            "{recon_modules} modules, {recon_findings} findings"
        )))
    );

    // ── Phase 3: AI Planning ────────────────────────────────────────
    print!("{}", render_phase_header(3, "AI Planning"));
    let planning_outcome = run_ai_planning(config, &target, depth).await;
    print!("{}", render_phase_result(&planning_outcome.phase));
    let plan_module_ids = planning_outcome.module_ids;

    // ── Phase 4: Vulnerability Scan ─────────────────────────────────
    print!("{}", render_phase_header(4, "Vulnerability Scan"));

    let scan_ctx = engine.dast_context_for_target(target.clone(), depth)?;
    let mut scan_orchestrator = Orchestrator::new(scan_ctx);
    scan_orchestrator.register_default_modules();

    // Apply plan or profile
    if let Some(ref ids) = plan_module_ids {
        scan_orchestrator.filter_by_ids(ids);
    } else {
        scan_orchestrator.apply_profile(depth);
    }

    // Rate limiting delay if configured
    if let Some(notice) = rate_limit_notice(config.scan.rate_limit) {
        println!("     {notice}");
    }

    let scan_result = scan_orchestrator.run(false).await?;
    let total_findings = scan_result.findings.len();
    let modules_run = scan_result.modules_run.len();
    let modules_skipped = scan_result.modules_skipped.len();

    let scan_phase = if scan_result.has_failed_modules() {
        PhaseResult::Warn(format!(
            "degraded: {modules_run} modules run, {modules_skipped} skipped or failed, {total_findings} findings"
        ))
    } else {
        PhaseResult::Pass(format!(
            "{modules_run} modules run, {modules_skipped} skipped, {total_findings} findings"
        ))
    };
    print!("{}", render_phase_result(&scan_phase));

    // Print finding severity summary
    if let Some(summary) = render_finding_summary(&scan_result) {
        print!("{summary}");
    }

    // ── Phase 5: AI Analysis ────────────────────────────────────────
    print!("{}", render_phase_header(5, "AI Analysis"));
    let analysis_outcome = run_ai_analysis(config, &scan_result).await;
    print!("{}", render_phase_result(&analysis_outcome.phase));
    if let Some(rendered) = analysis_outcome.rendered_analysis {
        print!("{rendered}");
    }

    // ── Phase 6: Persist & Report ───────────────────────────────────
    print!("{}", render_phase_header(6, "Persist & Report"));

    // Save report file
    let report_path = crate::report::json::save_report(&scan_result, &config.report)?;
    println!("     Report: {}", escape_terminal_text(&report_path.display().to_string()).cyan());

    // Database persistence
    #[cfg(feature = "storage")]
    if let Some(name) = project_name {
        persist_agent_results(config, name, database_url, &scan_result).await?;
    }

    #[cfg(not(feature = "storage"))]
    if project_name.is_some() {
        let _ = database_url;
        print!(
            "{}",
            render_phase_result(&PhaseResult::Warn(
                "--project requires storage feature".to_string()
            ))
        );
    }

    print!("{}", render_phase_result(&PhaseResult::Pass("Complete".to_string())));

    // ── Summary ─────────────────────────────────────────────────────
    println!();
    println!("{}", "━".repeat(50).dimmed());
    println!(
        "  {} {} findings across {} modules",
        "Done:".green().bold(),
        total_findings,
        modules_run
    );
    println!();

    Ok(())
}

/// Run AI planning phase. Returns module IDs if successful, None on fallback.
async fn run_ai_planning(
    config: &Arc<AppConfig>,
    target: &Target,
    depth: &str,
) -> AiPlanningOutcome {
    if !config.ai.enabled {
        return AiPlanningOutcome {
            module_ids: None,
            phase: PhaseResult::Skip("AI disabled in config".to_string()),
        };
    }

    let planner = ScanPlanner::from_config(&config.ai);
    if !planner.is_available() {
        return AiPlanningOutcome {
            module_ids: None,
            phase: PhaseResult::Skip(format!(
                "{} not available — using profile",
                planner.provider_name()
            )),
        };
    }

    let engine = crate::facade::Engine::new(Arc::clone(config));
    if let Err(error) = engine.dast_context_for_target(target.clone(), "quick") {
        return AiPlanningOutcome {
            module_ids: None,
            phase: PhaseResult::Warn(format!("Planning denied: {error}")),
        };
    }
    if let Err(error) = engine.require_authorized(
        PolicyTarget::Web(target.url.clone()),
        Capability::ExternalTool,
        EffectClass::ActiveSafe,
    ) {
        return AiPlanningOutcome {
            module_ids: None,
            phase: PhaseResult::Warn(format!("Planning denied: {error}")),
        };
    }

    match planner.plan(target, &engine).await {
        Ok(plan) => {
            let count = plan.recommendations.len();
            AiPlanningOutcome {
                module_ids: Some(
                    plan.recommendations
                        .iter()
                        .map(|recommendation| recommendation.module_id.clone())
                        .collect(),
                ),
                phase: PhaseResult::Pass(format!(
                    "{count} modules recommended — {}",
                    plan.overall_strategy
                )),
            }
        }
        Err(error) => AiPlanningOutcome {
            module_ids: None,
            phase: PhaseResult::Warn(format!("Planning failed: {error} — using {depth} profile")),
        },
    }
}

/// Run AI analysis phase on scan results.
async fn run_ai_analysis(config: &Arc<AppConfig>, scan_result: &ScanResult) -> AiAnalysisOutcome {
    if !config.ai.enabled {
        return AiAnalysisOutcome {
            rendered_analysis: None,
            phase: PhaseResult::Skip("AI disabled".to_string()),
        };
    }

    if scan_result.findings.is_empty() {
        return AiAnalysisOutcome {
            rendered_analysis: None,
            phase: PhaseResult::Skip("No findings to analyze".to_string()),
        };
    }

    let analyst = AiAnalyst::from_config(&config.ai);
    if let Err(error) = crate::facade::Engine::new(Arc::clone(config)).require_authorized(
        PolicyTarget::Web(scan_result.target.url.clone()),
        Capability::ExternalTool,
        EffectClass::Passive,
    ) {
        return AiAnalysisOutcome {
            rendered_analysis: None,
            phase: PhaseResult::Warn(format!("Analysis denied: {error}")),
        };
    }
    match analyst.analyze(scan_result, AnalysisFocus::Summary, None).await {
        Ok(analysis) => AiAnalysisOutcome {
            rendered_analysis: Some(crate::ai::analyst::render_analysis(&analysis)),
            phase: PhaseResult::Pass("Analysis complete".to_string()),
        },
        Err(error) => AiAnalysisOutcome {
            rendered_analysis: None,
            phase: PhaseResult::Warn(format!("Analysis failed: {error}")),
        },
    }
}

/// Render a compact severity summary of findings.
fn render_finding_summary(result: &ScanResult) -> Option<String> {
    let summary = &result.summary;
    (summary.total_findings > 0).then(|| {
        format!(
            "     Severity: {} {} {} {} {}\n",
            if summary.critical > 0 {
                format!("{}C", summary.critical).red().bold().to_string()
            } else {
                "0C".dimmed().to_string()
            },
            if summary.high > 0 {
                format!("{}H", summary.high).red().to_string()
            } else {
                "0H".dimmed().to_string()
            },
            if summary.medium > 0 {
                format!("{}M", summary.medium).yellow().to_string()
            } else {
                "0M".dimmed().to_string()
            },
            if summary.low > 0 {
                format!("{}L", summary.low).green().to_string()
            } else {
                "0L".dimmed().to_string()
            },
            format!("{}I", summary.info).dimmed(),
        )
    })
}

/// Persist agent scan results to the database.
#[cfg(feature = "storage")]
async fn persist_agent_results(
    config: &Arc<AppConfig>,
    project_name: &str,
    database_url: Option<&str>,
    result: &ScanResult,
) -> Result<()> {
    let pool = crate::storage::connect_from_config(&config.database, database_url).await?;
    let project = crate::cli::project::resolve_project(&pool, project_name).await?;

    let modules_run: Vec<String> = result.modules_run.clone();
    let modules_skipped: Vec<String> =
        result.modules_skipped.iter().map(|(id, _)| id.clone()).collect();
    let summary_json = serde_json::to_value(&result.summary)?;

    let scan = crate::storage::scans::save_scan_with_evidence(
        &pool,
        project.id,
        result.target.url.as_str(),
        "agent",
        result.started_at,
        Some(result.completed_at),
        &modules_run,
        &modules_skipped,
        &summary_json,
        &crate::storage::scans::execution_evidence(result),
    )
    .await?;

    let new_count =
        crate::storage::findings::save_findings(&pool, project.id, scan.id, &result.findings)
            .await?;

    // Update intelligence
    if let Err(e) =
        crate::storage::intelligence::update_intelligence(&pool, project.id, result).await
    {
        println!(
            "     {} Intelligence update failed: {}",
            "WARN".yellow().bold(),
            crate::report::terminal::escape_terminal_text(&e.to_string())
        );
    }

    let updated = updated_finding_count(result.findings.len(), new_count)?;
    println!(
        "     {} Project '{}': {} new, {} updated",
        "DB".cyan().bold(),
        escape_terminal_text(project_name).cyan(),
        new_count,
        updated,
    );

    Ok(())
}

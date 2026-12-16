//! Infrastructure scan orchestrator — concurrent execution of `InfraModule`s.
//!
//! Mirrors [`crate::runner::orchestrator::Orchestrator`] (DAST) and
//! [`crate::runner::code_orchestrator::CodeOrchestrator`] (SAST). Emits the
//! same [`crate::engine::events::ScanEvent`] lifecycle sequence and wires
//! the built-in audit-log subscriber at the top of `run()`.

use std::time::Instant;

use colored::Colorize;
use futures_util::FutureExt;
use scorchkit_time::UtcTimestamp;
use uuid::Uuid;

use crate::engine::audit_log::subscribe_audit_log_if_enabled;
use crate::engine::error::Result;
use crate::engine::events::ScanEvent;
use crate::engine::finding::Finding;
use crate::engine::infra_context::InfraContext;
use crate::engine::infra_module::{InfraCategory, InfraModule};
use crate::engine::observation::redact_text;
use crate::engine::scan_result::{ModuleOutcome, ModuleOutcomeReason, ScanResult, ScanSummary};
use crate::engine::target::Target;
use crate::runner::job_executor::{ensure_not_cancelled, CancellationToken, JobExecutor};
use crate::runner::progress;
use crate::runner::subprocess::missing_required_tool;

/// Returns all registered infra modules.
#[must_use]
pub fn all_infra_modules() -> Vec<Box<dyn InfraModule>> {
    crate::infra::register_modules()
}

/// Orchestrates concurrent infra-module execution.
pub struct InfraOrchestrator {
    /// Shared context passed to every module.
    ctx: InfraContext,
    /// Registered infra modules.
    modules: Vec<Box<dyn InfraModule>>,
}

impl InfraOrchestrator {
    /// Create a new orchestrator bound to the given context.
    #[must_use]
    pub fn new(ctx: InfraContext) -> Self {
        Self { ctx, modules: Vec::new() }
    }

    /// Register every built-in infra module.
    pub fn register_default_modules(&mut self) {
        self.modules = all_infra_modules();
    }

    /// Append an additional [`InfraModule`] to the registered set.
    ///
    /// Used by [`crate::facade::Engine::infra_scan`] to layer
    /// construction-injected modules (currently
    /// [`crate::infra::cve_match::CveMatchModule`]) on top of the
    /// defaults from [`Self::register_default_modules`].
    pub fn add_module(&mut self, module: Box<dyn InfraModule>) {
        self.modules.push(module);
    }

    /// Keep only modules matching the given category.
    pub fn filter_by_category(&mut self, category: InfraCategory) {
        self.modules.retain(|m| m.category() == category);
    }

    /// Keep only modules with IDs in the given list.
    pub fn filter_by_ids(&mut self, ids: &[String]) {
        self.modules.retain(|m| ids.iter().any(|id| id == m.id()));
    }

    /// Remove modules with IDs in the given list.
    pub fn exclude_by_ids(&mut self, ids: &[String]) {
        self.modules.retain(|m| !ids.iter().any(|id| id == m.id()));
    }

    /// Apply a profile name. `quick` keeps only `PortScan`; the other supported profiles keep all
    /// registered modules. An unknown name clears the registry so low-level callers fail closed.
    pub fn apply_profile(&mut self, profile: &str) {
        match profile {
            "quick" => self.modules.retain(|m| m.category() == InfraCategory::PortScan),
            "standard" | "thorough" | "pentest" => {}
            _ => self.modules.clear(),
        }
    }

    /// Run all registered modules concurrently (up to
    /// `config.scan.max_concurrent_modules`).
    ///
    /// Emits [`ScanEvent::ScanStarted`] → per-module
    /// `ModuleStarted`/`FindingProduced`/`ModuleCompleted`/`ModuleError`/
    /// `ModuleSkipped` → [`ScanEvent::ScanCompleted`], matching the DAST
    /// orchestrator's lifecycle contract.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid execution budgets, batch deadline, or a fatal scan error.
    /// Individual module failures are non-fatal.
    // JUSTIFICATION: Event emission at scan start, module start, module
    // complete, module error, and scan complete forms a cohesive lifecycle
    // block inside the run loop — splitting would scatter the publication
    // sites without improving clarity.
    #[allow(clippy::too_many_lines)]
    pub async fn run(&self, quiet: bool) -> Result<ScanResult> {
        let cancellation = CancellationToken::new();
        self.run_with_cancellation(quiet, &cancellation).await
    }

    /// Run registered infrastructure modules with caller-controlled cancellation.
    ///
    /// Fingerprint producers finish before CVE consumers, while modules inside each phase share
    /// the configured concurrency and wall-time budgets.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid execution budgets, caller cancellation, batch deadline,
    /// target conversion, or another fatal orchestration failure. Individual module failures are
    /// retained as skipped-module outcomes.
    // JUSTIFICATION: Producer phases, event commits, and result assembly share scan-owned state;
    // keeping the transaction together makes the dependency barrier reviewable.
    #[allow(clippy::too_many_lines)]
    pub async fn run_with_cancellation(
        &self,
        quiet: bool,
        cancellation: &CancellationToken,
    ) -> Result<ScanResult> {
        let started_at = UtcTimestamp::now();
        let scan_started = Instant::now();
        let scan_id = Uuid::new_v4().to_string();
        let executor = JobExecutor::from_scan_config(&self.ctx.config.scan)?;

        // Wire the built-in audit-log handler before the first publish so no
        // lifecycle events are lost. JoinHandle detaches on drop.
        let _audit_log_handle =
            subscribe_audit_log_if_enabled(&self.ctx.config.audit_log, &self.ctx.events);

        let target_display = self.ctx.target.display_raw();
        self.ctx.events.publish(ScanEvent::ScanStarted {
            scan_id: scan_id.clone(),
            target: target_display.clone(),
        });

        if progress::is_visible(quiet) {
            println!(
                "{} {} infra module{}",
                "Running".bold(),
                self.modules.len(),
                if self.modules.len() == 1 { "" } else { "s" }
            );
            println!();
        }

        // Split into runnable / skipped based on external-tool availability.
        let mut runnable: Vec<&dyn InfraModule> = Vec::new();
        let mut modules_skipped: Vec<(String, String)> = Vec::new();
        let mut module_outcomes = Vec::with_capacity(self.modules.len());

        for module in &self.modules {
            if let Some(tool) =
                missing_required_tool(module.requires_external_tool(), module.required_tool())
            {
                if progress::is_visible(quiet) {
                    println!(
                        "  {} {} (requires: {})",
                        "SKIP".yellow().bold(),
                        module.name(),
                        tool.dimmed()
                    );
                }
                let reason = format!("external tool '{tool}' not found");
                self.ctx.events.publish(ScanEvent::ModuleSkipped {
                    scan_id: scan_id.clone(),
                    module_id: module.id().to_string(),
                    reason: reason.clone(),
                });
                modules_skipped.push((module.id().to_string(), reason));
                module_outcomes.push(ModuleOutcome::skipped(
                    module.id(),
                    ModuleOutcomeReason::MissingTool { tool: tool.to_string() },
                ));
                continue;
            }
            runnable.push(module.as_ref());
        }

        let mut all_findings: Vec<Finding> = Vec::new();
        let mut modules_run: Vec<String> = Vec::new();

        let (producers, consumers): (Vec<_>, Vec<_>) =
            runnable.into_iter().partition(|module| module.category() != InfraCategory::CveMatch);
        let batches: [Vec<&dyn InfraModule>; 2] = (producers, consumers).into();
        for batch in batches {
            let ctx = &self.ctx;
            let mut jobs = Vec::with_capacity(batch.len());
            for module in batch {
                let scan_id = scan_id.clone();
                jobs.push(
                    async move {
                        let module_name = module.name().to_string();
                        let module_id = module.id().to_string();
                        let spinner = progress::is_visible(quiet)
                            .then(|| progress::module_spinner(&module_name));
                        ctx.events.publish(ScanEvent::ModuleStarted {
                            scan_id,
                            module_id: module_id.clone(),
                            module_name: module_name.clone(),
                        });
                        let result = module.run(ctx).await;
                        match &result {
                            Ok(findings) => {
                                if let Some(spinner) = &spinner {
                                    progress::finish_success(spinner, &module_name, findings.len());
                                }
                            }
                            Err(error) => {
                                if let Some(spinner) = &spinner {
                                    progress::finish_error(
                                        spinner,
                                        &module_name,
                                        &redact_text(&error.to_string()),
                                    );
                                }
                            }
                        }
                        (module_id, result)
                    }
                    .boxed(),
                );
            }
            let outcomes = executor.execute(jobs, cancellation).await?;

            for outcome in outcomes {
                let duration_ms = u64::try_from(outcome.duration().as_millis()).unwrap_or(u64::MAX);
                let (module_id, result) = outcome.into_output();
                match result {
                    Ok(findings) => {
                        for finding in &findings {
                            self.ctx.events.publish(ScanEvent::FindingProduced {
                                scan_id: scan_id.clone(),
                                module_id: module_id.clone(),
                                finding: Box::new(finding.clone()),
                            });
                        }
                        self.ctx.events.publish(ScanEvent::ModuleCompleted {
                            scan_id: scan_id.clone(),
                            module_id: module_id.clone(),
                            findings_count: findings.len(),
                            duration_ms,
                        });
                        module_outcomes.push(ModuleOutcome::ran(&module_id, findings.len()));
                        modules_run.push(module_id);
                        all_findings.extend(findings);
                    }
                    Err(error) => {
                        let error = redact_text(&error.to_string());
                        self.ctx.events.publish(ScanEvent::ModuleError {
                            scan_id: scan_id.clone(),
                            module_id: module_id.clone(),
                            error: error.clone(),
                        });
                        module_outcomes.push(ModuleOutcome::failed(
                            &module_id,
                            ModuleOutcomeReason::ExecutionFailed { message: error.clone() },
                        ));
                        modules_skipped.push((module_id, error));
                    }
                }
            }
        }

        all_findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
        let target = Target::from_infra(&target_display)?;
        let summary = ScanSummary::from_findings(&all_findings);

        ensure_not_cancelled(cancellation)?;
        let total_duration_ms =
            u64::try_from(scan_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.ctx.events.publish(ScanEvent::ScanCompleted {
            scan_id: scan_id.clone(),
            total_findings: all_findings.len(),
            duration_ms: total_duration_ms,
        });

        let mut result = ScanResult {
            scan_id,
            target,
            started_at,
            completed_at: UtcTimestamp::now(),
            findings: all_findings,
            modules_run,
            modules_skipped,
            module_outcomes,
            execution_status: crate::engine::scan_result::ScanExecutionStatus::Complete,
            supply_chain: None,
            application_dast: None,
            application_pentest: None,
            adapter_executions: Vec::new(),
            pipeline_outcomes: Vec::new(),
            summary,
        };
        result.refresh_execution_status();
        Ok(result)
    }
}

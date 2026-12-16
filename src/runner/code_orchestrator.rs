//! Code scanning orchestrator — concurrent execution of SAST modules.
//!
//! Mirrors the DAST `Orchestrator` but operates on `CodeModule` trait objects
//! with `CodeContext` instead of `ScanModule` with `ScanContext`.

use std::collections::BTreeMap;
use std::time::Instant;

use colored::Colorize;
use futures_util::FutureExt;
use scorchkit_time::UtcTimestamp;
use uuid::Uuid;

use crate::engine::audit_log::subscribe_audit_log_if_enabled;
use crate::engine::code_context::CodeContext;
use crate::engine::code_module::{CodeAnalysisDepth, CodeCategory, CodeModule};
use crate::engine::error::Result;
use crate::engine::events::ScanEvent;
use crate::engine::finding::Finding;
use crate::engine::observation::redact_text;
use crate::engine::scan_result::{ModuleOutcome, ModuleOutcomeReason, ScanResult, ScanSummary};
use crate::engine::target::Target;
use crate::runner::job_executor::{
    cancel_on_token, ensure_not_cancelled, CancellationToken, JobExecutor,
};
use crate::runner::progress;
use crate::runner::subprocess::missing_required_tool;
use scorchkit_core::{FindingSnapshot, RunProcessorInput, RunProcessorOutcome};

/// Returns all registered code analysis modules.
#[must_use]
pub fn all_code_modules() -> Vec<Box<dyn CodeModule>> {
    let mut modules: Vec<Box<dyn CodeModule>> = Vec::new();
    modules.extend(crate::sast::register_modules());
    modules.extend(crate::sast_tools::register_modules());
    modules
}

/// Return code modules in the default application-security catalog.
#[must_use]
pub fn application_code_modules() -> Vec<Box<dyn CodeModule>> {
    all_code_modules()
        .into_iter()
        .filter(|module| module.descriptor().adapter.is_application_security())
        .collect()
}

/// Return code modules retained only for explicit compatibility use.
#[must_use]
pub fn compatibility_code_modules() -> Vec<Box<dyn CodeModule>> {
    all_code_modules()
        .into_iter()
        .filter(|module| !module.descriptor().adapter.is_application_security())
        .collect()
}

/// Orchestrates code module execution with concurrency control.
pub struct CodeOrchestrator {
    /// Code scanning context.
    ctx: CodeContext,
    /// Registered code modules.
    modules: Vec<Box<dyn CodeModule>>,
    /// Lifecycle hook runner, automatically derived from context configuration.
    hook_runner: crate::engine::hook_runner::HookRunner,
    /// Whether the operator selected exact module IDs instead of an implicit profile.
    explicit_selection: bool,
}

impl CodeOrchestrator {
    /// Create a new code orchestrator.
    #[must_use]
    pub fn new(ctx: CodeContext) -> Self {
        let hook_runner = crate::engine::hook_runner::HookRunner::new(&ctx.config.hooks);
        Self { ctx, modules: Vec::new(), hook_runner, explicit_selection: false }
    }

    /// Register all available code analysis modules.
    pub fn register_default_modules(&mut self) {
        self.modules = all_code_modules();
        self.explicit_selection = false;
    }

    /// Add one trusted module to this policy-sealed code runner.
    pub fn add_module(&mut self, module: Box<dyn CodeModule>) {
        self.modules.push(module);
    }

    /// Filter modules to only those matching the given category.
    pub fn filter_by_category(&mut self, category: CodeCategory) {
        self.modules.retain(|m| m.category() == category);
    }

    /// Keep only modules with IDs in the given list.
    pub fn filter_by_ids(&mut self, ids: &[String]) {
        self.explicit_selection = true;
        self.modules.retain(|m| ids.iter().any(|id| id == m.id()));
    }

    /// Remove modules with IDs in the given list.
    pub fn exclude_by_ids(&mut self, ids: &[String]) {
        self.modules.retain(|m| !ids.iter().any(|id| id == m.id()));
    }

    /// Apply an implicit application profile or an explicit module-ID selection.
    pub fn apply_selection(&mut self, profile: &str, explicit_ids: Option<&[String]>) {
        if !matches!(profile, "quick" | "standard" | "thorough" | "pentest") {
            self.modules.clear();
            return;
        }
        if let Some(ids) = explicit_ids {
            self.filter_by_ids(ids);
        } else {
            self.apply_profile(profile);
        }
    }

    /// Select one explicit project language for applicability evaluation.
    ///
    /// Modules remain selected until execution so unsupported analyzers can produce a typed
    /// not-applicable outcome instead of disappearing from the coverage record.
    pub fn filter_by_language(&mut self, language: &str) {
        self.ctx.language = Some(language.to_string());
        self.ctx.languages = vec![language.to_string()];
    }

    /// Apply a code scan profile.
    ///
    /// - `quick`: secrets + SCA only (Gitleaks + OSV-Scanner)
    /// - `standard`: fast application code modules (default)
    /// - `thorough`: fast and deep application code modules
    /// - `pentest`: fast and deep application code modules
    pub fn apply_profile(&mut self, profile: &str) {
        self.explicit_selection = false;
        if !matches!(profile, "quick" | "standard" | "thorough" | "pentest") {
            self.modules.clear();
            return;
        }
        self.modules.retain(|module| module.descriptor().adapter.is_application_security());
        if profile == "quick" {
            self.modules
                .retain(|m| matches!(m.category(), CodeCategory::Secrets | CodeCategory::Sca));
        } else if profile == "standard" {
            self.modules.retain(|module| module.depth() == CodeAnalysisDepth::Fast);
        }
    }

    /// Run all registered modules without writing terminal progress.
    ///
    /// # Errors
    ///
    /// Returns an error if the target path cannot be converted to a Target.
    pub async fn run(&self) -> Result<ScanResult> {
        let cancellation = CancellationToken::new();
        self.run_with_cancellation(&cancellation).await
    }

    /// Run all registered modules with caller-controlled cancellation.
    ///
    /// # Errors
    ///
    /// Returns an error if the target path cannot be converted to a target, the caller cancels,
    /// the batch exceeds its wall-time budget, or a fatal hook error occurs.
    pub async fn run_with_cancellation(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<ScanResult> {
        self.run_quiet_with_cancellation(true, cancellation).await
    }

    /// Run registered modules while optionally suppressing terminal progress.
    ///
    /// Events and the returned result are identical in quiet mode. This keeps
    /// library and combined-assessment execution independent of terminal output.
    ///
    /// # Errors
    ///
    /// Returns an error if the target path cannot be converted to a target or a fatal hook or
    /// orchestration error occurs.
    // JUSTIFICATION: Event emission at scan start, module start, module complete,
    // module error, and scan complete adds necessary lifecycle instrumentation
    // that is cohesive within the run loop and not worth splitting.
    #[allow(clippy::too_many_lines)]
    pub async fn run_quiet(&self, quiet: bool) -> Result<ScanResult> {
        let cancellation = CancellationToken::new();
        self.run_quiet_with_cancellation(quiet, &cancellation).await
    }

    /// Run registered modules with explicit terminal visibility and cancellation control.
    ///
    /// # Errors
    ///
    /// Returns an error if configuration is invalid, the caller cancels, the batch exceeds its
    /// wall-time budget, target conversion fails, or a fatal hook error occurs.
    // JUSTIFICATION: Hook integration and deterministic result commits share scan-owned state;
    // splitting them would duplicate or obscure the lifecycle contract.
    #[allow(clippy::too_many_lines)]
    pub async fn run_quiet_with_cancellation(
        &self,
        quiet: bool,
        cancellation: &CancellationToken,
    ) -> Result<ScanResult> {
        self.hook_runner.validate()?;
        let started_at = UtcTimestamp::now();
        let scan_started = Instant::now();
        let scan_id = Uuid::new_v4().to_string();
        let executor = JobExecutor::from_scan_config(&self.ctx.config.scan)?;

        let _audit_log_handle =
            subscribe_audit_log_if_enabled(&self.ctx.config.audit_log, &self.ctx.events);

        self.ctx.events.publish(ScanEvent::ScanStarted {
            scan_id: scan_id.clone(),
            target: self.ctx.path.display().to_string(),
        });

        let mut all_findings: Vec<Finding> = Vec::new();
        let mut modules_run: Vec<String> = Vec::new();
        let mut modules_skipped: Vec<(String, String)> = Vec::new();
        let mut module_outcomes: Vec<ModuleOutcome> = Vec::new();

        // Check target applicability and tool availability before submitting work.
        let mut runnable: Vec<&dyn CodeModule> = Vec::new();
        for module in &self.modules {
            if let Some((reason, detail)) = language_not_applicable(
                module.as_ref(),
                &self.ctx.languages,
                self.explicit_selection,
            ) {
                self.ctx.events.publish(ScanEvent::ModuleSkipped {
                    scan_id: scan_id.clone(),
                    module_id: module.id().to_string(),
                    reason: detail.clone(),
                });
                modules_skipped.push((module.id().to_string(), detail));
                module_outcomes.push(ModuleOutcome::not_applicable(module.id(), reason));
                continue;
            }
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

        let total = runnable.len();

        if progress::has_no_visible_items(total, quiet) {
            println!(
                "{}",
                "No code analysis modules available. Install semgrep or gitleaks.".yellow()
            );
        } else if progress::has_visible_items(total, quiet) {
            println!(
                "{} {} code analysis module{}",
                "Running".bold(),
                total,
                if total == 1 { "" } else { "s" }
            );
            println!();
        }

        let module_ids: Vec<String> =
            runnable.iter().map(|module| module.id().to_string()).collect();
        let mut pipeline_authority = self.ctx.run_pipeline_authority(module_ids.clone());
        let mut pipeline_outcomes: Vec<RunProcessorOutcome> = Vec::new();

        if self.hook_runner.has_hooks(crate::engine::hook_runner::HookPoint::PreScan) {
            let pre_scan_data = serde_json::json!({
                "target": self.ctx.path.display().to_string(),
                "modules": module_ids,
            });
            let execution = cancel_on_token(
                cancellation,
                self.hook_runner.execute(
                    crate::engine::hook_runner::HookPoint::PreScan,
                    RunProcessorInput::Preprocess {
                        target: pipeline_authority.target.clone(),
                        modules: module_ids.clone(),
                        capabilities: pipeline_authority.capabilities.clone(),
                        max_effect: pipeline_authority.max_effect,
                        credential_use: pipeline_authority.credential_use,
                    },
                    &pre_scan_data,
                    &pipeline_authority,
                    &self.ctx,
                ),
            )
            .await?;
            publish_pipeline_outcomes(&self.ctx, &scan_id, &execution.outcomes);
            pipeline_outcomes.extend(execution.outcomes);
            if let Some(accepted) = execution.accepted_preprocess {
                runnable.retain(|module| code_module_within_preprocess(*module, &accepted));
                pipeline_authority.target = accepted.target;
                pipeline_authority.capabilities = accepted.capabilities;
                pipeline_authority.max_effect = accepted.effect;
                pipeline_authority.credential_use = accepted.credential_use;
            }
        }
        pipeline_authority.modules =
            runnable.iter().map(|module| module.id().to_string()).collect();

        let ctx = &self.ctx;
        let mut jobs = Vec::with_capacity(runnable.len());
        for module in runnable {
            let scan_id = scan_id.clone();
            jobs.push(
                async move {
                    let module_name = module.name().to_string();
                    let module_id = module.id().to_string();
                    let spinner =
                        progress::is_visible(quiet).then(|| progress::module_spinner(&module_name));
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
                    (module_id, module_name, result)
                }
                .boxed(),
            );
        }
        let outcomes = executor.execute(jobs, cancellation).await?;

        for outcome in outcomes {
            let duration_ms = u64::try_from(outcome.duration().as_millis()).unwrap_or(u64::MAX);
            let (module_id, module_name, result) = outcome.into_output();
            match result {
                Ok(findings) => {
                    for finding in &findings {
                        self.ctx.events.publish(ScanEvent::FindingProduced {
                            scan_id: scan_id.clone(),
                            module_id: module_id.clone(),
                            finding: Box::new(finding.clone()),
                        });
                    }
                    if self.hook_runner.has_hooks(crate::engine::hook_runner::HookPoint::PostModule)
                    {
                        let module_data = serde_json::json!({
                            "module_id": &module_id,
                            "module_name": &module_name,
                            "findings": &findings,
                            "finding_count": findings.len(),
                        });
                        let execution = cancel_on_token(
                            cancellation,
                            self.hook_runner.execute(
                                crate::engine::hook_runner::HookPoint::PostModule,
                                RunProcessorInput::Findings {
                                    module_id: module_id.clone(),
                                    module_name: module_name.clone(),
                                    findings: finding_snapshots(&findings),
                                },
                                &module_data,
                                &pipeline_authority,
                                &self.ctx,
                            ),
                        )
                        .await?;
                        publish_pipeline_outcomes(&self.ctx, &scan_id, &execution.outcomes);
                        pipeline_outcomes.extend(execution.outcomes);
                    }
                    self.ctx.events.publish(ScanEvent::ModuleCompleted {
                        scan_id: scan_id.clone(),
                        module_id: module_id.clone(),
                        findings_count: findings.len(),
                        duration_ms,
                    });
                    let findings_count = findings.len();
                    all_findings.extend(findings);
                    module_outcomes.push(ModuleOutcome::ran(&module_id, findings_count));
                    modules_run.push(module_id);
                }
                Err(e) => {
                    let err_str = redact_text(&e.to_string());
                    self.ctx.events.publish(ScanEvent::ModuleError {
                        scan_id: scan_id.clone(),
                        module_id: module_id.clone(),
                        error: err_str.clone(),
                    });
                    module_outcomes.push(ModuleOutcome::failed(
                        &module_id,
                        ModuleOutcomeReason::ExecutionFailed { message: err_str.clone() },
                    ));
                    modules_skipped.push((module_id, err_str));
                }
            }
        }

        all_findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));

        let target = Target::from_path(&self.ctx.path)?;
        let summary = ScanSummary::from_findings(&all_findings);

        if self.hook_runner.has_hooks(crate::engine::hook_runner::HookPoint::PostScan) {
            let severity_counts = severity_counts(&all_findings);
            let post_scan_data = serde_json::json!({
                "scan_id": &scan_id,
                "target": self.ctx.path.display().to_string(),
                "total_findings": all_findings.len(),
                "summary": &summary,
            });
            let execution = cancel_on_token(
                cancellation,
                self.hook_runner.execute(
                    crate::engine::hook_runner::HookPoint::PostScan,
                    RunProcessorInput::Report {
                        scan_id: scan_id.clone(),
                        target: pipeline_authority.target.clone(),
                        total_findings: all_findings.len(),
                        severity_counts,
                    },
                    &post_scan_data,
                    &pipeline_authority,
                    &self.ctx,
                ),
            )
            .await?;
            publish_pipeline_outcomes(&self.ctx, &scan_id, &execution.outcomes);
            pipeline_outcomes.extend(execution.outcomes);
        }

        ensure_not_cancelled(cancellation)?;
        let pipeline_outcomes = scorchkit_core::normalize_run_outcomes(pipeline_outcomes)
            .map_err(|error| crate::engine::error::ScorchError::Hook(error.to_string()))?;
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
            pipeline_outcomes,
            summary,
        };
        result.refresh_execution_status();
        Ok(result)
    }
}

fn finding_snapshots(findings: &[Finding]) -> Vec<FindingSnapshot> {
    findings
        .iter()
        .map(|finding| FindingSnapshot {
            finding_id: finding.canonical_appsec().identity.value,
            module_id: finding.module_id.clone(),
            severity: finding.severity,
            title: redact_text(&finding.title),
            affected_target: redact_text(&finding.affected_target),
        })
        .collect()
}

fn severity_counts(findings: &[Finding]) -> BTreeMap<String, usize> {
    use crate::engine::severity::Severity;

    [
        (
            "critical".to_string(),
            findings.iter().filter(|finding| finding.severity == Severity::Critical).count(),
        ),
        (
            "high".to_string(),
            findings.iter().filter(|finding| finding.severity == Severity::High).count(),
        ),
        (
            "medium".to_string(),
            findings.iter().filter(|finding| finding.severity == Severity::Medium).count(),
        ),
        (
            "low".to_string(),
            findings.iter().filter(|finding| finding.severity == Severity::Low).count(),
        ),
        (
            "info".to_string(),
            findings.iter().filter(|finding| finding.severity == Severity::Info).count(),
        ),
    ]
    .into()
}

fn code_module_within_preprocess(
    module: &dyn CodeModule,
    accepted: &scorchkit_core::AcceptedPreprocess,
) -> bool {
    use crate::engine::policy::Capability;

    accepted.modules.contains(module.id())
        && accepted.capabilities.contains(&Capability::CodeScan)
        && (!module.requires_external_tool()
            || accepted.capabilities.contains(&Capability::ExternalTool))
        && module.descriptor().adapter.strongest_effect <= accepted.effect
}

fn publish_pipeline_outcomes(
    context: &CodeContext,
    scan_id: &str,
    outcomes: &[RunProcessorOutcome],
) {
    for outcome in outcomes {
        context.events.publish(ScanEvent::PipelineProcessorOutcome {
            scan_id: scan_id.to_string(),
            outcome: Box::new(outcome.clone()),
        });
    }
}

fn language_not_applicable(
    module: &dyn CodeModule,
    detected_languages: &[String],
    allow_undetected_explicit_selection: bool,
) -> Option<(ModuleOutcomeReason, String)> {
    let supported = module.languages();
    if supported.is_empty() {
        return None;
    }

    let mut supported_languages: Vec<String> =
        supported.iter().map(|language| (*language).to_string()).collect();
    supported_languages.sort();
    supported_languages.dedup();
    if detected_languages.is_empty() {
        if allow_undetected_explicit_selection {
            return None;
        }
        let detail = format!(
            "not applicable: project language was not detected; supports {}",
            supported_languages.join(", ")
        );
        return Some((
            ModuleOutcomeReason::LanguageUndetected { supported: supported_languages },
            detail,
        ));
    }
    if detected_languages.iter().any(|detected| {
        supported_languages.iter().any(|supported| supported.eq_ignore_ascii_case(detected))
    }) {
        return None;
    }

    let mut detected = detected_languages.to_vec();
    detected.sort();
    detected.dedup();
    let detail = format!(
        "not applicable: detected {}; supports {}",
        detected.join(", "),
        supported_languages.join(", ")
    );
    Some((
        ModuleOutcomeReason::UnsupportedLanguage { detected, supported: supported_languages },
        detail,
    ))
}

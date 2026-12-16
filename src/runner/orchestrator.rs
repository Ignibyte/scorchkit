use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use std::{path::Path, path::PathBuf};

use colored::Colorize;
use futures_util::FutureExt;
use scorchkit_time::UtcTimestamp;
use uuid::Uuid;

use crate::engine::audit_log::subscribe_audit_log_if_enabled;
use crate::engine::error::Result;
use crate::engine::events::ScanEvent;
use crate::engine::finding::Finding;
use crate::engine::module_trait::{ModuleCategory, ScanModule};
use crate::engine::scan_context::ScanContext;
use crate::engine::scan_result::{
    ModuleOutcome, ModuleOutcomeReason, ModuleOutcomeStatus, ScanResult,
};
use crate::runner::job::{JobProgressSink, JobProgressUpdate};
use crate::runner::job_executor::{
    cancel_on_token, ensure_not_cancelled, CancellationToken, JobExecutor, JobOutcome,
};
use crate::runner::progress;
use crate::runner::subprocess::is_tool_available;
use scorchkit_core::{
    AdapterExecutionAssessment, AdapterExecutionGap, AdapterExecutionGapKind,
    AdapterExecutionStatus, FindingSnapshot, RunProcessorInput, RunProcessorOutcome,
};

/// Returns all available modules (recon + scanner + external tools).
#[must_use]
pub fn all_modules() -> Vec<Box<dyn ScanModule>> {
    let mut modules: Vec<Box<dyn ScanModule>> = Vec::new();
    modules.extend(crate::recon::register_modules());
    modules.extend(crate::scanner::register_modules());
    modules.extend(crate::tools::register_modules());
    modules
}

/// Return modules in the default application-security product catalog.
#[must_use]
pub fn application_modules() -> Vec<Box<dyn ScanModule>> {
    all_modules()
        .into_iter()
        .filter(|module| module.descriptor().adapter.is_application_security())
        .collect()
}

/// Return modules retained only for explicit compatibility workflows.
#[must_use]
pub fn compatibility_modules() -> Vec<Box<dyn ScanModule>> {
    all_modules()
        .into_iter()
        .filter(|module| !module.descriptor().adapter.is_application_security())
        .collect()
}

/// Modules withheld from every implicit profile below `pentest`.
fn is_credential_or_exploit_module(module: &dyn ScanModule) -> bool {
    matches!(
        module.descriptor().adapter.strongest_effect,
        crate::engine::policy::EffectClass::CredentialTest
            | crate::engine::policy::EffectClass::Exploit
    )
}

/// Orchestrates scan module execution with concurrency control.
pub struct Orchestrator {
    ctx: ScanContext,
    modules: Vec<Box<dyn ScanModule>>,
    hook_runner: crate::engine::hook_runner::HookRunner,
    job_progress: Option<Arc<dyn JobProgressSink>>,
    registration_error: Option<String>,
}

impl Orchestrator {
    #[must_use]
    pub fn new(ctx: ScanContext) -> Self {
        let hook_runner = crate::engine::hook_runner::HookRunner::new(&ctx.config.hooks);
        Self { ctx, modules: Vec::new(), hook_runner, job_progress: None, registration_error: None }
    }

    pub fn register_default_modules(&mut self) {
        self.modules = all_modules();
        self.registration_error = None;

        if !self.ctx.config.extensions.manifests.is_empty()
            || self.ctx.config.extensions.lifecycle_root.is_some()
        {
            match std::env::current_exe() {
                Ok(worker_program) => {
                    for manifest in self.ctx.config.extensions.manifests.clone() {
                        if let Err(error) = self.register_extension(&manifest, &worker_program) {
                            self.registration_error =
                                Some(crate::engine::observation::redact_text(&error.to_string()));
                            break;
                        }
                    }
                    if self.registration_error.is_none()
                        && self.ctx.config.extensions.lifecycle_root.is_some()
                    {
                        let active = self.ctx.active_engagement().and_then(|engagement| {
                            crate::extension::CatalogLifecycle::new(
                                &self.ctx.config.extensions,
                                engagement,
                            )
                            .load_active()
                        });
                        match active {
                            Ok(active) => {
                                for loaded in active {
                                    if let Err(error) =
                                        self.register_loaded_extension(loaded, &worker_program)
                                    {
                                        self.registration_error =
                                            Some(crate::engine::observation::redact_text(
                                                &error.to_string(),
                                            ));
                                        break;
                                    }
                                }
                            }
                            Err(error) => {
                                self.registration_error = Some(
                                    crate::engine::observation::redact_text(&error.to_string()),
                                );
                            }
                        }
                    }
                }
                Err(_) => {
                    self.registration_error =
                        Some("configured extension worker program is unavailable".to_string());
                }
            }
        }

        // Load user-defined plugins if configured
        if let Some(ref plugins_dir) = self.ctx.config.scan.plugins_dir {
            let plugins = super::plugin::load_plugins(plugins_dir);
            self.modules.extend(plugins);
        }

        // Load YAML rule engine if rules directory is configured
        if let Some(ref rules_dir) = self.ctx.config.scan.rules_dir {
            let rules = super::rule_engine::load_rules(rules_dir);
            if !rules.is_empty() {
                self.modules.push(Box::new(super::rule_engine::RuleEngineModule::new(rules)));
            }
        }
        if self.registration_error.is_none() {
            let mut identities = std::collections::BTreeSet::new();
            if let Some(duplicate) = self
                .modules
                .iter()
                .map(|module| module.id())
                .find(|identity| !identities.insert((*identity).to_string()))
            {
                self.registration_error = Some(format!(
                    "duplicate module identity '{}'",
                    crate::engine::observation::redact_text(duplicate)
                ));
            }
        }
    }

    /// Validate and register one isolated extension with an explicitly trusted worker program.
    ///
    /// # Errors
    ///
    /// Returns an authorization, validation, compatibility, digest, or duplicate-identity error.
    pub fn register_extension(
        &mut self,
        manifest_path: &Path,
        worker_program: impl Into<PathBuf>,
    ) -> Result<()> {
        let module =
            crate::extension::WasmExtensionModule::load(&self.ctx, manifest_path, worker_program)?;
        if self.modules.iter().any(|existing| existing.id() == module.id()) {
            return Err(crate::engine::error::ScorchError::Config(format!(
                "duplicate extension module identity '{}'",
                crate::engine::observation::redact_text(module.id())
            )));
        }
        self.modules.push(Box::new(module));
        Ok(())
    }

    fn register_loaded_extension(
        &mut self,
        loaded: crate::extension::LoadedExtension,
        worker_program: impl Into<PathBuf>,
    ) -> Result<()> {
        let module = crate::extension::WasmExtensionModule::from_loaded(loaded, worker_program)?;
        if self.modules.iter().any(|existing| existing.id() == module.id()) {
            return Err(crate::engine::error::ScorchError::Config(format!(
                "duplicate extension module identity '{}'",
                crate::engine::observation::redact_text(module.id())
            )));
        }
        self.modules.push(Box::new(module));
        Ok(())
    }

    /// Add one trusted module to this policy-sealed scan runner.
    pub fn add_module(&mut self, module: Box<dyn ScanModule>) {
        self.modules.push(module);
    }

    pub fn filter_by_category(&mut self, category: ModuleCategory) {
        self.modules.retain(|m| m.category() == category);
    }

    pub fn filter_by_ids(&mut self, ids: &[String]) {
        self.modules.retain(|m| ids.iter().any(|id| id == m.id()));
    }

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

    /// Number of modules selected for this orchestrator run.
    #[must_use]
    pub fn module_count(&self) -> usize {
        self.modules.len()
    }

    /// Attach the reliable module-boundary sink owned by a scan job.
    pub fn set_job_progress_sink(&mut self, sink: Arc<dyn JobProgressSink>) {
        self.job_progress = Some(sink);
    }

    /// Filter modules by scan profile.
    pub fn apply_profile(&mut self, profile: &str) {
        if !matches!(profile, "quick" | "standard" | "thorough" | "pentest") {
            self.modules.clear();
            return;
        }
        self.modules.retain(|module| module.descriptor().adapter.is_application_security());
        match profile {
            "quick" => {
                self.modules.retain(|m| {
                    !m.requires_external_tool()
                        && matches!(m.id(), "headers" | "tech" | "ssl" | "misconfig")
                });
            }
            "standard" => self.modules.retain(|module| !module.requires_external_tool()),
            "thorough" => {
                self.modules.retain(|module| !is_credential_or_exploit_module(module.as_ref()));
            }
            _ => {}
        }
    }

    /// Apply a named scan template — a curated set of modules for a target type.
    ///
    /// Returns `true` if the template was found and applied, `false` otherwise.
    // JUSTIFICATION: Template definitions are declarative data — splitting the match arms
    // into separate functions would scatter the template catalog across multiple locations
    #[allow(clippy::too_many_lines)]
    pub fn apply_template(&mut self, template: &str) -> bool {
        let module_ids: &[&str] = match template {
            "web-app" => &[
                "headers",
                "tech",
                "ssl",
                "misconfig",
                "csrf",
                "injection",
                "xss",
                "ssrf",
                "xxe",
                "path_traversal",
                "ssti",
                "redirect",
                "sensitive",
                "auth-session",
                "upload",
                "clickjacking",
                "cors-deep",
                "csp-deep",
                "crawler",
                "discovery",
                "dom_xss",
                "crlf",
                "host_header",
                "ratelimit",
                "js_analysis",
            ],
            "api" => &[
                "headers",
                "ssl",
                "misconfig",
                "injection",
                "nosql",
                "api-security",
                "api-schema",
                "cors-deep",
                "jwt",
                "ratelimit",
                "auth-session",
                "idor",
                "mass_assignment",
                "ssrf",
                "sensitive",
            ],
            "graphql" => &[
                "headers",
                "ssl",
                "graphql",
                "injection",
                "cors-deep",
                "jwt",
                "auth-session",
                "ratelimit",
                "sensitive",
                "nosql",
            ],
            "wordpress" => &[
                "headers",
                "tech",
                "ssl",
                "misconfig",
                "discovery",
                "wpscan",
                "nuclei",
                "xss",
                "injection",
                "sensitive",
                "crawler",
            ],
            "spa" => &[
                "headers",
                "ssl",
                "cors-deep",
                "csp-deep",
                "dom_xss",
                "js_analysis",
                "xss",
                "api-security",
                "jwt",
                "clickjacking",
                "sensitive",
                "crawler",
            ],
            "network" => &[
                "ssl",
                "headers",
                "dns-security",
                "subdomain",
                "cloud",
                "smuggling",
                "cname_takeover",
                "nmap",
                "sslyze",
                "testssl",
                "dnsx",
                "dnsrecon",
            ],
            "full" => {
                self.apply_profile("thorough");
                return true;
            }
            "compatibility" => {
                self.modules
                    .retain(|module| !module.descriptor().adapter.is_application_security());
                return true;
            }
            _ => return false,
        };

        if !module_ids.is_empty() {
            self.modules.retain(|m| module_ids.contains(&m.id()));
        }
        true
    }

    /// List all available scan template names and their descriptions.
    #[must_use]
    pub fn list_templates() -> Vec<(&'static str, &'static str, usize)> {
        vec![
            ("web-app", "Standard web application assessment", 25),
            ("api", "REST API security testing", 15),
            ("graphql", "GraphQL API security testing", 10),
            ("wordpress", "WordPress-specific assessment", 11),
            ("spa", "Single-page application (React/Vue/Angular)", 12),
            ("network", "Network infrastructure & DNS", 12),
            ("full", "All application modules (same as --profile thorough)", 66),
            ("compatibility", "Explicit non-application compatibility catalog", 22),
        ]
    }

    /// Run all registered modules concurrently (up to `max_concurrent_modules`).
    ///
    /// # Errors
    ///
    /// Returns an error for invalid execution budgets, caller-independent batch timeout, or a
    /// fatal scan error.
    // JUSTIFICATION: Hook integration at pre-scan, post-module, and post-scan points
    // adds necessary lifecycle instrumentation that is cohesive within the run loop
    #[allow(clippy::too_many_lines)]
    pub async fn run(&self, quiet: bool) -> Result<ScanResult> {
        let cancellation = CancellationToken::new();
        self.run_with_cancellation(quiet, &cancellation).await
    }

    /// Run registered DAST modules with caller-controlled cancellation.
    ///
    /// Recon producers complete before scanner consumers. Modules within each phase share the
    /// configured concurrency and wall-time budgets.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid execution budgets, caller cancellation, batch deadline, or a
    /// fatal hook or orchestration failure. Individual module failures remain non-fatal outcomes.
    // JUSTIFICATION: Hook and phase integration form one lifecycle transaction; extraction would
    // split ordered event and finding commits from their owning scan state.
    #[allow(clippy::too_many_lines)]
    pub async fn run_with_cancellation(
        &self,
        quiet: bool,
        cancellation: &CancellationToken,
    ) -> Result<ScanResult> {
        if let Some(error) = &self.registration_error {
            return Err(crate::engine::error::ScorchError::Config(format!(
                "extension registration failed: {error}"
            )));
        }
        self.hook_runner.validate()?;
        let started_at = UtcTimestamp::now();
        let scan_started = Instant::now();
        let scan_id = Uuid::new_v4().to_string();
        let executor = JobExecutor::from_scan_config(&self.ctx.config.scan)?;

        // Wire the built-in audit-log handler before the first publish so no
        // lifecycle events are lost. The JoinHandle is dropped (tokio detaches).
        let _audit_log_handle =
            subscribe_audit_log_if_enabled(&self.ctx.config.audit_log, &self.ctx.events);

        self.ctx
            .events
            .publish_durable(ScanEvent::ScanStarted {
                scan_id: scan_id.clone(),
                target: self.ctx.target.url.as_str().to_string(),
            })
            .await;

        if progress::is_visible(quiet) {
            println!(
                "{} {} module{}",
                "Running".bold(),
                self.modules.len(),
                if self.modules.len() == 1 { "" } else { "s" }
            );
            println!();
        }

        // Separate modules into runnable and skipped
        let mut runnable: Vec<&dyn ScanModule> = Vec::new();
        let mut modules_skipped: Vec<(String, String)> = Vec::new();
        let mut module_outcomes: Vec<ModuleOutcome> = Vec::new();

        for module in &self.modules {
            if let Some(tool) = missing_configured_tool(&self.ctx, module.as_ref()) {
                publish_missing_adapter_assessment(&self.ctx, module.id(), &tool);
                if progress::is_visible(quiet) {
                    println!(
                        "  {} {} (requires: {})",
                        "SKIP".yellow().bold(),
                        module.name(),
                        tool.dimmed()
                    );
                }
                let reason = format!("external tool '{tool}' not found");
                self.ctx
                    .events
                    .publish_durable(ScanEvent::ModuleSkipped {
                        scan_id: scan_id.clone(),
                        module_id: module.id().to_string(),
                        reason: reason.clone(),
                    })
                    .await;
                if let Some(sink) = &self.job_progress {
                    sink.publish(JobProgressUpdate::Skipped {
                        module_id: module.id().to_string(),
                    })?;
                }
                modules_skipped.push((module.id().to_string(), reason));
                module_outcomes.push(ModuleOutcome::skipped(
                    module.id(),
                    ModuleOutcomeReason::MissingTool { tool },
                ));
                continue;
            }
            runnable.push(module.as_ref());
        }

        let module_ids: Vec<String> =
            runnable.iter().map(|module| module.id().to_string()).collect();
        let mut pipeline_authority = self.ctx.run_pipeline_authority(module_ids.clone());
        let mut pipeline_outcomes: Vec<RunProcessorOutcome> = Vec::new();

        // Run typed preprocessing and apply only an authorized module subset.
        if self.hook_runner.has_hooks(crate::engine::hook_runner::HookPoint::PreScan) {
            let pre_scan_data = serde_json::json!({
                "target": self.ctx.target.url.as_str(),
                "profile": self.ctx.config.scan.profile,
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
            for outcome in &execution.outcomes {
                self.ctx
                    .events
                    .publish_durable(ScanEvent::PipelineProcessorOutcome {
                        scan_id: scan_id.clone(),
                        outcome: Box::new(outcome.clone()),
                    })
                    .await;
            }
            pipeline_outcomes.extend(execution.outcomes);
            if let Some(accepted) = execution.accepted_preprocess {
                runnable.retain(|module| web_module_within_preprocess(*module, &accepted));
                pipeline_authority.target = accepted.target;
                pipeline_authority.capabilities = accepted.capabilities;
                pipeline_authority.max_effect = accepted.effect;
                pipeline_authority.credential_use = accepted.credential_use;
            }
        }
        pipeline_authority.modules =
            runnable.iter().map(|module| module.id().to_string()).collect();

        let mut all_findings: Vec<Finding> = Vec::new();
        let mut modules_run: Vec<String> = Vec::new();
        let (recon, scanners): (Vec<_>, Vec<_>) =
            runnable.into_iter().partition(|module| module.category() == ModuleCategory::Recon);

        let batches: [Vec<&dyn ScanModule>; 2] = (recon, scanners).into();
        for batch in batches {
            let outcomes = execute_scan_modules(
                batch,
                &self.ctx,
                &scan_id,
                quiet,
                &executor,
                cancellation,
                self.job_progress.as_ref(),
            )
            .await?;
            for outcome in outcomes {
                let duration_ms = u64::try_from(outcome.duration().as_millis()).unwrap_or(u64::MAX);
                let ModuleExecution { module_id, module_name, result } = outcome.into_output()?;
                match result {
                    Ok(findings) => {
                        for finding in &findings {
                            self.ctx
                                .events
                                .publish_durable(ScanEvent::FindingProduced {
                                    scan_id: scan_id.clone(),
                                    module_id: module_id.clone(),
                                    finding: Box::new(finding.clone()),
                                })
                                .await;
                        }
                        // Process immutable finding snapshots in deterministic executor order.
                        if self
                            .hook_runner
                            .has_hooks(crate::engine::hook_runner::HookPoint::PostModule)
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
                            for outcome in &execution.outcomes {
                                self.ctx
                                    .events
                                    .publish_durable(ScanEvent::PipelineProcessorOutcome {
                                        scan_id: scan_id.clone(),
                                        outcome: Box::new(outcome.clone()),
                                    })
                                    .await;
                            }
                            pipeline_outcomes.extend(execution.outcomes);
                        }

                        self.ctx
                            .events
                            .publish_durable(ScanEvent::ModuleCompleted {
                                scan_id: scan_id.clone(),
                                module_id: module_id.clone(),
                                findings_count: findings.len(),
                                duration_ms,
                            })
                            .await;
                        if let Some(sink) = &self.job_progress {
                            sink.publish(JobProgressUpdate::Completed {
                                module_id: module_id.clone(),
                                findings: findings.clone(),
                            })?;
                        }
                        module_outcomes.push(ModuleOutcome::ran(&module_id, findings.len()));
                        modules_run.push(module_id);
                        all_findings.extend(findings);
                    }
                    Err(error) => {
                        let error = crate::engine::observation::redact_text(&error.to_string());
                        let outcome = module_error_outcome(&self.ctx, &module_id, &error);
                        if outcome.status == ModuleOutcomeStatus::Skipped {
                            self.ctx
                                .events
                                .publish_durable(ScanEvent::ModuleSkipped {
                                    scan_id: scan_id.clone(),
                                    module_id: module_id.clone(),
                                    reason: error.clone(),
                                })
                                .await;
                            if let Some(sink) = &self.job_progress {
                                sink.publish(JobProgressUpdate::Skipped {
                                    module_id: module_id.clone(),
                                })?;
                            }
                        } else {
                            self.ctx
                                .events
                                .publish_durable(ScanEvent::ModuleError {
                                    scan_id: scan_id.clone(),
                                    module_id: module_id.clone(),
                                    error: error.clone(),
                                })
                                .await;
                            if let Some(sink) = &self.job_progress {
                                sink.publish(JobProgressUpdate::Failed {
                                    module_id: module_id.clone(),
                                })?;
                            }
                        }
                        module_outcomes.push(outcome);
                        modules_skipped.push((module_id, error));
                    }
                }
            }
        }

        all_findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));

        // Run reporting processors without changing the scanner result.
        if self.hook_runner.has_hooks(crate::engine::hook_runner::HookPoint::PostScan) {
            let severity_counts = severity_counts(&all_findings);
            let post_scan_data = serde_json::json!({
                "scan_id": &scan_id,
                "target": self.ctx.target.url.as_str(),
                "total_findings": all_findings.len(),
                "summary": {
                    "critical": severity_counts["critical"],
                    "high": severity_counts["high"],
                },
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
            for outcome in &execution.outcomes {
                self.ctx
                    .events
                    .publish_durable(ScanEvent::PipelineProcessorOutcome {
                        scan_id: scan_id.clone(),
                        outcome: Box::new(outcome.clone()),
                    })
                    .await;
            }
            pipeline_outcomes.extend(execution.outcomes);
        }

        ensure_not_cancelled(cancellation)?;
        let pipeline_outcomes = scorchkit_core::normalize_run_outcomes(pipeline_outcomes)
            .map_err(|error| crate::engine::error::ScorchError::Hook(error.to_string()))?;
        let total_duration_ms =
            u64::try_from(scan_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.ctx
            .events
            .publish_durable(ScanEvent::ScanCompleted {
                scan_id: scan_id.clone(),
                total_findings: all_findings.len(),
                duration_ms: total_duration_ms,
            })
            .await;

        Ok(ScanResult::new(
            scan_id,
            self.ctx.target.clone(),
            started_at,
            all_findings,
            modules_run,
            modules_skipped,
        )
        .with_module_outcomes(module_outcomes)
        .with_pipeline_outcomes(pipeline_outcomes)
        .with_adapter_executions(self.ctx.shared_data.adapter_assessments()))
    }

    /// Run all modules with checkpoint support for resume-on-interrupt.
    ///
    /// After each module completes, a checkpoint file is saved. If `resume_from`
    /// is provided, completed modules are skipped and their findings are merged.
    /// The checkpoint file is deleted on successful scan completion.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid execution budgets or a fatal scan error.
    // JUSTIFICATION: Checkpoint logic is a cohesive unit — module loop + checkpoint save + resume display;
    // splitting would scatter the checkpoint lifecycle across multiple functions
    #[allow(clippy::too_many_lines)]
    pub async fn run_with_checkpoint(
        &self,
        quiet: bool,
        checkpoint_path: &std::path::Path,
        resume_from: Option<&super::checkpoint::ScanCheckpoint>,
    ) -> Result<ScanResult> {
        use super::checkpoint;

        let started_at = resume_from.map_or_else(UtcTimestamp::now, |cp| cp.started_at);
        let scan_started = Instant::now();
        let scan_id =
            resume_from.map_or_else(|| Uuid::new_v4().to_string(), |cp| cp.scan_id.clone());
        let _validated_budget = JobExecutor::from_scan_config(&self.ctx.config.scan)?;

        let _audit_log_handle =
            subscribe_audit_log_if_enabled(&self.ctx.config.audit_log, &self.ctx.events);

        self.ctx.events.publish(ScanEvent::ScanStarted {
            scan_id: scan_id.clone(),
            target: self.ctx.target.url.as_str().to_string(),
        });

        // Initialize checkpoint state from resume or fresh
        let mut cp = resume_from.map_or_else(
            || {
                let module_ids: Vec<String> =
                    self.modules.iter().map(|m| m.id().to_string()).collect();
                let config_hash = checkpoint::hash_config(
                    &self.ctx.config.scan.profile,
                    &module_ids,
                    self.ctx.target.url.as_str(),
                );
                checkpoint::ScanCheckpoint::new(
                    &scan_id,
                    self.ctx.target.url.as_str(),
                    &self.ctx.config.scan.profile,
                    config_hash,
                )
            },
            Clone::clone,
        );

        // A trusted Nuclei collection can change between processes. Rerunning the adapter is the
        // fail-closed resume behavior until collection identity is prebound in the checkpoint.
        cp.rerun_module("nuclei");

        let resumed_count = cp.completed_modules.len();
        if progress::has_visible_items(resumed_count, quiet) {
            println!(
                "{} {} module{} already complete from checkpoint",
                "Resuming:".cyan().bold(),
                resumed_count,
                if resumed_count == 1 { "" } else { "s" }
            );
        }

        // Filter to modules that haven't completed yet
        let mut runnable: Vec<&dyn ScanModule> = Vec::new();
        let mut modules_skipped: Vec<(String, String)> = Vec::new();
        let mut terminal_outcomes: Vec<ModuleOutcome> = Vec::new();

        for module in &self.modules {
            if cp.is_completed(module.id()) {
                continue; // Already done in previous run
            }
            if let Some(tool) = missing_configured_tool(&self.ctx, module.as_ref()) {
                publish_missing_adapter_assessment(&self.ctx, module.id(), &tool);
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
                terminal_outcomes.push(ModuleOutcome::skipped(
                    module.id(),
                    ModuleOutcomeReason::MissingTool { tool },
                ));
                continue;
            }
            runnable.push(module.as_ref());
        }

        if progress::is_visible(quiet) {
            let total = runnable.len().saturating_add(resumed_count);
            println!(
                "{} {}/{} module{} remaining",
                "Running".bold(),
                runnable.len(),
                total,
                if runnable.len() == 1 { "" } else { "s" }
            );
            println!();
        }

        // Checkpoint mode intentionally remains serial so each completed module is durable before
        // the next begins. SK-029 owns concurrent partial recovery.
        for module in runnable {
            let module_name = module.name().to_string();
            let module_id = module.id().to_string();
            let spinner =
                progress::is_visible(quiet).then(|| progress::module_spinner(&module_name));

            self.ctx.events.publish(ScanEvent::ModuleStarted {
                scan_id: scan_id.clone(),
                module_id: module_id.clone(),
                module_name: module_name.clone(),
            });
            let module_started = Instant::now();

            let result = module.run(&self.ctx).await;
            let duration_ms =
                u64::try_from(module_started.elapsed().as_millis()).unwrap_or(u64::MAX);

            match result {
                Ok(findings) => {
                    if let Some(pb) = &spinner {
                        progress::finish_success(pb, &module_name, findings.len());
                    }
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
                    cp.record_module(&module_id, &findings);
                    if let Some(assessment) = self.ctx.shared_data.adapter_assessment(&module_id) {
                        cp.record_adapter_assessment(assessment);
                    }
                    // Save checkpoint after each module
                    let _ = checkpoint::save_checkpoint(&cp, checkpoint_path);
                }
                Err(e) => {
                    let err_str = crate::engine::observation::redact_text(&e.to_string());
                    if let Some(pb) = &spinner {
                        progress::finish_error(pb, &module_name, &err_str);
                    }
                    let outcome = module_error_outcome(&self.ctx, &module_id, &err_str);
                    if outcome.status == ModuleOutcomeStatus::Skipped {
                        self.ctx.events.publish(ScanEvent::ModuleSkipped {
                            scan_id: scan_id.clone(),
                            module_id: module_id.clone(),
                            reason: err_str.clone(),
                        });
                    } else {
                        self.ctx.events.publish(ScanEvent::ModuleError {
                            scan_id: scan_id.clone(),
                            module_id: module_id.clone(),
                            error: err_str.clone(),
                        });
                    }
                    terminal_outcomes.push(outcome);
                    modules_skipped.push((module_id, err_str));
                }
            }
        }

        // Scan complete — remove checkpoint file
        checkpoint::remove_checkpoint(checkpoint_path);

        let modules_run = cp.completed_modules.clone();
        let mut module_outcomes = cp.module_outcomes.clone();
        module_outcomes.extend(terminal_outcomes);
        let adapter_executions = merge_adapter_assessments(
            cp.adapter_executions.clone(),
            self.ctx.shared_data.adapter_assessments(),
        );
        let mut all_findings = cp.findings;
        all_findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));

        let total_duration_ms =
            u64::try_from(scan_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.ctx.events.publish(ScanEvent::ScanCompleted {
            scan_id: scan_id.clone(),
            total_findings: all_findings.len(),
            duration_ms: total_duration_ms,
        });

        Ok(ScanResult::new(
            scan_id,
            self.ctx.target.clone(),
            started_at,
            all_findings,
            modules_run,
            modules_skipped,
        )
        .with_module_outcomes(module_outcomes)
        .with_adapter_executions(adapter_executions))
    }

    /// Run modules in two phases: recon first, then scanners/tools.
    ///
    /// This enables inter-module data sharing — recon modules publish
    /// discovered data (URLs, forms, technologies) that scanner modules
    /// consume via `ScanContext::shared_data`.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid execution budgets, caller cancellation, batch deadline, or a
    /// fatal scan error.
    pub async fn run_phased(&mut self, quiet: bool) -> Result<ScanResult> {
        let cancellation = CancellationToken::new();
        self.run_phased_with_cancellation(quiet, &cancellation).await
    }

    /// Run the explicit two-phase DAST mode with caller-controlled cancellation.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid execution budgets, caller cancellation, batch deadline, or a
    /// fatal orchestration failure. Individual module failures remain non-fatal outcomes.
    pub async fn run_phased_with_cancellation(
        &mut self,
        quiet: bool,
        cancellation: &CancellationToken,
    ) -> Result<ScanResult> {
        let started_at = UtcTimestamp::now();
        let scan_started = Instant::now();
        let scan_id = Uuid::new_v4().to_string();
        let executor = JobExecutor::from_scan_config(&self.ctx.config.scan)?;

        let _audit_log_handle =
            subscribe_audit_log_if_enabled(&self.ctx.config.audit_log, &self.ctx.events);

        self.ctx.events.publish(ScanEvent::ScanStarted {
            scan_id: scan_id.clone(),
            target: self.ctx.target.url.as_str().to_string(),
        });

        // Partition modules into recon and non-recon
        let (recon, scanners): (Vec<_>, Vec<_>) = self
            .modules
            .iter()
            .map(std::convert::AsRef::as_ref)
            .partition(|module| module.category() == ModuleCategory::Recon);

        if progress::is_visible(quiet) {
            println!(
                "{} {} recon + {} scanner module{}",
                "Phased scan:".bold(),
                recon.len(),
                scanners.len(),
                if recon.len() + scanners.len() == 1 { "" } else { "s" }
            );
            println!();
        }

        let mut all_findings: Vec<Finding> = Vec::new();
        let mut modules_run: Vec<String> = Vec::new();
        let mut modules_skipped: Vec<(String, String)> = Vec::new();
        let mut module_outcomes: Vec<ModuleOutcome> = Vec::new();

        // Phase 1: Run recon modules
        run_module_batch(
            &recon,
            &self.ctx,
            &scan_id,
            quiet,
            &executor,
            cancellation,
            self.job_progress.as_ref(),
            &mut all_findings,
            &mut modules_run,
            &mut modules_skipped,
            &mut module_outcomes,
        )
        .await?;

        if progress::has_visible_items(scanners.len(), quiet) {
            println!(
                "\n{} Recon complete — shared data available for scanners\n",
                ">>>".cyan().bold()
            );
        }

        // Phase 2: Run scanner/tool modules (can read shared data from recon)
        run_module_batch(
            &scanners,
            &self.ctx,
            &scan_id,
            quiet,
            &executor,
            cancellation,
            self.job_progress.as_ref(),
            &mut all_findings,
            &mut modules_run,
            &mut modules_skipped,
            &mut module_outcomes,
        )
        .await?;

        all_findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));

        ensure_not_cancelled(cancellation)?;
        let total_duration_ms =
            u64::try_from(scan_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.ctx.events.publish(ScanEvent::ScanCompleted {
            scan_id: scan_id.clone(),
            total_findings: all_findings.len(),
            duration_ms: total_duration_ms,
        });

        Ok(ScanResult::new(
            scan_id,
            self.ctx.target.clone(),
            started_at,
            all_findings,
            modules_run,
            modules_skipped,
        )
        .with_module_outcomes(module_outcomes)
        .with_adapter_executions(self.ctx.shared_data.adapter_assessments()))
    }
}

fn finding_snapshots(findings: &[Finding]) -> Vec<FindingSnapshot> {
    findings
        .iter()
        .map(|finding| FindingSnapshot {
            finding_id: finding.canonical_appsec().identity.value,
            module_id: finding.module_id.clone(),
            severity: finding.severity,
            title: crate::engine::observation::redact_text(&finding.title),
            affected_target: crate::engine::observation::redact_text(&finding.affected_target),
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

fn web_module_within_preprocess(
    module: &dyn ScanModule,
    accepted: &scorchkit_core::AcceptedPreprocess,
) -> bool {
    use crate::engine::policy::{Capability, EffectClass};

    if !accepted.modules.contains(module.id())
        || !accepted.capabilities.contains(&Capability::DastScan)
        || (module.requires_external_tool()
            && !accepted.capabilities.contains(&Capability::ExternalTool))
    {
        return false;
    }
    let effect = module.descriptor().adapter.strongest_effect;
    if effect > accepted.effect {
        return false;
    }
    match effect {
        EffectClass::CredentialTest => {
            accepted.credential_use && accepted.capabilities.contains(&Capability::CredentialUse)
        }
        EffectClass::Exploit => accepted.capabilities.contains(&Capability::Exploit),
        EffectClass::Passive | EffectClass::ActiveSafe | EffectClass::Intrusive => true,
    }
}

fn missing_configured_tool(context: &ScanContext, module: &dyn ScanModule) -> Option<String> {
    if !module.requires_external_tool() {
        return None;
    }
    let tool = module.required_tool()?;
    let program = context.config.tools.get_path(tool);
    (!is_tool_available(&program)).then_some(program)
}

fn publish_missing_adapter_assessment(context: &ScanContext, module_id: &str, program: &str) {
    if module_id != "nuclei" {
        return;
    }
    context.shared_data.publish_adapter_assessment(
        AdapterExecutionAssessment::new(module_id).with_gap(
            AdapterExecutionStatus::Incomplete,
            AdapterExecutionGap::new(
                AdapterExecutionGapKind::ConfigurationUnavailable,
                "program",
                format!("configured Nuclei executable is unavailable: {program}"),
            ),
        ),
    );
}

fn module_error_outcome(context: &ScanContext, module_id: &str, message: &str) -> ModuleOutcome {
    if let Some(assessment) = context.shared_data.adapter_assessment(module_id) {
        if assessment.status == AdapterExecutionStatus::Incomplete {
            let gap = assessment.gaps.first();
            return ModuleOutcome::skipped(
                module_id,
                ModuleOutcomeReason::CoverageUnavailable {
                    gap: gap
                        .map_or("adapter_incomplete", |gap| adapter_gap_name(gap.kind))
                        .to_string(),
                    component: gap
                        .map_or_else(|| module_id.to_string(), |gap| gap.component.clone()),
                },
            );
        }
    }
    ModuleOutcome::failed(
        module_id,
        ModuleOutcomeReason::ExecutionFailed { message: message.to_string() },
    )
}

const fn adapter_gap_name(kind: AdapterExecutionGapKind) -> &'static str {
    match kind {
        AdapterExecutionGapKind::ConfigurationUnavailable => "configuration_unavailable",
        AdapterExecutionGapKind::InputRejected => "input_rejected",
        AdapterExecutionGapKind::SignatureRejected => "signature_rejected",
        AdapterExecutionGapKind::UnsupportedCapability => "unsupported_capability",
        AdapterExecutionGapKind::VersionUnsupported => "version_unsupported",
        AdapterExecutionGapKind::ExecutionFailed => "execution_failed",
        AdapterExecutionGapKind::OutputInvalid => "output_invalid",
    }
}

fn merge_adapter_assessments(
    retained: Vec<scorchkit_core::AdapterExecutionAssessment>,
    current: Vec<scorchkit_core::AdapterExecutionAssessment>,
) -> Vec<scorchkit_core::AdapterExecutionAssessment> {
    let mut by_id = std::collections::BTreeMap::new();
    for assessment in retained.into_iter().chain(current) {
        by_id.insert(assessment.adapter_id.clone(), assessment);
    }
    by_id.into_values().collect()
}

struct ModuleExecution {
    module_id: String,
    module_name: String,
    result: Result<Vec<Finding>>,
}

async fn execute_scan_modules<'module>(
    modules: Vec<&'module dyn ScanModule>,
    ctx: &'module ScanContext,
    scan_id: &str,
    quiet: bool,
    executor: &JobExecutor,
    cancellation: &CancellationToken,
    progress_sink: Option<&Arc<dyn JobProgressSink>>,
) -> Result<Vec<JobOutcome<Result<ModuleExecution>>>> {
    let mut jobs = Vec::with_capacity(modules.len());
    for module in modules {
        let scan_id = scan_id.to_string();
        let progress_sink = progress_sink.cloned();
        jobs.push(
            async move {
                let module_name = module.name().to_string();
                let module_id = module.id().to_string();
                if let Some(sink) = &progress_sink {
                    sink.publish(JobProgressUpdate::Started { module_id: module_id.clone() })?;
                }
                let spinner =
                    progress::is_visible(quiet).then(|| progress::module_spinner(&module_name));
                ctx.events
                    .publish_durable(ScanEvent::ModuleStarted {
                        scan_id,
                        module_id: module_id.clone(),
                        module_name: module_name.clone(),
                    })
                    .await;
                let result = module.run(ctx).await;
                match &result {
                    Ok(findings) => {
                        if let Some(spinner) = &spinner {
                            progress::finish_success(spinner, &module_name, findings.len());
                        }
                    }
                    Err(error) => {
                        if let Some(spinner) = &spinner {
                            progress::finish_error(spinner, &module_name, &error.to_string());
                        }
                    }
                }
                Ok(ModuleExecution { module_id, module_name, result })
            }
            .boxed(),
        );
    }
    executor.execute(jobs, cancellation).await
}

/// Run a batch of modules concurrently, collecting findings and status.
// JUSTIFICATION: Mutable result accumulators keep phased result/event commits in one helper call.
#[allow(clippy::too_many_arguments)]
async fn run_module_batch(
    modules: &[&dyn ScanModule],
    ctx: &crate::engine::scan_context::ScanContext,
    scan_id: &str,
    quiet: bool,
    executor: &JobExecutor,
    cancellation: &CancellationToken,
    progress_sink: Option<&Arc<dyn JobProgressSink>>,
    findings: &mut Vec<Finding>,
    modules_run: &mut Vec<String>,
    modules_skipped: &mut Vec<(String, String)>,
    module_outcomes: &mut Vec<ModuleOutcome>,
) -> Result<()> {
    let mut runnable: Vec<&dyn ScanModule> = Vec::new();

    for &module in modules {
        if let Some(tool) = missing_configured_tool(ctx, module) {
            publish_missing_adapter_assessment(ctx, module.id(), &tool);
            if progress::is_visible(quiet) {
                println!(
                    "  {} {} (requires: {})",
                    "SKIP".yellow().bold(),
                    module.name(),
                    tool.dimmed()
                );
            }
            let reason = format!("external tool '{tool}' not found");
            ctx.events.publish(ScanEvent::ModuleSkipped {
                scan_id: scan_id.to_string(),
                module_id: module.id().to_string(),
                reason: reason.clone(),
            });
            if let Some(sink) = progress_sink {
                sink.publish(JobProgressUpdate::Skipped { module_id: module.id().to_string() })?;
            }
            modules_skipped.push((module.id().to_string(), reason));
            module_outcomes.push(ModuleOutcome::skipped(
                module.id(),
                ModuleOutcomeReason::MissingTool { tool },
            ));
            continue;
        }
        runnable.push(module);
    }

    let outcomes =
        execute_scan_modules(runnable, ctx, scan_id, quiet, executor, cancellation, progress_sink)
            .await?;
    for outcome in outcomes {
        let duration_ms = u64::try_from(outcome.duration().as_millis()).unwrap_or(u64::MAX);
        let ModuleExecution { module_id, result, .. } = outcome.into_output()?;

        match result {
            Ok(found) => {
                for finding in &found {
                    ctx.events.publish(ScanEvent::FindingProduced {
                        scan_id: scan_id.to_string(),
                        module_id: module_id.clone(),
                        finding: Box::new(finding.clone()),
                    });
                }
                ctx.events.publish(ScanEvent::ModuleCompleted {
                    scan_id: scan_id.to_string(),
                    module_id: module_id.clone(),
                    findings_count: found.len(),
                    duration_ms,
                });
                if let Some(sink) = progress_sink {
                    sink.publish(JobProgressUpdate::Completed {
                        module_id: module_id.clone(),
                        findings: found.clone(),
                    })?;
                }
                module_outcomes.push(ModuleOutcome::ran(&module_id, found.len()));
                modules_run.push(module_id);
                findings.extend(found);
            }
            Err(e) => {
                let err_str = crate::engine::observation::redact_text(&e.to_string());
                let outcome = module_error_outcome(ctx, &module_id, &err_str);
                if outcome.status == ModuleOutcomeStatus::Skipped {
                    ctx.events.publish(ScanEvent::ModuleSkipped {
                        scan_id: scan_id.to_string(),
                        module_id: module_id.clone(),
                        reason: err_str.clone(),
                    });
                    if let Some(sink) = progress_sink {
                        sink.publish(JobProgressUpdate::Skipped { module_id: module_id.clone() })?;
                    }
                } else {
                    ctx.events.publish(ScanEvent::ModuleError {
                        scan_id: scan_id.to_string(),
                        module_id: module_id.clone(),
                        error: err_str.clone(),
                    });
                    if let Some(sink) = progress_sink {
                        sink.publish(JobProgressUpdate::Failed { module_id: module_id.clone() })?;
                    }
                }
                module_outcomes.push(outcome);
                modules_skipped.push((module_id, err_str));
            }
        }
    }

    Ok(())
}

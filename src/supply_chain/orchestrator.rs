//! Ordered offline application supply-chain execution.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use scorchkit_code::SupplyChainProfile;
use scorchkit_core::{
    ModuleOutcome, ModuleOutcomeReason, ProviderSnapshot, ProviderSnapshotState, SbomArtifact,
    SupplyChainAssessment, SupplyChainCoverageGap, SupplyChainGapKind, SupplyChainPhase,
    SupplyChainTarget, SupplyChainTargetKind,
};
use time::OffsetDateTime;

use crate::engine::audit_log::subscribe_audit_log_if_enabled;
use crate::engine::code_context::CodeContext;
use crate::engine::error::{Result, ScorchError};
use crate::engine::events::ScanEvent;
use crate::engine::finding::Finding;
use crate::runner::subprocess::is_tool_available;
use crate::runner::subprocess::ToolInvocation;

use super::adapters::{
    grype_config, grype_invocation, osv_config, osv_invocation, parse_grype_report,
    parse_osv_report, parse_trivy_report, syft_config, syft_invocation, trivy_config,
    trivy_invocation, version_output_matches, SupplyChainToolReport,
};
use super::cache::SupplyChainSnapshotStore;
use super::schema::{validate_cyclonedx_1_6, ValidatedSbom};
use super::target::discover_supported_lockfiles;

pub const SYFT_VERSION: &str = "1.50.0";
pub const OSV_SCANNER_VERSION: &str = "2.3.8";
pub const GRYPE_VERSION: &str = "0.116.1";
pub const TRIVY_VERSION: &str = "0.74.0";

/// Durable owner-only workspace containing exact per-run evidence and configuration.
#[derive(Debug, Clone)]
pub struct SupplyChainRunWorkspace {
    path: PathBuf,
}

impl SupplyChainRunWorkspace {
    /// Create a fresh durable run directory under an already authorized local-state root.
    pub fn create(cache_root: &Path) -> Result<Self> {
        let canonical_root = cache_root.canonicalize()?;
        let runs = canonical_root.join("runs");
        match fs::symlink_metadata(&runs) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(ScorchError::Config(
                    "supply-chain run root must be a real directory".to_string(),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_private_directory(&runs)?;
            }
            Err(error) => return Err(error.into()),
        }
        let canonical_runs = runs.canonicalize()?;
        if canonical_runs != runs || !canonical_runs.starts_with(&canonical_root) {
            return Err(ScorchError::Config(
                "supply-chain run root escaped the authorized cache root".to_string(),
            ));
        }
        let path = canonical_runs.join(format!("scan-{}", uuid::Uuid::new_v4()));
        create_private_directory(&path)?;
        for directory in ["home", "cache", "config", "tmp"] {
            create_private_directory(&path.join(directory))?;
        }
        Ok(Self { path })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

/// Compatibility output plus the canonical supply-chain assessment.
#[derive(Debug)]
pub struct SupplyChainRun {
    pub assessment: SupplyChainAssessment,
    pub findings: Vec<Finding>,
    pub modules_run: Vec<String>,
    pub modules_skipped: Vec<(String, String)>,
    pub module_outcomes: Vec<ModuleOutcome>,
}

impl SupplyChainRun {
    fn new(target: SupplyChainTarget) -> Self {
        Self {
            assessment: SupplyChainAssessment::new(target),
            findings: Vec::new(),
            modules_run: Vec::new(),
            modules_skipped: Vec::new(),
            module_outcomes: Vec::new(),
        }
    }

    fn completed(&mut self, module: &str, report: SupplyChainToolReport) {
        let finding_count = report.findings.len();
        self.findings.extend(report.findings);
        self.assessment.observations.extend(report.observations);
        self.modules_run.push(module.to_string());
        self.module_outcomes.push(ModuleOutcome::ran(module, finding_count));
    }

    fn completed_producer(&mut self, module: &str) {
        self.modules_run.push(module.to_string());
        self.module_outcomes.push(ModuleOutcome::ran(module, 0));
    }

    fn gap(
        &mut self,
        module: &str,
        phase: SupplyChainPhase,
        kind: SupplyChainGapKind,
        detail: impl AsRef<str>,
    ) {
        let detail = scorchkit_core::observation::redact_text(detail.as_ref());
        self.assessment.record_gap(SupplyChainCoverageGap::new(
            phase,
            kind,
            Some(module.to_string()),
            &detail,
        ));
        self.modules_skipped.push((module.to_string(), detail.clone()));
        if kind.is_degraded() {
            self.module_outcomes.push(ModuleOutcome::failed(
                module,
                ModuleOutcomeReason::ExecutionFailed { message: detail },
            ));
        } else {
            self.module_outcomes.push(ModuleOutcome::skipped(
                module,
                ModuleOutcomeReason::CoverageUnavailable {
                    gap: kind.as_str().to_string(),
                    component: module.to_string(),
                },
            ));
        }
    }
}

/// Explicit producer/consumer orchestrator. It is intentionally separate from `CodeOrchestrator`.
#[derive(Debug)]
pub struct SupplyChainOrchestrator {
    context: CodeContext,
    target: SupplyChainTarget,
    profile: SupplyChainProfile,
    workspace: SupplyChainRunWorkspace,
    snapshots: SupplyChainSnapshotStore,
}

impl SupplyChainOrchestrator {
    #[must_use]
    pub const fn new(
        context: CodeContext,
        target: SupplyChainTarget,
        profile: SupplyChainProfile,
        workspace: SupplyChainRunWorkspace,
        snapshots: SupplyChainSnapshotStore,
    ) -> Self {
        Self { context, target, profile, workspace, snapshots }
    }

    /// Execute selected phases in dependency order and retain partial evidence with exact gaps.
    pub async fn run(self) -> SupplyChainRun {
        let scan_started = Instant::now();
        let scan_id = uuid::Uuid::new_v4().to_string();
        let _audit_log_handle =
            subscribe_audit_log_if_enabled(&self.context.config.audit_log, &self.context.events);
        self.context.events.publish(ScanEvent::ScanStarted {
            scan_id: scan_id.clone(),
            target: self.target.canonical_path.display().to_string(),
        });
        let mut run = SupplyChainRun::new(self.target.clone());
        let revision = target_revision(&self.target);
        let now = OffsetDateTime::now_utc();

        if self.target.kind == SupplyChainTargetKind::SourceDirectory {
            self.run_osv(&mut run, &revision, now).await;
        } else if self.profile == SupplyChainProfile::Quick {
            run.gap(
                "osv-scanner",
                SupplyChainPhase::SourceDiscovery,
                SupplyChainGapKind::UnsupportedTarget,
                "the quick supply-chain profile requires a source directory",
            );
        }

        if self.profile.requires_sbom() {
            let validated_sbom = self.produce_or_import_sbom(&mut run).await;
            if let Some(sbom) = validated_sbom.as_ref() {
                self.run_grype(&mut run, &revision, sbom, now).await;
                if self.profile.requires_secondary_consumer() {
                    self.run_trivy(&mut run, &revision, sbom, now).await;
                }
            } else {
                run.gap(
                    "grype",
                    SupplyChainPhase::ArtifactVulnerabilityScan,
                    SupplyChainGapKind::UpstreamUnavailable,
                    "verified CycloneDX SBOM was unavailable",
                );
                if self.profile.requires_secondary_consumer() {
                    run.gap(
                        "trivy",
                        SupplyChainPhase::ArtifactVulnerabilityScan,
                        SupplyChainGapKind::UpstreamUnavailable,
                        "verified CycloneDX SBOM was unavailable",
                    );
                }
            }
        }

        run.assessment.correlate();
        run.assessment.refresh_coverage_status();
        self.context.events.publish(ScanEvent::ScanCompleted {
            scan_id,
            total_findings: run.findings.len(),
            duration_ms: u64::try_from(scan_started.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
        run
    }

    async fn run_osv(&self, run: &mut SupplyChainRun, revision: &str, now: OffsetDateTime) {
        let lockfiles = match discover_supported_lockfiles(&self.target.canonical_path) {
            Ok(lockfiles) if !lockfiles.is_empty() => lockfiles,
            Ok(_) => {
                run.gap(
                    "osv-scanner",
                    SupplyChainPhase::SourceDiscovery,
                    SupplyChainGapKind::NoSupportedManifest,
                    "no supported lockfile was found",
                );
                return;
            }
            Err(error) => {
                run.gap(
                    "osv-scanner",
                    SupplyChainPhase::SourceDiscovery,
                    SupplyChainGapKind::OutputInvalid,
                    error.to_string(),
                );
                return;
            }
        };
        let program = self.context.config.tools.get_path("osv-scanner");
        if !is_tool_available(&program) {
            run.gap(
                "osv-scanner",
                SupplyChainPhase::SourceDependencyScan,
                SupplyChainGapKind::MissingTool,
                "OSV-Scanner executable is unavailable",
            );
            return;
        }
        let snapshot = self.snapshots.status(
            "osv",
            now,
            self.context.config.supply_chain.osv_maximum_age_seconds,
        );
        if !ready_snapshot(run, "osv-scanner", SupplyChainPhase::SourceDependencyScan, &snapshot) {
            return;
        }
        if let Err(error) =
            verify_pinned_tool(&self.context, &program, OSV_SCANNER_VERSION, self.workspace.path())
                .await
        {
            run.gap(
                "osv-scanner",
                SupplyChainPhase::SourceDependencyScan,
                SupplyChainGapKind::IncompatibleToolVersion,
                error.to_string(),
            );
            return;
        }
        let config_path = self.workspace.file("osv-config.toml");
        if let Err(error) = write_owned(&config_path, osv_config().as_bytes()) {
            run.gap(
                "osv-scanner",
                SupplyChainPhase::SourceDependencyScan,
                SupplyChainGapKind::ArtifactUnavailable,
                error.to_string(),
            );
            return;
        }
        let invocation = osv_invocation(
            &program,
            &lockfiles,
            &config_path,
            &snapshot.consumer_path,
            self.workspace.path(),
            self.context.config.supply_chain.artifact_limit_bytes,
        );
        match self.context.run_invocation(invocation).await {
            Ok(output) => {
                let evidence_path = self.workspace.file("osv-report.json");
                let parsed = write_owned(&evidence_path, output.stdout.as_bytes()).and_then(|()| {
                    parse_osv_report(
                        output.stdout.as_bytes(),
                        &evidence_path,
                        revision,
                        OSV_SCANNER_VERSION,
                        &snapshot.snapshot_id,
                    )
                });
                match parsed {
                    Ok(report) => run.completed("osv-scanner", report),
                    Err(error) => run.gap(
                        "osv-scanner",
                        SupplyChainPhase::SourceDependencyScan,
                        SupplyChainGapKind::OutputInvalid,
                        error.to_string(),
                    ),
                }
            }
            Err(error) => run.gap(
                "osv-scanner",
                SupplyChainPhase::SourceDependencyScan,
                SupplyChainGapKind::ConsumerFailed,
                error.to_string(),
            ),
        }
    }

    // JUSTIFICATION: SBOM production and import share one atomic evidence-acceptance boundary;
    // extraction would split validation, canonical persistence, and coverage recording.
    #[allow(clippy::too_many_lines)]
    async fn produce_or_import_sbom(&self, run: &mut SupplyChainRun) -> Option<ValidatedSbom> {
        let owned_path = self.workspace.file("application.cdx.json");
        let maximum = self.context.config.supply_chain.artifact_limit_bytes;
        let (validated, producer, producer_version) =
            if self.target.kind == SupplyChainTargetKind::CycloneDxSbom {
                let bytes = match read_bounded(&self.target.canonical_path, maximum) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        run.gap(
                            "cyclonedx-import",
                            SupplyChainPhase::SbomValidation,
                            SupplyChainGapKind::ArtifactUnavailable,
                            error.to_string(),
                        );
                        return None;
                    }
                };
                match validate_cyclonedx_1_6(&bytes, maximum) {
                    Ok(validated) => (validated, "supplied".to_string(), "1.6".to_string()),
                    Err(error) => {
                        run.gap(
                            "cyclonedx-import",
                            SupplyChainPhase::SbomValidation,
                            SupplyChainGapKind::OutputInvalid,
                            error.to_string(),
                        );
                        return None;
                    }
                }
            } else {
                let program = self.context.config.tools.get_path("syft");
                if !is_tool_available(&program) {
                    run.gap(
                        "syft",
                        SupplyChainPhase::SbomProduction,
                        SupplyChainGapKind::MissingTool,
                        "Syft executable is unavailable",
                    );
                    return None;
                }
                if let Err(error) =
                    verify_pinned_tool(&self.context, &program, SYFT_VERSION, self.workspace.path())
                        .await
                {
                    run.gap(
                        "syft",
                        SupplyChainPhase::SbomProduction,
                        SupplyChainGapKind::IncompatibleToolVersion,
                        error.to_string(),
                    );
                    return None;
                }
                let config_path = self.workspace.file("syft-config.yaml");
                if let Err(error) = write_owned(&config_path, syft_config().as_bytes()) {
                    run.gap(
                        "syft",
                        SupplyChainPhase::SbomProduction,
                        SupplyChainGapKind::ArtifactUnavailable,
                        error.to_string(),
                    );
                    return None;
                }
                let invocation = match syft_invocation(
                    &program,
                    &self.target,
                    &config_path,
                    self.workspace.path(),
                    maximum,
                ) {
                    Ok(invocation) => invocation,
                    Err(error) => {
                        run.gap(
                            "syft",
                            SupplyChainPhase::SbomProduction,
                            SupplyChainGapKind::ProducerFailed,
                            error.to_string(),
                        );
                        return None;
                    }
                };
                let output = match self.context.run_invocation(invocation).await {
                    Ok(output) => output,
                    Err(error) => {
                        run.gap(
                            "syft",
                            SupplyChainPhase::SbomProduction,
                            SupplyChainGapKind::ProducerFailed,
                            error.to_string(),
                        );
                        return None;
                    }
                };
                let bytes = output.stdout.into_bytes();
                if let Err(error) = write_owned(&owned_path, &bytes) {
                    run.gap(
                        "syft",
                        SupplyChainPhase::SbomValidation,
                        SupplyChainGapKind::ArtifactUnavailable,
                        error.to_string(),
                    );
                    return None;
                }
                match validate_cyclonedx_1_6(&bytes, maximum) {
                    Ok(validated) => (validated, "syft".to_string(), SYFT_VERSION.to_string()),
                    Err(error) => {
                        run.gap(
                            "syft",
                            SupplyChainPhase::SbomValidation,
                            SupplyChainGapKind::OutputInvalid,
                            error.to_string(),
                        );
                        return None;
                    }
                }
            };

        let producer_module = if self.target.kind == SupplyChainTargetKind::CycloneDxSbom {
            if let Err(error) = write_owned(&owned_path, validated.bytes()) {
                run.gap(
                    "cyclonedx-import",
                    SupplyChainPhase::SbomValidation,
                    SupplyChainGapKind::ArtifactUnavailable,
                    error.to_string(),
                );
                return None;
            }
            "cyclonedx-import"
        } else {
            "syft"
        };
        let produced_at = match super::record_now() {
            Ok(timestamp) => timestamp,
            Err(error) => {
                run.gap(
                    producer_module,
                    SupplyChainPhase::SbomValidation,
                    SupplyChainGapKind::ArtifactUnavailable,
                    error.to_string(),
                );
                return None;
            }
        };
        run.completed_producer(producer_module);
        run.assessment.sbom = Some(SbomArtifact {
            canonical_path: owned_path,
            sha256: validated.sha256().to_string(),
            size_bytes: u64::try_from(validated.bytes().len()).unwrap_or(u64::MAX),
            format: "CycloneDX JSON".to_string(),
            specification_version: validated.document()["specVersion"]
                .as_str()
                .unwrap_or("1.6")
                .to_string(),
            producer,
            producer_version,
            produced_at,
        });
        Some(validated)
    }

    // JUSTIFICATION: One consumer lifecycle owns authorization, snapshot verification, execution,
    // parsing, and typed coverage so partial success cannot escape as complete evidence.
    #[allow(clippy::too_many_lines)]
    async fn run_grype(
        &self,
        run: &mut SupplyChainRun,
        revision: &str,
        sbom: &ValidatedSbom,
        now: OffsetDateTime,
    ) {
        let program = self.context.config.tools.get_path("grype");
        if !is_tool_available(&program) {
            run.gap(
                "grype",
                SupplyChainPhase::ArtifactVulnerabilityScan,
                SupplyChainGapKind::MissingTool,
                "Grype executable is unavailable",
            );
            return;
        }
        let snapshot = self.snapshots.status(
            "grype",
            now,
            self.context.config.supply_chain.grype_maximum_age_seconds,
        );
        if !ready_snapshot(run, "grype", SupplyChainPhase::ArtifactVulnerabilityScan, &snapshot) {
            return;
        }
        if let Err(error) =
            verify_pinned_tool(&self.context, &program, GRYPE_VERSION, self.workspace.path()).await
        {
            run.gap(
                "grype",
                SupplyChainPhase::ArtifactVulnerabilityScan,
                SupplyChainGapKind::IncompatibleToolVersion,
                error.to_string(),
            );
            return;
        }
        let config = match grype_config(
            &snapshot.consumer_path,
            self.context.config.supply_chain.grype_maximum_age_seconds,
        ) {
            Ok(config) => config,
            Err(error) => {
                run.gap(
                    "grype",
                    SupplyChainPhase::ArtifactVulnerabilityScan,
                    SupplyChainGapKind::ArtifactUnavailable,
                    error.to_string(),
                );
                return;
            }
        };
        let config_path = self.workspace.file("grype-config.yaml");
        if let Err(error) = write_owned(&config_path, config.as_bytes()) {
            run.gap(
                "grype",
                SupplyChainPhase::ArtifactVulnerabilityScan,
                SupplyChainGapKind::ArtifactUnavailable,
                error.to_string(),
            );
            return;
        }
        let Some(sbom_path) =
            run.assessment.sbom.as_ref().map(|artifact| artifact.canonical_path.clone())
        else {
            return;
        };
        let invocation = grype_invocation(
            &program,
            &sbom_path,
            &config_path,
            self.workspace.path(),
            self.context.config.supply_chain.artifact_limit_bytes,
        );
        match self.context.run_invocation(invocation).await {
            Ok(output) => {
                if !sbom_unchanged(
                    &sbom_path,
                    sbom,
                    self.context.config.supply_chain.artifact_limit_bytes,
                ) {
                    run.gap(
                        "grype",
                        SupplyChainPhase::ArtifactVulnerabilityScan,
                        SupplyChainGapKind::ArtifactUnavailable,
                        "verified SBOM changed during Grype consumption",
                    );
                    return;
                }
                let evidence_path = self.workspace.file("grype-report.json");
                let parsed = write_owned(&evidence_path, output.stdout.as_bytes()).and_then(|()| {
                    parse_grype_report(
                        output.stdout.as_bytes(),
                        &evidence_path,
                        revision,
                        GRYPE_VERSION,
                        &snapshot.snapshot_id,
                    )
                });
                match parsed {
                    Ok(report) => run.completed("grype", report),
                    Err(error) => run.gap(
                        "grype",
                        SupplyChainPhase::ArtifactVulnerabilityScan,
                        SupplyChainGapKind::OutputInvalid,
                        error.to_string(),
                    ),
                }
            }
            Err(error) => run.gap(
                "grype",
                SupplyChainPhase::ArtifactVulnerabilityScan,
                SupplyChainGapKind::ConsumerFailed,
                error.to_string(),
            ),
        }
    }

    // JUSTIFICATION: One consumer lifecycle owns authorization, snapshot verification, execution,
    // parsing, and typed coverage so partial success cannot escape as complete evidence.
    #[allow(clippy::too_many_lines)]
    async fn run_trivy(
        &self,
        run: &mut SupplyChainRun,
        revision: &str,
        sbom: &ValidatedSbom,
        now: OffsetDateTime,
    ) {
        let program = self.context.config.tools.get_path("trivy");
        if !is_tool_available(&program) {
            run.gap(
                "trivy",
                SupplyChainPhase::ArtifactVulnerabilityScan,
                SupplyChainGapKind::MissingTool,
                "Trivy executable is unavailable",
            );
            return;
        }
        let snapshot = self.snapshots.status(
            "trivy",
            now,
            self.context.config.supply_chain.trivy_maximum_age_seconds,
        );
        if !ready_snapshot(run, "trivy", SupplyChainPhase::ArtifactVulnerabilityScan, &snapshot) {
            return;
        }
        if let Err(error) =
            verify_pinned_tool(&self.context, &program, TRIVY_VERSION, self.workspace.path()).await
        {
            run.gap(
                "trivy",
                SupplyChainPhase::ArtifactVulnerabilityScan,
                SupplyChainGapKind::IncompatibleToolVersion,
                error.to_string(),
            );
            return;
        }
        let config = match trivy_config(&snapshot.consumer_path) {
            Ok(config) => config,
            Err(error) => {
                run.gap(
                    "trivy",
                    SupplyChainPhase::ArtifactVulnerabilityScan,
                    SupplyChainGapKind::ArtifactUnavailable,
                    error.to_string(),
                );
                return;
            }
        };
        let config_path = self.workspace.file("trivy-config.yaml");
        let ignore_path = self.workspace.file("trivy-ignore");
        if let Err(error) = write_owned(&config_path, config.as_bytes())
            .and_then(|()| write_owned(&ignore_path, b""))
        {
            run.gap(
                "trivy",
                SupplyChainPhase::ArtifactVulnerabilityScan,
                SupplyChainGapKind::ArtifactUnavailable,
                error.to_string(),
            );
            return;
        }
        let Some(sbom_path) =
            run.assessment.sbom.as_ref().map(|artifact| artifact.canonical_path.clone())
        else {
            return;
        };
        let output_path = self.workspace.file("trivy-report.json");
        let invocation = trivy_invocation(
            &program,
            &sbom_path,
            &config_path,
            &snapshot.consumer_path,
            &ignore_path,
            self.workspace.path(),
            self.context.config.supply_chain.artifact_limit_bytes,
        );
        match self.context.run_invocation(invocation).await {
            Ok(output) => {
                if !sbom_unchanged(
                    &sbom_path,
                    sbom,
                    self.context.config.supply_chain.artifact_limit_bytes,
                ) {
                    run.gap(
                        "trivy",
                        SupplyChainPhase::ArtifactVulnerabilityScan,
                        SupplyChainGapKind::ArtifactUnavailable,
                        "verified SBOM changed during Trivy consumption",
                    );
                    return;
                }
                let bytes = output.stdout.into_bytes();
                let parsed = write_owned(&output_path, &bytes).and_then(|()| {
                    parse_trivy_report(
                        &bytes,
                        &output_path,
                        revision,
                        TRIVY_VERSION,
                        &snapshot.snapshot_id,
                    )
                });
                match parsed {
                    Ok(report) => run.completed("trivy", report),
                    Err(error) => run.gap(
                        "trivy",
                        SupplyChainPhase::ArtifactVulnerabilityScan,
                        SupplyChainGapKind::OutputInvalid,
                        error.to_string(),
                    ),
                }
            }
            Err(error) => run.gap(
                "trivy",
                SupplyChainPhase::ArtifactVulnerabilityScan,
                SupplyChainGapKind::ConsumerFailed,
                error.to_string(),
            ),
        }
    }
}

async fn verify_pinned_tool(
    context: &CodeContext,
    program: &str,
    expected_version: &str,
    workspace: &Path,
) -> Result<()> {
    let invocation = ToolInvocation::strict_owned(
        program,
        vec!["--version".to_string()],
        Duration::from_secs(10),
    )
    .with_clean_environment()
    .with_environment("HOME", workspace.join("home").display().to_string())
    .with_environment("XDG_CACHE_HOME", workspace.join("cache").display().to_string())
    .with_environment("XDG_CONFIG_HOME", workspace.join("config").display().to_string())
    .with_environment("TMPDIR", workspace.join("tmp").display().to_string())
    .with_working_directory(workspace)
    .with_output_limit(16 * 1024);
    let output = context.run_invocation(invocation).await?;
    if version_output_matches(&output.stdout, &output.stderr, expected_version) {
        Ok(())
    } else {
        Err(ScorchError::Config(format!(
            "tool version does not match the pinned {expected_version} contract"
        )))
    }
}

fn ready_snapshot(
    run: &mut SupplyChainRun,
    module: &str,
    phase: SupplyChainPhase,
    snapshot: &ProviderSnapshot,
) -> bool {
    run.assessment.provider_snapshots.push(snapshot.clone());
    let kind = match snapshot.state {
        ProviderSnapshotState::Ready => return true,
        ProviderSnapshotState::Missing => SupplyChainGapKind::MissingProviderSnapshot,
        ProviderSnapshotState::Stale => SupplyChainGapKind::StaleProviderSnapshot,
        ProviderSnapshotState::Invalid => SupplyChainGapKind::InvalidProviderSnapshot,
    };
    run.gap(
        module,
        phase,
        kind,
        snapshot.validation_error.as_deref().unwrap_or("provider snapshot is not ready"),
    );
    false
}

fn target_revision(target: &SupplyChainTarget) -> String {
    target
        .revision
        .clone()
        .or_else(|| target.sha256.clone())
        .unwrap_or_else(|| format!("unversioned:{}", target.canonical_path.display()))
}

fn sbom_unchanged(path: &Path, expected: &ValidatedSbom, maximum_bytes: usize) -> bool {
    read_bounded(path, maximum_bytes)
        .is_ok_and(|bytes| scorchkit_core::sha256_hex(&bytes) == expected.sha256())
}

fn read_bounded(path: &Path, maximum_bytes: usize) -> Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let read_limit = u64::try_from(maximum_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let mut bytes = Vec::with_capacity(maximum_bytes.min(64 * 1024));
    Read::by_ref(&mut file).take(read_limit).read_to_end(&mut bytes)?;
    if bytes.len() > maximum_bytes {
        return Err(ScorchError::ToolOutputLimit {
            tool: "supply-chain-artifact".to_string(),
            stream: "artifact",
            limit_bytes: maximum_bytes,
        });
    }
    Ok(bytes)
}

fn write_owned(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn create_private_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

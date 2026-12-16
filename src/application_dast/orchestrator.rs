use std::time::Duration;

use scorchkit_core::events::ScanEvent;
use scorchkit_core::{
    ApplicationDastAssessment, ApplicationDastAuthenticationState, ApplicationDastCoverageGap,
    ApplicationDastGapKind, ApplicationDastPersonaAssessment, ApplicationDastPhase,
    ApplicationDastPhaseOutcome, ApplicationDastPhaseStatus, ModuleOutcome, Result, ScanResult,
    ScorchError,
};
use scorchkit_time::UtcTimestamp;

use crate::engine::scan_context::ScanContext;
use crate::runner::subprocess::{resolve_tool_path, ArtifactBudget, ToolInvocation};

use super::parser::{parse_persona_run, PersonaRunInput};
use super::plan::{compile_plan, ResolvedPersona, ZAP_VERSION};
use super::request::ApplicationDastRequest;
use super::schema::ValidatedDastSchema;
use super::workspace::DastWorkspace;

pub struct ApplicationDastOrchestrator {
    context: ScanContext,
    request: ApplicationDastRequest,
    schemas: Vec<ValidatedDastSchema>,
    personas: Vec<ResolvedPersona>,
}

struct PersonaRunFailure {
    error: ScorchError,
    plan_sha256: Option<String>,
}

impl PersonaRunFailure {
    const fn with_plan(error: ScorchError, plan_sha256: String) -> Self {
        Self { error, plan_sha256: Some(plan_sha256) }
    }
}

impl From<ScorchError> for PersonaRunFailure {
    fn from(error: ScorchError) -> Self {
        Self { error, plan_sha256: None }
    }
}

impl ApplicationDastOrchestrator {
    pub(crate) const fn new(
        context: ScanContext,
        request: ApplicationDastRequest,
        schemas: Vec<ValidatedDastSchema>,
        personas: Vec<ResolvedPersona>,
    ) -> Self {
        Self { context, request, schemas, personas }
    }

    pub(crate) async fn run(self) -> Result<ScanResult> {
        let run_started = std::time::Instant::now();
        let started_at = UtcTimestamp::now();
        let scan_id = uuid::Uuid::new_v4().to_string();
        self.context.events.publish(ScanEvent::ScanStarted {
            scan_id: scan_id.clone(),
            target: self.context.target.url.to_string(),
        });
        self.context.events.publish(ScanEvent::ModuleStarted {
            scan_id: scan_id.clone(),
            module_id: "application-dast".to_string(),
            module_name: "Authenticated schema-driven application DAST".to_string(),
        });
        let mut assessment =
            ApplicationDastAssessment::new(self.context.target.url.as_str(), self.request.profile);
        assessment.zap_version = ZAP_VERSION.to_string();
        assessment.schemas = self.schemas.iter().map(|schema| schema.identity.clone()).collect();
        let mut findings = Vec::new();

        for persona in &self.personas {
            match self.run_persona(persona).await {
                Ok(parsed) => {
                    findings.extend(parsed.findings);
                    assessment.personas.push(parsed.assessment);
                    for gap in parsed.gaps {
                        assessment.record_gap(gap);
                    }
                }
                Err(failure) => {
                    record_persona_failure(&mut assessment, persona, &failure);
                    self.context.events.publish(ScanEvent::Custom {
                        kind: "application-dast.persona-failed".to_string(),
                        data: serde_json::json!({
                            "scan_id": scan_id.clone(),
                            "persona": persona.id.clone(),
                            "error": persona.redact_known_secrets(&failure.error.to_string()),
                        }),
                    });
                }
            }
        }
        assessment.refresh_coverage_status();
        let finding_count = findings.len();
        for finding in &findings {
            self.context.events.publish(ScanEvent::FindingProduced {
                scan_id: scan_id.clone(),
                module_id: "application-dast".to_string(),
                finding: Box::new(finding.clone()),
            });
        }
        self.context.events.publish(ScanEvent::ModuleCompleted {
            scan_id: scan_id.clone(),
            module_id: "application-dast".to_string(),
            findings_count: finding_count,
            duration_ms: u64::try_from(run_started.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
        self.context.events.publish(ScanEvent::ScanCompleted {
            scan_id: scan_id.clone(),
            total_findings: finding_count,
            duration_ms: u64::try_from(run_started.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
        Ok(ScanResult::new(
            scan_id,
            self.context.target.clone(),
            started_at,
            findings,
            vec!["application-dast".to_string()],
            Vec::new(),
        )
        .with_module_outcomes(vec![ModuleOutcome::ran("application-dast", finding_count)])
        .with_application_dast(assessment))
    }

    async fn run_persona(
        &self,
        persona: &ResolvedPersona,
    ) -> std::result::Result<super::parser::ParsedPersonaRun, PersonaRunFailure> {
        let workspace = DastWorkspace::create()?;
        let schema_paths = workspace.copy_schemas(&self.schemas)?;
        let plan = compile_plan(
            &self.context.target.url,
            self.request.profile,
            persona,
            &self.schemas,
            &schema_paths,
            &self.context.config.dast,
        )?;
        let plan_sha256 = plan.sha256.clone();
        let outcome: Result<super::parser::ParsedPersonaRun> = async {
            let plan_path = workspace.write_plan(&plan.bytes)?;
            let program = self.context.config.tools.get_path("zap.sh");
            let mut environment = persona.environment(&self.context.target.url);
            if matches!(persona.kind, super::plan::ResolvedPersonaKind::Browser { .. }) {
                let (driver, property) = match self.context.config.dast.browser_id.as_str() {
                    "chrome-headless" => (
                        self.context.config.tools.get_path("chromedriver"),
                        "webdriver.chrome.driver",
                    ),
                    "firefox-headless" => (
                        self.context.config.tools.get_path("geckodriver"),
                        "webdriver.gecko.driver",
                    ),
                    _ => {
                        return Err(ScorchError::Config(
                            "application DAST browser driver is not supported".to_string(),
                        ));
                    }
                };
                let driver = resolve_tool_path(&driver)?;
                let driver = driver.to_str().ok_or_else(|| {
                    ScorchError::Config(
                        "application DAST browser driver path is not valid UTF-8".to_string(),
                    )
                })?;
                if driver.chars().any(char::is_whitespace) {
                    return Err(ScorchError::Config(
                        "application DAST browser driver path cannot contain whitespace"
                            .to_string(),
                    ));
                }
                environment
                    .insert("JAVA_TOOL_OPTIONS".to_string(), format!("-D{property}={driver}"));
            }
            let version = version_invocation(&program, &workspace, &self.context.config.dast);
            let version_output = self.context.run_invocation(version).await?;
            if exact_zap_version(&version_output.stdout) != Some(ZAP_VERSION) {
                return Err(ScorchError::Config(format!(
                    "OWASP ZAP version mismatch: required {ZAP_VERSION}; the launcher did not emit that exact standalone version"
                )));
            }
            let proxy_port = available_loopback_port()?;
            let invocation = base_invocation(
                &program,
                vec![
                    "-dir".to_string(),
                    workspace.home().display().to_string(),
                    "-host".to_string(),
                    "127.0.0.1".to_string(),
                    "-port".to_string(),
                    proxy_port.to_string(),
                    "-cmd".to_string(),
                    "-config".to_string(),
                    "autoupdate.checkOnStart=false".to_string(),
                    "-config".to_string(),
                    "autoupdate.downloadNewRelease=false".to_string(),
                    "-config".to_string(),
                    "autoupdate.installAddonUpdates=false".to_string(),
                    "-autorun".to_string(),
                    plan_path.display().to_string(),
                ],
                &workspace,
                &self.context.config.dast,
                &environment,
                &[0, 2],
                Duration::from_secs(self.context.config.dast.timeout_seconds),
            );
            let output = self.context.run_invocation(invocation).await?;
            parse_persona_run(&PersonaRunInput {
                workspace: &workspace,
                target: &self.context.target.url,
                profile: self.request.profile,
                persona,
                schemas: &self.schemas,
                plan_sha256: &plan.sha256,
                exit_code: output.exit_code,
                config: &self.context.config.dast,
            })
        }
        .await;
        outcome.map_err(|error| PersonaRunFailure::with_plan(error, plan_sha256))
    }
}

fn available_loopback_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    Ok(listener.local_addr()?.port())
}

fn version_invocation(
    program: &str,
    workspace: &DastWorkspace,
    config: &crate::config::DastConfig,
) -> ToolInvocation {
    base_invocation(
        program,
        vec![
            "-dir".to_string(),
            workspace.home().display().to_string(),
            "-host".to_string(),
            "127.0.0.1".to_string(),
            "-port".to_string(),
            "0".to_string(),
            "-version".to_string(),
        ],
        workspace,
        config,
        &std::collections::BTreeMap::new(),
        &[0],
        Duration::from_secs(90),
    )
}

fn base_invocation(
    program: &str,
    args: Vec<String>,
    workspace: &DastWorkspace,
    config: &crate::config::DastConfig,
    environment: &std::collections::BTreeMap<String, String>,
    exit_codes: &[i32],
    timeout: Duration,
) -> ToolInvocation {
    let mut invocation = ToolInvocation::accepting_owned(program, args, timeout, exit_codes)
        .with_clean_environment()
        .with_environment("PATH", "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin")
        .with_environment("HOME", workspace.home().display().to_string())
        .with_environment("TMPDIR", workspace.root().display().to_string())
        .with_working_directory(workspace.root())
        .with_output_limit(config.output_limit_bytes)
        .with_artifact_budget(ArtifactBudget::new(
            workspace.root(),
            config.artifact_limit_bytes,
            config.artifact_limit_files,
        ));
    for (name, value) in environment {
        invocation = invocation.with_environment(name, value);
    }
    invocation
}

fn exact_zap_version(stdout: &str) -> Option<&str> {
    let mut versions = stdout.lines().map(str::trim).filter(|line| {
        let mut components = line.split('.');
        let valid = (0..3).all(|_| {
            components.next().is_some_and(|component| {
                !component.is_empty() && component.bytes().all(|byte| byte.is_ascii_digit())
            })
        });
        valid && components.next().is_none()
    });
    let version = versions.next()?;
    versions.next().is_none().then_some(version)
}

fn record_persona_failure(
    assessment: &mut ApplicationDastAssessment,
    persona: &ResolvedPersona,
    failure: &PersonaRunFailure,
) {
    let error = &failure.error;
    let detail = persona.redact_known_secrets(&error.to_string());
    let (kind, phase) = match error {
        ScorchError::ToolNotFound { .. } => {
            (ApplicationDastGapKind::MissingTool, ApplicationDastPhase::Authentication)
        }
        ScorchError::ToolArtifactLimit { .. } => {
            (ApplicationDastGapKind::ArtifactLimit, ApplicationDastPhase::AlertReport)
        }
        ScorchError::ToolOutputParse { reason, .. }
            if reason.contains("required artifact") && reason.contains("unavailable") =>
        {
            (ApplicationDastGapKind::ArtifactMissing, ApplicationDastPhase::AlertReport)
        }
        ScorchError::ToolOutputParse { .. } => {
            (ApplicationDastGapKind::ArtifactInvalid, ApplicationDastPhase::AlertReport)
        }
        _ => (ApplicationDastGapKind::ExecutionFailed, ApplicationDastPhase::AlertReport),
    };
    assessment.personas.push(ApplicationDastPersonaAssessment {
        persona: persona.id.clone(),
        authentication: if persona.is_anonymous() {
            ApplicationDastAuthenticationState::Anonymous
        } else {
            ApplicationDastAuthenticationState::Unknown
        },
        plan_sha256: failure.plan_sha256.clone().unwrap_or_default(),
        phases: vec![ApplicationDastPhaseOutcome {
            phase,
            status: ApplicationDastPhaseStatus::Failed,
            detail: Some(detail.clone()),
        }],
        routes: Vec::new(),
        warnings: Vec::new(),
    });
    assessment.record_gap(ApplicationDastCoverageGap::new(&persona.id, phase, kind, detail));
}

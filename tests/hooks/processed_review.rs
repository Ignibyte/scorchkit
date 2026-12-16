//! Exercise the real processor lifecycle with two inert, in-process code modules.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use scorchkit::config::{AppConfig, HookConfig, RunProcessorConfig};
use scorchkit::engine::code_context::CodeContext;
use scorchkit::engine::code_module::{CodeCategory, CodeModule};
use scorchkit::runner::code_orchestrator::CodeOrchestrator;
use scorchkit::{
    Capability, EffectClass, Engagement, EngagementPolicy, Engine, Finding, ScanResult, ScopeRule,
    Severity,
};
use scorchkit_core::run_pipeline::{
    FindingProposalKind, ProcessorBudget, ProcessorDisposition, ProcessorFailureMode, RunPhase,
    RunProcessorInput, RunProcessorRequest, RunProposal, PREPROCESS_PROPOSAL_SCHEMA_V1,
    PROCESSOR_CONTRACT_SCHEMA_V1, PROCESSOR_RESPONSE_SCHEMA_V1,
};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct ReviewModule(&'static str);

impl ReviewModule {
    fn finding(&self) -> Finding {
        let mut observation = Finding::new(
            self.0,
            Severity::Info,
            "Settings review",
            "Synthetic observation",
            "config.toml",
        );
        // The processor receives the same historical observation, including its timestamp.
        observation.timestamp = scorchkit::UtcTimestamp::UNIX_EPOCH;
        observation.appsec.provenance.collected_at = observation.timestamp;
        observation.with_evidence("Original scanner detail")
    }
}

#[async_trait::async_trait]
impl CodeModule for ReviewModule {
    fn id(&self) -> &str {
        self.0
    }
    fn name(&self) -> &str {
        self.0
    }
    fn category(&self) -> CodeCategory {
        CodeCategory::Correctness
    }
    fn description(&self) -> &'static str {
        "Returns a stored observation"
    }
    fn languages(&self) -> &[&str] {
        &["rust"]
    }
    async fn run(&self, _ctx: &CodeContext) -> scorchkit::Result<Vec<Finding>> {
        Ok(vec![self.finding()])
    }
}

fn runner(root: &Path, hooks: HookConfig) -> TestResult<CodeOrchestrator> {
    let config = AppConfig { hooks, ..AppConfig::default() };
    let policy = EngagementPolicy::default()
        .allow_scope(ScopeRule::path_prefix(root)?)
        .allow_capability(Capability::CodeScan)
        .allow_capability(Capability::ExternalTool)
        .allow_effect(EffectClass::Passive);
    let engine =
        Engine::for_engagement(Arc::new(config), Arc::new(Engagement::new("fixture", policy)));
    let context = engine.code_context(root, Some("rust"))?;
    let mut runner = CodeOrchestrator::new(context);
    for id in ["settings", "optional"] {
        runner.add_module(Box::new(ReviewModule(id)));
    }
    Ok(runner)
}

fn script(root: &Path, id: &str, reply: &[u8]) -> TestResult<PathBuf> {
    let path = root.join(id);
    fs::write(&path, b"#!/bin/sh\nset -eu\n/bin/cat > \"$0.input\"\n/bin/cat \"$0.output\"\n")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    fs::write(root.join(format!("{id}.output")), reply)?;
    Ok(path)
}

fn processor(
    root: &Path,
    id: &str,
    phase: RunPhase,
    order: u16,
    proposal: &Value,
) -> TestResult<RunProcessorConfig> {
    let reply = json!({"schema":PROCESSOR_RESPONSE_SCHEMA_V1,"processor_id":id,
        "phase":phase,"proposal":proposal});
    Ok(RunProcessorConfig {
        schema: PROCESSOR_CONTRACT_SCHEMA_V1.into(),
        id: id.into(),
        path: script(root, id, &serde_json::to_vec(&reply)?)?,
        phase,
        input_schema: phase.input_schema().into(),
        output_schema: phase.output_schema().into(),
        capabilities: vec![Capability::ExternalTool, Capability::CodeScan],
        failure_mode: ProcessorFailureMode::Required,
        order,
        budget: ProcessorBudget {
            timeout_millis: 3000,
            max_input_bytes: 65_536,
            max_output_bytes: 65_536,
        },
    })
}

fn selection(modules: &[&str]) -> Value {
    json!({"kind":"preprocess","value":{"schema":PREPROCESS_PROPOSAL_SCHEMA_V1,"modules":modules,
        "capabilities":["code-scan","external-tool"],"effect":"passive","credential_use":false}})
}

fn read_request(root: &Path, id: &str) -> TestResult<RunProcessorInput> {
    let request: RunProcessorRequest =
        serde_json::from_slice(&fs::read(root.join(format!("{id}.input")))?)?;
    assert_eq!(request.processor_id, id);
    assert_eq!(request.phase, request.input.phase());
    Ok(request.input)
}

#[tokio::test]
async fn downstream_processors_see_only_selected_work_and_cannot_replace_findings() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let original = ReviewModule("settings").finding().canonical_appsec();
    let filter = json!({"kind":"findings","value":[{"source_finding_id":original.identity.value,"kind":"filter"}]});
    let report = json!({"kind":"report","value":{"review":"password=private-annotation"}});
    let hooks = HookConfig {
        processors: vec![
            processor(root, "report", RunPhase::Reporting, 1, &report)?,
            processor(root, "observe", RunPhase::Preprocessing, 2, &json!({"kind":"passthrough"}))?,
            processor(root, "narrow", RunPhase::Preprocessing, 1, &selection(&["settings"]))?,
            processor(root, "filter", RunPhase::Enrichment, 1, &filter)?,
        ],
        ..HookConfig::default()
    };
    let result = runner(root, hooks)?.run().await?;
    let RunProcessorInput::Preprocess { modules, .. } = read_request(root, "observe")? else {
        return Err("preprocess".into());
    };
    assert_eq!(modules, ["settings"]);
    let RunProcessorInput::Findings { findings, .. } = read_request(root, "filter")? else {
        return Err("findings".into());
    };
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].finding_id, original.identity.value);
    let RunProcessorInput::Report { total_findings, severity_counts, .. } =
        read_request(root, "report")?
    else {
        return Err("report".into());
    };
    assert_eq!(total_findings, 1);
    assert_eq!(severity_counts["info"], 1);
    assert_eq!(result.modules_run, ["settings"]);
    assert_eq!(result.findings.len(), 1);
    let finding = result.findings[0].canonical_appsec();
    assert_eq!(finding.identity, original.identity);
    assert_eq!(finding.evidence, original.evidence);
    let serialized = serde_json::to_string(&result)?;
    assert!(!serialized.contains("private-annotation"));
    let reopened: ScanResult = serde_json::from_str(&serialized)?;
    assert_eq!(reopened.pipeline_outcomes, result.pipeline_outcomes);
    let ids =
        reopened.pipeline_outcomes.iter().map(|o| o.processor_id.as_str()).collect::<Vec<_>>();
    assert_eq!(ids, ["narrow", "observe", "filter", "report"]);
    assert_eq!(reopened.pipeline_outcomes[1].disposition, ProcessorDisposition::NoChange);
    assert!(
        matches!(&reopened.pipeline_outcomes[2].proposal, Some(RunProposal::Findings(rows)) if rows[0].kind == FindingProposalKind::Filter)
    );
    assert!(
        matches!(&reopened.pipeline_outcomes[3].proposal, Some(RunProposal::Report(map)) if map["review"] == "password=%5BREDACTED%5D")
    );
    Ok(())
}

#[tokio::test]
async fn a_later_processor_cannot_restore_removed_work_or_raise_the_effect() -> TestResult {
    for (field, value, reason) in [
        ("modules", json!(["settings", "optional"]), "unavailable module"),
        ("modules", json!(["settings", "settings"]), "unique"),
        ("effect", json!("active-safe"), "increase"),
        ("capabilities", json!(["code-scan", "local-state"]), "declared capabilities"),
        ("credential_use", json!(true), "enable credential use"),
    ] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let mut wider = selection(&["settings"]);
        wider["value"][field] = value;
        let restrict =
            processor(root, "first", RunPhase::Preprocessing, 1, &selection(&["settings"]))?;
        let mut restore = processor(root, "second", RunPhase::Preprocessing, 2, &wider)?;
        let hooks = HookConfig {
            processors: vec![restore.clone(), restrict.clone()],
            ..HookConfig::default()
        };
        let error = runner(root, hooks)?.run().await.err().ok_or("required invalid proposal")?;
        assert!(error.to_string().contains(reason), "{field}: {error}");
        restore.failure_mode = ProcessorFailureMode::Optional;
        let hooks = HookConfig { processors: vec![restore, restrict], ..HookConfig::default() };
        let result = runner(root, hooks)?.run().await?;
        assert_eq!(result.modules_run, ["settings"]);
        assert_eq!(result.pipeline_outcomes.len(), 2);
        let rejected = &result.pipeline_outcomes[1];
        assert_eq!(rejected.disposition, ProcessorDisposition::Rejected);
        assert!(rejected.proposal.is_none());
        assert!(rejected.diagnostic.as_deref().is_some_and(|text| text.contains(reason)));
    }
    Ok(())
}

#[tokio::test]
async fn oversized_input_never_starts_a_processor_and_optional_bad_output_is_isolated() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let mut processors = Vec::new();
    for (order, id) in [(2, "input"), (4, "output"), (3, "invalid"), (1, "empty")] {
        let mut config =
            processor(root, id, RunPhase::Reporting, order, &json!({"kind":"passthrough"}))?;
        config.failure_mode = ProcessorFailureMode::Optional;
        match id {
            "input" => config.budget.max_input_bytes = 1,
            "output" => config.budget.max_output_bytes = 2,
            "invalid" => fs::write(root.join("invalid.output"), "private-processor-output")?,
            _ => fs::write(root.join("empty.output"), "")?,
        }
        processors.push(config);
    }
    let hooks = HookConfig { processors, ..HookConfig::default() };
    let result = runner(root, hooks)?.run().await?;
    assert_eq!(result.summary.total_findings, 2);
    assert!(!root.join("input.input").exists());
    assert!(root.join("output.input").exists());
    let actual = result
        .pipeline_outcomes
        .iter()
        .map(|outcome| (outcome.processor_id.as_str(), outcome.disposition))
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [
            ("empty", ProcessorDisposition::NoChange),
            ("input", ProcessorDisposition::Degraded),
            ("invalid", ProcessorDisposition::Rejected),
            ("output", ProcessorDisposition::Degraded),
        ]
    );
    let json = serde_json::to_string(&result)?;
    assert!(!json.contains("private-processor-output"));
    let mut document: Value = serde_json::from_str(&json)?;
    document["pipeline_outcomes"][1]["proposal"] = json!({"kind":"passthrough"});
    assert!(serde_json::from_value::<ScanResult>(document).is_err());
    Ok(())
}

#[tokio::test]
async fn legacy_filter_becomes_a_proposal_and_rejects_a_substituted_finding() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let hooks = HookConfig {
        pre_scan: vec![script(root, "selection", br#"{"modules":["settings"]}"#)?],
        post_module: vec![script(root, "filter", br#"{"findings":[]}"#)?],
        post_scan: vec![script(root, "summary", br#"{"internal":"not-for-export"}"#)?],
        fail_open: false,
        ..HookConfig::default()
    };
    let result = runner(root, hooks.clone())?.run().await?;
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.findings[0].module_id, "settings");
    assert_eq!(result.pipeline_outcomes.len(), 3);
    assert!(
        matches!(&result.pipeline_outcomes[1].proposal, Some(RunProposal::Findings(rows)) if rows[0].kind == FindingProposalKind::Filter)
    );
    assert!(
        matches!(&result.pipeline_outcomes[2].proposal, Some(RunProposal::Report(map)) if map["legacy_output"] == "completed")
    );
    assert!(!serde_json::to_string(&result)?.contains("not-for-export"));
    let replacement = json!({"findings":[ReviewModule("optional").finding()]});
    fs::write(root.join("filter.output"), serde_json::to_vec(&replacement)?)?;
    let error = runner(root, hooks)?.run().await.err().ok_or("replaced finding")?;
    assert!(error.to_string().contains("invalid proposal"), "{error}");
    Ok(())
}

#[path = "web_review.rs"]
mod web_review;

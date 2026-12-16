//! Replay an existing observation through the web runner. Neither module opens a socket.

use super::{
    processor, read_request, selection, AppConfig, Arc, Capability, EffectClass, Engagement,
    EngagementPolicy, Engine, Finding, HookConfig, ReviewModule, RunPhase, RunProcessorInput,
    ScopeRule, TestResult,
};
use scorchkit::config::RunProcessorConfig;
use scorchkit::engine::events::ScanEvent;
use scorchkit::engine::module_trait::{ModuleCategory, ScanModule};
use scorchkit::engine::scan_context::ScanContext;
use scorchkit::runner::orchestrator::Orchestrator;
use serde_json::{json, Value};

struct Archived(&'static str);

#[async_trait::async_trait]
impl ScanModule for Archived {
    fn id(&self) -> &str {
        self.0
    }
    fn name(&self) -> &str {
        self.0
    }
    fn description(&self) -> &'static str {
        "Read a stored observation"
    }
    fn category(&self) -> ModuleCategory {
        ModuleCategory::Recon
    }
    async fn run(&self, _context: &ScanContext) -> scorchkit::Result<Vec<Finding>> {
        Ok(vec![ReviewModule(self.0).finding()])
    }
}

fn configured(processors: Vec<RunProcessorConfig>) -> Engine {
    let policy = EngagementPolicy::default()
        .allow_scope(ScopeRule::Exact("127.0.0.1".into()))
        .allow_capability(Capability::DastScan)
        .allow_capability(Capability::ExternalTool)
        .allow_effect(EffectClass::ActiveSafe);
    let hooks = HookConfig { processors, ..HookConfig::default() };
    let config = AppConfig { hooks, ..AppConfig::default() };
    Engine::for_engagement(Arc::new(config), Arc::new(Engagement::new("archived", policy)))
}

async fn replay(effect: &str) -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let mut select = selection(&["retained"]);
    select["value"]["capabilities"] = json!(["dast-scan", "external-tool"]);
    select["value"]["effect"] = Value::from(effect);
    let unchanged = json!({"kind":"passthrough"});
    let mut processors = vec![
        processor(root, "selection", RunPhase::Preprocessing, 1, &select)?,
        processor(root, "enrich", RunPhase::Enrichment, 1, &unchanged)?,
        processor(root, "summary", RunPhase::Reporting, 1, &unchanged)?,
    ];
    for entry in &mut processors {
        entry.capabilities = vec![Capability::DastScan, Capability::ExternalTool];
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let url = format!("http://{}/", listener.local_addr()?);
    let context = configured(processors).dast_context(&url, "quick")?;
    let mut events = context.events.subscribe();
    let mut runner = Orchestrator::new(context);
    for id in ["omitted", "retained"] {
        runner.add_module(Box::new(Archived(id)));
    }
    let run = runner.run(true).await?;
    let RunProcessorInput::Preprocess { modules, credential_use, max_effect, .. } =
        read_request(root, "selection")?
    else {
        return Err("missing selection".into());
    };
    assert_eq!(modules, ["omitted", "retained"]);
    assert!(!credential_use);
    assert_eq!(max_effect, EffectClass::ActiveSafe);
    let RunProcessorInput::Report { scan_id, total_findings, severity_counts, .. } =
        read_request(root, "summary")?
    else {
        return Err("missing summary".into());
    };
    assert_eq!(scan_id, run.scan_id);
    assert_eq!(total_findings, run.findings.len());
    assert_eq!(severity_counts["info"], run.findings.len());
    if effect == "passive" {
        assert!(run.modules_run.is_empty());
        assert!(run.findings.is_empty());
        assert!(!root.join("enrich.input").exists());
    } else {
        assert_eq!(run.modules_run, ["retained"]);
        let RunProcessorInput::Findings { module_id, findings, .. } = read_request(root, "enrich")?
        else {
            return Err("missing findings".into());
        };
        assert_eq!(module_id, "retained");
        assert_eq!(findings.len(), 1);
        assert_eq!(run.findings.len(), 1);
        let source = ReviewModule("retained").finding().canonical_appsec();
        assert_eq!(source.identity.value, findings[0].finding_id);
        assert_eq!(run.findings[0].canonical_appsec().evidence, source.evidence);
    }
    let mut log = Vec::new();
    let mut started = Vec::new();
    while let Ok(event) = events.try_recv() {
        match event {
            ScanEvent::PipelineProcessorOutcome { scan_id, outcome } => {
                assert_eq!(scan_id, run.scan_id);
                log.push(*outcome);
            }
            ScanEvent::ModuleStarted { module_id, .. } => started.push(module_id),
            _ => {}
        }
    }
    assert_eq!(started, run.modules_run);
    assert_eq!(log, run.pipeline_outcomes);
    assert_eq!(log.len(), 2 + run.modules_run.len());
    assert_eq!(
        listener.accept().err().ok_or("unexpected connection")?.kind(),
        std::io::ErrorKind::WouldBlock
    );
    Ok(())
}

#[tokio::test]
async fn module_and_effect_restrictions_agree_with_durable_events_and_report_totals() -> TestResult
{
    replay("active-safe").await?;
    replay("passive").await
}

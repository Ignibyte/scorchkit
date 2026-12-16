//! Exercise durable run boundaries with inert modules. No built-in scanner is registered.

use std::sync::Arc;
use std::time::Duration;

use scorchkit::engine::events::{EventBus, ScanEvent};
use scorchkit::engine::module_trait::{ModuleCategory, ScanModule};
use scorchkit::engine::scan_context::ScanContext;
use scorchkit::engine::scan_result::ModuleOutcomeStatus;
use scorchkit::runner::checkpoint::{checkpoint_path, load_checkpoint};
use scorchkit::runner::job::{JobProgressSink, JobProgressUpdate as Progress};
use scorchkit::runner::job_executor::CancellationToken;
use scorchkit::runner::orchestrator::Orchestrator;
use scorchkit::{Engine, Finding, ScorchError, Severity};
use tokio::sync::{mpsc, Notify};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

enum Action {
    Record(Severity),
    Unavailable,
    Fail,
    Pause(Arc<Notify>),
}

struct Step(&'static str, Action);

#[async_trait::async_trait]
impl ScanModule for Step {
    fn id(&self) -> &str {
        self.0
    }
    fn name(&self) -> &str {
        self.0
    }
    fn description(&self) -> &'static str {
        "Review a synthetic record"
    }
    fn category(&self) -> ModuleCategory {
        if self.0 == "inventory" {
            ModuleCategory::Recon
        } else {
            ModuleCategory::Scanner
        }
    }
    fn requires_external_tool(&self) -> bool {
        matches!(self.1, Action::Unavailable)
    }
    fn required_tool(&self) -> Option<&'static str> {
        self.requires_external_tool().then_some("scorchkit-nonexistent-review-tool")
    }
    async fn run(&self, ctx: &ScanContext) -> scorchkit::Result<Vec<Finding>> {
        match &self.1 {
            Action::Record(severity) => Ok(vec![Finding::new(
                self.0,
                *severity,
                "Retained observation",
                "Review",
                ctx.target.url.as_str(),
            )
            .with_evidence(format!("record from {}", self.0))]),
            Action::Fail => Err(ScorchError::Config("password=private-review-error".into())),
            Action::Unavailable => panic!("missing tool must never start"),
            Action::Pause(started) => {
                started.notify_one();
                std::future::pending().await
            }
        }
    }
}

fn runner(steps: impl IntoIterator<Item = Step>) -> TestResult<(Orchestrator, EventBus)> {
    let context = Engine::new(super::config()).dast_context("http://127.0.0.1/", "quick")?;
    let events = context.events.clone();
    let mut run = Orchestrator::new(context);
    for step in steps {
        run.add_module(Box::new(step));
    }
    Ok((run, events))
}

struct Updates(mpsc::UnboundedSender<Progress>);

impl JobProgressSink for Updates {
    fn publish(&self, update: Progress) -> scorchkit::Result<()> {
        self.0.send(update).map_err(|_| ScorchError::Config("review writer closed".into()))
    }
}

#[tokio::test]
async fn interrupted_review_resumes_from_the_last_completed_record_exactly_once() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = checkpoint_path(dir.path(), "interrupted");
    let paused = Arc::new(Notify::new());
    let (first, events) = runner([
        Step("inventory", Action::Record(Severity::Info)),
        Step("settings", Action::Pause(paused.clone())),
    ])?;
    let mut log = events.subscribe();
    // Drop the run future only when the second module is in flight, without a timer race.
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            () = paused.notified() => Ok(()),
            result = first.run_with_checkpoint(true, &path, None) => Err(format!("finished early: {result:?}")),
        }
    }).await??;
    let saved = load_checkpoint(&path)?;
    let ScanEvent::ScanStarted { scan_id, .. } = log.try_recv()? else {
        return Err("missing start".into());
    };
    assert_eq!(saved.scan_id, scan_id);
    assert_eq!(saved.completed_modules, ["inventory"]);
    assert_eq!(saved.module_outcomes.len(), 1);
    assert_eq!(saved.findings.len(), 1);
    assert_eq!(saved.findings[0].module_id, "inventory");
    let (next, events) = runner([
        Step("inventory", Action::Fail),
        Step("settings", Action::Record(Severity::High)),
    ])?;
    let mut log = events.subscribe();
    let result = next.run_with_checkpoint(true, &path, Some(&saved)).await?;
    assert!(!path.exists());
    assert_eq!(result.scan_id, saved.scan_id);
    assert_eq!(result.started_at, saved.started_at);
    assert_eq!(result.modules_run, ["inventory", "settings"]);
    assert!(!result.has_incomplete_modules());
    assert_eq!(result.module_outcomes.len(), 2);
    assert_eq!(result.findings.len(), 2);
    assert_eq!(result.findings[0].module_id, "settings");
    assert_eq!(
        serde_json::to_value(&result.findings[1])?,
        serde_json::to_value(&saved.findings[0])?
    );
    let mut starts = vec![];
    let mut completed = vec![];
    while let Ok(event) = log.try_recv() {
        match event {
            ScanEvent::ModuleStarted { module_id, .. } => starts.push(module_id),
            ScanEvent::ScanCompleted { scan_id, total_findings, .. } => {
                completed.push((scan_id, total_findings));
            }
            _ => {}
        }
    }
    assert_eq!(starts, ["settings"]);
    assert_eq!(completed, [(scan_id, 2)]);
    Ok(())
}

#[tokio::test]
async fn normal_and_phased_runs_distinguish_missing_failed_and_completed_work() -> TestResult {
    for phased in [false, true] {
        let (mut run, events) = runner([
            Step("settings", Action::Fail),
            Step("optional", Action::Unavailable),
            Step("inventory", Action::Record(Severity::Low)),
        ])?;
        let mut log = events.subscribe();
        let (tx, mut rx) = mpsc::unbounded_channel();
        run.set_job_progress_sink(Arc::new(Updates(tx)));
        let result = if phased { run.run_phased(true).await? } else { run.run(true).await? };
        assert_eq!(result.modules_run, ["inventory"]);
        assert_eq!(result.modules_skipped.len(), 2);
        assert!(result.has_incomplete_modules());
        assert_eq!(result.findings.len(), 1);
        assert!(!serde_json::to_string(&result)?.contains("private-review-error"));
        assert_eq!(result.module_outcomes.len(), 3);
        for (id, status) in [
            ("settings", ModuleOutcomeStatus::Failed),
            ("optional", ModuleOutcomeStatus::Skipped),
            ("inventory", ModuleOutcomeStatus::Ran),
        ] {
            assert!(result.module_outcomes.iter().any(|o| o.module_id == id && o.status == status));
        }
        let mut started = vec![];
        let mut failed = vec![];
        let mut skipped = vec![];
        let mut completed = vec![];
        while let Ok(update) = rx.try_recv() {
            match update {
                Progress::Started { module_id } => started.push(module_id),
                Progress::Failed { module_id } => failed.push(module_id),
                Progress::Skipped { module_id } => skipped.push(module_id),
                Progress::Completed { module_id, findings } => {
                    assert_eq!(findings.len(), 1);
                    assert_eq!(
                        serde_json::to_value(&findings[0])?,
                        serde_json::to_value(&result.findings[0])?
                    );
                    completed.push(module_id);
                }
            }
        }
        assert_eq!(started, ["inventory", "settings"]);
        assert_eq!(failed, ["settings"]);
        assert_eq!(skipped, ["optional"]);
        assert_eq!(completed, ["inventory"]);
        let mut errors = vec![];
        while let Ok(event) = log.try_recv() {
            if let ScanEvent::ModuleError { module_id, error, .. } = event {
                assert!(!error.contains("private-review-error"));
                assert!(error.contains("REDACTED"));
                errors.push(module_id);
            }
        }
        assert_eq!(errors, ["settings"]);
    }
    Ok(())
}

#[tokio::test]
async fn cancellation_or_lost_progress_writer_cannot_report_a_successful_run() -> TestResult {
    for phased in [false, true] {
        let started = Arc::new(Notify::new());
        let (mut run, events) = runner([Step("settings", Action::Pause(started.clone()))])?;
        let mut log = events.subscribe();
        let token = CancellationToken::new();
        let cancel = async {
            started.notified().await;
            token.cancel();
        };
        let execute = async {
            if phased {
                run.run_phased_with_cancellation(true, &token).await
            } else {
                run.run_with_cancellation(true, &token).await
            }
        };
        let ((), result) =
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(cancel, execute) })
                .await?;
        assert!(matches!(result, Err(ScorchError::Cancelled { .. })));
        while let Ok(event) = log.try_recv() {
            assert!(!matches!(
                event,
                ScanEvent::ModuleCompleted { .. } | ScanEvent::ScanCompleted { .. }
            ));
        }
    }
    let (mut run, _) = runner([Step("inventory", Action::Record(Severity::Low))])?;
    let (tx, rx) = mpsc::unbounded_channel();
    drop(rx);
    run.set_job_progress_sink(Arc::new(Updates(tx)));
    let error = run.run(true).await.err().ok_or("writer failure was ignored")?;
    assert!(error.to_string().contains("review writer closed"));
    Ok(())
}

#[tokio::test]
async fn advertised_template_names_only_narrow_the_existing_catalog() -> TestResult {
    let mut names = std::collections::BTreeSet::new();
    let (mut catalog, events) = runner([])?;
    let mut listener = events.subscribe();
    catalog.register_default_modules();
    let size = catalog.module_count();
    assert!(size > 0);
    assert!(!catalog.apply_template("missing-template"));
    assert_eq!(catalog.module_count(), size);
    for (name, description, _) in Orchestrator::list_templates() {
        assert!(!description.is_empty());
        assert!(names.insert(name));
        catalog.register_default_modules();
        assert!(catalog.apply_template(name), "{name}");
        let selected = catalog.module_count();
        assert!((1..=size).contains(&selected), "{name}");
        assert!(catalog.apply_template(name));
        assert_eq!(catalog.module_count(), selected);
        // An empty allow-list stays empty even for the broadest template.
        catalog.filter_by_ids(&[]);
        assert!(catalog.apply_template(name));
        assert_eq!(catalog.module_count(), 0);
    }
    assert!(!names.is_empty());
    assert!(listener.try_recv().is_err());
    Ok(())
}

//! Exercise both event streams using only in-memory review modules. The contexts
//! point at loopback and an invented context label. No real adapter is registered.

use super::{authorized_cloud_context, authorized_infra_context, CloudContext, InfraContext};
use scorchkit::engine::cloud_module::{CloudCategory, CloudModule};
use scorchkit::engine::events::ScanEvent;
use scorchkit::engine::infra_module::{InfraCategory, InfraModule};
use scorchkit::engine::scan_result::{
    ModuleOutcomeStatus as Outcome, ScanExecutionStatus as Status,
};
use scorchkit::runner::cloud_orchestrator::CloudOrchestrator;
use scorchkit::runner::infra_orchestrator::InfraOrchestrator;
use scorchkit::{Finding, ScanResult, ScorchError, Severity};
use tokio::sync::broadcast::Receiver;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Clone, Copy)]
struct Review(&'static str);

const REVIEWS: [Review; 5] =
    [Review("palette"), Review("absent"), Review("invalid"), Review("layout"), Review("excluded")];

impl Review {
    fn observations(self) -> scorchkit::Result<Vec<Finding>> {
        let severity = match self.0 {
            "palette" => Severity::Low,
            "layout" => Severity::Medium,
            "invalid" => {
                return Err(ScorchError::Config(
                    "invalid retained record password=fixture-private-error".into(),
                ))
            }
            _ => return Err(ScorchError::Config("unexpected module start".into())),
        };
        Ok(vec![Finding::new(self.0, severity, "Review", "Stored setting", "fixture.json")])
    }
}

#[async_trait::async_trait]
impl InfraModule for Review {
    fn id(&self) -> &str {
        self.0
    }
    fn name(&self) -> &str {
        self.0
    }
    fn description(&self) -> &'static str {
        "Recorded inventory"
    }
    fn category(&self) -> InfraCategory {
        InfraCategory::Fingerprint
    }
    fn requires_external_tool(&self) -> bool {
        self.0 == "absent"
    }
    fn required_tool(&self) -> Option<&str> {
        Some("scorchkit-fixture-unavailable")
    }
    async fn run(&self, _: &InfraContext) -> scorchkit::Result<Vec<Finding>> {
        self.observations()
    }
}

#[async_trait::async_trait]
impl CloudModule for Review {
    fn id(&self) -> &str {
        self.0
    }
    fn name(&self) -> &str {
        self.0
    }
    fn description(&self) -> &'static str {
        "Recorded inventory"
    }
    fn category(&self) -> CloudCategory {
        CloudCategory::Kubernetes
    }
    fn requires_external_tool(&self) -> bool {
        self.0 == "absent"
    }
    fn required_tool(&self) -> Option<&str> {
        Some("scorchkit-fixture-unavailable")
    }
    async fn run(&self, _: &CloudContext) -> scorchkit::Result<Vec<Finding>> {
        self.observations()
    }
}

fn verify(report: &ScanResult, mut feed: Receiver<ScanEvent>) -> TestResult {
    assert_eq!(report.modules_run, ["palette", "layout"]);
    assert_eq!(report.modules_skipped.len(), 2);
    assert!(report
        .modules_skipped
        .iter()
        .any(|(id, msg)| id == "absent" && msg.contains("not found")));
    assert!(report
        .modules_skipped
        .iter()
        .any(|(id, msg)| id == "invalid" && msg.contains("invalid retained record")));
    assert_eq!(report.summary.total_findings, 2);
    assert_eq!(report.summary.low, 1);
    assert_eq!(report.summary.medium, 1);
    assert_eq!(report.findings[0].module_id, "layout");
    assert_eq!(report.findings[1].module_id, "palette");
    let mut starts = Vec::new();
    let mut produced = Vec::new();
    let mut errors = Vec::new();
    let mut skipped = Vec::new();
    let mut totals = Vec::new();
    while let Ok(event) = feed.try_recv() {
        match event {
            ScanEvent::ModuleStarted { module_id, .. } => starts.push(module_id),
            ScanEvent::FindingProduced { scan_id, module_id, finding } => {
                assert_eq!(scan_id, report.scan_id);
                assert_eq!(module_id, finding.module_id);
                assert!(report
                    .findings
                    .iter()
                    .any(|f| f.appsec.identity == finding.appsec.identity));
                produced.push(module_id);
            }
            ScanEvent::ModuleError { module_id, error, .. } => {
                assert!(error.contains("invalid retained record"));
                assert!(!error.contains("fixture-private-error"));
                errors.push(module_id);
            }
            ScanEvent::ModuleSkipped { module_id, .. } => skipped.push(module_id),
            ScanEvent::ScanCompleted { scan_id, total_findings, .. } => {
                assert_eq!(scan_id, report.scan_id);
                totals.push(total_findings);
            }
            _ => {}
        }
    }
    starts.sort();
    assert_eq!(starts, ["invalid", "layout", "palette"]);
    assert_eq!(produced, report.modules_run);
    assert_eq!(errors, ["invalid"]);
    assert_eq!(skipped, ["absent"]);
    assert_eq!(totals, [2]);
    let json = serde_json::to_string(report)?;
    assert!(!json.contains("fixture-private-error"));
    let reopened: ScanResult = serde_json::from_str(&json)?;
    assert_eq!(reopened.modules_skipped, report.modules_skipped);
    assert!(
        !reopened.execution_successful(),
        "reopened status {:?}, outcomes {:?}, skipped {:?}",
        reopened.execution_status,
        reopened.module_outcomes,
        reopened.modules_skipped
    );
    assert_eq!(reopened.execution_status, Status::Degraded);
    for (id, expected) in [
        ("absent", Outcome::Skipped),
        ("invalid", Outcome::Failed),
        ("palette", Outcome::Ran),
        ("layout", Outcome::Ran),
    ] {
        assert!(reopened.module_outcomes.iter().any(|m| m.module_id == id && m.status == expected));
    }
    Ok(())
}

#[tokio::test]
async fn inventory_streams_agree_on_partial_results_and_preserve_skipped_modules() -> TestResult {
    let local = authorized_infra_context("127.0.0.1")?;
    let cluster = authorized_cloud_context("k8s:scorchkit-fixture")?;
    let local_feed = local.events.subscribe();
    let cluster_feed = cluster.events.subscribe();
    let mut infra = InfraOrchestrator::new(local);
    let mut cloud = CloudOrchestrator::new(cluster);
    for review in REVIEWS {
        infra.add_module(Box::new(review));
        cloud.add_module(Box::new(review));
    }
    infra.filter_by_category(InfraCategory::Fingerprint);
    cloud.filter_by_category(CloudCategory::Kubernetes);
    let excluded = ["excluded".to_owned()];
    infra.exclude_by_ids(&excluded);
    cloud.exclude_by_ids(&excluded);
    let (first, second) = tokio::try_join!(infra.run(true), cloud.run(true))?;
    assert_ne!(first.scan_id, second.scan_id);
    verify(&first, local_feed)?;
    verify(&second, cluster_feed)
}

#[tokio::test]
async fn cloud_inventory_alone_preserves_the_failure_without_any_live_adapter() -> TestResult {
    let context = authorized_cloud_context("k8s:scorchkit-fixture")?;
    let feed = context.events.subscribe();
    let mut runner = CloudOrchestrator::new(context);
    for review in REVIEWS {
        runner.add_module(Box::new(review));
    }
    runner.exclude_by_ids(&["excluded".to_owned()]);
    verify(&runner.run(true).await?, feed)
}

#[tokio::test]
async fn only_an_unavailable_module_is_incomplete_and_a_successful_subset_is_complete() -> TestResult
{
    let mut infra = InfraOrchestrator::new(authorized_infra_context("127.0.0.1")?);
    let mut cloud = CloudOrchestrator::new(authorized_cloud_context("k8s:scorchkit-fixture")?);
    for review in [Review("palette"), Review("absent")] {
        infra.add_module(Box::new(review));
        cloud.add_module(Box::new(review));
    }
    let missing = [infra.run(true).await?, cloud.run(true).await?];
    let only_available = ["palette".to_string()];
    infra.filter_by_ids(&only_available);
    cloud.filter_by_ids(&only_available);
    for complete in [infra.run(true).await?, cloud.run(true).await?] {
        assert!(complete.execution_successful());
        assert_eq!(complete.execution_status, Status::Complete);
        assert_eq!(complete.modules_run, ["palette"]);
        assert!(complete.modules_skipped.is_empty());
    }
    assert_eq!(missing.each_ref().map(|r| r.execution_status), [Status::Incomplete; 2]);
    for partial in missing {
        assert!(!partial.execution_successful());
        assert_eq!(partial.modules_run, ["palette"]);
        assert_eq!(partial.modules_skipped.len(), 1);
        assert!(partial.has_incomplete_modules());
        assert!(!partial.has_failed_modules());
    }
    Ok(())
}

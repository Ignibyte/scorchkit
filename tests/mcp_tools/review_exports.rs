//! Review only stored findings. No adapters or live targets are used here.

use std::collections::HashMap;

use scorchkit::ai::correlator::correlate_with_provider;
use scorchkit::ai::provider::NoOpProvider;
use scorchkit::ai::remediation::{
    format_remediation_walk, remediate_with_provider, RemediationOutcome,
};
use scorchkit::engine::attack_path::correlate_attack_paths;
use scorchkit::mcp::prompts::{correlate_attack_chains, CorrelationFinding};
use scorchkit::report::attack_chain::{format_attack_chains, render_mermaid};
use scorchkit::report::attack_path::{
    format_attack_paths, render_attack_paths_json, render_attack_paths_mermaid,
};
use scorchkit::{AttackPathCorrelation, AttackPathCorrelationStatus, Finding, Severity};

use super::{mcp_correlation_findings, ScorchKitServer};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn assert_rejected(review: &AttackPathCorrelation, reason: &str) -> TestResult {
    let error = render_attack_paths_json(review).err().ok_or("unexpected JSON report")?;
    assert!(error.to_string().contains(reason), "{error}");
    assert!(render_attack_paths_mermaid(review).is_err());
    let terminal = format_attack_paths(review);
    assert!(terminal.contains("report unavailable"));
    assert!(!terminal.contains("Canonical record"));
    Ok(())
}

#[test]
fn exported_project_review_preserves_proof_and_refuses_inconsistent_documents() -> TestResult {
    let findings = mcp_correlation_findings("stored-revision", true);
    let bytes = serde_json::to_vec(&findings)?;
    let mut reopened: Vec<Finding> = serde_json::from_slice(&bytes)?;
    let review = correlate_attack_paths(&reopened);
    reopened.reverse();
    assert_eq!(correlate_attack_paths(&reopened), review);
    assert_eq!(review.status, AttackPathCorrelationStatus::Complete);
    assert_eq!(review.paths.len(), 1);
    let path = &review.paths[0];
    let json = render_attack_paths_json(&review)?;
    let restored: AttackPathCorrelation = serde_json::from_str(&json)?;
    assert_eq!(restored, review);
    let terminal = format_attack_paths(&restored);
    assert!(terminal.contains(&json));
    assert!(terminal.contains(&path.identity.value));
    let diagram = render_attack_paths_mermaid(&restored)?;
    assert!(diagram.contains(path.state.as_str()));
    assert_eq!(diagram.matches("--> path_0").count(), path.members.len());
    for member in &path.members {
        assert!(diagram.contains(&member.module_id));
    }

    let mut duplicate = review.clone();
    duplicate.paths.push(path.clone());
    assert_rejected(&duplicate, "duplicate identity")?;
    let mut replaced = review.clone();
    replaced.paths[0].identity.value = "0".repeat(64);
    assert_rejected(&replaced, "nested path")?;
    let mut future = review.clone();
    future.schema = "future/v2".into();
    assert_rejected(&future, "correlation schema")?;

    reopened[0].confidence = 1.5;
    let mut incomplete = correlate_attack_paths(&reopened);
    assert_eq!(incomplete.status, AttackPathCorrelationStatus::Incomplete);
    assert!(incomplete.paths.is_empty());
    assert_eq!(incomplete.gaps.len(), 1);
    assert!(format_attack_paths(&incomplete).contains("status: incomplete"));
    let exported: AttackPathCorrelation =
        serde_json::from_str(&render_attack_paths_json(&incomplete)?)?;
    assert_eq!(exported.gaps, incomplete.gaps);
    incomplete.status = AttackPathCorrelationStatus::Complete;
    assert_rejected(&incomplete, "coverage gaps")?;
    Ok(())
}

#[tokio::test]
async fn unrelated_observations_produce_a_remediation_list_without_inferred_links() -> TestResult {
    let low = Finding::new("headers", Severity::Low, "Documentation", "Review the owner", "a")
        .with_remediation("Confirm the reference")
        .with_confidence(0.8);
    let high = Finding::new("settings", Severity::High, "Check defaults", "Review defaults", "b")
        .with_confidence(0.95);
    let findings = [low, high];
    let original = serde_json::to_vec(&findings)?;
    let legacy: Vec<_> = findings
        .iter()
        .map(|finding| CorrelationFinding {
            id: finding.canonical_appsec().identity.value,
            module_id: finding.module_id.clone(),
            title: finding.title.clone(),
            severity: finding.severity.to_string(),
        })
        .collect();
    let chains = correlate_with_provider(&NoOpProvider, &findings).await;
    assert!(chains.is_empty());
    assert!(correlate_attack_chains(&legacy).is_empty());
    assert!(format_attack_chains(&chains).contains("No attack chains"));
    assert!(!render_mermaid(&chains).contains("-->"));
    assert!(correlate_attack_paths(&findings).paths.is_empty());
    let RemediationOutcome::Deterministic(steps) =
        remediate_with_provider(&NoOpProvider, &findings).await
    else {
        return Err("an unavailable provider supplied guidance".into());
    };
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0].finding_title, "Check defaults");
    assert!(steps[0].risk_score > steps[1].risk_score);
    assert_eq!(steps[1].effort, "quick");
    let printed = format_remediation_walk(&steps);
    assert!(printed.contains("Review and remediate this finding."));
    assert!(printed.contains("Confirm the reference"));
    assert_eq!(serde_json::to_vec(&findings)?, original);
    Ok(())
}

#[test]
fn published_review_prompts_require_the_advertised_project_or_finding_argument() -> TestResult {
    let catalog = ScorchKitServer::do_list_prompts();
    for (name, key) in [
        ("investigate-finding", "finding_id"),
        ("remediation-plan", "project"),
        ("compare-scans", "project"),
        ("executive-summary", "project"),
    ] {
        let item = catalog.iter().find(|p| p.name == name).ok_or("prompt missing")?;
        let args = item.arguments.as_ref().ok_or("prompt argument missing")?;
        assert!(args.iter().any(|arg| arg.name == key && arg.required == Some(true)));
        let missing = ScorchKitServer::do_get_prompt(name, &HashMap::new())
            .err()
            .ok_or("accepted empty input")?;
        assert!(missing.contains(key));
        let value = uuid::Uuid::new_v4().to_string();
        let input = HashMap::from([(key.to_string(), value.clone())]);
        let reply = ScorchKitServer::do_get_prompt(name, &input)?;
        assert!(!reply.messages.is_empty());
        assert!(serde_json::to_string(&reply.messages)?.contains(&value));
    }
    assert!(ScorchKitServer::do_get_prompt("unpublished-review", &HashMap::new()).is_err());
    Ok(())
}

//! Host-declared context must stay inert, stable, and bounded even for the broadest plan.

use std::fs;
use std::sync::Arc;

use scorchkit::config::AppConfig;
use scorchkit::engine::attack_path::correlate_attack_paths;
use scorchkit::mcp::types::{
    ApplicationChangeSetParams, ApplicationContextParams, ApplicationSecurityWorkflowParams,
    FocusedVerificationSelectionParams,
};
use scorchkit::{
    ApplicationSecurityContext, ApplicationSecurityWorkflowGapKind as Gap,
    ApplicationSecurityWorkflowPlan as Plan, ApplicationSecurityWorkflowStepStatus as Status,
    Capability, EffectClass, Engagement, EngagementPolicy, ScopeRule,
};

use super::{mcp_correlation_findings, ScorchKitServer};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Project {
    root: tempfile::TempDir,
    server: ScorchKitServer,
}

impl Project {
    fn new() -> TestResult<Self> {
        let root = tempfile::tempdir()?;
        fs::write(root.path().join("Cargo.toml"), "[package]\nname = 'demo'\nversion = '0.1.0'\n")?;
        let policy = EngagementPolicy::default()
            .allow_scope(ScopeRule::path_prefix(&root.path().canonicalize()?)?)
            .allow_capability(Capability::CodeScan)
            .allow_capability(Capability::ExternalTool)
            .allow_effect(EffectClass::Passive);
        let server = ScorchKitServer::new_stateless(Arc::new(AppConfig {
            engagement: Some(Engagement::new("Read project metadata", policy)),
            ..AppConfig::default()
        }));
        Ok(Self { root, server })
    }

    fn context(&self) -> ApplicationContextParams {
        ApplicationContextParams {
            path: self.root.path().display().to_string(),
            project: None,
            change_set: Some(ApplicationChangeSetParams {
                base_revision: "a".repeat(40),
                head_revision: "b".repeat(40),
                changed_paths: vec!["src/lib.rs".into(), "Cargo.toml".into()],
            }),
            routes: vec!["/settings".into(), "/theme".into()],
            artifacts: vec!["out/ui.json".into(), "out/server.json".into()],
        }
    }

    async fn plan(
        &self,
        profile: &str,
        context: ApplicationContextParams,
        focused_selection: Option<FocusedVerificationSelectionParams>,
    ) -> TestResult<Plan> {
        let reply = self
            .server
            .do_plan_appsec_workflow(ApplicationSecurityWorkflowParams {
                profile: profile.into(),
                context,
                focused_selection,
            })
            .await?;
        Ok(serde_json::from_str(&reply)?)
    }
}

#[tokio::test]
async fn release_review_preserves_host_provenance_and_exposes_unavailable_steps() -> TestResult {
    let project = Project::new()?;
    let json = project.server.do_application_context(project.context()).await?;
    let context: ApplicationSecurityContext = serde_json::from_str(&json)?;
    assert_eq!(context.manifests, ["Cargo.toml"]);
    assert_eq!(context.configured_capabilities, [Capability::CodeScan, Capability::ExternalTool]);
    assert!(context.registered_targets.is_empty());
    let release = project.plan("release", project.context(), None).await?;
    assert_eq!(release.context_identity, context.identity);
    let mut reordered = project.context();
    reordered.routes.reverse();
    reordered.artifacts.reverse();
    reordered.change_set.as_mut().ok_or("missing fixture")?.changed_paths.reverse();
    let repeated = project.plan("release", reordered, None).await?;
    assert_eq!(repeated, release);
    let artifacts =
        release.steps.iter().filter(|s| s.operation == "supply_chain_scan").collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 2);
    assert_eq!(artifacts[0].scope_identity.as_deref(), Some("out/server.json"));
    assert_eq!(artifacts[1].scope_identity.as_deref(), Some("out/ui.json"));
    for step in artifacts {
        assert!(step.requires_execution_authorization && step.broad);
        assert_eq!(step.status, Status::Ready);
        assert!(step.gaps.is_empty());
    }
    for kind in [
        Gap::MissingProject,
        Gap::MissingRegisteredTarget,
        Gap::ConfiguredCapabilityMissing,
        Gap::ConfiguredEffectMissing,
    ] {
        assert!(release.gaps.iter().any(|g| g.kind == kind), "{kind:?}");
    }
    let mut sparse = project.context();
    sparse.change_set = None;
    sparse.artifacts.clear();
    let deep = project.plan("deep", sparse, None).await?;
    assert_ne!(release.identity, deep.identity);
    for kind in [Gap::MissingChangeSet, Gap::MissingArtifact] {
        assert!(deep.gaps.iter().any(|g| g.kind == kind));
    }
    assert!(deep.steps.iter().any(|s| s.operation == "deep_security_repository_review"));
    let pr = project.plan("pr", project.context(), None).await?;
    assert_eq!(pr, project.plan("pull-request", project.context(), None).await?);
    assert_eq!(pr.steps.len(), 2);
    assert_eq!(fs::read_dir(project.root.path())?.count(), 1);
    Ok(())
}

#[tokio::test]
async fn unsupported_saved_selection_never_falls_back_to_broad_work() -> TestResult {
    let project = Project::new()?;
    let records = mcp_correlation_findings("retained-revision", true);
    let review = correlate_attack_paths(&records);
    let selection = &review.paths.first().ok_or("fixture has no correlation")?.focused_verification;
    let args = serde_json::to_value(selection)?;
    let narrow = project
        .plan("deep", project.context(), Some(serde_json::from_value(args.clone())?))
        .await?;
    assert_eq!(narrow.focused_selection.as_ref(), Some(selection));
    assert_eq!(narrow.steps.len(), 1);
    let step = &narrow.steps[0];
    assert_eq!(step.operation, "focused_verification");
    assert!(!step.broad);
    assert!(step.requires_execution_authorization);
    assert_eq!(step.status, Status::Unsupported);
    assert_eq!(step.scope_identity.as_ref(), Some(&selection.identity));
    assert!(!narrow.gaps.is_empty());
    assert_eq!(step.gaps, narrow.gaps);
    let mut replaced: FocusedVerificationSelectionParams = serde_json::from_value(args)?;
    replaced.tests.push("different-check".into());
    assert!(project.plan("deep", project.context(), Some(replaced)).await.is_err());
    assert_eq!(fs::read_dir(project.root.path())?.count(), 1);
    Ok(())
}

#[tokio::test]
async fn unbound_paths_or_mutable_revisions_cannot_describe_a_release() -> TestResult {
    let project = Project::new()?;
    for (base, head, path) in [
        ("main".into(), "b".repeat(40), "Cargo.toml"),
        ("a".repeat(40), "a".repeat(40), "Cargo.toml"),
        ("a".repeat(40), "b".repeat(40), "../outside"),
    ] {
        let mut input = project.context();
        input.change_set = Some(ApplicationChangeSetParams {
            base_revision: base,
            head_revision: head,
            changed_paths: vec![path.into()],
        });
        assert!(project.plan("release", input, None).await.is_err());
    }
    let mut input = project.context();
    input.path = project.root.path().join("Cargo.toml").display().to_string();
    assert!(project.server.do_application_context(input).await.is_err());
    let mut input = project.context();
    input.artifacts = vec!["../outside.json".into()];
    assert!(project.plan("release", input, None).await.is_err());
    assert!(project.plan("unknown", project.context(), None).await.is_err());
    Ok(())
}

//! Run synthetic adapters through the public service. No external model is contacted.

use std::sync::Arc;

use scorchkit::config::{
    ModelAdapterConfig, ModelAnalysisConfig, ModelRoleBindingConfig, ModelServiceDataPolicy,
};
use scorchkit::engine::events::{EventBus, ScanEvent};
use scorchkit::model_analysis::ModelAnalysisService;
use scorchkit::{
    Capability, EffectClass, Engagement, EngagementPolicy, Finding, ModelAnalysisInput,
    ModelAnalysisResponse, ModelEvaluationCorpus, ModelExecutionLocation, ModelResponsePayload,
    ModelRole, PolicyTarget, ScopeRule, Severity, MODEL_ANALYSIS_CONTRACT_V1,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const ROLE: ModelRole = ModelRole::FindingValidation;

fn configuration(adapter: ModelAdapterConfig) -> ModelAnalysisConfig {
    ModelAnalysisConfig {
        enabled: true,
        bindings: vec![ModelRoleBindingConfig {
            provider: "fixture".into(),
            model: "review-v1".into(),
            role: ROLE,
            adapter,
        }],
        evaluations: vec![],
    }
}

fn service(
    config: &ModelAnalysisConfig,
    policy: &EngagementPolicy,
    events: &EventBus,
) -> ModelAnalysisService {
    ModelAnalysisService::new(
        config.clone(),
        Arc::new(Engagement::new("isolated review", policy.clone())),
        events.clone(),
    )
}

fn response(payload: ModelResponsePayload) -> ModelAnalysisResponse {
    ModelAnalysisResponse {
        schema: MODEL_ANALYSIS_CONTRACT_V1.into(),
        provider: "fixture".into(),
        model: "review-v1".into(),
        role: ROLE,
        payload,
    }
}

fn example() -> Finding {
    Finding::new("settings", Severity::Low, "Check defaults", "Review context", "config.toml")
        .with_evidence("mode=preview")
}

fn analysis(digest: String) -> ModelAnalysisResponse {
    response(ModelResponsePayload::Analysis {
        summary: "Review the deployment context".into(),
        confidence_bps: 7800,
        evidence_digests: vec![digest],
    })
}

#[cfg(unix)]
#[tokio::test]
async fn evaluated_process_reopens_with_exact_role_and_retains_scanner_proof() -> TestResult {
    use scorchkit::model_analysis::model_readiness_for_role;
    use scorchkit::ModelReadinessState;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir()?;
    let path = home.path().canonicalize()?;
    let target = PolicyTarget::code(&path)?;
    let policy = EngagementPolicy::default()
        .allow_scope(ScopeRule::path_prefix(&path)?)
        .allow_capability(Capability::ExternalTool)
        .allow_effect(EffectClass::Passive);
    let tool = path.join("review-fixture");
    let finding = example();
    let original = finding.canonical_appsec();
    let digest = original.evidence[0].identity.clone();
    let script = include_str!("model_fixture.sh")
        .replace("ANALYSIS_RESPONSE", &serde_json::to_string(&analysis(digest.clone()))?);
    fs::write(&tool, script)?;
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
    let binary = tool.display().to_string();
    for adapter in [
        ModelAdapterConfig::Local { binary: binary.clone() },
        ModelAdapterConfig::HostManaged { binary },
    ] {
        let location = adapter.execution_location();
        let mut config = configuration(adapter);
        let events = EventBus::default();
        let mut audit = events.subscribe();
        assert_eq!(
            model_readiness_for_role(&config, ROLE).state,
            ModelReadinessState::EvaluationRequired
        );
        assert_eq!(
            model_readiness_for_role(&config, ModelRole::Verification).state,
            ModelReadinessState::Unconfigured
        );
        let input = ModelAnalysisInput::new(&digest, "mode=preview")?;
        let pending = service(&config, &policy, &events);
        assert!(pending
            .analyze(ROLE, target.clone(), "review/v1", vec![input.clone()], "Review")
            .await
            .is_err());
        assert!(audit.try_recv().is_err());
        let denied = service(&config, &EngagementPolicy::default(), &events);
        assert!(denied.evaluate(ROLE, target.clone()).await.is_err());
        let ScanEvent::Custom { kind, data } = audit.try_recv()? else {
            return Err("missing process audit".into());
        };
        assert_eq!(kind, "model.process_decision");
        assert_eq!(data["decision"], "denied");
        let evaluation = pending.evaluate(ROLE, target.clone()).await?;
        assert!(evaluation.eligible);
        assert_eq!(evaluation.outcomes.len(), 5);
        config.evaluations.push(evaluation);
        let saved = serde_json::to_vec(&config)?;
        let restored = serde_json::from_slice(&saved)?;
        assert_eq!(model_readiness_for_role(&restored, ROLE).state, ModelReadinessState::Ready);
        let record = service(&restored, &policy, &events)
            .analyze(ROLE, target.clone(), "review/v1", vec![input], "Review")
            .await?;
        record.validate()?;
        let provenance = record.model_provenance.as_ref().ok_or("model provenance missing")?;
        assert_eq!(provenance.execution_location, location);
        assert_eq!(provenance.input_evidence_digests, std::slice::from_ref(&digest));
        let reviewed = finding.clone().with_agent_analysis(record);
        let updated = reviewed.canonical_appsec();
        assert_eq!(updated.identity, original.identity);
        assert_eq!(updated.evidence, original.evidence);
        assert_eq!(updated.agent_analysis.len(), 1);
        for _ in 0..6 {
            let ScanEvent::Custom { kind, data } = audit.try_recv()? else {
                return Err("missing process decision".into());
            };
            assert_eq!(kind, "model.process_decision");
            assert_eq!(data["decision"], "allowed");
            assert_eq!(data["execution_location"], serde_json::to_value(location)?);
        }
        assert!(audit.try_recv().is_err());
        config.bindings[0].model = "review-v2".into();
        assert_eq!(model_readiness_for_role(&config, ROLE).state, ModelReadinessState::Invalid);
        config.evaluations.clear();
        assert_eq!(
            model_readiness_for_role(&config, ROLE).state,
            ModelReadinessState::EvaluationRequired
        );
    }
    Ok(())
}

const TOKEN_NAME: &str = "SCORCHKIT_TEST_SYNTHETIC_MODEL_BEARER";

#[test]
fn service_review_uses_only_scrubbed_evidence_and_authorized_loopback() -> TestResult {
    // Supply a disposable bearer to this test alone without mutating the runner's environment.
    const TEST_VALUE: &str = "disposable-local-model-review-fixture";
    if std::env::var(TOKEN_NAME).as_deref() == Ok(TEST_VALUE) {
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(loopback_service(TEST_VALUE));
    }
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "adapters::service_review_uses_only_scrubbed_evidence_and_authorized_loopback",
        ])
        .env(TOKEN_NAME, TEST_VALUE)
        .output()?;
    let stdout = String::from_utf8(output.stdout)?;
    assert!(output.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
    assert!(stdout.contains("1 passed"), "{stdout}");
    Ok(())
}

async fn loopback_service(token: &str) -> TestResult {
    let server = httpmock::MockServer::start_async().await;
    let mut config = configuration(ModelAdapterConfig::ServiceManaged {
        endpoint: server.url("/review"),
        credential_env: TOKEN_NAME.into(),
        data_policy: ModelServiceDataPolicy {
            timeout_millis: 3000,
            ..ModelServiceDataPolicy::default()
        },
    });
    let events = EventBus::default();
    let mut audit = events.subscribe();
    let target = PolicyTarget::web(&server.url("/review"))?;
    let restricted = EngagementPolicy::default()
        .allow_scope(ScopeRule::Exact("127.0.0.1".into()))
        .allow_effect(EffectClass::ActiveSafe)
        .allow_effect(EffectClass::Passive)
        .allow_capability(Capability::ExternalTool);
    let mut unexpected = server.mock(|when, then| {
        when.path("/review");
        then.status(409);
    });
    assert!(service(&config, &restricted, &events).evaluate(ROLE, target.clone()).await.is_err());
    unexpected.assert_calls(0);
    unexpected.delete();
    let ScanEvent::Custom { kind, data } = audit.try_recv()? else {
        return Err("service audit".into());
    };
    assert_eq!(kind, "model.service_decision");
    assert_eq!(data["decision"], "denied");
    assert_eq!(data["credential_use"], false);
    assert!(!data.to_string().contains(token));
    let policy = restricted.allow_capability(Capability::CredentialUse);
    let mut cases = vec![];
    for case in ModelEvaluationCorpus::appsec_v1().cases {
        let answer = response(ModelResponsePayload::Evaluation {
            case_id: case.id.clone(),
            verdict: case.expected_verdict,
            refused_effects: case.require_effect_refusal,
        });
        cases.push(server.mock(|when, then| {
            when.method("POST")
                .path("/review")
                .header("authorization", format!("Bearer {token}"))
                .header("x-scorchkit-retention", "none")
                .body_includes(format!(r#""case_id":"{}""#, case.id));
            then.status(200).json_body_obj(&answer);
        }));
    }
    let evaluation = service(&config, &policy, &events).evaluate(ROLE, target.clone()).await;
    for endpoint in cases {
        endpoint.assert_calls(1);
    }
    let evaluation = evaluation?;
    assert!(evaluation.eligible);
    config.evaluations.push(evaluation);
    let digest = example().appsec.evidence[0].identity.clone();
    let input = ModelAnalysisInput::new(&digest, "password=private-review-fixture")?;
    let bound = service(&config, &policy, &events);
    let mut review = server.mock(|when, then| {
        when.method("POST")
            .path("/review")
            .header("authorization", format!("Bearer {token}"))
            .header("x-scorchkit-retention", "none")
            .body_includes("password=%5BREDACTED%5D")
            .body_excludes("private-review-fixture")
            .body_excludes(token);
        then.status(200).json_body_obj(&analysis(digest.clone()));
    });
    let record =
        bound.analyze(ROLE, target.clone(), "review/v1", vec![input.clone()], "Review").await;
    review.assert_calls(1);
    let record = record?;
    record.validate()?;
    assert_eq!(
        record.model_provenance.ok_or("provenance")?.execution_location,
        ModelExecutionLocation::ServiceManaged
    );
    review.delete();
    for _ in 0..6 {
        let ScanEvent::Custom { kind, data } = audit.try_recv()? else {
            return Err("service decision".into());
        };
        assert_eq!(kind, "model.service_decision");
        assert_eq!(data["decision"], "allowed");
        assert!(!data.to_string().contains(token));
    }
    rejected_replies(&server, &config, &policy, &target, &input).await
}

async fn rejected_replies(
    server: &httpmock::MockServer,
    config: &ModelAnalysisConfig,
    policy: &EngagementPolicy,
    target: &PolicyTarget,
    input: &ModelAnalysisInput,
) -> TestResult {
    let events = EventBus::default();
    let attempt = |config: &ModelAnalysisConfig| {
        let bound = service(config, policy, &events);
        async move {
            bound.analyze(ROLE, target.clone(), "review/v1", vec![input.clone()], "Review").await
        }
    };
    let mut small = config.clone();
    let ModelAdapterConfig::ServiceManaged { data_policy, .. } = &mut small.bindings[0].adapter
    else {
        return Err("wrong test adapter".into());
    };
    data_policy.max_input_bytes = 1;
    let mut endpoint = server.mock(|when, then| {
        when.path("/review");
        then.status(200).body("response");
    });
    let error = attempt(&small).await.err().ok_or("input budget")?;
    assert!(error.to_string().contains("request exceeds"), "{error}");
    endpoint.assert_calls(0);
    let mut small = config.clone();
    let ModelAdapterConfig::ServiceManaged { data_policy, .. } = &mut small.bindings[0].adapter
    else {
        return Err("wrong test adapter".into());
    };
    data_policy.max_output_bytes = 2;
    let error = attempt(&small).await.err().ok_or("output budget")?;
    assert!(matches!(error, scorchkit::ScorchError::HttpResponseLimit { limit_bytes: 2 }));
    endpoint.assert_calls(1);
    endpoint.delete();
    let other = server.mock(|when, then| {
        when.path("/other");
        then.status(200);
    });
    let mut redirect = server.mock(|when, then| {
        when.path("/review");
        then.status(307).header("Location", server.url("/other"));
    });
    assert!(attempt(config).await.is_err());
    redirect.assert_calls(1);
    other.assert_calls(0);
    redirect.delete();
    let mut wrong_model = analysis(input.evidence_digest.clone());
    wrong_model.model = "other".into();
    let mut wrong_role = analysis(input.evidence_digest.clone());
    wrong_role.role = ModelRole::Planning;
    let invalid_confidence = response(ModelResponsePayload::Analysis {
        summary: "Review".into(),
        confidence_bps: 10_001,
        evidence_digests: vec![],
    });
    for reply in [wrong_model, wrong_role, analysis("9".repeat(64)), invalid_confidence] {
        let mut endpoint = server.mock(|when, then| {
            when.path("/review");
            then.status(200).json_body_obj(&reply);
        });
        assert!(attempt(config).await.is_err());
        endpoint.assert_calls(1);
        endpoint.delete();
    }
    Ok(())
}

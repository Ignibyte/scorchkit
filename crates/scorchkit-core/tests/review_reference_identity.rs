//! Capture the v1 identities that a saved review can cite across timestamp migrations.

use scorchkit_core::{
    AgentAnalysisRecord, CorrelationKey, FindingCorrelationContributors,
    FindingCorrelationDecision, FindingSuppression, FindingSuppressionScope,
    FindingSuppressionScopeKind, FindingTriageState, FindingTriageTransition,
    ModelAnalysisProvenance, ModelExecutionLocation, ModelRole, TriageActor, TriageActorKind,
    VerificationAttempt, VerificationConditions, VerificationCoverage, VerificationOutcome,
    MODEL_ANALYSIS_CONTRACT_V1, MODEL_ANALYSIS_PROVENANCE_V1,
};

fn record_identities(stamp: &str) -> Result<[String; 3], Box<dyn std::error::Error>> {
    let triage = FindingTriageTransition::new(
        "finding-1",
        1,
        None,
        FindingTriageState::NeedsContext,
        TriageActor::new(TriageActorKind::Human, "reviewer"),
        "Review the recorded evidence",
        stamp.parse()?,
    );
    triage.validate()?;

    let analysis = AgentAnalysisRecord::from_model(
        ModelAnalysisProvenance {
            schema: MODEL_ANALYSIS_PROVENANCE_V1.into(),
            contract_version: MODEL_ANALYSIS_CONTRACT_V1.into(),
            provider: "fixture".into(),
            model: "review".into(),
            role: ModelRole::FindingValidation,
            input_evidence_digests: vec!["1".repeat(64)],
            workflow_version: "review/v1".into(),
            created_at: stamp.parse()?,
            confidence_bps: 5_000,
            execution_location: ModelExecutionLocation::HostManaged,
        },
        "Review the recorded evidence",
    )?;
    analysis.validate()?;

    let attempt = VerificationAttempt::new(
        "path-1",
        "selection-1",
        VerificationCoverage::Incomplete,
        VerificationOutcome::NotReproduced,
        VerificationConditions { deployment_identity: None, config_identities: Vec::new() },
        vec![],
        stamp.parse()?,
    );
    Ok([triage.identity, analysis.identity, attempt.identity])
}

#[test]
fn v1_review_reference_ids_survive_timestamp_migration() -> Result<(), Box<dyn std::error::Error>> {
    // Captured from the v1 writers using chrono 0.4.45. Triage includes Unix
    // microseconds, model provenance includes JSON, and verification uses RFC 3339
    // with an explicit UTC offset. The leap second folds onto the next second
    // only in the triage ID.
    for (stamp, expected) in [
        (
            "1969-12-31T23:59:59.999999999Z",
            [
                "b481e8b8cb36ebfef957481447ea0a2c86ee87a1df19a1e611dbb5a410f321fb",
                "2fb9e24682aa46c552de6e40c81cca2017042f538c94de92c004a05b7ebd7b00",
                "e92e37b1b1219adb98a5195d6b52ddf2c6650ebe33ee1ebe90ab0cf7f75e08cc",
            ],
        ),
        (
            "2016-12-31T23:59:60.123456789Z",
            [
                "7ba4160383f5f57224f99bb51c95cc561b4efe9ab33e7303c8ef568256794925",
                "d5761783bf230bec622d636881c7122458a926e55de56349141d9e04dffcda13",
                "13c3399228c9dfc9acbdb5064e2d1ffadc601a706801e55139e8bcb0d8caf9bb",
            ],
        ),
        (
            "2017-01-01T00:00:00.123456789Z",
            [
                "7ba4160383f5f57224f99bb51c95cc561b4efe9ab33e7303c8ef568256794925",
                "14ec5d41fa51dc76cc66a362587f961d13d2724719ac0e7b0bb98a053dbf2f2c",
                "b73249928a7d5b66766c22c9379afc75c9bc023b584c9f666b1af025f2d43a1b",
            ],
        ),
        (
            "+10001-01-01T01:00:00.123+01:00",
            [
                "4310b785557133818a93c88b641a950794b921c653df7034e84afdc18dff4923",
                "177a989e17a85281e46670768ec1b076f432a4d37e27874940af7ba150592e0d",
                "cf9bed13db77168e5fc3a28669e6705933e5a5e427d08830f5a31c9afa43c480",
            ],
        ),
    ] {
        assert_eq!(record_identities(stamp)?, expected, "{stamp}");
    }
    Ok(())
}

#[test]
fn v1_suppression_and_correlation_ids_survive_timestamp_migration(
) -> Result<(), Box<dyn std::error::Error>> {
    let actor = TriageActor::new(TriageActorKind::Human, "reviewer");
    let created = "1969-12-31T23:59:59.999999999Z".parse()?;
    let rule = FindingSuppression::new(
        FindingSuppressionScope {
            kind: FindingSuppressionScopeKind::Finding,
            project_identity: "project-1".into(),
            finding_identity: Some("finding-1".into()),
            rule_identity: None,
            target_identity: None,
        },
        actor.clone(),
        "Review pending",
        created,
        Some("2017-01-01T00:00:00.123456789Z".parse()?),
        Some("2016-12-31T23:59:60.123456789Z".parse()?),
    );
    rule.validate()?;
    let decision = FindingCorrelationDecision::new(
        "finding-1",
        FindingCorrelationContributors {
            finding_identities: vec!["finding-1".into(), "finding-2".into()],
            scanner_ids: vec!["scanner-a".into(), "scanner-b".into()],
            evidence_ids: vec!["a".repeat(64)],
            facets: vec![CorrelationKey::new("review", "same source")],
        },
        "Same observation",
        actor,
        "2016-12-31T23:59:60.123456789Z".parse()?,
    );
    decision.validate()?;
    // Captured from the chrono 0.4.45 writer. Both deadlines have the same Unix microsecond.
    assert_eq!(rule.identity, "8951cdbcb6f7c80f3e0334c1e7b7abd3fb72186329f85ad5e7f48b8a40de2849");
    assert_eq!(
        decision.identity,
        "beb930e95f3df281af8f88380edb4b5442318f962f45316fc57f20755731864d"
    );
    Ok(())
}

#[test]
fn legacy_finding_keeps_review_references_and_all_observation_dates(
) -> Result<(), Box<dyn std::error::Error>> {
    for stamp in [
        "1969-12-31T23:59:59.999999999Z",
        "2016-12-31T23:59:60.123456789Z",
        "2017-01-01T00:00:00.123456789Z",
    ] {
        let archive = serde_json::json!({
            "module_id": "fixture", "severity": "info", "title": "Review fixture",
            "description": "Historical observation", "affected_target": "src/app.rs:1",
            "timestamp": stamp, "evidence": "Archived scanner observation"
        });
        let finding: scorchkit_core::Finding = serde_json::from_value(archive)?;
        let document = serde_json::to_value(&finding)?;
        let canonical = &document["appsec"];
        assert_eq!(document["timestamp"], stamp);
        assert_eq!(canonical["provenance"]["collected_at"], stamp);
        assert_eq!(canonical["evidence"][0]["provenance"]["collected_at"], stamp);
        assert_eq!(
            (
                canonical["identity"]["value"].as_str(),
                canonical["evidence"][0]["identity"].as_str()
            ),
            (
                Some("501a1587ba756e8dc9d3cb6cda191ad1d854883b2a20c88dd14b58da70e7f5a6"),
                Some("c407b0dac35abc7f834369dfd268981dc9597e17397576846772ab3835178b5b")
            )
        );
        let reopened: scorchkit_core::Finding = serde_json::from_value(document.clone())?;
        assert_eq!(serde_json::to_value(reopened)?, document);
    }
    Ok(())
}

//! The review transport must bind a complete saved revision even when both inputs look valid.

use std::time::Duration;

use rmcp::model::{CallToolRequestParams, JsonObject};
use rmcp::ServiceExt;
use scorchkit::prelude::{
    Capability, EffectClass, ExplorationCoverageEntry, ExplorationCoverageOutcome, ExplorationEdge,
    ExplorationGoalState, ExplorationHypothesis, ExplorationHypothesisState,
    ExplorationHypothesisTransition, ExplorationIntent, ExplorationIntentState, ExplorationLedger,
    ExplorationNode, ExplorationReference, ExplorationReferenceKind, ExplorationRelation,
    InvestigationRun, EXPLORATION_LEDGER_SCHEMA_V1,
};
use scorchkit::{ExplorationFrontierGapKind, ExplorationValidationError};
use serde_json::{json, Value};

use super::{check_saved_review, saved_review_arguments, start_stdio_server, tool_structured};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn text<'a>(args: &'a JsonObject, key: &str) -> TestResult<&'a str> {
    args.get(key).and_then(Value::as_str).ok_or_else(|| format!("missing {key}").into())
}

fn review_revisions(original: &JsonObject) -> TestResult<[JsonObject; 2]> {
    let prior = ExplorationLedger::from_json_bytes(
        text(original, "ledger_json")?.as_bytes(),
        EXPLORATION_LEDGER_SCHEMA_V1,
        text(original, "ledger_digest")?,
    )?;
    let task = InvestigationRun::from_json_bytes(
        text(original, "run_json")?.as_bytes(),
        text(original, "run_digest")?,
        &prior,
    )?;
    let mut change = prior.begin_revision()?;
    let proof = ExplorationReference {
        kind: ExplorationReferenceKind::Test,
        identity: "review-check".into(),
    };
    let ExplorationNode::Goal(goal) = &mut change.input.nodes[0] else {
        return Err("primary goal required".into());
    };
    goal.state = ExplorationGoalState::Proven;
    goal.proof.push(proof.clone());
    let key = &prior.coverage_requirements[0];
    change.input.coverage_entries.push(ExplorationCoverageEntry {
        surface: key.surface.clone(),
        risk_area: key.risk_area.clone(),
        outcome: ExplorationCoverageOutcome::NoIssueFound,
        references: vec![proof],
        reason: None,
    });
    change.input.nodes.extend([
        ExplorationNode::Hypothesis(ExplorationHypothesis {
            id: "question".into(),
            goal_id: "goal".into(),
            statement: "Is the record current?".into(),
            state: ExplorationHypothesisState::Open,
            transitions: vec![ExplorationHypothesisTransition {
                sequence: 0,
                from: None,
                to: ExplorationHypothesisState::Open,
                reason: "Review a local record".into(),
                references: vec![],
            }],
        }),
        ExplorationNode::Intent(ExplorationIntent {
            id: "pending".into(),
            hypothesis_id: "question".into(),
            summary: "Reopen the saved result".into(),
            operation_id: "local.review".into(),
            state: ExplorationIntentState::Ready,
            priority: 1,
            dependencies: vec![],
            targets: vec![ExplorationReference {
                kind: ExplorationReferenceKind::Target,
                identity: "target".into(),
            }],
            expected_evidence: vec![ExplorationReferenceKind::Test],
            required_capabilities: vec![Capability::LocalState],
            strongest_effect: EffectClass::Passive,
        }),
    ]);
    change.input.edges.extend([
        ExplorationEdge {
            from: "goal".into(),
            to: "question".into(),
            relation: ExplorationRelation::Spawns,
        },
        ExplorationEdge {
            from: "question".into(),
            to: "pending".into(),
            relation: ExplorationRelation::Tests,
        },
    ]);
    let ledger = change.finish()?;
    assert!(ledger.frontier.ready.is_empty());
    assert_eq!(ledger.frontier.gaps.len(), 1);
    assert_eq!(ledger.frontier.gaps[0].kind, ExplorationFrontierGapKind::GoalClosed);
    let advanced = task.advance(&prior, &ledger)?;
    assert_eq!(advanced.task(), task.task());
    assert_ne!(advanced.identity()?, task.identity()?);
    assert_eq!(task.advance(&ledger, &ledger), Err(ExplorationValidationError::Identity));
    let mut completion = ledger.begin_revision()?;
    completion.input.run_state = scorchkit::ExplorationRunState::Succeeded;
    let finished = completion.finish()?;
    let updated = advanced.advance(&ledger, &finished)?;
    Ok([save(&advanced, &ledger)?, save(&updated, &finished)?])
}

fn save(advanced: &InvestigationRun, ledger: &ExplorationLedger) -> TestResult<JsonObject> {
    Ok(serde_json::from_value(json!({
        "run_json": serde_json::to_string(&advanced)?,
        "run_digest": advanced.identity()?,
        "ledger_json": serde_json::to_string(&ledger)?,
        "ledger_digest": ledger.identity,
    }))?)
}

fn rejected_inputs(earlier: &JsonObject, later: &JsonObject) -> TestResult<Vec<JsonObject>> {
    let mut cases = vec![];
    // Each pair has correct independent digests. The other revision's ledger must still fail.
    for (run, ledger) in [(earlier, later), (later, earlier)] {
        let mut mixed = run.clone();
        for key in ["ledger_json", "ledger_digest"] {
            mixed.insert(key.into(), ledger[key].clone());
        }
        cases.push(mixed);
    }
    let mut ambiguous = later.clone();
    let raw = text(later, "ledger_json")?;
    let duplicate = format!(r#"{{"schema":"{EXPLORATION_LEDGER_SCHEMA_V1}",{}"#, &raw[1..]);
    ambiguous.insert("ledger_json".into(), Value::String(duplicate));
    cases.push(ambiguous);
    Ok(cases)
}

#[tokio::test]
async fn review_rejects_cross_revision_pairs_and_recovers_in_the_same_stdio_session() -> TestResult
{
    let home = tempfile::tempdir()?;
    let earlier = saved_review_arguments("engagement")?;
    let [recorded, later] = review_revisions(&earlier)?;
    let archive = home.path().join("revisions.json");
    std::fs::write(&archive, serde_json::to_vec(&[earlier, later])?)?;
    let [earlier, later]: [JsonObject; 2] = serde_json::from_slice(&std::fs::read(&archive)?)?;
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut child = start_stdio_server(home.path())?;
        let reader = child.stdout.take().ok_or("missing server output")?;
        let writer = child.stdin.take().ok_or("missing server input")?;
        let client = ().serve((reader, writer)).await?;
        let review = |args| CallToolRequestParams::new("review_saved_run").with_arguments(args);
        for args in rejected_inputs(&earlier, &later)? {
            let result = client.call_tool(review(args)).await?;
            assert_eq!(result.is_error, Some(true));
            assert_eq!(tool_structured(&result)["outcome"], "error");
        }
        // Explicit proof closes the gap, but a running review cannot claim completion.
        let pending = client.call_tool(review(recorded)).await?;
        assert_ne!(pending.is_error, Some(true));
        let progress = &tool_structured(&pending)["result"];
        assert_eq!(progress["run_state"], "running");
        assert_eq!(progress["coverage_state"], "incomplete");
        assert_eq!(progress["coverage_gaps"], 0);
        assert_eq!(progress["unexamined_requirements"], 0);
        let response = client.call_tool(review(later.clone())).await?;
        assert_ne!(response.is_error, Some(true));
        let summary = &tool_structured(&response)["result"];
        assert_eq!(summary["objective"], "Review the stored finding");
        assert_eq!(summary["run_digest"], later["run_digest"]);
        assert_eq!(summary["ledger_digest"], later["ledger_digest"]);
        assert_eq!(summary["run_state"], "succeeded");
        assert_eq!(summary["coverage_state"], "complete");
        assert_eq!(summary["coverage_gaps"], 0);
        assert_eq!(summary["unexamined_requirements"], 0);
        check_saved_review(&client, earlier).await?;
        client.cancel().await?;
        assert!(child.wait().await?.success());
        Ok(())
    })
    .await?
}

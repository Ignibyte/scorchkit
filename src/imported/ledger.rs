//! Keep submitted claims visible as ARTEX hints, never as scanner proof.

use std::collections::BTreeMap;

use scorchkit_core::exploration::{
    compile_exploration_ledger, ExplorationCoverageRequirement, ExplorationEdge, ExplorationGoal,
    ExplorationGoalState, ExplorationHint, ExplorationHintSource, ExplorationLedger,
    ExplorationLedgerInput, ExplorationNode, ExplorationReference, ExplorationReferenceKind,
    ExplorationRelation, ExplorationRunState, InvestigationPurpose, InvestigationRun,
    InvestigationTask,
};

use super::{digest, Case, Check, Decision, Event, ReviewResult, Scope};

fn hint(
    input: &mut ExplorationLedgerInput,
    id: String,
    text: String,
    source: ExplorationHintSource,
    identity: String,
) {
    input.edges.push(ExplorationEdge {
        from: id.clone(),
        relation: ExplorationRelation::Suggests,
        to: "goal".into(),
    });
    input.nodes.push(ExplorationNode::Hint(ExplorationHint {
        id,
        goal_id: "goal".into(),
        text,
        source,
        references: vec![ExplorationReference {
            kind: ExplorationReferenceKind::HostAnalysis,
            identity,
        }],
    }));
}

pub(super) fn compile(
    scope: &Scope,
    initial: &str,
    cases: &BTreeMap<String, Case>,
    events: &[Event],
) -> ReviewResult<(InvestigationRun, ExplorationLedger)> {
    let label = if scope.fixture { "Synthetic fixture" } else { "External records" };
    let mut input = ExplorationLedgerInput {
        run_state: ExplorationRunState::Running,
        nodes: vec![ExplorationNode::Goal(ExplorationGoal {
            id: "goal".into(),
            statement: format!(
                "{label}. Review supplied findings for source revision {}",
                scope.revision
            ),
            state: ExplorationGoalState::Open,
            proof: vec![],
        })],
        edges: vec![],
        coverage_requirements: vec![ExplorationCoverageRequirement {
            surface: initial.to_owned(),
            risk_area: "independent assessment evidence".into(),
        }],
        coverage_entries: vec![],
    };
    for (id, case) in cases {
        input.coverage_requirements.push(ExplorationCoverageRequirement {
            surface: id.clone(),
            risk_area: "independent finding verification".into(),
        });
        hint(
            &mut input,
            id.clone(),
            format!(
                "Supplied {} severity item. Source evidence digest {}",
                case.observation.severity, case.observation.evidence_sha256
            ),
            ExplorationHintSource::HostAnalysis,
            id.clone(),
        );
    }
    for (i, event) in events.iter().enumerate() {
        let label = match &event.decision {
            Decision::RequestContext {} => "Requested context",
            Decision::Confirm {} => "Confirmed for remediation",
            Decision::Remediate { .. } => "Recorded a change",
            Decision::Verify { result: Check::Passed, .. } => "Recorded a passing check",
            Decision::Verify { result: Check::Failed, .. } => "Recorded a failed check",
        };
        hint(
            &mut input,
            format!("event-{i:04}"),
            format!("{label} for {} with evidence {}", event.case_id, event.evidence_sha256),
            ExplorationHintSource::Operator,
            digest(&("external-decision/v1", event))?,
        );
    }
    let ledger = compile_exploration_ledger(input).map_err(|_| "invalid review ledger")?;
    let run = InvestigationRun::start(
        InvestigationTask {
            run_id: initial.to_owned(),
            engagement_id: scope.engagement_id.clone(),
            target_id: digest(&scope.repository)?,
            primary_goal_id: "goal".into(),
            completion_criteria:
                "Require independently authenticated evidence before closing coverage".into(),
            purpose: InvestigationPurpose::FindingReview,
        },
        &ledger,
    )
    .map_err(|_| "invalid review task")?;
    Ok((run, ledger))
}

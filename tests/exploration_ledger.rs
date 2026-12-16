use scorchkit::prelude::*;
use scorchkit::{
    ExplorationCoverageGapKind, ExplorationCoverageState, ExplorationFrontierGapKind,
    ExplorationValidationError,
};

fn reference(kind: ExplorationReferenceKind, identity: &str) -> ExplorationReference {
    ExplorationReference { kind, identity: identity.to_string() }
}

fn goal() -> ExplorationNode {
    ExplorationNode::Goal(ExplorationGoal {
        id: "goal-1".to_string(),
        statement: "Prove the application authorization boundary".to_string(),
        state: ExplorationGoalState::Open,
        proof: Vec::new(),
    })
}

fn hypothesis() -> ExplorationNode {
    ExplorationNode::Hypothesis(ExplorationHypothesis {
        id: "hypothesis-1".to_string(),
        goal_id: "goal-1".to_string(),
        statement: "A user may read another user's record".to_string(),
        state: ExplorationHypothesisState::Open,
        transitions: vec![ExplorationHypothesisTransition {
            sequence: 0,
            from: None,
            to: ExplorationHypothesisState::Open,
            reason: "operator proposed a bounded authorization check".to_string(),
            references: Vec::new(),
        }],
    })
}

fn intent(id: &str, state: ExplorationIntentState, priority: i16) -> ExplorationNode {
    ExplorationNode::Intent(ExplorationIntent {
        id: id.to_string(),
        hypothesis_id: "hypothesis-1".to_string(),
        summary: format!("Compare the reviewed operation for {id}"),
        operation_id: "application.persona_compare".to_string(),
        state,
        priority,
        dependencies: Vec::new(),
        targets: vec![reference(ExplorationReferenceKind::Target, "target-1")],
        expected_evidence: vec![ExplorationReferenceKind::Evidence],
        required_capabilities: vec![Capability::DastScan],
        strongest_effect: EffectClass::Intrusive,
    })
}

fn edges_for(intent_id: &str) -> Vec<ExplorationEdge> {
    vec![
        ExplorationEdge {
            from: "goal-1".to_string(),
            relation: ExplorationRelation::Spawns,
            to: "hypothesis-1".to_string(),
        },
        ExplorationEdge {
            from: "hypothesis-1".to_string(),
            relation: ExplorationRelation::Tests,
            to: intent_id.to_string(),
        },
    ]
}

fn coverage_requirement() -> ExplorationCoverageRequirement {
    ExplorationCoverageRequirement {
        surface: "GET /api/records/{id}".to_string(),
        risk_area: "Authorization".to_string(),
    }
}

fn coverage_entry(outcome: ExplorationCoverageOutcome) -> ExplorationCoverageEntry {
    ExplorationCoverageEntry {
        surface: "GET /api/records/{id}".to_string(),
        risk_area: "authorization".to_string(),
        outcome,
        references: vec![reference(ExplorationReferenceKind::Test, "test-authz-1")],
        reason: None,
    }
}

fn input(run_state: ExplorationRunState) -> ExplorationLedgerInput {
    ExplorationLedgerInput {
        run_state,
        nodes: vec![goal(), hypothesis(), intent("intent-1", ExplorationIntentState::Ready, 10)],
        edges: edges_for("intent-1"),
        coverage_requirements: vec![coverage_requirement()],
        coverage_entries: vec![coverage_entry(ExplorationCoverageOutcome::NoIssueFound)],
    }
}

fn compile(input: ExplorationLedgerInput) -> ExplorationLedger {
    compile_exploration_ledger(input)
        .unwrap_or_else(|error| panic!("compile exploration fixture: {error}"))
}

fn hypothesis_mut(input: &mut ExplorationLedgerInput) -> &mut ExplorationHypothesis {
    input
        .nodes
        .iter_mut()
        .find_map(|node| match node {
            ExplorationNode::Hypothesis(value) => Some(value),
            _ => None,
        })
        .unwrap_or_else(|| panic!("hypothesis fixture"))
}

fn intent_mut<'a>(input: &'a mut ExplorationLedgerInput, id: &str) -> &'a mut ExplorationIntent {
    input
        .nodes
        .iter_mut()
        .find_map(|node| match node {
            ExplorationNode::Intent(value) if value.id == id => Some(value),
            _ => None,
        })
        .unwrap_or_else(|| panic!("intent fixture: {id}"))
}

#[test]
fn folded_review_text_is_redacted_before_it_can_be_saved() {
    for separator in ['\u{2003}', '\0'] {
        let mut review = input(ExplorationRunState::Paused);
        hypothesis_mut(&mut review).statement =
            format!("Inspect password{separator}=fixture-only-value now");
        let ledger = compile(review);
        let stored = serde_json::to_vec(&ledger).expect("serialize review");
        let text = std::str::from_utf8(&stored).expect("JSON text");
        assert!(!text.contains("fixture-only-value"));
        assert!(text.contains("Inspect password =[REDACTED] now"));
        assert_eq!(
            ExplorationLedger::from_json_bytes(&stored, &ledger.schema, &ledger.identity),
            Ok(ledger)
        );
    }
}

#[test]
fn multiline_headers_and_case_folded_coverage_keys_survive_restore() {
    let mut review = input(ExplorationRunState::Paused);
    hypothesis_mut(&mut review).statement =
        "Authorization: Bearer fixture-only-value\nVerify source".into();
    let label = "Review password=fixture-only-label";
    review.coverage_requirements[0].risk_area = label.into();
    review.coverage_entries[0].risk_area = label.into();
    let ledger = compile(review);
    let stored = serde_json::to_vec(&ledger).expect("serialize review");
    assert!(!std::str::from_utf8(&stored).expect("JSON text").contains("fixture-only"));
    assert_eq!(ledger.coverage_requirements[0].risk_area, "review password=[redacted]");
    assert_eq!(ledger.validate(), Ok(()));
    assert_eq!(
        ExplorationLedger::from_json_bytes(&stored, &ledger.schema, &ledger.identity),
        Ok(ledger)
    );
}

#[test]
fn lowercasing_a_coverage_key_cannot_publish_a_credential() {
    let mut review = input(ExplorationRunState::Paused);
    let label = "Inspect API_\u{212A}EY=fixture-only-label";
    review.coverage_requirements[0].risk_area = label.into();
    review.coverage_entries[0].risk_area = label.into();
    let ledger = compile(review);
    assert_eq!(ledger.coverage_requirements[0].risk_area, "inspect api_key=[redacted]");
    assert_eq!(ledger.coverage.entries[0].risk_area, ledger.coverage_requirements[0].risk_area);
    assert_eq!(ledger.validate(), Ok(()));
}

#[test]
fn canonical_snapshot_is_order_stable_redacted_and_public() {
    let mut first = input(ExplorationRunState::Running);
    if let ExplorationNode::Goal(value) = &mut first.nodes[0] {
        value.statement = "  Inspect password=fixture-secret\ncarefully  ".to_string();
    }
    let mut permuted = first.clone();
    let compiled = compile(first);
    assert_eq!(compiled.schema, EXPLORATION_LEDGER_SCHEMA_V1);
    assert_eq!(compiled.frontier.ready.len(), 1);
    assert_eq!(compiled.frontier.ready[0].required_capabilities, vec![Capability::DastScan]);
    assert_eq!(compiled.frontier.ready[0].strongest_effect, EffectClass::Intrusive);
    let encoded = serde_json::to_string(&compiled)
        .unwrap_or_else(|error| panic!("serialize exploration ledger: {error}"));
    assert!(!encoded.contains("fixture-secret"));
    assert!(!encoded.contains("\ncarefully"));
    assert!(compiled.validate().is_ok());

    permuted.nodes.reverse();
    permuted.edges.reverse();
    let second = compile(permuted);
    assert_eq!(compiled.identity, second.identity);
}

#[test]
fn hypothesis_close_and_evidence_backed_reopen_control_frontier() {
    let mut closed = input(ExplorationRunState::Running);
    let hypothesis = hypothesis_mut(&mut closed);
    hypothesis.state = ExplorationHypothesisState::Closed;
    hypothesis.transitions.push(ExplorationHypothesisTransition {
        sequence: 1,
        from: Some(ExplorationHypothesisState::Open),
        to: ExplorationHypothesisState::Closed,
        reason: "comparable negative proof".to_string(),
        references: vec![reference(ExplorationReferenceKind::Test, "test-negative-1")],
    });
    let closed = compile(closed);
    assert!(closed.frontier.ready.is_empty());
    assert_eq!(closed.frontier.gaps[0].kind, ExplorationFrontierGapKind::HypothesisClosed);

    let mut reopened = input(ExplorationRunState::Running);
    let hypothesis = hypothesis_mut(&mut reopened);
    hypothesis.transitions.push(ExplorationHypothesisTransition {
        sequence: 1,
        from: Some(ExplorationHypothesisState::Open),
        to: ExplorationHypothesisState::Closed,
        reason: "comparable negative proof".to_string(),
        references: vec![reference(ExplorationReferenceKind::Test, "test-negative-1")],
    });
    hypothesis.transitions.push(ExplorationHypothesisTransition {
        sequence: 2,
        from: Some(ExplorationHypothesisState::Closed),
        to: ExplorationHypothesisState::Open,
        reason: "new deployment evidence invalidated the prior condition".to_string(),
        references: vec![reference(ExplorationReferenceKind::Evidence, "evidence-new-1")],
    });
    let reopened = compile(reopened);
    assert_eq!(reopened.frontier.ready.len(), 1);
}

fn paused_review() -> ExplorationLedgerInput {
    ExplorationLedgerInput {
        run_state: ExplorationRunState::Paused,
        nodes: vec![goal(), hypothesis()],
        edges: vec![ExplorationEdge {
            from: "goal-1".into(),
            relation: ExplorationRelation::Spawns,
            to: "hypothesis-1".into(),
        }],
        coverage_requirements: vec![coverage_requirement()],
        coverage_entries: vec![],
    }
}

#[test]
fn reopening_requires_a_previously_uncited_proof_for_that_question() {
    use ExplorationHypothesisState::{Closed, Open};
    use ExplorationReferenceKind::{Evidence, HostAnalysis, ModelAnalysis, Test};

    let mut source = paused_review();
    let h = hypothesis_mut(&mut source);
    h.state = Closed;
    h.transitions[0].references = vec![reference(Evidence, "original")];
    for (sequence, from, to, proof) in [
        (1, Open, Closed, "first-review"),
        (2, Closed, Open, "later-observation"),
        (3, Open, Closed, "first-review"),
    ] {
        h.transitions.push(ExplorationHypothesisTransition {
            sequence,
            from: Some(from),
            to,
            reason: format!("Reviewed record {proof}"),
            references: vec![reference(Evidence, proof)],
        });
    }
    let closed = compile(source.clone());
    for (references, fresh) in [
        (vec![reference(Evidence, "original")], false),
        (vec![reference(Evidence, " later-observation ")], false),
        (vec![reference(Evidence, "first-review"), reference(ModelAnalysis, "new-note")], false),
        (vec![reference(HostAnalysis, "another-note")], false),
        (vec![reference(Evidence, "first-review"), reference(Evidence, "added")], true),
        (vec![reference(Test, "first-review")], true),
    ] {
        let mut edit = source.clone();
        let h = hypothesis_mut(&mut edit);
        h.state = Open;
        h.transitions.push(ExplorationHypothesisTransition {
            sequence: 4,
            from: Some(Closed),
            to: Open,
            reason: "Review the supporting records".into(),
            references,
        });
        h.transitions.reverse();
        let result = compile_exploration_ledger(edit);
        if fresh {
            let review = result.expect("a newly cited proof can support reopening");
            assert_eq!(review.validate_history_since(&closed), Ok(()));
            let doc = serde_json::to_value(&review).expect("serialize review");
            assert_eq!(
                ExplorationLedger::from_document(&doc, &review.schema, &review.identity),
                Ok(review)
            );
        } else {
            assert_eq!(result.err(), Some(ExplorationValidationError::History));
        }
    }
}

#[test]
fn a_matching_digest_cannot_restore_a_reopening_based_only_on_old_proof() {
    let mut source = paused_review();
    let h = hypothesis_mut(&mut source);
    h.state = ExplorationHypothesisState::Closed;
    h.transitions.push(ExplorationHypothesisTransition {
        sequence: 1,
        from: Some(ExplorationHypothesisState::Open),
        to: ExplorationHypothesisState::Closed,
        reason: "Reviewed the stored observation".into(),
        references: vec![reference(ExplorationReferenceKind::Evidence, "first-record")],
    });
    let closed = compile(source);
    let mut document = serde_json::to_value(&closed).expect("closed review");
    let record = document.pointer_mut("/nodes/1/record").expect("hypothesis");
    record["state"] = "open".into();
    record["transitions"].as_array_mut().expect("decisions").push(serde_json::json!({
        "sequence": 2,
        "from": "closed",
        "to": "open",
        "reason": "Reconsidered the same record",
        "references": [{"kind": "evidence", "identity": "first-record"}]
    }));
    document.as_object_mut().expect("review document").remove("identity");
    let digest = scorchkit::engine::observation::canonical_json_sha256(&document);
    document["identity"] = digest.clone().into();
    assert_eq!(
        ExplorationLedger::from_document(&document, &closed.schema, &digest),
        Err(ExplorationValidationError::History)
    );
    let candidate: ExplorationLedger = serde_json::from_value(document).expect("well-formed v1");
    assert_eq!(candidate.validate_history_since(&closed), Err(ExplorationValidationError::History));
    assert_eq!(closed.validate(), Ok(()));
}

#[test]
fn successive_reviews_preserve_each_prior_hypothesis_transition() {
    let mut source = paused_review();
    let initial = compile(source.clone());
    let h = hypothesis_mut(&mut source);
    h.state = ExplorationHypothesisState::Closed;
    h.transitions.push(ExplorationHypothesisTransition {
        sequence: 1,
        from: Some(ExplorationHypothesisState::Open),
        to: ExplorationHypothesisState::Closed,
        reason: "Reviewed the original evidence".into(),
        references: vec![reference(ExplorationReferenceKind::Evidence, "observation-1")],
    });
    let review = compile(source.clone());
    let saved = serde_json::to_value(&review).expect("serialize closed review");
    let closed = ExplorationLedger::from_document(&saved, &review.schema, &review.identity)
        .expect("read prior review");
    assert_eq!(closed.validate_history_since(&initial), Ok(()));
    assert_eq!(closed.validate_history_since(&closed), Ok(()));
    assert_eq!(initial.validate_history_since(&closed), Err(ExplorationValidationError::History));

    let mut edited = source.clone();
    hypothesis_mut(&mut edited).statement = "A different question".into();
    assert_eq!(
        compile(edited).validate_history_since(&closed),
        Err(ExplorationValidationError::History)
    );
    let mut edited = source.clone();
    hypothesis_mut(&mut edited).transitions[1].reason = "A different conclusion".into();
    assert_eq!(
        compile(edited).validate_history_since(&closed),
        Err(ExplorationValidationError::History)
    );
    let mut edited = source.clone();
    hypothesis_mut(&mut edited).transitions[1].references[0].identity = "observation-2".into();
    assert_eq!(
        compile(edited).validate_history_since(&closed),
        Err(ExplorationValidationError::History)
    );

    let h = hypothesis_mut(&mut source);
    h.state = ExplorationHypothesisState::Open;
    h.transitions.push(ExplorationHypothesisTransition {
        sequence: 2,
        from: Some(ExplorationHypothesisState::Closed),
        to: ExplorationHypothesisState::Open,
        reason: "A new record arrived".into(),
        references: vec![reference(ExplorationReferenceKind::Evidence, "observation-2")],
    });
    let reopened = compile(source.clone());
    assert_eq!(reopened.validate_history_since(&closed), Ok(()));
    let mut corrupt = closed.clone();
    corrupt.identity.clear();
    assert_eq!(
        reopened.validate_history_since(&corrupt),
        Err(ExplorationValidationError::Identity)
    );
    assert_eq!(corrupt.validate_history_since(&closed), Err(ExplorationValidationError::Identity));

    let mut reassigned = source.clone();
    let ExplorationNode::Goal(new_goal) = &mut reassigned.nodes[0] else { panic!("expected goal") };
    new_goal.id = "goal-2".into();
    hypothesis_mut(&mut reassigned).goal_id = "goal-2".into();
    reassigned.edges[0].from = "goal-2".into();
    assert_eq!(
        compile(reassigned).validate_history_since(&closed),
        Err(ExplorationValidationError::History)
    );

    source.nodes = vec![goal()];
    source.edges.clear();
    let removed = compile(source.clone());
    assert_eq!(removed.validate_history_since(&closed), Err(ExplorationValidationError::History));
    assert_eq!(closed.validate_history_since(&removed), Ok(()));
    let ExplorationNode::Goal(mut replacement) = goal() else { panic!("expected goal") };
    replacement.id = "hypothesis-1".into();
    source.nodes.push(ExplorationNode::Goal(replacement));
    assert_eq!(
        compile(source).validate_history_since(&closed),
        Err(ExplorationValidationError::History)
    );
}

#[test]
fn hypothesis_history_requires_reason_proof_order_and_state_parity() {
    let mut missing_proof = input(ExplorationRunState::Running);
    let hypothesis = hypothesis_mut(&mut missing_proof);
    hypothesis.state = ExplorationHypothesisState::Closed;
    hypothesis.transitions.push(ExplorationHypothesisTransition {
        sequence: 1,
        from: Some(ExplorationHypothesisState::Open),
        to: ExplorationHypothesisState::Closed,
        reason: "closed without proof".to_string(),
        references: Vec::new(),
    });
    assert_eq!(compile_exploration_ledger(missing_proof), Err(ExplorationValidationError::History));

    let mut wrong_state = input(ExplorationRunState::Running);
    hypothesis_mut(&mut wrong_state).transitions.push(ExplorationHypothesisTransition {
        sequence: 1,
        from: Some(ExplorationHypothesisState::Open),
        to: ExplorationHypothesisState::Closed,
        reason: "supported close".to_string(),
        references: vec![reference(ExplorationReferenceKind::Evidence, "evidence-1")],
    });
    assert_eq!(compile_exploration_ledger(wrong_state), Err(ExplorationValidationError::History));
}

#[test]
fn frontier_requires_active_run_open_lineage_and_succeeded_dependencies() {
    let paused = compile(input(ExplorationRunState::Paused));
    assert_eq!(paused.frontier.gaps[0].kind, ExplorationFrontierGapKind::RunInactive);

    let mut proposed = input(ExplorationRunState::Running);
    intent_mut(&mut proposed, "intent-1").state = ExplorationIntentState::Proposed;
    let proposed = compile(proposed);
    assert_eq!(proposed.frontier.gaps[0].kind, ExplorationFrontierGapKind::IntentNotReady);

    let mut dependency = input(ExplorationRunState::Running);
    dependency.nodes.push(intent("intent-dependency", ExplorationIntentState::Running, 1));
    dependency.edges.push(ExplorationEdge {
        from: "hypothesis-1".to_string(),
        relation: ExplorationRelation::Tests,
        to: "intent-dependency".to_string(),
    });
    intent_mut(&mut dependency, "intent-1").dependencies = vec!["intent-dependency".to_string()];
    let pending = compile(dependency.clone());
    assert_eq!(pending.frontier.gaps[0].kind, ExplorationFrontierGapKind::DependencyPending);

    intent_mut(&mut dependency, "intent-dependency").state = ExplorationIntentState::Failed;
    let failed = compile(dependency.clone());
    assert_eq!(failed.frontier.gaps[0].kind, ExplorationFrontierGapKind::DependencyFailed);

    intent_mut(&mut dependency, "intent-dependency").state = ExplorationIntentState::Succeeded;
    let succeeded = compile(dependency);
    assert_eq!(succeeded.frontier.ready.len(), 1);
    assert_eq!(succeeded.frontier.ready[0].intent_id, "intent-1");
}

#[test]
fn frontier_order_is_priority_then_identity_and_never_authorization() {
    let mut value = input(ExplorationRunState::Running);
    value.nodes.push(intent("intent-b", ExplorationIntentState::Ready, 20));
    value.nodes.push(intent("intent-a", ExplorationIntentState::Ready, 20));
    for id in ["intent-b", "intent-a"] {
        value.edges.push(ExplorationEdge {
            from: "hypothesis-1".to_string(),
            relation: ExplorationRelation::Tests,
            to: id.to_string(),
        });
    }
    let ledger = compile(value);
    let ids: Vec<_> = ledger.frontier.ready.iter().map(|item| item.intent_id.as_str()).collect();
    assert_eq!(ids, vec!["intent-a", "intent-b", "intent-1"]);
    let wire = serde_json::to_value(&ledger.frontier.ready[0])
        .unwrap_or_else(|error| panic!("serialize frontier: {error}"));
    assert!(wire.get("authorized").is_none());
    assert!(wire.get("engagement").is_none());
}

#[test]
fn dependency_cycles_self_links_and_unknown_ids_fail_closed() {
    let mut cycle = input(ExplorationRunState::Running);
    cycle.nodes.push(intent("intent-2", ExplorationIntentState::Ready, 1));
    cycle.edges.push(ExplorationEdge {
        from: "hypothesis-1".to_string(),
        relation: ExplorationRelation::Tests,
        to: "intent-2".to_string(),
    });
    intent_mut(&mut cycle, "intent-1").dependencies = vec!["intent-2".to_string()];
    intent_mut(&mut cycle, "intent-2").dependencies = vec!["intent-1".to_string()];
    assert_eq!(compile_exploration_ledger(cycle), Err(ExplorationValidationError::Cycle));

    let mut self_link = input(ExplorationRunState::Running);
    intent_mut(&mut self_link, "intent-1").dependencies = vec!["intent-1".to_string()];
    assert_eq!(compile_exploration_ledger(self_link), Err(ExplorationValidationError::Cycle));

    let mut unknown = input(ExplorationRunState::Running);
    intent_mut(&mut unknown, "intent-1").dependencies = vec!["missing".to_string()];
    assert_eq!(compile_exploration_ledger(unknown), Err(ExplorationValidationError::Reference));
}

#[test]
fn relationship_matrix_and_required_lineage_are_enforced() {
    let mut invalid = input(ExplorationRunState::Running);
    invalid.edges.push(ExplorationEdge {
        from: "goal-1".to_string(),
        relation: ExplorationRelation::Tests,
        to: "intent-1".to_string(),
    });
    assert_eq!(compile_exploration_ledger(invalid), Err(ExplorationValidationError::Relation));

    let mut disconnected = input(ExplorationRunState::Running);
    disconnected.edges.retain(|edge| edge.relation != ExplorationRelation::Tests);
    assert_eq!(compile_exploration_ledger(disconnected), Err(ExplorationValidationError::Relation));

    let mut unknown = input(ExplorationRunState::Running);
    unknown.edges[0].to = "missing".to_string();
    assert_eq!(compile_exploration_ledger(unknown), Err(ExplorationValidationError::Reference));
}

#[test]
fn a_declared_goal_survives_revisions_before_its_first_question() {
    let mut source = input(ExplorationRunState::Running);
    let ExplorationNode::Goal(mut extra) = goal() else { panic!("expected goal") };
    extra.id = "new-goal".into();
    extra.statement = "Review the selected source revision".into();
    source.nodes.push(ExplorationNode::Goal(extra.clone()));
    let saved = compile(source);
    let bytes = serde_json::to_vec(&saved).expect("snapshot");
    let prior = ExplorationLedger::from_json_bytes(&bytes, &saved.schema, &saved.identity)
        .expect("restore goal before its first question");

    for change in ["rewrite", "remove", "replace"] {
        let mut edit = prior.begin_revision().expect("editable review");
        let position = prior
            .nodes
            .iter()
            .position(|node| matches!(node, ExplorationNode::Goal(g) if g.id == extra.id))
            .expect("goal");
        match change {
            "rewrite" => {
                let mut rewritten = extra.clone();
                rewritten.statement = "Investigate another system".into();
                edit.input.nodes[position] = ExplorationNode::Goal(rewritten);
            }
            "remove" => {
                edit.input.nodes.remove(position);
            }
            _ => {
                let ExplorationNode::Hypothesis(mut replacement) = hypothesis() else {
                    panic!("expected hypothesis")
                };
                replacement.id.clone_from(&extra.id);
                edit.input.nodes[position] = ExplorationNode::Hypothesis(replacement);
                edit.input.edges.push(ExplorationEdge {
                    from: "goal-1".into(),
                    relation: ExplorationRelation::Spawns,
                    to: extra.id.clone(),
                });
            }
        }
        let independent = compile(edit.input.clone());
        assert_eq!(
            independent.validate_history_since(&prior),
            Err(ExplorationValidationError::History)
        );
        assert_eq!(edit.finish(), Err(ExplorationValidationError::History));
    }

    let mut edit = prior.begin_revision().expect("editable review");
    let mut followup = extra.clone();
    followup.id = "follow-up".into();
    followup.statement = "Review a related change".into();
    edit.input.nodes.push(ExplorationNode::Goal(followup));
    let proven = edit
        .input
        .nodes
        .iter_mut()
        .find_map(|node| match node {
            ExplorationNode::Goal(goal) if goal.id == extra.id => Some(goal),
            _ => None,
        })
        .expect("declared goal");
    proven.state = ExplorationGoalState::Proven;
    proven.proof.push(reference(ExplorationReferenceKind::Test, "local-check"));
    assert_eq!(
        edit.finish().expect("add proof and a follow-up").validate_history_since(&prior),
        Ok(())
    );
}

#[test]
fn a_saved_question_keeps_the_meaning_of_its_goal() {
    let mut source = paused_review();
    let prior = compile(source.clone());
    let ExplorationNode::Goal(owner) = &mut source.nodes[0] else { panic!("goal fixture") };
    owner.state = ExplorationGoalState::Proven;
    owner.proof = vec![reference(ExplorationReferenceKind::Test, "test-original-goal")];
    assert_eq!(compile(source.clone()).validate_history_since(&prior), Ok(()));
    let ExplorationNode::Goal(owner) = &mut source.nodes[0] else { panic!("goal fixture") };
    owner.statement = "An unrelated project objective".into();
    assert_eq!(
        compile(source).validate_history_since(&prior),
        Err(ExplorationValidationError::History)
    );
}

#[test]
fn structural_edges_cannot_claim_another_records_parent_or_evidence() {
    let mut source = input(ExplorationRunState::Paused);
    let mut second_goal = goal();
    let ExplorationNode::Goal(record) = &mut second_goal else { panic!("goal fixture") };
    record.id = "goal-2".into();
    source.nodes.push(second_goal);
    let mut second_question = hypothesis();
    let ExplorationNode::Hypothesis(record) = &mut second_question else {
        panic!("question fixture")
    };
    record.id = "hypothesis-2".into();
    record.goal_id = "goal-2".into();
    source.nodes.push(second_question);
    source.nodes.push(intent("intent-2", ExplorationIntentState::Ready, 10));
    source.nodes.push(ExplorationNode::Fact(ExplorationFact {
        id: "fact".into(),
        intent_id: "intent-1".into(),
        statement: "Observed a record".into(),
        references: vec![reference(ExplorationReferenceKind::Evidence, "record-1")],
    }));
    source.nodes.push(ExplorationNode::FindingReference(ExplorationFindingReference {
        id: "finding-link".into(),
        intent_id: "intent-1".into(),
        finding: reference(ExplorationReferenceKind::Finding, "finding-1"),
    }));
    let edge = |from: &str, relation, to: &str| ExplorationEdge {
        from: from.into(),
        relation,
        to: to.into(),
    };
    source.edges.extend([
        edge("goal-2", ExplorationRelation::Spawns, "hypothesis-2"),
        edge("hypothesis-1", ExplorationRelation::Tests, "intent-2"),
        edge("intent-1", ExplorationRelation::Yields, "fact"),
        edge("intent-1", ExplorationRelation::Yields, "finding-link"),
        edge("fact", ExplorationRelation::Supports, "hypothesis-2"),
    ]);
    let valid = compile(source.clone());
    for extra in [
        edge("goal-2", ExplorationRelation::Spawns, "hypothesis-1"),
        edge("hypothesis-2", ExplorationRelation::Tests, "intent-1"),
        edge("intent-2", ExplorationRelation::Yields, "fact"),
        edge("intent-2", ExplorationRelation::Yields, "finding-link"),
    ] {
        let mut changed = source.clone();
        changed.edges.push(extra.clone());
        assert_eq!(
            compile_exploration_ledger(changed),
            Err(ExplorationValidationError::Relation),
            "{extra:?}"
        );
        let mut archive = valid.clone();
        archive.edges.push(extra);
        archive.edges.sort();
        let mut document = serde_json::to_value(&archive).expect("archived review");
        document.as_object_mut().expect("object").remove("identity");
        let digest = scorchkit::engine::observation::canonical_json_sha256(&document);
        archive.identity = digest;
        let bytes = serde_json::to_vec(&archive).expect("archive");
        assert_eq!(
            ExplorationLedger::from_json_bytes(&bytes, &archive.schema, &archive.identity),
            Err(ExplorationValidationError::Relation)
        );
    }
}

#[test]
fn facts_require_scanner_proof_and_findings_remain_references() {
    let mut value = input(ExplorationRunState::Running);
    value.nodes.push(ExplorationNode::Fact(ExplorationFact {
        id: "fact-1".to_string(),
        intent_id: "intent-1".to_string(),
        statement: "The response exposed another record".to_string(),
        references: vec![reference(ExplorationReferenceKind::ModelAnalysis, "analysis-1")],
    }));
    value.edges.push(ExplorationEdge {
        from: "intent-1".to_string(),
        relation: ExplorationRelation::Yields,
        to: "fact-1".to_string(),
    });
    assert_eq!(compile_exploration_ledger(value), Err(ExplorationValidationError::Reference));

    let mut finding = input(ExplorationRunState::Running);
    finding.nodes.push(ExplorationNode::FindingReference(ExplorationFindingReference {
        id: "finding-link-1".to_string(),
        intent_id: "intent-1".to_string(),
        finding: reference(ExplorationReferenceKind::Finding, "finding-canonical-1"),
    }));
    finding.edges.push(ExplorationEdge {
        from: "intent-1".to_string(),
        relation: ExplorationRelation::Yields,
        to: "finding-link-1".to_string(),
    });
    let finding = compile(finding);
    assert!(finding.nodes.iter().any(|node| {
        matches!(
            node,
            ExplorationNode::FindingReference(link)
                if link.finding.identity == "finding-canonical-1"
        )
    }));
}

#[test]
fn hints_are_labeled_context_and_cannot_use_proof_relations() {
    let mut value = input(ExplorationRunState::Running);
    value.nodes.push(ExplorationNode::Hint(ExplorationHint {
        id: "hint-1".to_string(),
        goal_id: "goal-1".to_string(),
        text: "Model suggests checking object ownership".to_string(),
        source: ExplorationHintSource::ModelAnalysis,
        references: vec![reference(ExplorationReferenceKind::ModelAnalysis, "analysis-1")],
    }));
    value.edges.push(ExplorationEdge {
        from: "hint-1".to_string(),
        relation: ExplorationRelation::Suggests,
        to: "goal-1".to_string(),
    });
    assert!(compile_exploration_ledger(value.clone()).is_ok());
    let edge = value.edges.last_mut().unwrap_or_else(|| panic!("hint edge fixture"));
    edge.relation = ExplorationRelation::Supports;
    assert_eq!(compile_exploration_ledger(value), Err(ExplorationValidationError::Relation));
}

#[test]
fn coverage_never_infers_clean_from_absence_and_checks_exact_keys() {
    let mut absent = input(ExplorationRunState::Succeeded);
    absent.coverage_entries.clear();
    let absent = compile(absent);
    assert_eq!(absent.coverage.state, ExplorationCoverageState::Incomplete);
    assert_eq!(absent.coverage.gaps[0].kind, ExplorationCoverageGapKind::Unexamined);
    assert!(absent.coverage.caveat.contains("absent findings are not clean coverage"));

    let complete = compile(input(ExplorationRunState::Succeeded));
    assert_eq!(complete.coverage.state, ExplorationCoverageState::Complete);

    let running = compile(input(ExplorationRunState::Running));
    assert_eq!(running.coverage.state, ExplorationCoverageState::Incomplete);
    assert!(running.coverage.gaps.is_empty());

    let mut wrong_surface = input(ExplorationRunState::Succeeded);
    wrong_surface.coverage_entries[0].surface = "GET /api/other/{id}".to_string();
    let wrong_surface = compile(wrong_surface);
    assert!(wrong_surface
        .coverage
        .gaps
        .iter()
        .any(|gap| gap.kind == ExplorationCoverageGapKind::Unexamined));
}

#[test]
fn a_review_cannot_finish_by_dropping_a_declared_coverage_key() {
    let mut source = input(ExplorationRunState::Paused);
    let open_key = ExplorationCoverageRequirement {
        surface: "Review export".into(),
        risk_area: "authorization".into(),
    };
    source.coverage_requirements.push(open_key.clone());
    let prior = compile(source.clone());
    assert_eq!(prior.coverage.unexamined, vec![open_key.clone()]);

    source.run_state = ExplorationRunState::Succeeded;
    let incomplete = compile(source.clone());
    assert_eq!(incomplete.validate_history_since(&prior), Ok(()));
    assert_eq!(incomplete.coverage.state, ExplorationCoverageState::Incomplete);

    let mut edited = source.clone();
    edited.coverage_requirements.pop();
    for replacement in [None, Some("audit")] {
        let mut candidate = edited.clone();
        if let Some(risk_area) = replacement {
            let mut changed = open_key.clone();
            changed.risk_area = risk_area.into();
            candidate.coverage_entries.push(ExplorationCoverageEntry {
                surface: changed.surface.clone(),
                risk_area: changed.risk_area.clone(),
                ..coverage_entry(ExplorationCoverageOutcome::NoIssueFound)
            });
            candidate.coverage_requirements.push(changed);
        }
        let candidate = compile(candidate);
        assert_eq!(candidate.coverage.state, ExplorationCoverageState::Complete);
        assert_eq!(
            candidate.validate_history_since(&prior),
            Err(ExplorationValidationError::Coverage)
        );
    }

    source.coverage_entries.push(ExplorationCoverageEntry {
        surface: open_key.surface,
        risk_area: open_key.risk_area,
        outcome: ExplorationCoverageOutcome::NotApplicable,
        references: Vec::new(),
        reason: Some("This release has no export feature".into()),
    });
    let resolved = compile(source);
    assert_eq!(resolved.coverage.state, ExplorationCoverageState::Complete);
    assert_eq!(resolved.validate_history_since(&prior), Ok(()));
    assert_eq!(
        resolved.validate_history_since(&compile(input(ExplorationRunState::Paused))),
        Ok(())
    );
}

#[test]
fn coverage_requires_a_declared_scope_even_when_the_run_succeeded() {
    let mut review = input(ExplorationRunState::Succeeded);
    review.coverage_requirements.clear();
    for entries in [Vec::new(), review.coverage_entries.clone()] {
        review.coverage_entries = entries;
        assert_eq!(
            compile_exploration_ledger(review.clone()),
            Err(ExplorationValidationError::Value)
        );
    }
}

#[test]
fn coverage_keys_respect_the_byte_limit_after_unicode_lowercasing() {
    // U+0130 lowercases to ASCII i plus a combining dot (two bytes become three).
    let limit = scorchkit_core::MAX_EXPLORATION_TEXT_BYTES;
    let exact = format!("{}İ", "x".repeat(limit - 3));
    let over = format!("x{exact}");
    let mut review = input(ExplorationRunState::Succeeded);
    review.coverage_requirements[0].risk_area.clone_from(&exact);
    review.coverage_entries[0].risk_area = exact;
    let valid = compile(review.clone());
    assert_eq!(valid.coverage.state, ExplorationCoverageState::Complete);
    assert!(valid.validate().is_ok());
    let mut oversized_entry = review.clone();
    oversized_entry.coverage_entries[0].risk_area.clone_from(&over);
    assert_eq!(compile_exploration_ledger(oversized_entry), Err(ExplorationValidationError::Value));
    review.coverage_requirements[0].risk_area = over;
    assert_eq!(compile_exploration_ledger(review), Err(ExplorationValidationError::Value));
}

#[test]
fn coverage_outcome_truth_table_keeps_missing_proof_reason_and_followup_visible() {
    let mut missing_evidence = input(ExplorationRunState::Succeeded);
    missing_evidence.coverage_entries[0].references.clear();
    let missing_evidence = compile(missing_evidence);
    assert!(missing_evidence
        .coverage
        .gaps
        .iter()
        .any(|gap| gap.kind == ExplorationCoverageGapKind::MissingEvidence));

    let mut ruled_out = input(ExplorationRunState::Succeeded);
    ruled_out.coverage_entries[0].outcome = ExplorationCoverageOutcome::RuledOut;
    let ruled_out = compile(ruled_out);
    assert!(ruled_out
        .coverage
        .gaps
        .iter()
        .any(|gap| gap.kind == ExplorationCoverageGapKind::MissingReason));

    let mut not_applicable = input(ExplorationRunState::Succeeded);
    not_applicable.coverage_entries[0] = coverage_entry(ExplorationCoverageOutcome::NotApplicable);
    not_applicable.coverage_entries[0].references.clear();
    not_applicable.coverage_entries[0].reason = Some("The route has no object identifier".into());
    let not_applicable = compile(not_applicable);
    assert_eq!(not_applicable.coverage.state, ExplorationCoverageState::Complete);

    let mut follow_up = input(ExplorationRunState::Succeeded);
    follow_up.coverage_entries[0].outcome = ExplorationCoverageOutcome::NeedsFollowUp;
    follow_up.coverage_entries[0].reason = Some("A named persona is unavailable".into());
    let follow_up = compile(follow_up);
    assert!(follow_up
        .coverage
        .gaps
        .iter()
        .any(|gap| gap.kind == ExplorationCoverageGapKind::NeedsFollowUp));
}

#[test]
fn credential_assignments_cannot_be_used_as_review_identifiers() {
    let mut source = input(ExplorationRunState::Paused);
    source.coverage_entries[0].references[0].identity = "test:archive/abc-123".into();
    let prior = compile(source);
    let bytes = serde_json::to_vec(&prior).expect("serialize prior review");
    let restored = ExplorationLedger::from_json_bytes(&bytes, &prior.schema, &prior.identity)
        .expect("ordinary namespaced reference remains valid");

    for id in ["password:fixture-only", "X-Api-Key:fixture-only"] {
        let mut revision = restored.begin_revision().expect("valid prior review");
        revision.input.coverage_entries[0].references[0].identity = id.into();
        assert_eq!(revision.finish().err(), Some(ExplorationValidationError::Value));

        let mut document = serde_json::to_value(&prior).expect("prior document");
        document["coverage"]["entries"][0]["references"][0]["identity"] = id.into();
        document.as_object_mut().expect("review object").remove("identity");
        let digest = scorchkit::engine::observation::canonical_json_sha256(&document);
        document["identity"] = digest.clone().into();
        let encoded = serde_json::to_vec(&document).expect("serialize legacy review");
        assert_eq!(
            ExplorationLedger::from_json_bytes(&encoded, &prior.schema, &digest).err(),
            Some(ExplorationValidationError::Value)
        );
    }
}

#[test]
fn duplicate_invalid_and_oversized_inputs_fail_before_publication() {
    let mut duplicate = input(ExplorationRunState::Running);
    duplicate.nodes.push(goal());
    assert_eq!(compile_exploration_ledger(duplicate), Err(ExplorationValidationError::Duplicate));

    let mut invalid_id = input(ExplorationRunState::Running);
    intent_mut(&mut invalid_id, "intent-1").operation_id = "bash -c whoami".to_string();
    assert_eq!(compile_exploration_ledger(invalid_id), Err(ExplorationValidationError::Value));

    let mut duplicate_dependency = input(ExplorationRunState::Running);
    duplicate_dependency.nodes.push(intent(
        "intent-dependency",
        ExplorationIntentState::Succeeded,
        1,
    ));
    duplicate_dependency.edges.push(ExplorationEdge {
        from: "hypothesis-1".to_string(),
        relation: ExplorationRelation::Tests,
        to: "intent-dependency".to_string(),
    });
    intent_mut(&mut duplicate_dependency, "intent-1").dependencies =
        vec!["intent-dependency".to_string(), "intent-dependency".to_string()];
    assert_eq!(
        compile_exploration_ledger(duplicate_dependency),
        Err(ExplorationValidationError::Duplicate)
    );

    let mut targetless = input(ExplorationRunState::Running);
    intent_mut(&mut targetless, "intent-1").targets.clear();
    assert_eq!(compile_exploration_ledger(targetless), Err(ExplorationValidationError::Reference));

    let mut analysis_as_evidence = input(ExplorationRunState::Running);
    intent_mut(&mut analysis_as_evidence, "intent-1").expected_evidence =
        vec![ExplorationReferenceKind::ModelAnalysis];
    assert_eq!(
        compile_exploration_ledger(analysis_as_evidence),
        Err(ExplorationValidationError::Reference)
    );

    let mut oversized = input(ExplorationRunState::Running);
    oversized.nodes = vec![goal(); scorchkit_core::MAX_EXPLORATION_NODES + 1];
    assert_eq!(compile_exploration_ledger(oversized), Err(ExplorationValidationError::Limit));
}

#[test]
fn frontier_limit_fails_instead_of_hiding_ready_work() {
    let mut value = input(ExplorationRunState::Running);
    value.nodes.retain(|node| !matches!(node, ExplorationNode::Intent(_)));
    value.edges.retain(|edge| edge.relation != ExplorationRelation::Tests);
    for index in 0..=scorchkit_core::MAX_EXPLORATION_FRONTIER {
        let id = format!("intent-{index:03}");
        value.nodes.push(intent(&id, ExplorationIntentState::Ready, 1));
        value.edges.push(ExplorationEdge {
            from: "hypothesis-1".to_string(),
            relation: ExplorationRelation::Tests,
            to: id,
        });
    }
    assert_eq!(compile_exploration_ledger(value), Err(ExplorationValidationError::Limit));
}

#[test]
fn edit_a_restored_review_without_its_original_input(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let original = compile(input(ExplorationRunState::Paused));
    let saved = serde_json::to_vec(&original)?;
    let prior = ExplorationLedger::from_json_bytes(&saved, &original.schema, &original.identity)?;
    assert_eq!(prior.begin_revision()?.finish()?, original);

    let mut edit = prior.begin_revision()?;
    edit.input.run_state = ExplorationRunState::Running;
    let resumed = edit.finish()?;
    assert_ne!(resumed.identity, prior.identity);
    assert!(prior.frontier.ready.is_empty());
    assert_eq!(resumed.frontier.ready.len(), 1);
    resumed.validate_history_since(&prior)?;

    let mut rewrite = resumed.begin_revision()?;
    hypothesis_mut(&mut rewrite.input).transitions[0].reason = "A replacement rationale".into();
    assert_eq!(rewrite.finish(), Err(ExplorationValidationError::History));
    let mut omit = resumed.begin_revision()?;
    omit.input.coverage_requirements[0].surface = "Different report".into();
    omit.input.coverage_entries.clear();
    assert_eq!(omit.finish(), Err(ExplorationValidationError::Coverage));
    assert_eq!(serde_json::to_vec(&prior)?, saved);
    Ok(())
}

#[test]
fn compiled_ledger_rejects_identity_coverage_and_frontier_tampering() {
    let ledger = compile(input(ExplorationRunState::Running));

    let mut identity = ledger.clone();
    identity.identity = "0".repeat(64);
    assert_eq!(identity.validate(), Err(ExplorationValidationError::Identity));
    assert!(matches!(identity.begin_revision(), Err(ExplorationValidationError::Identity)));

    let mut coverage = ledger.clone();
    coverage.coverage.state = ExplorationCoverageState::Complete;
    coverage.identity = ledger.identity.clone();
    assert_eq!(coverage.validate(), Err(ExplorationValidationError::Coverage));
    assert!(matches!(coverage.begin_revision(), Err(ExplorationValidationError::Coverage)));

    let mut frontier = ledger.clone();
    frontier.frontier.ready.clear();
    frontier.identity = ledger.identity;
    assert_eq!(frontier.validate(), Err(ExplorationValidationError::Frontier));
    assert!(matches!(frontier.begin_revision(), Err(ExplorationValidationError::Frontier)));
}

#[test]
fn restored_review_requires_exact_fields_and_independent_identity() {
    let ledger = compile(input(ExplorationRunState::Paused));
    let document = serde_json::to_value(&ledger).expect("serialize review");
    let restore = |doc: &serde_json::Value| {
        ExplorationLedger::from_document(doc, &ledger.schema, &ledger.identity)
    };
    assert_eq!(restore(&document), Ok(ledger.clone()));
    assert_eq!(
        ExplorationLedger::from_document(&document, "other-schema", &ledger.identity),
        Err(ExplorationValidationError::Schema)
    );
    assert_eq!(
        ExplorationLedger::from_document(&document, &ledger.schema, "other-review"),
        Err(ExplorationValidationError::Identity)
    );

    // These fields disappear during ordinary typed deserialization.
    for (path, field, value) in [
        ("/nodes/0/record", "proof", serde_json::json!([])),
        ("/nodes/1/record/transitions/0", "from", serde_json::Value::Null),
        ("/coverage/entries/0", "reason", serde_json::Value::Null),
    ] {
        let mut changed = document.clone();
        changed.pointer_mut(path).expect("field parent")[field] = value;
        assert_eq!(
            serde_json::from_value::<ExplorationLedger>(changed.clone())
                .expect("decode equivalent values"),
            ledger
        );
        assert_eq!(restore(&changed), Err(ExplorationValidationError::NonCanonical));
    }
    let mut changed = document.clone();
    changed["schema"] = "other-schema".into();
    assert_eq!(restore(&changed), Err(ExplorationValidationError::Schema));
    changed = document.clone();
    changed["nodes"].as_array_mut().expect("node list").swap(0, 1);
    assert_eq!(restore(&changed), Err(ExplorationValidationError::NonCanonical));
    changed = document.clone();
    changed["coverage"]["entries"][0].as_object_mut().expect("coverage entry").remove("references");
    assert_eq!(restore(&changed), Err(ExplorationValidationError::Identity));
    changed = document.clone();
    changed["coverage"]["entries"][0]["references"][0]["identity"] = "other-observation".into();
    assert_eq!(restore(&changed), Err(ExplorationValidationError::Identity));
    changed = document.clone();
    changed["identity"] = "invented-digest".into();
    assert_eq!(
        ExplorationLedger::from_document(&changed, &ledger.schema, "invented-digest"),
        Err(ExplorationValidationError::Identity)
    );
    changed = document;
    changed["coverage"]["state"] = "complete".into();
    assert_eq!(restore(&changed), Err(ExplorationValidationError::Coverage));
}

#[test]
fn review_bytes_reject_ambiguous_json_before_it_loses_its_field_names() {
    let review = compile(input(ExplorationRunState::Paused));
    let bytes = serde_json::to_string(&review).expect("serialize review");
    let restore = |text: &str| {
        ExplorationLedger::from_json_bytes(text.as_bytes(), &review.schema, &review.identity)
    };
    let document = serde_json::to_value(&review).expect("review object");
    let pretty = serde_json::to_string_pretty(&document).expect("formatted review");
    assert_eq!(restore(&pretty), Ok(review.clone()));
    for (field, extra) in [
        (r#""schema":"#, r#""schema":"different","#),
        (r#""kind":"goal""#, r#""kind":"goal","#),
        (r#""record":{"#, r#""record":{},"#),
        (r#""sequence":0"#, r#""sequence":1,"#),
        (r#""reason":"#, r#""\u0072eason":"other decision","#),
        (r#""identity":"test-authz-1""#, r#""identity":"other-proof","#),
    ] {
        assert!(bytes.contains(field), "missing fixture field {field}");
        let duplicate = bytes.replacen(field, &format!("{extra}{field}"), 1);
        let collapsed: serde_json::Value = serde_json::from_str(&duplicate).expect("JSON object");
        assert_eq!(collapsed, document);
        assert_eq!(restore(&duplicate), Err(ExplorationValidationError::NonCanonical), "{field}");
    }
    let mut extra_null = document;
    extra_null["coverage"]["entries"][0]["reason"] = serde_json::Value::Null;
    assert_eq!(restore(&extra_null.to_string()), Err(ExplorationValidationError::NonCanonical));
    assert_eq!(restore(&format!("{bytes} {{}}")), Err(ExplorationValidationError::NonCanonical));
}

#[test]
fn saved_review_rejects_unknown_fields_before_they_can_be_discarded() {
    let review = compile(input(ExplorationRunState::Running));
    let snapshot = serde_json::to_value(&review).expect("serialize review");
    for path in [
        "",
        "/nodes/0",
        "/nodes/0/record",
        "/nodes/1/record/transitions/0",
        "/edges/0",
        "/coverage_requirements/0",
        "/coverage",
        "/coverage/entries/0",
        "/coverage/entries/0/references/0",
        "/frontier",
        "/frontier/ready/0",
    ] {
        let mut changed = snapshot.clone();
        changed
            .pointer_mut(path)
            .and_then(serde_json::Value::as_object_mut)
            .expect("existing review field")
            .insert("extra_review_note".into(), serde_json::json!("outside the v1 record"));
        assert!(
            serde_json::from_value::<ExplorationLedger>(changed.clone()).is_err(),
            "accepted unknown field at {path}"
        );
        assert_eq!(
            ExplorationLedger::from_document(&changed, &review.schema, &review.identity,),
            Err(ExplorationValidationError::NonCanonical),
            "restored unknown field at {path}"
        );
    }
}

#[test]
fn serde_round_trip_and_production_contract_are_provider_neutral() {
    let ledger = compile(input(ExplorationRunState::Running));
    let encoded = serde_json::to_vec(&ledger)
        .unwrap_or_else(|error| panic!("encode exploration ledger: {error}"));
    let decoded: ExplorationLedger = serde_json::from_slice(&encoded)
        .unwrap_or_else(|error| panic!("decode exploration ledger: {error}"));
    assert_eq!(ledger, decoded);
    assert!(decoded.validate().is_ok());

    let source = include_str!("../crates/scorchkit-core/src/exploration.rs").to_lowercase();
    for vendor in ["artex", "codex", "chatgpt", "claude"] {
        assert!(!source.contains(vendor), "provider-specific production token: {vendor}");
    }
}

fn source_review_task() -> InvestigationTask {
    InvestigationTask {
        run_id: "run-1".into(),
        engagement_id: "engagement-1".into(),
        target_id: "source-1".into(),
        primary_goal_id: "goal-1".into(),
        completion_criteria: "Review the evidence at this revision".into(),
        purpose: InvestigationPurpose::SourceReview { revision: "commit-123".into() },
    }
}

#[test]
fn purpose_record_can_reopen_and_advance_without_rewriting_the_task() {
    let initial = compile(input(ExplorationRunState::Paused));
    let mut task = source_review_task();
    task.completion_criteria = "Review password=fixture-only-value".into();
    let run = InvestigationRun::start(task, &initial).expect("bind task");
    let id = run.identity().expect("run digest");
    let bytes = serde_json::to_vec(&run).expect("saved run");
    assert!(!std::str::from_utf8(&bytes).expect("JSON").contains("fixture-only-value"));
    let restored = InvestigationRun::from_json_bytes(&bytes, &id, &initial).expect("restore run");
    assert_eq!(restored, run);
    assert_eq!(restored.advance(&initial, &initial), Ok(run.clone()));

    let next = compile(input(ExplorationRunState::Running));
    let updated = restored.advance(&initial, &next).expect("advance run");
    assert_eq!(updated.task(), restored.task());
    assert_ne!(updated.identity().expect("new digest"), id);
    assert_eq!(updated.advance(&initial, &next), Err(ExplorationValidationError::Identity));
    assert_eq!(
        InvestigationRun::from_json_bytes(&bytes, &id, &next),
        Err(ExplorationValidationError::Identity)
    );

    let mut rewrite = input(ExplorationRunState::Running);
    let ExplorationNode::Goal(goal) = &mut rewrite.nodes[0] else { panic!("goal") };
    goal.statement = "Replace the objective".into();
    assert_eq!(run.advance(&initial, &compile(rewrite)), Err(ExplorationValidationError::History));
}

#[test]
fn purpose_record_binds_every_task_field_and_checks_the_independent_digest() {
    let ledger = compile(input(ExplorationRunState::Paused));
    let task = source_review_task();
    let original = InvestigationRun::start(task.clone(), &ledger).expect("run");
    let id = original.identity().expect("digest");
    let value = serde_json::to_value(&original).expect("document");
    for (field, replacement) in [
        ("run_id", "other-run"),
        ("engagement_id", "other-engagement"),
        ("target_id", "other-target"),
        ("primary_goal_id", "other-goal"),
        ("completion_criteria", "Other evidence"),
    ] {
        let mut changed = value.clone();
        changed["task"][field] = replacement.into();
        let bytes = serde_json::to_vec(&changed).expect("modified document");
        assert_eq!(
            InvestigationRun::from_json_bytes(&bytes, &id, &ledger),
            Err(ExplorationValidationError::Identity)
        );
    }
    let mut forged = value;
    forged["objective"] = "Changed objective".into();
    let forged_id = scorchkit::engine::observation::canonical_json_sha256(&forged);
    assert_eq!(
        InvestigationRun::from_json_bytes(
            &serde_json::to_vec(&forged).expect("encode"),
            &forged_id,
            &ledger
        ),
        Err(ExplorationValidationError::NonCanonical)
    );
    for purpose in [
        InvestigationPurpose::RuntimeEvidenceReview,
        InvestigationPurpose::InventoryReview,
        InvestigationPurpose::FindingReview,
        InvestigationPurpose::SourceReview { revision: "other-revision".into() },
    ] {
        let variant =
            InvestigationRun::start(InvestigationTask { purpose, ..task.clone() }, &ledger)
                .expect("purpose");
        assert_ne!(variant.identity().expect("digest"), id);
        assert_eq!(
            InvestigationRun::from_json_bytes(
                &serde_json::to_vec(&variant).expect("encode"),
                &variant.identity().expect("digest"),
                &ledger
            ),
            Ok(variant)
        );
    }
}

#[test]
fn purpose_record_rejects_missing_goals_invalid_revisions_and_ambiguous_bytes() {
    let ledger = compile(input(ExplorationRunState::Paused));
    let task = source_review_task();
    for primary_goal_id in ["missing", "hypothesis-1"] {
        assert_eq!(
            InvestigationRun::start(
                InvestigationTask { primary_goal_id: primary_goal_id.into(), ..task.clone() },
                &ledger
            ),
            Err(ExplorationValidationError::History)
        );
    }
    for revision in ["", "password:fixture-only"] {
        assert_eq!(
            InvestigationRun::start(
                InvestigationTask {
                    purpose: InvestigationPurpose::SourceReview { revision: revision.into() },
                    ..task.clone()
                },
                &ledger
            ),
            Err(ExplorationValidationError::Value)
        );
    }
    let run = InvestigationRun::start(task, &ledger).expect("run");
    let digest = run.identity().expect("digest");
    let mut padded = serde_json::to_vec(&run).expect("document");
    padded.resize(16 * 1024, b' ');
    assert_eq!(InvestigationRun::from_json_bytes(&padded, &digest, &ledger), Ok(run.clone()));
    padded.push(b' ');
    assert_eq!(
        InvestigationRun::from_json_bytes(&padded, &digest, &ledger),
        Err(ExplorationValidationError::Limit)
    );
    let raw = serde_json::to_string(&run)
        .expect("document")
        .replace(r#""kind":"source_review""#, r#""kind":"source_review","kind":"source_review""#);
    assert_eq!(
        InvestigationRun::from_json_bytes(
            raw.as_bytes(),
            &run.identity().expect("digest"),
            &ledger
        ),
        Err(ExplorationValidationError::NonCanonical)
    );
}

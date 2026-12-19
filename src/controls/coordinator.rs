//! A finite pass over retained evidence. Work rows describe observations and
//! missing inputs only. Neither a host event nor a finding can schedule work.
use super::{session::Status, Control, Snapshot};
use serde::Serialize;

#[derive(Serialize)]
pub(super) struct Workflow {
    rules: &'static str,
    source: &'static str,
    pub(super) history: &'static str,
    inventory: Vec<InventoryStep>,
    cases: Vec<CaseStep>,
    controls: Vec<ControlStep>,
    pub(super) decision: &'static str,
    pub(super) next: &'static str,
}

#[derive(Serialize)]
struct InventoryStep {
    artifact: String,
    reader: &'static str,
    state: &'static str,
}

#[derive(Serialize)]
struct CaseStep {
    case_id: String,
    state: &'static str,
    next: &'static str,
}

#[derive(Serialize)]
struct ControlStep {
    control: Control,
    state: &'static str,
    next: &'static str,
}

fn action(result: &str) -> &'static str {
    match result {
        "excluded" | "verified_pass" => "none",
        "conflict" => "reconcile_checks",
        "reported_failure" => "review_failure",
        "needs_reassessment" => "replace_check",
        "unverified" => "verify_issuer",
        "incomplete" => "complete_cases",
        _ => "supply_proof",
    }
}

pub(super) fn coordinate(s: &Snapshot, session: &Status) -> Workflow {
    let mut inventory = Vec::new();
    for (artifact, input) in &s.inputs.records {
        if input.kind.inventory() {
            let state = if s.replacements.contains_key(artifact) {
                "superseded"
            } else if s.counts.contains_key(artifact) {
                "count_recorded"
            } else {
                "missing_count"
            };
            inventory.push(InventoryStep {
                artifact: artifact.clone(),
                reader: input.reader.unwrap_or("unsupported"),
                state,
            });
        }
    }
    let mut cases = Vec::new();
    let mut history = "not_supplied";
    if let Some(review) = &s.remediation {
        if let Some(collection) = &review.collection {
            history = collection.state;
        }
        for (id, &state) in &review.decisions {
            let next = match state {
                "independently_confirmed" => "none",
                "no_recorded_change" => "review_case",
                "reopened" => "review_new_revision",
                _ => "request_independent_evidence",
            };
            cases.push(CaseStep { case_id: id.clone(), state, next });
        }
    }
    let controls: Vec<_> = s
        .coverage
        .iter()
        .map(|(&control, &state)| ControlStep { control, state, next: action(state) })
        .collect();
    // Evidence of a failure requires attention before a missing inventory count.
    let next = if cases.iter().any(|r| r.state == "reopened") {
        "review_new_revision"
    } else if let Some(row) =
        controls.iter().find(|r| matches!(r.state, "reported_failure" | "conflict"))
    {
        row.next
    } else if inventory.iter().any(|r| r.state == "missing_count") {
        "supply_inventory_citation"
    } else if let Some(row) = cases.iter().find(|r| r.next != "none") {
        row.next
    } else if !session.disputed.is_empty() {
        "reconcile_opinions"
    } else if let Some(step) = s.panel.as_ref().and_then(super::panel::Panel::pending) {
        step
    } else if let Some(row) = controls.iter().find(|r| r.next != "none") {
        row.next
    } else if controls.iter().all(|r| r.state == "excluded") {
        "confirm_applicable_controls"
    } else {
        "none"
    };
    let decision = match session.state {
        "interrupted" => "interrupted",
        "timed_out" => "timed_out",
        "unfinished" if next == "none" => "ready_to_close",
        "unfinished" => "awaiting_evidence",
        _ if next == "none" => "declared_controls_satisfied",
        _ => "ended_with_gaps",
    };
    Workflow {
        rules: "scorchkit.review-workflow/v1",
        source: s.inputs.source,
        history,
        inventory,
        cases,
        controls,
        decision,
        next,
    }
}

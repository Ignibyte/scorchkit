//! Independent review of an existing case. The issuer attests both identities.
mod repair;

use super::{digest, evidence, hex, Checked, Plan};
use crate::imported::{projection, Case, Event};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    review: projection::Export,
    collection: Option<crate::imported::history::Collection>,
    decisions: Vec<Attestation>,
    #[serde(default)]
    repairs: Vec<repair::Scope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    claim: Claim,
    signature: String,
}

#[derive(PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ResultKind {
    Passed,
    Failed,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    parent: String,
    plan_id: String,
    case_id: String,
    change: String,
    revision: String,
    author_sha256: String,
    reviewer_sha256: String,
    evidence_sha256: String,
    result: ResultKind,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "repair::retest")]
    retest: Option<repair::Retest>,
}

#[derive(Serialize)]
struct Decision {
    id: String,
    claim: Claim,
    independent: bool,
    disposition: &'static str,
}

#[derive(Serialize)]
pub(super) struct Review {
    // Carry the validated counts to the derived handoff without changing old snapshots.
    #[serde(skip)]
    pub(super) source_records: crate::imported::Counts,
    #[serde(skip)]
    pub(super) results_pending: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) collection: Option<crate::imported::history::RunSummary>,
    pub(super) cases: BTreeMap<String, Case>,
    events: Vec<Event>,
    source_head: String,
    issuer_key_sha256: Option<String>,
    head: String,
    history: Vec<Decision>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    repairs: BTreeMap<String, repair::Progress>,
    pub(super) decisions: BTreeMap<String, &'static str>,
    pub(super) open_cases: usize,
}

impl Claim {
    fn validate(&self, case: &Case, pin: &str, head: &str) -> Checked<()> {
        if self.plan_id != pin
            || self.parent != head
            || case.change.as_ref() != Some(&self.change)
            || case.fix_revision.as_ref() != Some(&self.revision)
        {
            return Err("remediation evidence outside accepted change or history");
        }
        if !hex(&self.author_sha256, 64)
            || !hex(&self.reviewer_sha256, 64)
            || !hex(&self.evidence_sha256, 64)
        {
            return Err("invalid remediation identity");
        }
        Ok(())
    }
}

// A failed revision needs another change. A pass cannot erase a failure
// for the very same revision, even if it arrives in a later receipt.
const fn disposition(failed: bool, independent: bool) -> &'static str {
    if failed {
        "reopened"
    } else if independent {
        "independently_confirmed"
    } else {
        "missing_independent_confirmation"
    }
}

impl Input {
    pub(super) const fn needs_pin(&self) -> bool {
        !self.repairs.is_empty()
    }
}

pub(super) fn replay(
    input: Input,
    plan: &Plan,
    pin: &str,
    issuer: Option<&str>,
) -> Checked<Review> {
    if input.decisions.len() > 256 {
        return Err("too many remediation decisions");
    }
    let saved =
        projection::replay(input.review, &plan.project, &plan.revision, plan.fixture, None)?;
    if saved.scope.engagement_id != plan.engagement_id.to_string() {
        return Err("wrong remediation engagement");
    }
    let mut repairs = repair::declare(input.repairs, &saved, pin)?;
    let key = issuer.map(evidence::key_bytes).transpose()?;
    let mut seen: BTreeSet<_> = saved.events.iter().map(|e| e.evidence_sha256.clone()).collect();
    let mut decisions = BTreeMap::new();
    for (id, case) in &saved.cases {
        seen.insert(case.observation.evidence_sha256.clone());
        let state = if case.change.is_some() {
            disposition(case.failed(), false)
        } else {
            "no_recorded_change"
        };
        decisions.insert(id.clone(), state);
    }
    let mut history = Vec::new();
    let mut head = saved.head.clone();
    let mut authors = BTreeMap::new();
    for Attestation { claim, signature } in input.decisions {
        let case = saved.cases.get(&claim.case_id).ok_or("unknown remediation case")?;
        claim.validate(case, pin, &head)?;
        let id = digest(&("scorchkit.fix-review/v1", &claim))?;
        if !evidence::authentic(key.as_ref(), Some(&signature), &id) {
            return Err("remediation requires a trusted signature");
        }
        if !seen.insert(claim.evidence_sha256.clone()) {
            return Err("reused remediation evidence");
        }
        if authors
            .insert(claim.case_id.clone(), claim.author_sha256.clone())
            .is_some_and(|a| a != claim.author_sha256)
        {
            return Err("inconsistent change author");
        }
        let independent = claim.author_sha256 != claim.reviewer_sha256;
        let prior = decisions.get_mut(&claim.case_id).ok_or("missing case state")?;
        let disposition = if let Some(repair) = repairs.get_mut(&claim.case_id) {
            repair.apply(&claim, independent, *prior == "reopened")?
        } else {
            if claim.retest.is_some() {
                return Err("undeclared repair scope");
            }
            let failed = *prior == "reopened" || claim.result == ResultKind::Failed;
            disposition(failed, independent || *prior == "independently_confirmed")
        };
        *prior = disposition;
        head.clone_from(&id);
        history.push(Decision { id, claim, independent, disposition });
    }
    let open_cases = decisions.values().filter(|s| **s != "independently_confirmed").count();
    let collection =
        input.collection.map(|c| c.reconcile(&saved.scope, saved.cases.len())).transpose()?;
    Ok(Review {
        repairs,
        source_records: saved.reconciliation.source_records,
        results_pending: saved.scope.results_pending,
        collection,
        cases: saved.cases,
        events: saved.events,
        source_head: saved.head,
        issuer_key_sha256: key.as_ref().map(|k| scorchkit_core::sha256_hex(k)),
        head,
        history,
        decisions,
        open_cases,
    })
}

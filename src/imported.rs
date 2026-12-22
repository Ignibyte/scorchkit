//! Offline decisions over external evidence. Only the caller can authenticate a report.
//! No project writes, implicit findings, scanner proof or execution authority.

#[path = "imported/history.rs"]
pub mod history;
#[path = "imported/ledger.rs"]
mod ledger;
#[path = "imported/projection.rs"]
pub mod projection;

use std::collections::{BTreeMap, BTreeSet};

use scorchkit_core::exploration::{ExplorationLedger, InvestigationRun};
use scorchkit_core::{canonical_json_sha256, Severity};
use serde::{Deserialize, Serialize};

pub type ReviewResult<T> = Result<T, &'static str>;

pub fn hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && value.bytes().any(|b| b != b'0')
}

fn digest(value: &impl Serialize) -> ReviewResult<String> {
    let document = serde_json::to_value(value).map_err(|_| "cannot encode review")?;
    Ok(canonical_json_sha256(&document))
}

#[derive(Clone, Serialize)]
pub struct Scope {
    pub results_pending: Option<bool>,
    pub origin: &'static str,
    pub engagement_id: String,
    pub repository: String,
    pub revision: String,
    pub fixture: bool,
}

#[derive(Clone, Serialize)]
pub struct Observation {
    pub id_sha256: String,
    pub severity: Severity,
    pub source: String,
    pub source_status: String,
    pub evidence_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    parent: String,
    case_id: String,
    reviewer_sha256: String,
    pub evidence_sha256: String,
    decision: Decision,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Decision {
    RequestContext {},
    Confirm {},
    Remediate { revision: String },
    Verify { revision: String, change: String, result: Check, receipt_sha256: String },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Check {
    Passed,
    Failed,
}

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum State {
    NeedsTriage,
    NeedsContext,
    NeedsRemediation,
    NeedsVerification,
    CheckFailed,
    CheckPassed,
}

#[derive(Serialize)]
pub struct Case {
    pub observation: Observation,
    state: State,
    pub change: Option<String>,
    pub fix_revision: Option<String>,
    pub verification: Option<String>,
    #[serde(skip)]
    revisions: BTreeSet<String>,
}

impl Case {
    pub fn failed(&self) -> bool {
        self.state == State::CheckFailed
    }
    pub const fn next_step(&self) -> &'static str {
        match self.state {
            State::NeedsTriage => "needs triage",
            State::NeedsContext => "collect context",
            State::NeedsRemediation => "record a remediation",
            State::NeedsVerification => "verify the recorded change",
            State::CheckFailed => "check failed, revise the fix",
            State::CheckPassed => "check passed per supplied evidence",
        }
    }

    fn apply(&mut self, event: &Event, head: &str) -> ReviewResult<()> {
        use State::{
            CheckFailed, CheckPassed, NeedsContext, NeedsRemediation, NeedsTriage,
            NeedsVerification,
        };
        self.state = match (&event.decision, self.state) {
            (Decision::RequestContext {}, NeedsTriage) => NeedsContext,
            (Decision::Confirm {}, NeedsTriage | NeedsContext) => NeedsRemediation,
            (Decision::Remediate { revision }, NeedsRemediation | CheckFailed) => {
                if !hex(revision, 40) || !self.revisions.insert(revision.clone()) {
                    return Err("remediation requires a new full revision for this case");
                }
                self.change = Some(head.to_owned());
                self.fix_revision = Some(revision.clone());
                self.verification = None;
                NeedsVerification
            }
            (
                Decision::Verify { revision, change, result, receipt_sha256 },
                NeedsVerification | CheckPassed,
            ) => {
                if self.fix_revision.as_ref() != Some(revision)
                    || self.change.as_ref() != Some(change)
                {
                    return Err("check does not match the remediation");
                }
                let receipt = digest(&(
                    "scorchkit.check/v1",
                    &event.case_id,
                    revision,
                    change,
                    result,
                    &event.evidence_sha256,
                ))?;
                if &receipt != receipt_sha256 {
                    return Err("check receipt digest mismatch");
                }
                self.verification = Some(event.evidence_sha256.clone());
                match result {
                    Check::Passed => CheckPassed,
                    Check::Failed => CheckFailed,
                }
            }
            _ => return Err("decision out of order"),
        };
        Ok(())
    }
}

/// Counts concern only the submitted records. A passing claim is never independent proof.
#[derive(Clone, Copy, Serialize)]
pub struct Counts {
    pub expected: usize,
    pub received: usize,
    pub accepted: usize,
}

/// Reconstructed after the entire decision chain validates, outside the saved identities.
#[derive(Serialize)]
pub struct Reconciliation {
    pub source_records: Counts,
    pub distinct_source_digests: usize,
    pub decisions_replayed: usize,
    pub current_check_claims: Counts,
    pub by_case: BTreeMap<String, Counts>,
    pub cases_needing_action: usize,
    pub context_requests: usize,
    pub failed_checks: usize,
    pub independent_unexamined: usize,
}

impl Reconciliation {
    fn summarize(
        source_records: Counts,
        distinct_source_digests: usize,
        cases: &BTreeMap<String, Case>,
        decisions_replayed: usize,
        ledger: &ExplorationLedger,
    ) -> Self {
        // A new change clears the prior result. Count the current state, never historical votes.
        let by_case: BTreeMap<_, _> = cases
            .iter()
            .map(|(id, case)| {
                let check = Counts {
                    expected: 1,
                    received: usize::from(case.verification.is_some()),
                    accepted: usize::from(case.state == State::CheckPassed),
                };
                (id.clone(), check)
            })
            .collect();
        let current_check_claims = Counts {
            expected: by_case.len(),
            received: by_case.values().map(|c| c.received).sum(),
            accepted: by_case.values().map(|c| c.accepted).sum(),
        };
        Self {
            source_records,
            distinct_source_digests,
            decisions_replayed,
            cases_needing_action: cases.len() - current_check_claims.accepted,
            current_check_claims,
            by_case,
            context_requests: cases.values().filter(|c| c.state == State::NeedsContext).count(),
            failed_checks: cases.values().filter(|c| c.failed()).count(),
            independent_unexamined: ledger.coverage.unexamined.len(),
        }
    }
}

#[derive(Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub scope: Scope,
    pub head: String,
    pub cases: BTreeMap<String, Case>,
    pub events: Vec<Event>,
    pub checks_passed: usize,
    pub reconciliation: Reconciliation,
    pub assessment: &'static str,
    pub run: InvestigationRun,
    pub run_digest: String,
    pub ledger: ExplorationLedger,
}

impl Report {
    /// Exact serialized record used by the saved JSON reader, including its final newline.
    pub(crate) fn json_record(&self) -> ReviewResult<Vec<u8>> {
        let mut bytes = serde_json::to_vec(self).map_err(|_| "cannot encode report")?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Reconstruct the unmodified original projection before any reviewer events.
    pub(crate) fn original_digest(&self) -> ReviewResult<String> {
        let original = review(
            self.scope.clone(),
            self.reconciliation.source_records.expected,
            self.cases.values().map(|case| case.observation.clone()).collect(),
            Vec::new(),
        )?;
        Ok(scorchkit_core::sha256_hex(&original.json_record()?))
    }
}

fn review(
    scope: Scope,
    expected_records: usize,
    items: Vec<Observation>,
    events: Vec<Event>,
) -> ReviewResult<Report> {
    let received = items.len();
    let mut unique = BTreeSet::new();
    let mut evidence = BTreeSet::new();
    let mut cases = BTreeMap::new();
    for observation in items {
        if !unique.insert(observation.id_sha256.clone()) || !hex(&observation.evidence_sha256, 64) {
            return Err("duplicate finding or invalid evidence digest");
        }
        evidence.insert(observation.evidence_sha256.clone());
        let id = digest(&("external-case/v1", &scope, &observation))?;
        cases.insert(
            id,
            Case {
                observation,
                state: State::NeedsTriage,
                change: None,
                fix_revision: None,
                verification: None,
                revisions: BTreeSet::from([scope.revision.clone()]),
            },
        );
    }
    let distinct_source_digests = evidence.len();
    let initial = digest(&("external-review/v1", &scope, cases.keys().collect::<Vec<_>>()))?;
    let mut head = initial.clone();
    for event in &events {
        if event.parent != head {
            return Err("stale review parent");
        }
        if !hex(&event.reviewer_sha256, 64)
            || !hex(&event.evidence_sha256, 64)
            || !evidence.insert(event.evidence_sha256.clone())
        {
            return Err("expected a reviewer digest and fresh decision evidence");
        }
        let case = cases.get_mut(&event.case_id).ok_or("unknown finding")?;
        head = digest(&("external-decision/v1", event))?;
        case.apply(event, &head)?;
    }
    let (run, ledger) = ledger::compile(&scope, &initial, &cases, &events)?;
    let run_digest = run.identity().map_err(|_| "invalid review identity")?;
    let reconciliation = Reconciliation::summarize(
        Counts { expected: expected_records, received, accepted: cases.len() },
        distinct_source_digests,
        &cases,
        events.len(),
        &ledger,
    );
    let assessment = if scope.results_pending.is_none() {
        "No saved findings supplied. Processing status and assessment coverage unknown."
    } else if cases.is_empty() {
        "No saved findings supplied. Assessment coverage unknown."
    } else {
        "External records only. Check results are supplied claims. Assessment coverage unknown."
    };
    Ok(Report {
        schema: "scorchkit.external-review/v1",
        scope,
        head,
        cases,
        events,
        checks_passed: reconciliation.current_check_claims.accepted,
        reconciliation,
        assessment,
        run,
        run_digest,
        ledger,
    })
}

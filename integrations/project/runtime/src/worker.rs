//! Per-request local worker history. Raw inputs and worker output never enter the journal.
use super::{
    capabilities::{Context, Operation as Check, WORKER},
    footprint, hex, insert_events, ledger, measurement, sha256_hex, Client, Record, Result,
    MAX_INPUT, MAX_ROWS, STANDARD,
};
use base64::Engine as _;
use postgres::Transaction;
use scorchkit_core::{canonical_json_sha256, exploration::review::Inventory};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const MAX_ATTEMPTS: i64 = 1024;
const PAGE: i64 = 64;
const DEADLINE: i64 = 45;
// Read-only compatibility with the 1.3.16 inventory contract, never a dispatch pin.
const PREVIOUS_WORKER: &str =
    "sha256:046a91478b8c13f7eecb0e6886eebde46dbb5e074dd850a452ac22183a7f4e53";
// Exact installed binary packages, versions, architectures and status on the qualified image.
const PACKAGE_LIST: &str = "45cf086d1dcd923209b479be324d95bdc1d0c18bb69c89c7b18ba6cc2691d9ad";

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Operation {
    History {
        before: Option<i64>,
    },
    Begin {
        request: String,
        name: Check,
        context: Context,
        binding: String,
        work: Option<ledger::Work>,
    },
    Finish {
        request: String,
        binding: String,
        result: Completion,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Completion {
    Failed { reason: Failure },
    Application { input: String, evidence: Value, document: Option<String> },
    Worker { packages: String },
}

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub(super) enum Failure {
    InvalidInventory,
    ReportMismatch,
    InputChanged,
    CheckUnavailable,
    Interrupted,
    InvalidResult,
    HistoryFull,
    ContextChanged,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Scope {
    project: String,
    revision: Option<String>,
    policy: Option<String>,
    name: Check,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    work: Option<ledger::Work>,
    image: String,
    format: Option<Inventory>,
    inventory: Option<String>,
    report: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    request: String,
    started: i64,
    scope: Scope,
    session: String,
    binding: String,
}

struct Entry {
    ordinal: i64,
    attempt: Attempt,
    checksum: String,
    outcome: Option<Value>,
}

fn package_proof(image: &str, count: usize) -> Value {
    let citation =
        canonical_json_sha256(&json!(["worker-inventory/v1", image, PACKAGE_LIST, count]));
    json!({"kind":"worker_inventory","image":image,"packages":count,"sha256":PACKAGE_LIST,"citation":citation})
}

fn validate_receipt(attempt: &Attempt, terminal: &Value, rows: &[Record]) -> Result<()> {
    let scope = &attempt.scope;
    let completed = terminal["finished"].as_i64().ok_or("missing time")?;
    let obj = terminal.as_object().ok_or("invalid outcome")?;
    if completed < attempt.started {
        return Err("invalid receipt time".into());
    }
    if terminal["state"] == "failed" {
        if terminal["reason"] == "not_ready" {
            if obj.len() != 4
                || !terminal["gaps"].as_array().is_some_and(|list| {
                    !list.is_empty()
                        && list.iter().all(|g| {
                            matches!(
                                g.as_str(),
                                Some(
                                    "missing_footprint"
                                        | "unqualified_worker"
                                        | "worker_unavailable"
                                        | "missing_inventory"
                                        | "missing_format"
                                        | "missing_report"
                                        | "missing_grant"
                                )
                            )
                        })
                })
            {
                return Err("invalid readiness refusal".into());
            }
        } else if obj.len() != 3
            || serde_json::from_value::<Failure>(terminal["reason"].clone()).is_err()
        {
            return Err("invalid refusal".into());
        }
        return Ok(());
    }
    if terminal["state"] != "completed"
        || scope.revision.is_none()
        || scope.policy.is_none()
        || (scope.image != WORKER.trim() && scope.image != PREVIOUS_WORKER)
    {
        return Err("invalid worker completion".into());
    }
    let proof = &terminal["evidence"];
    if scope.name == Check::WorkerInventory {
        if obj.len() != 3
            || proof != &package_proof(&scope.image, 80)
            || scope.inventory.is_some()
            || scope.format.is_some()
            || scope.report.is_some()
        {
            return Err("invalid worker inventory".into());
        }
        return Ok(());
    }
    // Managed occurrences live only in the checksummed receipt, never in unbound exports.
    let private;
    let record = if scope.work.as_ref().is_some_and(|w| w.assignment.is_some()) {
        private = serde_json::from_value::<Record>(terminal["measurement"].clone())?;
        private.check()?;
        &private
    } else {
        let index = terminal["position"]
            .as_u64()
            .and_then(|v| v.checked_sub(1))
            .ok_or("invalid occurrence")?;
        rows.get(usize::try_from(index)?)
            .filter(|r| r.locally_measured)
            .ok_or("missing measurement")?
    };
    if record.source.is_some()
        || record.build.is_some()
        || obj.len() != 4
        || proof.as_object().map(|o| o.len()) != Some(6)
        || proof["citation"] != record.citation
        || proof["format"] != record.module.id()
        || proof["packages"] != record.packages
        || proof["sha256"] != record.sha256
        || !["declared_versions", "declared_fingerprints"]
            .iter()
            .all(|key| proof[*key].as_u64().is_some_and(|count| count <= record.packages as u64))
        || Some(record.module) != scope.format
        || Some(&record.sha256) != scope.inventory.as_ref()
        || scope.report.is_some() != (scope.name == Check::ReportVerify)
    {
        return Err("measurement origin mismatch".into());
    }
    Ok(())
}

impl Entry {
    fn read(row: postgres::Row, project: &str, rows: &[Record]) -> Result<Self> {
        let data: Value = row.try_get(2)?;
        let checksum: String = row.try_get(3)?;
        let ordinal: i64 = row.try_get(0)?;
        if checksum != canonical_json_sha256(&data) {
            return Err("attempt mismatch".into());
        }
        let attempt: Attempt = serde_json::from_value(data)?;
        if attempt.scope.project != project || attempt.request != row.try_get::<_, String>(1)? {
            return Err("wrong attempt".into());
        }
        let outcome: Option<Value> = row.try_get(4)?;
        if let Some(ref terminal) = outcome {
            if row.try_get::<_, String>(5)? != canonical_json_sha256(&json!([checksum, terminal])) {
                return Err("outcome mismatch".into());
            }
            validate_receipt(&attempt, terminal, rows)?;
        }
        Ok(Self { attempt, ordinal, checksum, outcome })
    }
    fn view(&self) -> Value {
        json!({"ordinal":self.ordinal,"attempt": self.attempt,"outcome": self.outcome})
    }
    fn finish(&mut self, tx: &mut Transaction<'_>, at: i64, mut outcome: Value) -> Result<()> {
        if self.outcome.is_some() {
            return Err("completed attempt".into());
        }
        outcome["finished"] = json!(at);
        let checksum = canonical_json_sha256(&json!([self.checksum, outcome]));
        tx.execute(
            "INSERT INTO review.worker_outcomes VALUES ($1,$2,$3)",
            &[&self.attempt.request, &outcome, &checksum],
        )?;
        self.outcome = Some(outcome);
        Ok(())
    }
}

const SELECT: &str = "SELECT a.ordinal, a.request_id, a.data, a.checksum, o.data, o.checksum
 FROM review.worker_attempts a LEFT JOIN review.worker_outcomes o USING (request_id)";

fn get(
    tx: &mut Transaction<'_>,
    request: &str,
    project: &str,
    rows: &[Record],
) -> Result<Option<Entry>> {
    if !hex(request, 32) {
        return Err("invalid request".into());
    }
    tx.query_opt(&format!("{SELECT} WHERE a.request_id=$1"), &[&request])?
        .map(|row| Entry::read(row, project, rows))
        .transpose()
}

fn failed(reason: Failure) -> Value {
    json!({"state":"failed","reason":reason})
}

pub(super) fn receipt(
    tx: &mut Transaction<'_>,
    request: &str,
    project: &str,
    rows: &[Record],
) -> Result<Value> {
    Ok(get(tx, request, project, rows)?.ok_or("unknown receipt")?.view())
}

pub(super) fn clock(tx: &mut Transaction<'_>) -> Result<i64> {
    Ok(tx
        .query_one("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint", &[])?
        .try_get(0)?)
}

pub(super) fn recover(
    tx: &mut Transaction<'_>,
    project: &str,
    rows: &[Record],
    now: i64,
) -> Result<()> {
    for row in tx.query(
        &format!(
            "{SELECT} WHERE o.request_id IS NULL AND (a.data->>'started')::bigint <= $1 LIMIT 1024"
        ),
        &[&(now - DEADLINE)],
    )? {
        Entry::read(row, project, rows)?.finish(tx, now, failed(Failure::Interrupted))?;
    }
    Ok(())
}

pub(super) fn capacity(tx: &mut Transaction<'_>, rows: &[Record]) -> Result<Option<&'static str>> {
    let count: i64 =
        tx.query_one("SELECT COUNT(*) FROM review.worker_attempts", &[])?.try_get(0)?;
    Ok(if count >= MAX_ATTEMPTS {
        Some("worker_history_full")
    } else if rows.len() >= MAX_ROWS {
        Some("application_history_full")
    } else {
        None
    })
}

fn begin(
    tx: &mut Transaction<'_>,
    rows: &[Record],
    attempt: Attempt,
    gaps: &Value,
) -> Result<(Entry, bool)> {
    if let Some(old) = get(tx, &attempt.request, &attempt.scope.project, rows)? {
        let same_denial = old
            .outcome
            .as_ref()
            .is_some_and(|row| row["reason"] == "not_ready" && row["gaps"] == *gaps);
        if old.attempt.scope != attempt.scope || !(same_denial || gaps == &json!([])) {
            return Err("request unavailable".into());
        }
        return Ok((old, true));
    }
    let total: i64 =
        tx.query_one("SELECT COUNT(*) FROM review.worker_attempts", &[])?.try_get(0)?;
    if total >= MAX_ATTEMPTS {
        return Err("attempt history full".into());
    }
    let data = serde_json::to_value(&attempt)?;
    let checksum = canonical_json_sha256(&data);
    let ordinal = tx
        .query_one(
            "INSERT INTO review.worker_attempts (request_id,data,checksum)
                VALUES ($1,$2,$3) RETURNING ordinal",
            &[&attempt.request, &data, &checksum],
        )?
        .try_get(0)?;
    let mut entry = Entry { ordinal, attempt, checksum, outcome: None };
    let reason = if gaps != &json!([]) {
        Some(json!({"state":"failed","reason":"not_ready","gaps":gaps}))
    } else if rows.len() >= MAX_ROWS && entry.attempt.scope.name != Check::WorkerInventory {
        Some(failed(Failure::HistoryFull))
    } else {
        None
    };
    if let Some(error) = reason {
        entry.finish(tx, entry.attempt.started, error)?;
    }
    Ok((entry, false))
}

// Independent byte-for-byte validation of the existing standalone v1 wire format.
fn report_bytes(proof: &Value) -> Option<Vec<u8>> {
    let count = proof["packages"].as_u64()?;
    let versions = count.checked_sub(proof["declared_versions"].as_u64()?)?;
    let fingerprints = count.checked_sub(proof["declared_fingerprints"].as_u64()?)?;
    let status = if count == 0 {
        "empty"
    } else if versions > 0 || fingerprints > 0 {
        "incomplete"
    } else {
        "fields_present"
    };
    let summary=format!("{count} package entries. {versions} without a declared version. {fingerprints} without fingerprint metadata.");
    let mut doc = serde_json::to_vec(&json!({"schema":"scorchkit.defense.v1","evidence":proof,
        "review":{"kind":"metadata_presence","status":status,"summary":summary,
        "limit":"Field presence alone cannot verify package contents or a release."}}))
    .ok()?;
    doc.push(b'\n');
    Some(doc)
}

fn application(
    scope: &Scope,
    input: &str,
    evidence: &Value,
    document: Option<&str>,
) -> Option<Record> {
    let format = scope.format?;
    let bytes = STANDARD.decode(input).ok()?;
    if bytes.is_empty()
        || bytes.len() > MAX_INPUT
        || scope.inventory.as_deref()? != sha256_hex(&bytes)
        || measurement::measure(format, &bytes)?.ne(evidence)
    {
        return None;
    }
    if scope.name == Check::ReportVerify {
        let doc = STANDARD.decode(document?).ok()?;
        if doc.len() > 16384 || scope.report.as_deref()? != sha256_hex(&doc) {
            return None;
        }
        if report_bytes(evidence)? != doc {
            return None;
        }
    } else if document.is_some() {
        return None;
    }
    Record::observe(format, &bytes, None, None, &scope.project).ok()
}

fn commit_result(
    tx: &mut Transaction<'_>,
    scope: &Scope,
    previous: usize,
    result: Completion,
) -> Result<Value> {
    let invalid = failed(Failure::InvalidResult);
    match result {
        Completion::Failed { reason } => Ok(failed(reason)),
        Completion::Worker { packages } if scope.name == Check::WorkerInventory => {
            let Ok(bytes) = STANDARD.decode(packages) else { return Ok(invalid) };
            if bytes.len() != 2712 || sha256_hex(&bytes) != PACKAGE_LIST {
                return Ok(invalid);
            }
            let count = bytes.iter().filter(|b| **b == b'\n').count();
            Ok(json!({"state":"completed","evidence":package_proof(&scope.image,count)}))
        }
        Completion::Application { input, evidence, document }
            if scope.name != Check::WorkerInventory =>
        {
            let Some(record) = application(scope, &input, &evidence, document.as_deref()) else {
                return Ok(invalid);
            };
            if scope.work.as_ref().is_some_and(|w| w.assignment.is_some()) {
                return Ok(json!({"state":"completed","measurement":record,"evidence":evidence}));
            }
            if previous >= MAX_ROWS {
                return Ok(failed(Failure::HistoryFull));
            }
            insert_events(tx, previous, &[record])?;
            Ok(json!({"state":"completed","position":previous+1,"evidence":evidence}))
        }
        _ => Ok(invalid),
    }
}

pub(super) fn execute(
    client: &mut Client,
    project: &str,
    rows: &[Record],
    op: Operation,
) -> Result<Value> {
    let mut tx = client.transaction()?;
    footprint::lock(&mut tx)?;
    let now = clock(&mut tx)?;
    recover(&mut tx, project, rows, now)?;
    let response = process(&mut tx, project, rows, op, now, None)?;
    tx.commit()?;
    Ok(response)
}

pub(super) fn process(
    tx: &mut Transaction<'_>,
    project: &str,
    rows: &[Record],
    op: Operation,
    now: i64,
    actor: Option<(&str, &str)>,
) -> Result<Value> {
    fn check_scope(
        tx: &mut Transaction<'_>,
        work: Option<&ledger::Work>,
        actor: Option<(&str, &str)>,
    ) -> Result<()> {
        match (work, actor) {
            (Some(w), Some((id, review)))
                if w.assignment.as_deref() == Some(id) && w.review == review =>
            {
                Ok(())
            }
            (None, None) => Ok(()),
            (Some(w), None)
                if w.assignment.is_none() && !super::managed::exists(tx, &w.review)? =>
            {
                Ok(())
            }
            _ => Err("wrong assignment".into()),
        }
    }
    let mut response = match op {
        Operation::History { before } => {
            let entries = tx.query(
                &format!("{SELECT} WHERE a.ordinal < $1 AND a.data #>> '{{scope,work,assignment}}' IS NULL ORDER BY a.ordinal DESC LIMIT $2"),
                &[&before.unwrap_or(i64::MAX), &(PAGE + 1)],
            )?;
            let more = entries.len() > PAGE as usize;
            let page = entries
                .into_iter()
                .take(PAGE as usize)
                .map(|row| Entry::read(row, project, rows).map(|entry| entry.view()))
                .collect::<Result<Vec<_>>>()?;
            let next = page.last().filter(|_| more).map(|last| &last["ordinal"]);
            json!({"attempts":page,"before":next})
        }
        Operation::Begin { request, name, context, binding, work } => {
            check_scope(tx, work.as_ref(), actor)?;
            let (revision, policy) = footprint::current(tx, project, rows)?;
            let report = context.resolve(project, revision.as_deref(), policy.as_deref())?;
            if report["binding"] != binding {
                return Err("stale session".into());
            }
            let choice = report["operations"]
                .as_array()
                .and_then(|items| items.iter().find(|r| r["name"] == json!(name)))
                .ok_or("unknown operation")?;
            let scope = Scope {
                project: project.to_owned(),
                revision,
                policy,
                name,
                work,
                image: context.image,
                format: context.format.filter(|_| name != Check::WorkerInventory),
                inventory: context.inventory.filter(|_| name != Check::WorkerInventory),
                report: context.report.filter(|_| name == Check::ReportVerify),
            };
            let attempt =
                Attempt { request, started: now, scope, session: context.session, binding };
            let (entry, replay) = begin(tx, rows, attempt, &choice["gaps"])?;
            if let Some(work) = &entry.attempt.scope.work {
                if !replay {
                    if entry.outcome.is_some() {
                        return Err("unavailable work".into());
                    }
                    ledger::reserve(tx, rows, work, &serde_json::to_value(&entry.attempt)?, now)?;
                }
            }
            json!({"receipt":entry.view(),"replay":replay})
        }
        Operation::Finish { request, binding, result } => {
            let mut entry = get(tx, &request, project, rows)?.ok_or("unknown attempt")?;
            check_scope(tx, entry.attempt.scope.work.as_ref(), actor)?;
            if entry.attempt.binding != binding {
                return Err("wrong session".into());
            }
            let replay = entry.outcome.is_some();
            if !replay {
                let (revision, policy) = footprint::current(tx, project, rows)?;
                let scope = &entry.attempt.scope;
                let live = match &scope.work {
                    Some(work) => ledger::live(tx, rows, project, work, &request, now)?,
                    None => true,
                };
                let outcome = if !live
                    || scope.image != WORKER.trim()
                    || revision != scope.revision
                    || policy != scope.policy
                {
                    failed(Failure::ContextChanged)
                } else {
                    commit_result(tx, scope, rows.len(), result)?
                };
                entry.finish(tx, now, outcome)?;
            }
            json!({"receipt":entry.view(),"replay":replay})
        }
    };
    response["project"] = json!(project);

    Ok(response)
}

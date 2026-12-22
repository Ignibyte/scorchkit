//! Retest a selected repair by replaying the original signed history, then pin its successor.
use super::super::plan::Plan;
use super::{bytes, canonical_json_sha256, controls, json, Result, Selection, Transaction, Value};
use crate::imported::hex;
use scorchkit_core::observation::redact_text;
use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

type Check<T> = std::result::Result<T, &'static str>;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Rationale {
    RecordedChange,
    FollowUp,
    Contradiction,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pins {
    sha256: String,
    record: String,
    pub(crate) case_id: String,
    scope_id: String,
    parts: Vec<String>,
    previous: Option<String>,
    rationale: Rationale,
}

impl Pins {
    pub(crate) fn valid(&self) -> bool {
        [&self.sha256, &self.record, &self.case_id, &self.scope_id].into_iter().all(|s| hex(s, 64))
            && self.previous.as_ref().is_none_or(|s| hex(s, 64))
            && (1..=16).contains(&self.parts.len())
            && self.parts.windows(2).all(|p| p[0] < p[1])
            && self.parts.iter().all(|s| {
                (1..=48).contains(&s.len())
                    && s.starts_with(|c: char| c.is_ascii_lowercase())
                    && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    && redact_text(s) == *s
            })
    }
}

fn latest(tx: &mut Transaction<'_>, chain: &str) -> Result<Option<(String, Value)>> {
    let Some(row) = tx.query_opt(
        "SELECT decision,data FROM review.rechecks WHERE chain=$1 ORDER BY ordinal DESC LIMIT 1",
        &[&chain],
    )?
    else {
        return Ok(None);
    };
    let id: String = row.try_get(0)?;
    let data: Value = row.try_get(1)?;
    if data["chain"] != chain || canonical_json_sha256(&data) != id {
        return Err("invalid repair history".into());
    }
    Ok(Some((id, data)))
}

fn read(
    pins: &Pins,
    plan: &Plan,
    release: &Value,
    raw: &[u8],
    key: &[u8],
    now: i64,
) -> Check<Value> {
    let mut context = json!({});
    let report =
        controls::read(raw, Some(key), &release["control_policy"], &mut context, None, true)?;
    let saved = &report["remediation"];
    let repair = &saved["repairs"][&pins.case_id];
    let scope = &repair["scope"];
    if repair["scope_id"] != pins.scope_id || scope["parts"] != json!(pins.parts) {
        return Err("wrong_repair_scope");
    }
    let source = release["components"]
        .as_array()
        .and_then(|list| list.iter().find(|s| s["id"] == plan.subject))
        .and_then(|c| c["source"].as_str())
        .ok_or("missing_source")?;
    if source != scope["revision"] {
        return Err("wrong_fix_revision");
    }
    for time in [&scope["fixed_at"], &repair["last_checked_at"]] {
        if time.is_null() {
            continue;
        }
        let instant =
            time.as_str().and_then(|s| s.parse::<UtcTimestamp>().ok()).ok_or("invalid_time")?;
        if instant.unix_microseconds() > now * 1_000_000 {
            return Err("future_retest");
        }
    }
    Ok(report)
}

fn checkpoint(
    pins: &Pins,
    plan: &Plan,
    report: &Value,
    previous: Option<&Value>,
    chain: &str,
) -> Check<Value> {
    let saved = &report["remediation"];
    let history = saved["history"].as_array().ok_or("missing_history")?;
    let repair = &saved["repairs"][&pins.case_id];
    let scope = &repair["scope"];
    let disposition = saved["decisions"][&pins.case_id].as_str().ok_or("missing_decision")?;
    let start = if let Some(prior) = previous {
        if prior["scope"] != pins.scope_id || prior["source_head"] != saved["source_head"] {
            return Err("changed_scope");
        }
        let n = prior["length"].as_u64().ok_or("invalid_history")? as usize;
        if n > history.len() || (n > 0 && history[n - 1]["id"] != prior["head"]) {
            return Err("history_fork");
        }
        if !history[n..].iter().any(|r| r["claim"]["case_id"] == pins.case_id) {
            return Err("no_new_evidence");
        }
        n
    } else {
        0
    };
    let failed = history[start..]
        .iter()
        .any(|r| r["claim"]["case_id"] == pins.case_id && r["claim"]["result"] == "failed");
    let reason = if previous.is_none() {
        Rationale::RecordedChange
    } else if failed {
        Rationale::Contradiction
    } else {
        Rationale::FollowUp
    };
    if pins.rationale != reason {
        return Err("wrong_rationale");
    }
    let parts: Vec<_> = pins.parts.iter().map(|name| &repair["outcomes"][name]).collect();
    let evidence: Vec<_> = pins
        .parts
        .iter()
        .map(|part| {
            history
                .iter()
                .rev()
                .find(|row| {
                    row["claim"]["case_id"] == pins.case_id
                        && row["claim"]["retest"]["part"] == *part
                        && match repair["outcomes"][part].as_str() {
                            Some("reopened") => row["claim"]["result"] == "failed",
                            Some("independently_confirmed") => row["independent"] == true,
                            _ => true,
                        }
                })
                .map(|r| &r["claim"]["evidence_sha256"])
        })
        .collect();
    let last = history.iter().rev().find(|row| row["claim"]["case_id"] == pins.case_id);
    Ok(
        json!({"schema":"scorchkit.recheck/v1","chain":chain,"scope":pins.scope_id,"case":pins.case_id,
        "subject":plan.subject,"revision":plan.revision,"policy":plan.policy,"owner":scope["author_sha256"],
        "change":scope["change"],"source_head":saved["source_head"],"length":history.len(),"head":saved["head"],
        "input":pins.sha256,"previous":pins.previous,"prior_outcome":previous.map(|v|&v["outcome"]),
        "outcome":disposition,"parts":parts,"confirmed":repair["confirmed"],"rationale":reason,
        "part_evidence":evidence,"last_evidence":last.map(|row|&row["claim"]["evidence_sha256"])}),
    )
}

pub(super) fn inspect(
    tx: &mut Transaction<'_>,
    pins: &Pins,
    selected: &Selection,
    plan: &Plan,
    snapshot: &Value,
    now: i64,
) -> Result<Value> {
    if selected.workspace.is_some() {
        return Err("unexpected input".into());
    }
    let raw = bytes(&selected.input, 512 * 1024, &pins.sha256)?;
    let key = bytes(selected.record.as_deref().ok_or("missing key")?, 16384, &pins.record)?;
    let mut out =
        json!({"operation":"recheck","status":"open","input":pins.sha256,"case":pins.case_id});
    let report = match read(pins, plan, &snapshot["declaration"], &raw, &key, now) {
        Ok(value) => value,
        Err(reason) => {
            out["reason"] = json!(reason);
            return Ok(out);
        }
    };
    let scope = &report["remediation"]["repairs"][&pins.case_id]["scope"];
    let chain = canonical_json_sha256(&json!([
        "scorchkit.repair-history/v1",
        plan.project,
        plan.subject,
        pins.case_id,
        scope["change"],
        scope["revision"]
    ]));
    let prior = latest(tx, &chain)?;
    if prior.as_ref().map(|p| &p.0) != pins.previous.as_ref() {
        out["reason"] = json!("prior_required");
        return Ok(out);
    }
    let data = match checkpoint(pins, plan, &report, prior.as_ref().map(|p| &p.1), &chain) {
        Ok(value) => value,
        Err(reason) => {
            out["reason"] = json!(reason);
            return Ok(out);
        }
    };
    let decision = canonical_json_sha256(&data);
    tx.execute(
        "INSERT INTO review.rechecks(chain,decision,data) VALUES ($1,$2,$3)",
        &[&chain, &decision, &data],
    )?;
    for k in [
        "chain",
        "owner",
        "change",
        "previous",
        "prior_outcome",
        "parts",
        "confirmed",
        "last_evidence",
        "rationale",
        "head",
    ] {
        out[k] = data[k].clone();
    }
    out["decision"] = json!(decision);
    out["reason"] = data["outcome"].clone();
    if data["outcome"] == "independently_confirmed" {
        out["status"] = json!("established");
    }
    Ok(out)
}

// A new observation changes present reliance only. Historical receipts stay immutable.
pub(crate) fn refresh(tx: &mut Transaction<'_>, view: &mut Value) -> Result<()> {
    let mut state = None;
    for q in view["questions"].as_array_mut().ok_or("missing questions")? {
        let a = &q["assessment"];
        if a["operation"] != "recheck" {
            continue;
        }
        let Some(chain) = a["chain"].as_str() else { continue };
        let (decision, row) = latest(tx, chain)?.ok_or("missing repair history")?;
        let superseded = a["decision"] != decision;
        q["current_retest"] = json!({"decision":decision,"outcome":row["outcome"],"parts":row["parts"],
            "part_evidence":row["part_evidence"],"last_evidence":row["last_evidence"]});
        if superseded {
            let reason = if row["outcome"] == "reopened" { "reopened" } else { "superseded" };
            q["reassessment"] = json!({"reason":reason,"decision":decision,"parts":row["parts"]});
            q["reason"] = json!(reason);
            q["proof"] = Value::Null;
            if state != Some("reopened") {
                state = Some(reason);
            }
        }
    }
    if let Some(reason) = state {
        view["reassessment"] = json!(reason);
        if view["stop"] != "release_changed" {
            view["stop"] = json!("needs_reassessment");
        }
    }
    Ok(())
}

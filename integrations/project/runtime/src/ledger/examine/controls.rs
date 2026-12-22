//! Project binding and a bounded projection of the same adjudication as review-controls.
use super::super::plan::Plan;
use super::{bytes, canonical_json_sha256, json, optional, sha256_hex, Result, Selection, Value};
use crate::{
    imported::hex,
    issuer,
    shared::controls::{self, Control},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

type Check<T> = std::result::Result<T, &'static str>;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pins {
    sha256: String,
    record: Option<String>,
    control: Control,
}

impl Pins {
    pub(crate) fn valid(&self) -> bool {
        hex(&self.sha256, 64) && self.record.as_ref().is_none_or(|s| hex(s, 64))
    }

    // Do not cherry-pick different subsets of the same formal review.
    pub(crate) fn compatible(&self, other: &Self) -> bool {
        self.control != other.control && self.sha256 == other.sha256 && self.record == other.record
    }
}

fn issuer_key<'a>(
    record: Option<&'a [u8]>,
    policy: &Value,
    out: &mut Value,
) -> Check<Option<&'a str>> {
    let Some(data) = record else {
        out["issuer_status"] = json!("not_supplied");
        return Ok(None);
    };
    let text = std::str::from_utf8(data).map_err(|_| "invalid_public_key")?;
    let text = text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(text);
    let id = sha256_hex(&issuer::key_bytes(text).map_err(|_| "invalid_public_key")?);
    out["issuer"] = json!(id);
    if policy["issuer_sha256"] != id {
        out["issuer_status"] = json!("not_current");
        return Ok(None);
    }
    out["issuer_status"] = json!("approved");
    Ok(Some(text))
}

pub(super) fn read(
    raw: &[u8],
    key: Option<&[u8]>,
    policy: &Value,
    out: &mut Value,
    panel: Option<Value>,
    repair: bool,
) -> Check<Value> {
    let plan = policy["plan_id"].as_str().ok_or("missing_control_policy")?;
    let fixture = policy["fixture"].as_bool().ok_or("missing_control_policy")?;
    out["plan_id"] = json!(plan);
    out["fixture"] = json!(fixture);
    let revoked: Vec<String> = serde_json::from_value(policy["revoked_producers"].clone())
        .map_err(|_| "invalid_control_policy")?;
    let key = issuer_key(key, policy, out)?;
    let mut raw_shape: Value = serde_json::from_slice(raw).map_err(|_| "invalid_record")?;
    let fields = raw_shape.as_object().ok_or("invalid_record")?;
    if fields.keys().any(|key| {
        !(matches!(
            key.as_str(),
            "schema"
                | "project"
                | "policy_version"
                | "engagement_id"
                | "revision"
                | "purpose"
                | "fixture"
                | "controls"
                | "artifacts"
                | "release_sha256"
                | "approved_producers"
                | "checks"
                | "replacements"
        ) || repair && key == "remediation")
    }) {
        return Err("unsupported_record");
    }
    if repair && (!raw_shape["remediation"].is_object() || out["issuer_status"] != "approved") {
        return Err("missing_repair_authority");
    }
    // Deserialize original bytes so duplicate keys cannot be hidden by normalization.
    let mut request = serde_json::from_slice(raw).map_err(|_| "invalid_record")?;
    if let Some(round) = panel {
        raw_shape["panel"] = round;
        request = serde_json::from_value(raw_shape).map_err(|_| "invalid_round")?;
    }
    let report =
        controls::review(request, fixture, Some(plan), key, &revoked).map_err(|e| match e {
            "expected one brief per applicable control" => "invalid_roster",
            "reused remediation evidence" => "reused_evidence",
            "remediation requires a trusted signature" => "unverified_retest",
            "review plan mismatch" => "wrong_plan",
            "invalid policy exclusion" => "invalid_exclusion",
            "unknown or repeated producer revocation" => "unknown_revocation",
            "check does not identify an approved producer" => "unknown_producer",
            _ => "invalid_record",
        })?;
    serde_json::to_value(report).map_err(|_| "invalid_record")
}

fn bind(subject: &str, release: &Value, report: &Value) -> Check<()> {
    let source = release["components"]
        .as_array()
        .and_then(|list| list.iter().find(|s| s["id"] == subject))
        .and_then(|s| s["source"].as_str())
        .ok_or("missing_source")?;
    if report["plan"]["revision"] != source {
        return Err("wrong_revision");
    }
    if release["build"].is_null() && report["plan"]["release_sha256"].is_null() {
        // With no release, the policy may still resolve applicability. It cannot verify a build.
        return Ok(());
    }
    if report["plan"]["release_sha256"] != release["build"]["id"]
        || (!release["build"].is_null()
            && !release["build"]["components"]
                .as_array()
                .is_some_and(|ids| ids.iter().any(|id| id == subject)))
    {
        return Err("wrong_build");
    }
    Ok(())
}

// A receipt identifies the first affected dependency and check for each cause. The
// digest commits to every pair without copying a potentially large report into the journal.
fn dependency_impact(report: &Value, ids: &BTreeSet<&str>, out: &mut Value) -> Check<()> {
    for (field, kind) in [("revoked_producers", "withdrawal"), ("replacements", "replacement")] {
        let mut edges = BTreeSet::new();
        if let Some(map) = report[field].as_object() {
            for (source, row) in map {
                let checks = if field == "replacements" { &row["checks"] } else { row };
                for item in checks.as_array().ok_or("invalid_record")? {
                    let id = item.as_str().ok_or("invalid_record")?;
                    if ids.contains(id) {
                        edges.insert((source, id));
                    }
                }
            }
        }
        if let Some((dependency, check)) = edges.first() {
            let mut trace = json!({"count":edges.len(),"dependency":dependency,"check":check});
            if edges.len() > 1 {
                trace["sha256"] = json!(canonical_json_sha256(&json!(edges)));
            }
            out[kind] = trace;
        }
    }
    Ok(())
}

// Keep case problems across distinct suites. The shared reader alone decides coverage.
fn project_cases(report: &Value, control: Control, out: &mut Value) -> Check<()> {
    let required = json!(control.required());
    let mut missing = BTreeSet::new();
    let mut failed = BTreeSet::new();
    let mut skipped = BTreeSet::new();
    let mut evidence = BTreeSet::new();
    let mut bindings = BTreeSet::new();
    let mut issues = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut rejected = 0;
    let mut supplied = 0;
    for (id, check) in report["checks"].as_object().ok_or("invalid_record")? {
        let claim = &check["claim"];
        if claim["control"] != out["control"] {
            continue;
        }
        let decision = check["decision"].as_str().ok_or("invalid_record")?;
        if !matches!(decision, "verified_pass" | "excluded") {
            issues.insert(decision);
        }
        if !matches!(decision, "verified_pass" | "unverified" | "incomplete" | "reported_failure") {
            if decision != "excluded" {
                rejected += 1;
            }
            continue;
        }
        ids.insert(id.as_str());
        evidence.insert(claim["evidence"].as_str().ok_or("invalid_record")?);
        if let Some(key) = claim["inventory"].as_str() {
            bindings.insert(key);
        }
        for item in check["missing"].as_array().ok_or("invalid_record")? {
            missing.insert(item.as_str().ok_or("invalid_record")?);
        }
        for row in claim["cases"].as_array().ok_or("invalid_record")? {
            supplied += 1;
            let case = row["case"].as_str().ok_or("invalid_record")?;
            match row["result"].as_str() {
                Some("failed") => {
                    failed.insert(case);
                }
                Some("skipped") => {
                    skipped.insert(case);
                }
                _ => {}
            }
        }
    }
    if ids.is_empty() && out["coverage"] != "excluded" {
        missing
            .extend(required.as_array().ok_or("invalid_record")?.iter().filter_map(Value::as_str));
    }
    out["cases"] = json!({"required":required,"supplied":supplied,"missing":missing,"skipped":skipped,"failed":failed});
    out["reports"] = json!(ids.len());
    out["rejected"] = json!(rejected);
    dependency_impact(report, &ids, out)?;
    out["checks_sha256"] = json!(canonical_json_sha256(&json!(ids)));
    out["issues"] = json!(issues);
    out["sources"] = json!(evidence.len());
    if evidence.len() == 1 {
        out["evidence"] = json!(evidence.first());
    }
    if !bindings.is_empty() {
        out["inventories"] = json!(bindings.len());
        if bindings.len() == 1 {
            out["inventory"] = json!(bindings.first());
        }
    }
    Ok(())
}

fn assess(
    pins: &Pins,
    plan: &Plan,
    snapshot: &Value,
    raw: &[u8],
    key: Option<&[u8]>,
    out: &mut Value,
) -> Check<()> {
    let release = &snapshot["declaration"];
    let report = read(raw, key, &release["control_policy"], out, None, false)?;
    bind(&plan.subject, release, &report)?;
    let id = out["control"].as_str().ok_or("invalid_control")?.to_owned();
    let coverage = report["coverage"][&id].as_str().ok_or("not_selected")?;
    out["coverage"] = json!(coverage);
    out["exclusion"] = report["plan"]["controls"][&id]["exclude"].clone();
    project_cases(&report, pins.control, out)?;
    if coverage == "verified_pass" && !release["build"]["id"].is_string() {
        return Err("missing_build");
    }
    if coverage == "verified_pass"
        && pins.control == Control::Build
        && (snapshot["links"]["inventory_digest"] == "conflicting"
            || (release["inventory"]["sha256"].is_string()
                && out["inventory"] != release["inventory"]["sha256"]))
    {
        return Err("inventory_conflict");
    }
    out["reason"] = json!(coverage);
    if matches!(coverage, "verified_pass" | "excluded") {
        out["status"] = json!("established");
        out["verified"] = json!(coverage == "verified_pass");
    }
    Ok(())
}

pub(super) fn inspect(
    pins: &Pins,
    selected: &Selection,
    plan: &Plan,
    snapshot: &Value,
) -> Result<Value> {
    if selected.workspace.is_some() {
        return Err("unexpected input".into());
    }
    let raw = bytes(&selected.input, 512 * 1024, &pins.sha256)?;
    let key = optional(selected.record.as_deref(), 16384, pins.record.as_deref())?;
    let mut out = json!({"operation":"controls","control":pins.control,"input":pins.sha256,
        "status":"open","verified":false,"revision":plan.revision,"reader":"scorchkit.controls/v1"});
    if let Err(reason) = assess(pins, plan, snapshot, &raw, key.as_deref(), &mut out) {
        out["reason"] = json!(reason);
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Documents {
    input: String,
    record: Option<String>,
}

impl Documents {
    pub(crate) fn replay(&self, view: &Value, snapshot: &Value, round: Value) -> Check<Value> {
        let pins = view["questions"]
            .as_array()
            .and_then(|q| q.iter().find(|a| a["criterion"]["kind"] == "controls"))
            .map(|q| &q["criterion"])
            .ok_or("missing_formal_questions")?;
        let raw = bytes(&self.input, 512 * 1024, pins["sha256"].as_str().ok_or("invalid_record")?)
            .map_err(|_| "invalid_selection")?;
        let key = optional(self.record.as_deref(), 16384, pins["record"].as_str())
            .map_err(|_| "invalid_selection")?;
        let release = &snapshot["declaration"];
        let report = read(
            &raw,
            key.as_deref(),
            &release["control_policy"],
            &mut json!({}),
            Some(round),
            false,
        )?;
        bind(view["subject"].as_str().ok_or("missing_subject")?, release, &report)?;
        Ok(report)
    }
}

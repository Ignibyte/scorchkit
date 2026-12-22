//! Service-owned projection for a manager and a separate, single-question disclosure.
use super::{
    brief, canonical_json_sha256, followup, footprint, json, ledger, load, policy::question,
    sha256_hex, Authority, Guard, Request, Rule, Transaction, Value,
};
use crate::imported::hex;
use serde::{Deserialize, Serialize};

mod render;
use render::Format;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    since: Option<Authority>,
    format: Format,
    share: Option<Share>,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum Share {
    Preview { operator: String, selection: Selection },
    Approve { operator: String, selection: Selection, approval: String },
    Export { operator: String, selection: Selection, approval: String },
    Withdraw { operator: String, approval: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    question: String,
    audience: String,
    until: i64,
}

fn disposition(q: &Value, now: i64) -> &'static str {
    let a = &q["assessment"];
    if !q["reassessment"].is_null()
        || a["expires_at"].as_i64().is_some_and(|t| t <= now)
        || a["binding"] == "verified"
            && q["criterion"]["trust"]["valid_until"].as_i64().is_some_and(|t| t <= now)
    {
        return "stale";
    }
    if a["reason"] == "empty_report" {
        return "empty";
    }
    if a["reason"].as_str().is_some_and(|s| s.ends_with("_unavailable")) {
        return "unavailable";
    }
    if q["proof"].is_null() {
        return if a.is_null() { "unknown" } else { "open" };
    }
    if a["reason"] == "excluded" {
        return "excluded";
    }
    if a["verified"] == true
        || a["binding"] == "verified"
        || a["reason"] == "independently_confirmed"
    {
        return "verified";
    }
    match q["proof"]["scope"].as_str() {
        Some("external_summary") => "reported",
        Some("supplementary_dates" | "supplementary_metadata") => "supplementary",
        _ => "measured",
    }
}

fn detail(q: &Value, view: &Value, now: i64) -> Value {
    let a = &q["assessment"];
    let receipt = if a.is_null() { &q["proof"] } else { a };
    let time = if a.is_null() {
        receipt["finished"].as_i64()
    } else {
        view["history"]
            .as_array()
            .and_then(|list| {
                list.iter().find(|e| {
                    e["action"]["kind"] == "examine" && e["request"] == receipt["request"]
                })
            })
            .and_then(|e| e["time"].as_i64())
    };
    let capture = a["captured_at"].as_i64();
    let criterion = &q["criterion"];
    let mut row = json!({"question":q["id"],"kind":criterion["kind"],"state":disposition(q,now),
        "reason":a.get("reason").unwrap_or(&q["reason"]),"citation":receipt["citation"],
        "scope":q["proof"]["scope"],"receipt_at":time,"receipt_age_seconds":time.map(|t|now-t),
        "capture_age_seconds":capture.map(|t|now-t),"reassessment":q["reassessment"]["reason"]});
    for key in ["control", "profile", "origin", "response_class"] {
        if !criterion[key].is_null() {
            row[key] = criterion[key].clone();
        }
    }
    for key in [
        "exclusion",
        "total",
        "collection",
        "coverage",
        "confirmed",
        "decision",
        "expires_at",
        "last_evidence",
        "reference_time",
        "next_transition",
        "not_before",
        "not_after",
    ] {
        if !a[key].is_null() {
            row[key] = a[key].clone();
        }
    }
    if !criterion["trust"]["valid_until"].is_null() {
        row["trust_until"] = criterion["trust"]["valid_until"].clone();
    }
    if q["current_retest"].is_object() {
        row["current_decision"] = q["current_retest"]["decision"].clone();
        row["current_outcome"] = q["current_retest"]["outcome"].clone();
    }
    if !q["proof"]["packages"].is_null() {
        row["packages"] = q["proof"]["packages"].clone();
    }
    if let Some(blockers) = q["blocked_by"].as_array().filter(|s| !s.is_empty()) {
        row["requires"] =
            json!(blockers.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "));
    }
    row
}

fn compare(
    tx: &mut Transaction<'_>,
    ctx: &mut Request<'_>,
    guard: &Guard,
    view: &Value,
    auth: Authority,
    output: &mut Value,
) -> Rule<Option<String>> {
    if auth.project != ctx.project
        || auth.review == guard.review
        || !hex(&auth.review, 32)
        || !hex(&auth.key, 64)
    {
        return Err("wrong_scope");
    }
    let prior = load(tx, &auth.review).map_err(|_| "assignment_required")?;
    prior.authenticate(&auth)?;
    if auth.assignment != prior.root {
        return Err("manager_required");
    }
    prior.live(&auth.assignment, ctx.now, true, false)?;
    let old = ledger::protected(tx, ctx.project, ctx.rows, &auth.review, ctx.now, None)
        .map_err(|_| "invalid_history")?;
    if old["subject"] != view["subject"] || old["opened"].as_i64() > view["opened"].as_i64() {
        return Err("wrong_scope");
    }
    let changed = prior.revision != guard.revision;
    let impact = if changed { followup::impact(tx, ctx, &prior, &old)? } else { Vec::new() };
    let mut rows = Vec::new();
    for q in old["questions"].as_array().ok_or("invalid_history")? {
        let mut row = detail(q, &old, ctx.now);
        let link = impact.iter().find(|i| i["question"] == q["id"]);
        row["impact"] = link.map(|i| i["state"].clone()).unwrap_or_else(|| json!("same_release"));
        row["dependency"] = link.map(|i| i["dependency"].clone()).unwrap_or_default();
        if let Ok(current) = question(view, q["id"].as_str().ok_or("invalid_history")?) {
            let after = detail(current, view, ctx.now);
            row["current_citation"] = after["citation"].clone();
            row["change"] = json!(if current["criterion"] != q["criterion"] {
                "criterion_changed"
            } else if current["depends_on"] != q["depends_on"] {
                "prerequisites_changed"
            } else if row["citation"].is_null() && after["citation"].is_null() {
                if row["reason"] == after["reason"] {
                    "no_receipts"
                } else {
                    "gap_changed"
                }
            } else if row["citation"] != after["citation"] {
                "receipt_changed"
            } else {
                "same_record"
            });
        } else {
            row["change"] = json!("removed");
        }
        rows.push(row);
    }
    for q in view["questions"].as_array().ok_or("invalid_history")? {
        if question(&old, q["id"].as_str().ok_or("invalid_history")?).is_err() {
            rows.push(json!({"question":q["id"],"change":"added","current_citation":detail(q,view,ctx.now)["citation"]}));
        }
    }
    output["baseline"] = json!({"review":prior.review,"head":old["identity"],"revision":prior.revision,
        "policy":prior.policy,"opened":old["opened"],"status":prior.status});
    output["comparison"] = json!(rows);
    ctx.observation = Some(json!({"baseline":prior.review}));
    Ok(Some(prior.revision))
}

fn private(
    tx: &mut Transaction<'_>,
    ctx: &mut Request<'_>,
    guard: &Guard,
    view: &Value,
    since: Option<Authority>,
) -> Rule<Value> {
    let snapshot = guard.describe(&guard.root, view, ctx.now);
    let mut output = json!({"schema":"scorchkit.private-status/v1"});
    let prior = match since {
        Some(auth) => compare(tx, ctx, guard, view, auth, &mut output)?,
        None => None,
    };
    let same = prior.as_ref() == Some(&guard.revision);
    let mut history = footprint::comparison(
        tx,
        ctx.project,
        ctx.rows,
        &guard.revision,
        prior.as_deref().filter(|_| !same),
    )
    .map_err(|_| "invalid_history")?;
    if same {
        history["since"] = json!(guard.revision);
        history["changes"] = json!({});
    }
    let release = &history["snapshot"]["declaration"];
    let source = release["components"]
        .as_array()
        .and_then(|cs| cs.iter().find(|c| c["id"] == view["subject"]))
        .map(|c| &c["source"]);
    let mut next = brief::next(guard, &snapshot, view, ctx.now, None, false);
    let stale = view["questions"]
        .as_array()
        .ok_or("invalid_history")?
        .iter()
        .any(|q| !q["proof"].is_null() && disposition(q, ctx.now) == "stale");
    if stale {
        next = json!({"owner":"operator","action":"renew_expired_evidence"});
    } else if guard.status == "ended_with_gaps" && next["action"] == "review_ended" {
        next = json!({"owner":"operator","action":"review_gaps_before_new_plan"});
    } else if view["stop"] == "attempt_limit" && next["action"] == "supply_missing_evidence" {
        next = json!({"owner":"operator","action":"new_plan_required","reason":"attempt_limit"});
    }
    let reviewer =
        guard.readings.last().map(|r| json!(r)["state"].clone()).unwrap_or(json!("unconfigured"));
    output["summary"] = json!({"project":ctx.project,"review":guard.review,"head":view["identity"],
        "status":guard.status,"current_status":if stale{json!("stale")}else{snapshot["current_status"].clone()},"stop":view["stop"],
        "opened":view["opened"],"expired":view["expired"],"remaining":view["remaining"],
        "attempts":view["attempts"],"reviewer":reviewer,"reviewer_source":"operator_report_or_default",
        "next_owner":next["owner"],"next_question":next["question"],"next_assignment":next["assignment"],
        "next_reason":next["reason"],"next_action":next["action"],"release_authorized":false,
        "retention":"hold"});
    output["release"] = json!({"revision":guard.revision,"policy":guard.policy,"release":release["release"],
        "subject":view["subject"],"source":source,"build":release["build"]["id"],
        "deployment":release["deployment"]["id"],"environment":release["deployment"]["environment"],
        "deployed_build":release["deployment"]["build"],"origin":"declared",
        "control_plan":release["control_policy"]["plan_id"],"fixture":release["control_policy"]["fixture"],
        "since":history["since"],"changes":history["changes"].as_object().map(|o|o.keys().cloned().collect::<Vec<_>>().join(", "))});
    output["revisions"] = history["history"].clone();
    output["questions"] = json!(view["questions"]
        .as_array()
        .ok_or("invalid_history")?
        .iter()
        .map(|q| detail(q, view, ctx.now))
        .collect::<Vec<_>>());
    output["requirements"] = snapshot["requirements"].clone();
    output["exceptions"] = snapshot["exceptions"].clone();
    output["opinions"]=json!(snapshot["panel"]["members"].as_object().into_iter().flat_map(|o|o.values())
        .map(|m|json!({"question":m["question"],"control":m["control"],"opinion":m["opinion"],"citation":m["citation"],
            "gap":m["gap"]})).collect::<Vec<_>>());
    if !snapshot["panel"].is_null() {
        output["panel"] = json!({"returned":snapshot["panel"]["returned"],"sources":snapshot["panel"]["distinct_sources"],
            "closing_accepted":snapshot["panel"]["closing"]["accepted"],"sessions":"operator_declared"});
    }
    output["events"]=json!(view["history"].as_array().ok_or("invalid_history")?.iter().map(|e|
        json!({"operation":e["action"]["kind"],"time":e["time"],"question":e["action"]["question"]})).collect::<Vec<_>>());
    Ok(output)
}

pub(super) fn run(
    tx: &mut Transaction<'_>,
    ctx: &mut Request<'_>,
    guard: &Guard,
    view: &Value,
    query: Query,
) -> Rule<Value> {
    let Query { format, since, share } = query;
    let current = view["stop"] != "release_changed"
        && view["revision"] == guard.revision
        && view["policy"] == guard.policy;
    if let Some(share) = share {
        if since.is_some() {
            return Err("wrong_scope");
        }
        return disclose(tx, ctx, guard, view, share, format, current);
    }
    if !current {
        return Err("plan_not_current");
    }
    let report = private(tx, ctx, guard, view, since)?;
    Ok(json!({"display":render::display(&report,format)?}))
}

fn consent(tx: &mut Transaction<'_>, review: &str, approval: &str) -> Rule<Option<bool>> {
    let row = tx
        .query_one(
            "SELECT bool_or(withdrawn) FROM review.disclosures WHERE review_id=$1 AND approval=$2",
            &[&review, &approval],
        )
        .map_err(|_| "unavailable")?;
    row.try_get::<_, Option<bool>>(0)
        .map(|state| state.map(|withdrawn| !withdrawn))
        .map_err(|_| "unavailable")
}

fn record(
    tx: &mut Transaction<'_>,
    guard: &Guard,
    approval: &str,
    withdrawn: bool,
    now: i64,
) -> Rule<()> {
    if !withdrawn {
        let count: i64 = tx
            .query_one(
                "SELECT COUNT(*) FROM review.disclosures WHERE review_id=$1 AND NOT withdrawn",
                &[&guard.review],
            )
            .and_then(|r| r.try_get(0))
            .map_err(|_| "unavailable")?;
        if count >= 128 {
            return Err("consent_limit");
        }
    }
    tx.execute(
        "INSERT INTO review.disclosures VALUES ($1,$2,$3,$4)",
        &[&guard.review, &approval, &withdrawn, &now],
    )
    .map_err(|_| "unavailable")?;
    Ok(())
}

fn disclose(
    tx: &mut Transaction<'_>,
    ctx: &mut Request<'_>,
    guard: &Guard,
    view: &Value,
    share: Share,
    format: Format,
    current: bool,
) -> Rule<Value> {
    let operator = match &share {
        Share::Preview { operator, .. }
        | Share::Approve { operator, .. }
        | Share::Export { operator, .. }
        | Share::Withdraw { operator, .. } => operator,
    };
    let bound: String = tx
        .query_one("SELECT digest FROM public.operator_binding WHERE singleton", &[])
        .and_then(|r| r.try_get(0))
        .map_err(|_| "operator_required")?;
    if !hex(operator, 64) || sha256_hex(operator.as_bytes()) != bound {
        return Err("operator_required");
    }
    let selection = match &share {
        Share::Withdraw { approval, .. } => {
            if !hex(approval, 64) {
                return Err("invalid_approval");
            }
            ctx.observation = Some(json!({"action":"withdraw","approval":approval}));
            match consent(tx, &guard.review, approval)? {
                Some(true) => record(tx, guard, approval, true, ctx.now)?,
                Some(false) => {}
                None => return Err("unknown_approval"),
            }
            return Ok(json!({"disclosure":{"approval":approval,"state":"withdrawn"}}));
        }
        Share::Preview { selection, .. }
        | Share::Approve { selection, .. }
        | Share::Export { selection, .. } => selection,
    };
    if !current || !view["reassessment"].is_null() {
        return Err("plan_not_current");
    }
    if !hex(&selection.audience, 64)
        || selection.until <= ctx.now
        || selection.until > ctx.now + 86400
        || selection.until > guard.seats[&guard.root].expires
        || view["expired"] == true
    {
        return Err("invalid_disclosure_scope");
    }
    let q = question(view, &selection.question)?;
    let release = footprint::accepted(tx, ctx.project, ctx.rows, &guard.revision)
        .map_err(|_| "plan_not_current")?;
    let a = &q["assessment"];
    let synthetic =
        release["declaration"]["control_policy"]["fixture"] == true || a["fixture"] == true;
    // No operator labels, identifiers, digests, file bytes or free-form text cross this projection.
    let reason = if a["operation"] == "certificates" && a["reference_time"].is_number() {
        match a["reason"].as_str() {
            Some("current" | "not_yet_valid" | "expired" | "expiring_soon") => {
                json!(format!("{}_at_reference", a["reason"].as_str().unwrap_or_default()))
            }
            _ => a["reason"].clone(),
        }
    } else {
        a.get("reason").unwrap_or(&q["reason"]).clone()
    };
    let excerpt = json!({"schema":"scorchkit.excerpt/v1","summary":{
        "source":if synthetic{"synthetic"}else{"saved"},"retention_until":selection.until,
        "review":guard.status,"check":q["criterion"]["kind"],"control":q["criterion"]["control"],
        "state":disposition(q,ctx.now),"reason":reason,
        "exclusion":a["exclusion"],"release_authorized":false}});
    let displays = render::all(&excerpt)?;
    let approval = canonical_json_sha256(&json!([
        "scorchkit.disclosure/v1",
        guard,
        view,
        selection,
        guard.exceptions_at(ctx.now),
        displays
    ]));
    let mode = match &share {
        Share::Preview { .. } => "preview",
        Share::Approve { .. } => "approve",
        Share::Export { .. } => "export",
        Share::Withdraw { .. } => return Err("invalid_action"),
    };
    ctx.observation =
        Some(json!({"action":mode,"approval":approval,"selection":selection,"format":format}));
    if let Share::Approve { approval: expected, .. } | Share::Export { approval: expected, .. } =
        &share
    {
        if expected != &approval {
            return Err("approval_mismatch");
        }
    }
    let consent = consent(tx, &guard.review, &approval)?;
    if consent == Some(false) {
        return Err("withdrawn");
    }
    if crate::worker::clock(tx).map_err(|_| "unavailable")? >= selection.until {
        return Err("disclosure_expired");
    }
    match share {
        Share::Preview { .. } => Ok(json!({"disclosure":{"state":"preview","approval":approval,
            "selection":selection,"revision":guard.revision,"review":guard.review,"displays":displays}})),
        Share::Approve { .. } => {
            if consent.is_none() {
                record(tx, guard, &approval, false, ctx.now)?;
            }
            Ok(json!({"disclosure":{"state":"approved","approval":approval}}))
        }
        Share::Export { .. } if consent == Some(true) => {
            Ok(json!({"display":displays[format.key()]}))
        }
        _ => Err("approval_required"),
    }
}

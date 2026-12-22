//! Reproducible manager summary. No discovery result or host message creates an observation.
use super::{footprint, hex, json, Guard, Request, Rule, Transaction, Value};
use crate::capabilities::Context;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum State {
    Unconfigured,
    Unavailable,
    Declined,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reviewer {
    state: State,
    session: Option<String>,
    model: Option<String>,
}

impl Guard {
    pub fn record_status(&mut self, entry: Reviewer) -> Rule<()> {
        if self.readings.iter().any(|e| e.state == State::Declined) {
            return Err("reviewer_declined");
        }
        let valid = match (&entry.state, &entry.session, &entry.model) {
            (State::Unconfigured, None, None) => true,
            (State::Declined | State::Unavailable, Some(session), Some(model)) => {
                hex(session, 64) && hex(model, 64)
            }
            _ => false,
        };
        if !valid || self.readings.len() >= 8 {
            return Err("invalid_review_status");
        }
        self.readings.push(entry);
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Gap {
    InputChanged,
    ContextChanged,
}

pub(super) fn next(
    guard: &Guard,
    snapshot: &Value,
    view: &Value,
    now: i64,
    selected: Option<&str>,
    eligible: bool,
) -> Value {
    let handoff = |owner: &str, action: &str| json!({"owner":owner, "action":action});
    if !view["reassessment"].is_null() {
        return handoff("manager", "review_new_evidence");
    }
    if snapshot["exceptions"]
        .as_array()
        .is_some_and(|items| items.iter().any(|e| e["state"] == "expired"))
    {
        return handoff("manager", "review_expired_exception");
    }
    if snapshot["status"] != "active" {
        return handoff("none", "review_ended");
    }
    if view["expired"] == true {
        return handoff("operator", "new_plan_required");
    }
    if snapshot["paused"] == true || view["stop"] == "interrupted" {
        return handoff("manager", "resume");
    }
    if !view["pending"].is_null() {
        return handoff("manager", "await_receipt");
    }
    let gaps = snapshot["requirements"].as_array().map(Vec::as_slice).unwrap_or_default();
    let missing = |reason: &str| gaps.iter().any(|gap| gap["reason"] == reason);
    for reason in [
        "panel_cancelled",
        "disputed",
        "needs_context",
        "panel_hold",
        "panel_required",
        "appoint_closer",
        "panel_closing_required",
    ] {
        if missing(reason) {
            return handoff(
                if reason == "panel_closing_required" { "close" } else { "manager" },
                reason,
            );
        }
    }
    for gap in gaps {
        if gap["gap"].is_string() {
            return json!({"owner":"manager","action":"review_interruption","reason":gap["gap"],"assignment":gap["assignment"]});
        }
    }
    for gap in gaps {
        let Some(id) = gap["assignment"].as_str() else { continue };
        let seat = &guard.seats[id];
        let actionable = guard.live(id, now, false, false).is_ok()
            && seat.question.as_deref().is_none_or(|name| {
                super::policy::question(view, name).is_ok_and(|q| {
                    if !q["proof"].is_null() {
                        guard.authorized_proof(id, q)
                    } else {
                        q["reason"] == "ready"
                            && (seat.check || seat.delegate)
                            && seat.used < seat.limit
                    }
                })
            });
        if !actionable {
            return json!({"owner":"manager","action":"reconcile_assignment","assignment":id});
        }
    }
    if missing("panel_reply_required") {
        return handoff("specialist", "return_opinion");
    }
    if missing("confirm_applicable_controls") {
        return handoff("operator", "confirm_applicable_controls");
    }
    if missing("reply_required") {
        return handoff("specialist", "await_reply");
    }
    if eligible {
        return json!({"owner":"manager","action":"inventory_scan","question":selected});
    }
    let answers = gaps.iter().filter_map(|g| {
        let name = g["question"].as_str()?;
        (g["reason"] == "deliverable_required"
            && super::policy::question(view, name).is_ok_and(|q| !q["proof"].is_null()))
        .then_some(name)
    });
    let mut first = None;
    for name in answers {
        if selected == Some(name) {
            return json!({"owner":"manager","action":"submit_receipt","question":name});
        }
        first.get_or_insert(name);
    }
    if let Some(name) = first {
        return json!({"owner":"operator","action":"select_question","question":name});
    }
    if missing("proof_required") {
        return handoff("operator", "supply_missing_evidence");
    }
    if missing("closing_reply_required") {
        return handoff("close", "independent_review");
    }
    if missing("independent_close_required") {
        return handoff("manager", "delegate_close");
    }
    handoff("manager", "request_completion")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    question: Option<String>,
    context: Option<Context>,
    gap: Option<Gap>,
    selection: Option<Selection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    operation: String,
    workspace: Option<String>,
    record: Option<String>,
}

pub(super) fn build(
    tx: &mut Transaction<'_>,
    ctx: &Request<'_>,
    guard: &Guard,
    view: &Value,
    query: Query,
) -> Rule<Value> {
    let Query { question, context, gap, selection } = query;
    let context = context.ok_or("invalid_context")?;
    let project = footprint::summary(tx, ctx.project, ctx.rows, &guard.revision)
        .map_err(|_| "plan_not_current")?;
    let catalog = context
        .resolve(ctx.project, Some(&guard.revision), Some(&guard.policy))
        .map_err(|_| "invalid_context")?;
    let operation = catalog["operations"]
        .as_array()
        .and_then(|ops| ops.iter().find(|entry| entry["name"] == "inventory_scan"))
        .ok_or("invalid_context")?;
    let snapshot = guard.describe(&guard.root, view, ctx.now);
    let mut observed = Vec::new();
    let mut open = Vec::new();
    let mut matched = false;
    for q in view["questions"].as_array().ok_or("invalid_history")? {
        if !q["assessment"].is_null() {
            observed.push(json!({"operation":q["assessment"]["operation"],"question":q["id"],"receipt":q["assessment"]["request"],
                "citation":q["assessment"]["citation"],"assessment":q["assessment"]}));
        } else if let Some(proof) = q["proof"].as_object() {
            let request = proof["request"].as_str().ok_or("invalid_history")?;
            let receipt = crate::worker::receipt(tx, request, ctx.project, ctx.rows)
                .map_err(|_| "invalid_history")?;
            observed.push(json!({"operation":"inventory_scan","question":q["id"],"receipt":proof["request"],
                "assignment":proof["assignment"],"citation":proof["citation"],"packages":proof["packages"],
                "scope":proof["scope"],"image":receipt["attempt"]["scope"]["image"]}));
        }
        if q["proof"].is_null() {
            open.push(json!({"id":q["id"],"kind":q["criterion"]["kind"],"reason":q["reason"]}));
        }
        if question.as_deref() == q["id"].as_str()
            && q["reason"] == "ready"
            && q["criterion"]["kind"] == "inventory_count"
            && q["criterion"]["format"] == catalog["format"]
            && context.inventory.as_deref() == q["criterion"]["sha256"].as_str()
        {
            matched = true;
        }
    }
    let eligible =
        gap.is_none() && matched && operation["allowed"] == true && snapshot["can_check"] == true;
    let mut check = json!({"name":"inventory_scan","registered":operation["registered"],"installed":operation["packaged"],
                 "granted":operation["granted"],"gaps":operation["gaps"],"session_gap":gap,"selected_ready":matched,"eligible":eligible});
    if let Some(local) = selection {
        if !matches!(
            local.operation.as_str(),
            "build"
                | "recheck"
                | "controls"
                | "certificates"
                | "configuration"
                | "reports"
                | "provenance"
                | "sbom"
        ) {
            return Err("invalid_context");
        }
        let ready = question.as_deref().is_some_and(|name| {
            super::policy::question(view, name).is_ok_and(|q| {
                let criterion = &q["criterion"];
                q["reason"] == "ready"
                    && criterion["kind"] == local.operation
                    && criterion["sha256"].as_str() == context.inventory.as_deref()
                    && criterion["workspace"].as_str() == local.workspace.as_deref()
                    && criterion["record"].as_str() == local.record.as_deref()
            })
        });
        let profile = question
            .as_deref()
            .and_then(|name| super::policy::question(view, name).ok())
            .filter(|q| q["criterion"]["kind"] == local.operation)
            .and_then(|q| q["criterion"]["profile"].as_str());
        let missing = match (local.operation.as_str(), profile) {
            ("provenance", Some("openpgp")) => Some("project_openpgp_unavailable"),
            ("provenance", Some("cosign")) => Some("cosign_unavailable"),
            ("provenance", Some("reuse")) => Some("reuse_unavailable"),
            ("sbom", Some("syft")) => Some("syft_1_50_0_unavailable"),
            ("sbom", Some("spdx_full")) => Some("validator_unavailable"),
            _ => None,
        };
        let authorized = !(local.operation == "controls"
            && guard
                .panel
                .as_ref()
                .is_some_and(|p| question.as_ref().is_none_or(|q| !p.excluded.contains(q))))
            && ready
            && gap.is_none()
            && snapshot["can_check"] == true;
        check = json!({"name":local.operation,"profile":profile,"registered":true,
                     "installed":missing.is_none(),"granted":true,"unavailable":missing,
                     "may_record_gap":authorized && missing.is_some(),
                     "session_gap":gap,"selected_ready":ready,"eligible":authorized && missing.is_none()});
    }
    let mut next =
        next(guard, &snapshot, view, ctx.now, question.as_deref(), check["eligible"] == true);
    if next["action"] == "inventory_scan" {
        next["action"] = check["name"].clone();
    }
    let status = guard.readings.last().map(|v| json!(v)).unwrap_or(json!({"state":"unconfigured"}));
    Ok(json!({"brief":{"schema":"scorchkit.manager/v1","project":ctx.project,"review":guard.review,
        "revision":guard.revision,"policy":guard.policy,"subject":view["subject"],"footprint":project,
        "head":view["identity"],"state":guard.status,"remaining":view["remaining"],"expired":view["expired"],
        "stop":if snapshot["paused"] == true {json!("assignment_paused")} else {view["stop"].clone()},
        "check":check,
        "current_status":snapshot["current_status"],"exceptions":snapshot["exceptions"],"panel":snapshot["panel"],"observed":observed,"open_questions":open,"requirements":snapshot["requirements"],
        "next":next,"interpretation":"Selected inventory counts do not establish release identity or control compliance.",
        "reviewer":{"reported":status,"origin":if guard.readings.is_empty() {"default"} else {"operator_report"},
                    "opinion":null,"access_verified":false,"requested":false,"fallback":false}
    }}))
}

//! Time-limited acknowledgments and dependency impact. Neither grants a new proof.
use super::{footprint, json, policy::question, Guard, Request, Rule, Transaction, Value};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    MaintenanceWindow,
    AwaitingDependency,
    ScheduledRetest,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proposal {
    question: String,
    citation: String,
    owner: String,
    reason: Reason,
    expires_at: i64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Exception {
    entry: Proposal,
    issued_at: i64,
}

impl Guard {
    pub fn acknowledge(&mut self, entry: Proposal, view: &Value, now: i64) -> Rule<Value> {
        let q = question(view, &entry.question)?;
        let a = &q["assessment"];
        if a["operation"] != "recheck"
            || a["status"] != "open"
            || !a["decision"].is_string()
            || a["citation"] != entry.citation
            || !q["proof"].is_null()
            || !q["reassessment"].is_null()
            || !crate::imported::hex(&entry.owner, 64)
            || entry.expires_at <= now
            || entry.expires_at > now + 30 * 86400
        {
            return Err("invalid_exception");
        }
        if self.exceptions.contains_key(&entry.question) {
            return Err("already_acknowledged");
        }
        let observed = json!(entry);
        self.exceptions.insert(entry.question.clone(), Exception { entry, issued_at: now });
        Ok(observed)
    }

    pub fn exceptions_at(&self, now: i64) -> Vec<Value> {
        self.exceptions
            .values()
            .map(|e| {
                let mut row = json!(e.entry);
                row["issued_at"] = json!(e.issued_at);
                row["state"] = json!(if now >= e.entry.expires_at { "expired" } else { "active" });
                row
            })
            .collect()
    }
}

type Impact = (&'static str, &'static str);

fn compare(q: &Value, subject: &Value, old: &Value, new: &Value) -> Impact {
    let kind = q["criterion"]["kind"].as_str().unwrap_or_default();
    let mut changed = None;
    let mut missing = None;
    let mut check = |name, prior: &Value, current: &Value| {
        if current.is_null() || prior.is_null() {
            missing.get_or_insert(name);
        } else if current != prior {
            changed.get_or_insert(name);
        }
    };
    check("policy", &old["policy"], &new["policy"]);
    let source = |release: &Value| {
        release["components"]
            .as_array()
            .and_then(|list| list.iter().find(|s| s["id"] == *subject))
            .map(|s| s["source"].clone())
            .unwrap_or_default()
    };
    check("source", &source(old), &source(new));
    let deployed = matches!(kind, "configuration" | "certificates")
        || kind == "reports" && q["criterion"]["origin"] == "runtime";
    let provenance = kind == "provenance" && q["criterion"]["profile"] == "release";
    if kind == "build" || provenance {
        check("release", &old["release"], &new["release"]);
    }
    if deployed || provenance || matches!(kind, "build" | "sbom" | "controls") {
        let build = |release: &Value| {
            release["build"]["components"]
                .as_array()
                .filter(|a| a.contains(subject))
                .map(|_| release["build"]["id"].clone())
                .unwrap_or_default()
        };
        check("build", &build(old), &build(new));
    }
    if deployed {
        for key in ["id", "environment", "build"] {
            check("deployment", &old["deployment"][key], &new["deployment"][key]);
        }
    }
    if matches!(kind, "controls" | "recheck") {
        check("control_policy", &old["control_policy"], &new["control_policy"]);
    }
    let inventory = provenance
        || matches!(kind, "build" | "sbom" | "inventory_count")
        || kind == "controls" && q["criterion"]["control"] == "BUILD";
    if inventory && !old["inventory"].is_null() {
        check("inventory", &old["inventory"], &new["inventory"]);
    } else if inventory && !new["inventory"].is_null() {
        changed.get_or_insert("inventory");
    }
    if let Some(key) = missing {
        ("unknown", key)
    } else if !q["reassessment"].is_null() {
        ("stale", "retest")
    } else if let Some(key) = changed {
        ("stale", key)
    } else if q["assessment"].is_null() && q["proof"].is_null() {
        ("unknown", "unexamined")
    } else {
        ("unchanged", "none")
    }
}

pub(super) fn impact(
    tx: &mut Transaction<'_>,
    ctx: &Request<'_>,
    guard: &Guard,
    view: &Value,
) -> Rule<Vec<Value>> {
    let old = footprint::prior(tx, ctx.project, ctx.rows, &guard.revision)
        .map_err(|_| "invalid_history")?;
    let (current, _) =
        footprint::current(tx, ctx.project, ctx.rows).map_err(|_| "invalid_history")?;
    let new = footprint::accepted(tx, ctx.project, ctx.rows, &current.ok_or("invalid_history")?)
        .map_err(|_| "invalid_history")?;
    let qs = view["questions"].as_array().ok_or("invalid_history")?;
    let mut states: Vec<_> = qs
        .iter()
        .map(|q| compare(q, &view["subject"], &old["declaration"], &new["declaration"]))
        .collect();
    // The plan is an acyclic graph of at most 32 questions, sorted by name.
    for _ in 0..qs.len() {
        let mut updated = false;
        for (i, q) in qs.iter().enumerate() {
            for dependency in q["depends_on"].as_array().ok_or("invalid_history")? {
                let j = qs.iter().position(|p| p["id"] == *dependency).ok_or("invalid_history")?;
                if states[j].0 != "unchanged"
                    && (states[i].0 == "unchanged"
                        || states[i].0 == "stale" && states[j].0 == "unknown")
                {
                    states[i] = (states[j].0, "prerequisite");
                    updated = true;
                }
            }
        }
        if !updated {
            break;
        }
    }
    Ok(qs.iter().zip(states).map(|(q,(state,dependency))|json!({"question":q["id"],"state":state,
        "dependency":dependency,"retest":q["current_retest"],"original_decision":q["assessment"]["decision"],"citation":q["assessment"].get("citation").unwrap_or(&q["proof"]["citation"])})).collect())
}

//! Synchronous, bounded review of pinned local inputs under the same project transaction.
use super::{
    footprint, hex, json, plan::Criterion, Action, Event, Record, Result, Transaction, Value,
    STANDARD,
};
use base64::Engine as _;
use scorchkit_core::{canonical_json_sha256, sha256_hex};
use serde::Deserialize;

pub(super) mod build;
pub(super) mod certificates;
pub(super) mod configuration;
pub(crate) mod controls;
pub(super) mod provenance;
pub(crate) mod recheck;
pub(crate) mod reports;
pub(crate) mod sbom;
mod signed;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selection {
    pub question: String,
    pub parent: String,
    pub operation: String,
    input: String,
    workspace: Option<String>,
    record: Option<String>,
    #[serde(default)]
    pub(crate) save_sbom: bool,
}

pub(super) fn bytes(data: &str, limit: usize, expected: &str) -> Result<Vec<u8>> {
    if data.is_empty() || data.len() > limit.div_ceil(3) * 4 {
        return Err("invalid document length".into());
    }
    let raw = STANDARD.decode(data)?;
    if raw.len() > limit || sha256_hex(&raw) != expected {
        return Err("changed document".into());
    }
    Ok(raw)
}

fn check_deployment(
    release: &Value,
    plan: &super::plan::Plan,
    id: &str,
    environment: &str,
    build: Option<&str>,
) -> std::result::Result<(), &'static str> {
    let deployment = &release["deployment"];
    if !deployment["id"].is_string()
        || !deployment["environment"].is_string()
        || !deployment["build"].is_string()
        || !release["build"]["id"].is_string()
    {
        return Err("missing_scope");
    }
    if environment != deployment["environment"] {
        return Err("wrong_environment");
    }
    if id != deployment["id"] {
        return Err("wrong_deployment");
    }
    if build.is_some_and(|b| b != deployment["build"])
        || deployment["build"] != release["build"]["id"]
        || !release["build"]["components"]
            .as_array()
            .is_some_and(|list| list.iter().any(|id| id == &plan.subject))
    {
        return Err("wrong_build");
    }
    Ok(())
}

fn inventory_conflict(snapshot: &Value, digest: &str) -> bool {
    let inventory = &snapshot["declaration"]["inventory"];
    snapshot["links"]["inventory_digest"] == "conflicting"
        || (!inventory["build"].is_null() && inventory["sha256"] != digest)
}

fn optional(
    encoded: Option<&str>,
    limit: usize,
    expected: Option<&str>,
) -> Result<Option<Vec<u8>>> {
    match (encoded, expected) {
        (None, None) => Ok(None),
        (Some(data), Some(pin)) => bytes(data, limit, pin).map(Some),
        _ => Err("document selection mismatch".into()),
    }
}

pub(crate) fn run(
    tx: &mut Transaction<'_>,
    rows: &[Record],
    view: &Value,
    actor: &str,
    request: &str,
    selected: Selection,
    now: i64,
) -> Result<(Value, Option<Vec<u8>>)> {
    let project = view["project"].as_str().ok_or("missing project")?;
    let review = view["review"].as_str().ok_or("missing review")?;
    let mut state = super::load(tx, project, rows, review)?;
    let q = state.plan.find(&selected.question)?;
    if state.identity != selected.parent
        || state.stop(now).is_some()
        || !state.eligible(q)
        || !view["stop"].is_null()
        || !hex(request, 32)
    {
        return Err("unavailable step".into());
    }
    let release = footprint::accepted(tx, project, rows, &state.plan.revision)?;
    if selected.save_sbom && selected.operation != "sbom" {
        return Err("unexpected export".into());
    }
    let mut document = None;
    let result = match (&q.criterion, selected.operation.as_str()) {
        (Criterion::Sbom(pins), "sbom") => sbom::inspect(
            pins,
            &selected,
            &state.plan,
            &release,
            |revision| footprint::prior(tx, project, rows, revision),
            &mut document,
        )?,
        (Criterion::Provenance(pins), "provenance") => {
            provenance::inspect(pins, &selected, &state.plan, &release, now, state.deadline())?
        }
        (Criterion::Reports(pins), "reports") => {
            reports::inspect(tx, pins, &selected, &state.plan, &release)?
        }
        (Criterion::Configuration(pins), "configuration") => {
            configuration::inspect(pins, &selected, &state.plan, &release, now, state.deadline())?
        }
        (Criterion::Certificates(pins), "certificates") => {
            certificates::inspect(pins, &selected, &state.plan, &release)?
        }
        (Criterion::Controls(pins), "controls") => {
            controls::inspect(pins, &selected, &state.plan, &release)?
        }
        (Criterion::Recheck(pins), "recheck") => {
            recheck::inspect(tx, pins, &selected, &state.plan, &release, now)?
        }
        (Criterion::Build(pins), "build") => {
            build::inspect(pins, &selected, &state.plan, &release)?
        }
        _ => return Err("wrong operation".into()),
    };
    let event = Event {
        request: request.into(),
        parent: selected.parent,
        time: now,
        action: Action::Examine { question: selected.question, assignment: actor.into(), result },
    };
    state.append(tx, rows, event)?;
    let mut view = state.show(now, true, false, super::worker::capacity(tx, rows)?);
    recheck::refresh(tx, &mut view)?;
    Ok((view, document))
}

impl super::State {
    pub(super) fn apply_examination(
        &mut self,
        event: &Event,
        name: &str,
        actor: &str,
        result: &Value,
    ) -> Result<()> {
        let q = self.plan.find(name)?;
        if self.stop(event.time).is_some()
            || !self.eligible(q)
            || !hex(actor, 32)
            || result["operation"] != json!(q.criterion)["kind"]
        {
            return Err("invalid examination".into());
        }
        let mut row = result.clone();
        row["citation"] =
            json!(canonical_json_sha256(&json!(["scorchkit.examination/v1", self.review, event])));
        row["request"] = json!(event.request);
        row["assignment"] = json!(actor);
        self.calls += 1;
        if row["status"] == "established" {
            self.proofs.insert(
                name.into(),
                json!({"kind":row["operation"],"scope":match row["operation"].as_str(){
                    Some("reports")=>"external_summary",
                    Some("recheck")=>"scoped_retest",
                    Some("controls") if row["reason"]=="excluded"=>"policy_exclusion",
                    Some("controls")=>"formal_control",
                    Some("certificates")=>"supplementary_dates",
                    Some("configuration")=>"supplementary_metadata",
                    _=>"selected_evidence"
                },
                "citation":row["citation"],"request":event.request,"assignment":actor}),
            );
        } else if row["status"] == "open" {
            self.failed.insert(name.into(), row["reason"].as_str().ok_or("missing reason")?.into());
        } else {
            return Err("invalid examination state".into());
        }
        self.assessments.insert(name.into(), row);
        Ok(())
    }
}

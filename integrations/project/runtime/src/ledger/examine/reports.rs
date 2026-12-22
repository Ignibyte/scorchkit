//! Metadata from a retained report is an external claim. Never load references or persist text.
use super::super::plan::Plan;
use super::{
    bytes, canonical_json_sha256, json, sha256_hex, Result, Selection, Transaction, Value,
};
use crate::{imported, measurement, MAX_INPUT};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod sarif;
type Read<T> = std::result::Result<T, &'static str>;
type Ids = BTreeSet<String>;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Format {
    Saved,
    Sarif,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Origin {
    Static,
    Runtime,
    Unknown,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pins {
    sha256: String,
    format: Format,
    origin: Origin,
    repository: Option<String>,
    fixture: Option<bool>,
}

impl Pins {
    pub(crate) fn valid(&self) -> bool {
        imported::hex(&self.sha256, 64)
            && match self.format {
                Format::Saved => {
                    self.fixture.is_some()
                        && self.repository.as_ref().is_some_and(|s| imported::hex(s, 64))
                        && self.origin != Origin::Runtime
                }
                Format::Sarif => self.fixture.is_none() && self.repository.is_none(),
            }
    }
}

fn external(v: &Value) -> bool {
    match v {
        Value::Object(o) => o.iter().any(|(k, v)| {
            matches!(
                k.as_str(),
                "externalPropertyFileReferences"
                    | "inlineExternalProperties"
                    | "artifactLocation"
                    | "$ref"
                    | "externalReferences"
            ) || external(v)
        }),
        Value::Array(a) => a.iter().any(external),
        _ => false,
    }
}

fn saved(
    doc: &Value,
    raw: &[u8],
    pins: &Pins,
    revision: &Value,
    out: &mut Value,
    ids: &mut Ids,
) -> Read<()> {
    let repository = doc["repository"].as_str().ok_or("missing_scope")?;
    if pins.repository.as_deref() != Some(&sha256_hex(repository.as_bytes())) {
        return Err("wrong_repository");
    }
    let revision = revision.as_str().ok_or("missing_scope")?;
    if doc["revision"] != revision {
        return Err("wrong_revision");
    }
    if !doc["items"].as_array().is_some_and(|a| a.iter().all(Value::is_object))
        || doc
            .get("events")
            .is_some_and(|v| !v.as_array().is_some_and(|a| a.iter().all(Value::is_object)))
    {
        return Err("malformed_report");
    }
    let export = serde_json::from_slice(raw).map_err(|_| "malformed_report")?;
    let replay = imported::projection::replay(
        export,
        repository,
        revision,
        pins.fixture.ok_or("missing_scope")?,
        None,
    )
    .map_err(|reason| match reason {
        "incomplete export" => "incomplete_collection",
        "review exceeds entry limit" => "entry_limit",
        "stale review parent" | "decision out of order" | "check receipt digest mismatch" => {
            "invalid_history"
        }
        _ => "invalid_projection",
    })?;
    let mut labels = BTreeMap::new();
    let mut severity = BTreeMap::new();
    let mut sources = BTreeMap::new();
    for item in replay.cases.values() {
        ids.insert(item.observation.id_sha256.clone());
        *severity.entry(item.observation.severity.to_string()).or_insert(0u32) += 1;
        *sources.entry(&item.observation.source).or_insert(0u32) += 1;
        *labels.entry(&item.observation.source_status).or_insert(0u32) += 1;
    }
    out["producer"] = json!(replay.scope.origin);
    out["severity"] = json!(severity);
    out["item_sources"] = json!(sources);
    out["revision"] = json!(revision);
    out["schema_version"] = json!(1);
    out["fixture"] = json!(replay.scope.fixture);
    out["labels"] = json!(labels);
    out["total"] = json!(replay.cases.len());
    out["distinct_evidence"] = json!(replay.reconciliation.distinct_source_digests);
    out["decisions"] = json!(replay.reconciliation.decisions_replayed);
    out["reported_passes"] = json!(replay.checks_passed);
    out["reported_failures"] = json!(replay.reconciliation.failed_checks);
    out["needs_action"] = json!(replay.reconciliation.cases_needing_action);
    out["head"] = json!(replay.head);
    out["original_projection"] = json!(replay.original_digest().map_err(|_| "invalid_history")?);
    out["scope"] = json!("repository_revision");
    if replay.scope.results_pending.is_none() {
        return Err("completion_unknown");
    }
    out["collection"] = json!("complete");
    Ok(())
}

pub(super) fn inspect(
    tx: &mut Transaction<'_>,
    pins: &Pins,
    selected: &Selection,
    plan: &Plan,
    snapshot: &Value,
) -> Result<Value> {
    if selected.workspace.is_some() || selected.record.is_some() {
        return Err("unexpected document".into());
    }
    let raw = bytes(&selected.input, MAX_INPUT, &pins.sha256)?;
    let release = &snapshot["declaration"];
    let revision = &release["components"]
        .as_array()
        .and_then(|cs| cs.iter().find(|c| c["id"] == plan.subject))
        .ok_or("unknown subject")?["source"];
    let mut out = json!({"operation":"reports","status":"open","input":pins.sha256,"format":pins.format,
        "origin":pins.origin,"scope":"unknown","collection":"unknown","independent_coverage":"unexamined"});
    let mut ids = Ids::new();
    let decision = (|| -> Read<()> {
        let measurement::Unique(doc) =
            serde_json::from_slice(&raw).map_err(|_| "malformed_report")?;
        if !doc.is_object() {
            return Err("malformed_report");
        }
        if external(&doc) {
            return Err("external_reference");
        }
        if pins.origin == Origin::Unknown {
            return Err("unknown_source");
        }
        match pins.format {
            Format::Saved => saved(&doc, &raw, pins, revision, &mut out, &mut ids)?,
            Format::Sarif => sarif::read(
                &doc,
                &pins.origin,
                revision,
                release,
                &plan.subject,
                &mut out,
                &mut ids,
            )?,
        }
        if out["total"] == 0 {
            return Err("empty_report");
        }
        Ok(())
    })();
    out["reason"] = json!(match decision {
        Ok(()) => {
            let index = json!(ids);
            let checksum = canonical_json_sha256(&index);
            tx.execute(
                "INSERT INTO review.report_sources VALUES ($1,$2) ON CONFLICT DO NOTHING",
                &[&pins.sha256, &index],
            )?;
            if read_index(tx, &pins.sha256, &checksum)? != ids {
                return Err("index changed".into());
            }
            out["index"] = json!(checksum);
            out["status"] = json!("established");
            "external_summary"
        }
        Err(reason) => {
            if reason == "incomplete_collection" {
                out["collection"] = json!("incomplete");
            }
            reason
        }
    });
    Ok(out)
}

fn read_index(tx: &mut Transaction<'_>, input: &str, checksum: &str) -> Result<Ids> {
    let index: Value = tx
        .query_one("SELECT identifiers FROM review.report_sources WHERE digest=$1", &[&input])?
        .try_get(0)?;
    if canonical_json_sha256(&index) != checksum {
        return Err("invalid index".into());
    }
    Ok(serde_json::from_value(index)?)
}

// The caller must have authenticated the manager of every supplied view.
pub(crate) fn sources(tx: &mut Transaction<'_>, views: &[Value]) -> Result<Value> {
    let mut groups: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut indexed = BTreeSet::new();
    let mut partial = false;
    let mut seen = BTreeSet::new();
    let mut shared = BTreeSet::new();
    for view in views {
        for q in view["questions"].as_array().ok_or("invalid view")? {
            let row = &q["assessment"];
            if row["operation"] != "reports" {
                continue;
            }
            let source = row["input"].as_str().ok_or("invalid input")?;
            let mut reference = row.clone();
            reference["review"] = view["review"].clone();
            reference["question"] = q["id"].clone();
            groups.entry(source.into()).or_default().push(reference);
            partial |=
                row["index"].is_null() || row["unidentified"].as_u64().is_some_and(|n| n > 0);
            if let Some(checksum) = row["index"].as_str() {
                let ids = read_index(tx, source, checksum)?;
                if !ids.is_empty() && indexed.insert(source) {
                    for id in ids {
                        if !seen.insert(id.clone()) {
                            shared.insert(id);
                        }
                    }
                }
            }
        }
    }
    Ok(json!({"sources":groups,"distinct":groups.len(),"indexed":indexed.len(),
        "comparison":if indexed.len()<2{"insufficient_identifiers"}else if partial{"partial"}else{"comparable"},
        "shared_identifiers":shared.len(),"independent_coverage":"unexamined"}))
}

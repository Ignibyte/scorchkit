//! Compare the selected lockfile with the declared workspace. Only the independent issuer can bind it.
use super::super::plan::Plan;
use super::{bytes, hex, json, optional, Result, Selection, Value};
use crate::{measurement, parse_toml, Inventory, MAX_INPUT};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pins {
    format: Inventory,
    sha256: String,
    workspace: Option<String>,
    record: Option<String>,
    issuer: Option<String>,
}

impl Pins {
    pub(crate) fn valid(&self) -> bool {
        hex(&self.sha256, 64)
            && [&self.workspace, &self.record, &self.issuer]
                .into_iter()
                .flatten()
                .all(|v| hex(v, 64))
            && (self.workspace.is_none() || self.format == Inventory::CargoLock)
    }
}

#[derive(Deserialize)]
pub(super) struct Lock {
    pub(super) package: Vec<Package>,
}

#[derive(Deserialize)]
pub(super) struct Package {
    pub(super) name: String,
    pub(super) version: String,
    source: Option<String>,
    pub(super) checksum: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    version: String,
    source: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Workspace {
    schema: String,
    source: String,
    members: Vec<Member>,
}

fn explain(raw: &[u8], manifest: Option<&[u8]>, expected: &Value) -> Result<Value> {
    let lock: Lock = parse_toml(std::str::from_utf8(raw)?)?;
    let mut counts = BTreeMap::new();
    for p in &lock.package {
        *counts.entry(p.name.as_str()).or_insert(0usize) += 1;
    }
    let workspace = manifest.and_then(|doc| {
        let raw: Value = serde_json::from_slice(doc).ok()?;
        raw["members"].as_array()?.iter().all(Value::is_object).then_some(())?;
        serde_json::from_slice::<Workspace>(doc).ok()
    });
    let mut members = BTreeMap::new();
    let status = match &workspace {
        None if manifest.is_none() => "missing",
        Some(w) if w.schema == "scorchkit.workspace/v1" && w.members.len() <= 4096 => {
            if expected != &w.source {
                "wrong_revision"
            } else {
                for item in &w.members {
                    members
                        .entry(item.name.as_str())
                        .and_modify(|value| *value = None)
                        .or_insert(Some(item));
                }
                "declared"
            }
        }
        _ => "invalid",
    };
    let (mut explained, mut sourced, mut registry) = (0, 0, 0);
    for p in &lock.package {
        if measurement::present(p.checksum.as_deref()) {
            continue;
        }
        if let Some(source) = &p.source {
            sourced += 1;
            if source.starts_with("registry+") || source.starts_with("sparse+") {
                registry += 1;
            }
        } else if counts[p.name.as_str()] == 1
            && members.get(p.name.as_str()).is_some_and(|m| {
                m.is_some_and(|m| {
                    m.source.is_none()
                        && measurement::present(Some(&p.name))
                        && measurement::present(Some(&p.version))
                        && m.version == p.version
                        && m.version.trim() == m.version
                        && m.name.trim() == m.name
                })
            })
        {
            explained += 1;
        }
    }
    Ok(
        json!({"workspace":status,"matched_local":explained,"sourced_missing":sourced,"registry_missing":registry}),
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Claim {
    project: String,
    revision: String,
    policy: String,
    release: String,
    subject: String,
    source: String,
    build: String,
    pub(super) inventory: String,
}

fn binding(
    data: Option<&[u8]>,
    pins: &Pins,
    plan: &Plan,
    release: &Value,
    source: &Value,
) -> &'static str {
    let Some(data) = data else { return "missing_provenance" };
    let Some(pin) = &pins.issuer else { return "missing_issuer" };
    let statement = match super::signed::verify::<Claim>(data, pin, "scorchkit.build/v1") {
        Ok(s) => s,
        Err(reason) => return reason,
    };
    statement.binding(plan, release, source, &pins.sha256)
}

impl Claim {
    pub(super) fn binding(
        &self,
        plan: &Plan,
        release: &Value,
        source: &Value,
        digest: &str,
    ) -> &'static str {
        let c = self;
        if c.project != plan.project
            || c.revision != plan.revision
            || c.policy != plan.policy
            || c.subject != plan.subject
            || c.release != release["release"]
            || *source != c.source
        {
            return "wrong_release";
        }
        if !hex(&c.build, 64)
            || release["build"]["id"] != c.build
            || !release["build"]["components"]
                .as_array()
                .is_some_and(|list| list.iter().any(|v| v == &c.subject))
        {
            return "wrong_build";
        }
        if c.inventory != digest {
            return "wrong_inventory";
        }
        "verified"
    }
}

pub(super) fn inspect(
    pins: &Pins,
    selected: &Selection,
    plan: &Plan,
    snapshot: &Value,
) -> Result<Value> {
    let release = &snapshot["declaration"];
    let raw = bytes(&selected.input, MAX_INPUT, &pins.sha256)?;
    let workspace = optional(selected.workspace.as_deref(), 128 * 1024, pins.workspace.as_deref())?;
    let statement = optional(selected.record.as_deref(), 16384, pins.record.as_deref())?;
    let Some(count) = measurement::measure(pins.format, &raw) else {
        return Ok(json!({"operation":"build","status":"open","reason":"invalid_inventory"}));
    };
    let source = &release["components"]
        .as_array()
        .and_then(|cs| cs.iter().find(|c| c["id"] == plan.subject))
        .ok_or("unknown subject")?["source"];
    let comparison = if pins.format == Inventory::CargoLock {
        explain(&raw, workspace.as_deref(), source)
            .unwrap_or_else(|_| json!({"workspace":"invalid_source","matched_local":0}))
    } else {
        json!({"workspace":"not_applicable","matched_local":0})
    };
    let original = count["packages"].as_u64().ok_or("missing count")?;
    let fields = count["declared_fingerprints"].as_u64().ok_or("missing fields")?;
    let unresolved = original
        .checked_sub(fields)
        .and_then(|n| n.checked_sub(comparison["matched_local"].as_u64()?))
        .ok_or("invalid totals")?;
    let missing_versions = original
        .checked_sub(count["declared_versions"].as_u64().ok_or("missing versions")?)
        .ok_or("invalid versions")?;
    let signed = binding(statement.as_deref(), pins, plan, release, source);
    let conflicts = super::inventory_conflict(snapshot, &pins.sha256);
    let link = if conflicts { "conflicting_inventory" } else { signed };
    let reason = if comparison["workspace"] == "invalid_source" {
        "invalid_source"
    } else if link != "verified" {
        link
    } else if unresolved != 0 || missing_versions != 0 || original == 0 {
        "metadata_unresolved"
    } else {
        "verified_binding"
    };
    Ok(
        json!({"operation":"build","status":if reason=="verified_binding"{"established"}else{"open"},
        "reason":reason,"missing_versions":missing_versions,"statement":signed,"inventory":count,"comparison":comparison,"unresolved":unresolved,
        "binding":link,"record":pins.record,"issuer_pin":pins.issuer,"workspace_digest":pins.workspace,
        "content_verified":false}),
    )
}

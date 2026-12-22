//! Inert document profiles. A normalized count is independent of build authenticity.
use super::super::plan::Plan;
use super::{
    bytes, canonical_json_sha256, hex, json, optional, sha256_hex, Result, Selection, Value,
};
use crate::{measurement, parse_toml, Inventory, MAX_INPUT};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod profile;
type Verdict<T> = std::result::Result<T, &'static str>;
type Index = BTreeMap<String, (String, String)>;

#[derive(Serialize, Deserialize, PartialEq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Profile {
    CargoCdx,
    Syft,
    CycloneDx,
    SpdxPackages,
    SpdxFull,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pins {
    profile: Profile,
    sha256: String,
    workspace: Option<String>,
    previous: Option<String>,
}

impl Pins {
    pub(crate) fn valid(&self) -> bool {
        hex(&self.sha256, 64)
            && match (&self.workspace, &self.previous) {
                (None, None) => true,
                (Some(digest), Some(id)) => {
                    hex(digest, 64)
                        && hex(id, 64)
                        && matches!(self.profile, Profile::CycloneDx | Profile::SpdxPackages)
                }
                _ => false,
            }
    }
}

fn generate(data: &[u8], input: &str) -> Verdict<Vec<u8>> {
    let lock: super::build::Lock =
        parse_toml(std::str::from_utf8(data).map_err(|_| "invalid_lockfile")?)
            .map_err(|_| "invalid_lockfile")?;
    if lock.package.len() > 4096 {
        return Err("entry_limit");
    }
    let mut components = BTreeMap::new();
    for p in lock.package {
        let valid = |s: &str| {
            measurement::present(Some(s))
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'.'))
        };
        if !valid(&p.name) || !valid(&p.version) {
            return Err("unsupported_entry");
        }
        let mut item = json!({"type":"library","bom-ref":format!("cargo-{}",p.name),"name":p.name,"version":p.version});
        if let Some(hash) = p.checksum {
            if !hex(&hash, 64) {
                return Err("invalid_checksum");
            }
            item["hashes"] = json!([{"alg":"SHA-256","content":hash}]);
        }
        if components.insert(p.name, item).is_some() {
            return Err("ambiguous_identity");
        }
    }
    let doc = json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
       "metadata":{"tools":[{"name":"scorchkit-cargo","version":"1"}],
                   "properties":[{"name":"scorchkit:cargo:sha256","value":input}]},
       "components":components.into_values().collect::<Vec<_>>()});
    let output = serde_json::to_vec(&doc).map_err(|_| "invalid_output")?;
    if output.len() > MAX_INPUT {
        return Err("output_limit");
    }
    Ok(output)
}

// An exact, authenticated retry can reconstruct only its own previously validated output.
pub(crate) fn restore(
    selected: &Selection,
    assessment: &Value,
    actor: &str,
    request: &str,
) -> Result<Option<Vec<u8>>> {
    if !selected.save_sbom || assessment["output"].is_null() {
        return Ok(None);
    }
    if assessment["assignment"] != actor
        || assessment["request"] != request
        || assessment["reason"] != "generated"
        || assessment["validated"] != true
    {
        return Err("wrong receipt".into());
    }
    let pin = assessment["input"].as_str().ok_or("missing input")?;
    let raw = bytes(&selected.input, MAX_INPUT, pin)?;
    let output = generate(&raw, pin)?;
    if assessment["output"] != sha256_hex(&output) {
        return Err("changed generator".into());
    }
    Ok(Some(output))
}

fn summarize(data: &[u8], profile: Profile, report: &mut Value) -> Verdict<Index> {
    let module = match profile {
        Profile::CycloneDx => Inventory::CycloneDx,
        Profile::SpdxPackages | Profile::SpdxFull => Inventory::Spdx,
        _ => return Err("wrong_format"),
    };
    let count = measurement::measure(module, data);
    report["packages"] = json!(count.as_ref().map(|v| &v["packages"]));
    if matches!(profile, Profile::SpdxFull) {
        return Err("validator_unavailable");
    }
    count.ok_or("uncountable")?;
    let doc: Value = serde_json::from_slice(data).map_err(|_| "uncountable")?;
    let index = profile::validate(&doc, module)?;
    report["normalized"] = json!(canonical_json_sha256(&json!(index)));
    report["validated"] = json!(true);
    Ok(index)
}

fn changes(before: &Index, after: &Index) -> Value {
    let (mut added, mut changed, mut versions, mut hashes) = (0, 0, 0, 0);
    for (key, new) in after {
        if let Some(old) = before.get(key) {
            changed += usize::from(old != new);
            versions += usize::from(old.0 != new.0);
            hashes += usize::from(old.1 != new.1);
        } else {
            added += 1;
        }
    }
    let removed = before.keys().filter(|key| !after.contains_key(*key)).count();
    json!({"added":added,"removed":removed,"changed":changed,"versions":versions,"fingerprints":hashes})
}

fn declared<'a>(snapshot: &'a Value, subject: &str, digest: &str) -> Verdict<&'a str> {
    let info = &snapshot["declaration"];
    let build = &info["build"];
    if !build["components"].as_array().is_some_and(|v| v.iter().any(|id| id == subject)) {
        return Err("missing_build");
    }
    if super::inventory_conflict(snapshot, digest) {
        return Err("conflicting_inventory");
    }
    build["id"].as_str().ok_or("missing_build")
}

pub(super) fn inspect(
    pins: &Pins,
    selected: &Selection,
    plan: &Plan,
    current: &Value,
    prior: impl FnOnce(&str) -> Result<Value>,
    export: &mut Option<Vec<u8>>,
) -> Result<Value> {
    if selected.record.is_some() || selected.save_sbom && pins.profile != Profile::CargoCdx {
        return Err("invalid selection".into());
    }
    let raw = bytes(&selected.input, MAX_INPUT, &pins.sha256)?;
    let baseline = optional(selected.workspace.as_deref(), 128 * 1024, pins.workspace.as_deref())?;
    let mut report = json!({"operation":"sbom","profile":pins.profile,"input":pins.sha256,
        "scope":"document_only","validated":false,"status":"open"});
    let decision = (|| -> Verdict<&'static str> {
        match pins.profile {
            Profile::Syft => return Err("syft_1_50_0_unavailable"),
            Profile::CargoCdx => {
                let count =
                    measurement::measure(Inventory::CargoLock, &raw).ok_or("invalid_lockfile")?;
                report["source_packages"] = count["packages"].clone();
                let output = generate(&raw, &pins.sha256)?;
                summarize(&output, Profile::CycloneDx, &mut report)?;
                if report["packages"] != count["packages"] {
                    return Err("invalid_output");
                }
                report["output"] = json!(sha256_hex(&output));
                report["generator"] = json!("scorchkit-cargo/1");
                if selected.save_sbom {
                    *export = Some(output);
                }
                return Ok("generated");
            }
            _ => {}
        }
        let after = summarize(&raw, pins.profile, &mut report)?;
        if let (Some(data), Some(revision), Some(digest)) =
            (baseline, &pins.previous, &pins.workspace)
        {
            let old = prior(revision).map_err(|_| "unknown_baseline")?;
            let from = declared(&old, &plan.subject, digest)?;
            let to = declared(current, &plan.subject, &pins.sha256)?;
            if from == to {
                return Err("same_build");
            }
            report["baseline"] = json!({"input":digest,"validated":false,"build":from});
            let before = summarize(&data, pins.profile, &mut report["baseline"])?;
            report["build"] = json!(to);
            report["scope"] = json!("declared_builds");
            report["changes"] = changes(&before, &after);
            Ok("compared")
        } else {
            Ok("profile_validated")
        }
    })();
    report["reason"] = json!(match decision {
        Ok(reason) => {
            report["status"] = json!("established");
            reason
        }
        Err(reason) => reason,
    });
    Ok(report)
}

//! The signature, producer approval, release binding and declarations answer separate questions.
use super::super::plan::Plan;
use super::{build, bytes, hex, json, optional, signed, Result, Selection, Value};
use crate::{measurement, Inventory, MAX_INPUT};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::OnceLock};

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Profile {
    Release,
    Licenses,
    Openpgp,
    Cosign,
    Reuse,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Trust {
    issuer: String,
    producer: String,
    valid_from: i64,
    valid_until: i64,
    withdrawn: bool,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pins {
    profile: Profile,
    sha256: String,
    record: Option<String>,
    trust: Option<Trust>,
}

impl Pins {
    pub(crate) fn valid(&self) -> bool {
        hex(&self.sha256, 64)
            && self.record.as_ref().is_none_or(|v| hex(v, 64))
            && (self.profile == Profile::Release || self.trust.is_none() && self.record.is_none())
            && self.trust.as_ref().is_none_or(|t| {
                hex(&t.issuer, 64)
                    && hex(&t.producer, 64)
                    && t.valid_from >= 0
                    && t.valid_until > t.valid_from
            })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    producer: String,
    artifact: build::Claim,
}

#[derive(Deserialize)]
struct LicenseIds {
    #[serde(rename = "enum")]
    values: Vec<String>,
}

// The pinned v1.0-3.23 enum ends with 67 standalone exceptions. They cannot be
// declared as licenses. Changing the snapshot requires reviewing the split again.
fn license_ids() -> Option<&'static BTreeSet<String>> {
    static IDS: OnceLock<Option<BTreeSet<String>>> = OnceLock::new();
    IDS.get_or_init(|| {
        let raw = include_bytes!("../../../../../../src/supply_chain/schemas/spdx.schema.json");
        if crate::sha256_hex(raw)
            != "baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e"
        {
            return None;
        }
        let ids: LicenseIds = serde_json::from_slice(raw).ok()?;
        Some(ids.values.into_iter().take_while(|id| id != "389-exception").collect())
    })
    .as_ref()
}

fn declarations(raw: &[u8]) -> Option<Value> {
    // Keep the shared duplicate-key and SPDX document identity checks.
    measurement::measure(Inventory::Spdx, raw)?;
    let doc: Value = serde_json::from_slice(raw).ok()?;
    let rows = doc["packages"].as_array()?;
    if rows.len() > 4096 {
        return None;
    }
    let ids = license_ids()?;
    let mut seen = BTreeSet::new();
    let (mut present, mut missing, mut unknown, mut ambiguous) = (0, 0, 0, 0);
    for row in rows {
        match row.get("licenseDeclared") {
            None | Some(Value::Null) => missing += 1,
            Some(Value::String(value)) if value.trim().is_empty() => missing += 1,
            Some(Value::String(value)) if matches!(value.as_str(), "NOASSERTION" | "NONE") => {
                unknown += 1
            }
            Some(Value::String(value)) if ids.contains(value) => {
                present += 1;
                seen.insert(value);
            }
            _ => ambiguous += 1,
        }
    }
    Some(json!({"packages":rows.len(),"recognized":present,"missing":missing,"unasserted":unknown,
        "ambiguous":ambiguous,"distinct":seen.len(),"mixed":seen.len()>1,
        "coverage":if present>0 && present==rows.len(){"declared"}else{"gap"}}))
}

fn binding(
    pins: &Pins,
    record: Option<&[u8]>,
    plan: &Plan,
    snapshot: &Value,
    period: (i64, i64),
    out: &mut Value,
) -> &'static str {
    let Some(trust) = &pins.trust else { return "missing_trust" };
    let Some(data) = record else { return "missing_provenance" };
    let claim = match signed::verify::<Release>(data, &trust.issuer, "scorchkit.release/v1") {
        Ok(claim) => claim,
        Err(reason) => return reason,
    };
    out["issuer"] = json!(trust.issuer);
    out["statement_bytes"] =
        json!(if claim.artifact.inventory == pins.sha256 { "matched" } else { "mismatch" });
    if claim.producer != trust.producer {
        return "wrong_producer";
    }
    out["producer"] = json!(trust.producer);
    if trust.withdrawn {
        return "withdrawn_producer";
    }
    if period.0 < trust.valid_from {
        return "policy_not_active";
    }
    if trust.valid_until <= period.0 {
        return "expired_policy";
    }
    if trust.valid_until < period.1 {
        return "insufficient_validity";
    }
    out["trust"] = json!("approved");
    let release = &snapshot["declaration"];
    let Some(source) = release["components"]
        .as_array()
        .and_then(|items| items.iter().find(|c| c["id"] == plan.subject))
        .map(|c| &c["source"])
    else {
        return "missing_subject";
    };
    let decision = claim.artifact.binding(plan, release, source, &pins.sha256);
    if decision != "verified" {
        return decision;
    }
    if super::inventory_conflict(snapshot, &pins.sha256) {
        return "conflicting_inventory";
    }
    out["subject"] = json!({"component":plan.subject,"source":source,"release":release["release"],
        "build":release["build"]["id"],"revision":plan.revision});
    "verified"
}

pub(super) fn inspect(
    pins: &Pins,
    selected: &Selection,
    plan: &Plan,
    snapshot: &Value,
    now: i64,
    deadline: i64,
) -> Result<Value> {
    if selected.workspace.is_some() {
        return Err("unexpected selection".into());
    }
    let raw = bytes(&selected.input, MAX_INPUT, &pins.sha256)?;
    let record = optional(selected.record.as_deref(), 16384, pins.record.as_deref())?;
    let mut out = json!({"operation":"provenance","profile":pins.profile,"input":pins.sha256,"record":pins.record,
        "status":"open","trust":"unconfirmed","issuer":null,"producer":null,"binding":"unresolved",
        "statement_bytes":"unconfirmed","licenses":null,"legal_assessment":false});
    let reason = match pins.profile {
        Profile::Openpgp => "project_openpgp_unavailable",
        Profile::Cosign => "cosign_unavailable",
        Profile::Reuse => "reuse_unavailable",
        Profile::Release | Profile::Licenses => {
            out["licenses"] =
                declarations(&raw).unwrap_or_else(|| json!({"coverage":"unsupported_document"}));
            if pins.profile == Profile::Licenses {
                out["binding"] = json!("not_requested");
                if out["licenses"]["coverage"] == "declared" {
                    "declarations_present"
                } else if out["licenses"]["coverage"] == "unsupported_document" {
                    "unsupported_document"
                } else {
                    "declaration_gap"
                }
            } else {
                let decision =
                    binding(pins, record.as_deref(), plan, snapshot, (now, deadline), &mut out);
                if decision == "verified" {
                    out["binding"] = json!("verified");
                }
                decision
            }
        }
    };
    if matches!(reason, "verified" | "declarations_present") {
        out["status"] = json!("established");
    }
    if matches!(pins.profile, Profile::Reuse | Profile::Openpgp | Profile::Cosign) {
        out["separate_profiles"] = json!(["release", "licenses"]);
    }
    out["reason"] = json!(reason);
    Ok(out)
}

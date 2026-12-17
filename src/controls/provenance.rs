//! Keep approved software identity separate from the issuer and from the number of opinions.
//! See docs/architecture/review-evidence.md for the incident and source attribution rationale.

use super::{digest, evidence::Assessment, hex, Checked, Control, Plan, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Producer {
    #[serde(rename = "identity_sha256")]
    identity: String,
    #[serde(rename = "executable_sha256")]
    executable: String,
    #[serde(rename = "rules_sha256")]
    rules: String,
}

pub(super) fn approve(producers: Vec<Producer>) -> Checked<BTreeMap<String, Producer>> {
    if producers.len() > 32 {
        return Err("too many approved producers");
    }
    let mut approved = BTreeMap::new();
    for producer in producers {
        if [&producer.identity, &producer.executable, &producer.rules].iter().any(|v| !hex(v, 64)) {
            return Err("invalid producer digest");
        }
        let id = digest(&("scorchkit.producer/v1", &producer))?;
        if approved.insert(id, producer).is_some() {
            return Err("duplicate producer");
        }
    }
    Ok(approved)
}

// A later withdrawal must change the checkpoint, never rewrite the signed history.
// Retain both the original adjudication and the affected check IDs, including rejected claims.
pub(super) fn revocations(
    plan: &Plan,
    revoked: &[String],
    checks: &BTreeMap<String, Assessment>,
    coverage: &mut BTreeMap<Control, &'static str>,
) -> Checked<BTreeMap<String, Vec<String>>> {
    let mut impact = BTreeMap::new();
    for id in revoked {
        if !plan.approved_producers.contains_key(id)
            || impact.insert(id.clone(), Vec::new()).is_some()
        {
            return Err("unknown or repeated producer revocation");
        }
    }
    for (check_id, check) in checks {
        let Some((producer, control)) = check.producer() else { continue };
        let Some(affected) = impact.get_mut(producer) else { continue };
        affected.push(check_id.clone());
        if check.passed() && coverage.get(&control) == Some(&"verified_pass") {
            coverage.insert(control, "needs_reassessment");
        }
    }
    Ok(impact)
}

#[derive(Serialize)]
pub(super) struct Observations {
    distinct_artifacts: usize,
    opinions: usize,
    pub(super) verified_controls: usize,
    by_artifact: BTreeMap<String, Citations>,
}

#[derive(Serialize)]
struct Citations {
    opinions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    superseded: Vec<String>,
    checks: Vec<String>,
}

// Derived after all replies and lineage changes. An unreferenced input is only inventory.
// Count the artifact once even when several roles or checks cite its digest.
pub(super) fn observations(snapshot: &Snapshot) -> Observations {
    let mut by_artifact = BTreeMap::new();
    let mut opinions = 0;
    for artifact in snapshot.inputs.records.keys() {
        let notes = snapshot.commentary.citations(artifact);
        let superseded = snapshot.commentary.prior_citations(artifact);
        let checks: Vec<_> = snapshot
            .checks
            .iter()
            .filter_map(|(id, check)| check.depends_on(artifact).map(|_| id.clone()))
            .collect();
        if !notes.is_empty() || !checks.is_empty() || !superseded.is_empty() {
            opinions += notes.len();
            by_artifact.insert(artifact.clone(), Citations { opinions: notes, superseded, checks });
        }
    }
    Observations {
        distinct_artifacts: by_artifact.len(),
        opinions,
        verified_controls: snapshot.coverage.values().filter(|&&v| v == "verified_pass").count(),
        by_artifact,
    }
}

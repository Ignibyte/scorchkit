//! Historical observations and the decisions that depend on replaced artifacts.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use super::{evidence::Assessment, inputs::Matches, notes::Commentary, Checked, Control};
use crate::review::Inventory;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Count {
    artifact: String,
    label: String,
    packages: u32,
    citation: String,
}

pub(super) fn counts(inputs: &Matches, rows: Vec<Count>) -> Checked<BTreeMap<String, Count>> {
    let mut counts = BTreeMap::new();
    for mut row in rows {
        let kind = inputs.records.get(&row.artifact).ok_or("unknown inventory digest")?.kind;
        let module = match kind {
            super::Kind::CargoLock => Inventory::CargoLock,
            super::Kind::NpmLock => Inventory::NpmLock,
            super::Kind::Spdx => Inventory::Spdx,
            super::Kind::CycloneDx => Inventory::CycloneDx,
            _ => return Err("invalid inventory format"),
        };
        if row.label.len() > 128
            || row.label.trim().is_empty()
            || row.label.chars().any(char::is_control)
            || row.citation != module.citation(&row.artifact, row.packages as usize)
        {
            return Err("invalid inventory label or citation");
        }
        row.label = scorchkit_core::observation::redact_text(row.label.trim());
        if counts.insert(row.artifact.clone(), row).is_some() {
            return Err("duplicate inventory count");
        }
    }
    Ok(counts)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Replacement {
    prior: String,
    current: String,
}

#[derive(Serialize)]
pub(super) struct Impact {
    current: String,
    checks: Vec<String>,
    notes: Vec<String>,
}

pub(super) fn changes(
    inputs: &Matches,
    rows: Vec<Replacement>,
    checks: &BTreeMap<String, Assessment>,
    commentary: &Commentary,
    coverage: &mut BTreeMap<Control, &'static str>,
) -> Checked<BTreeMap<String, Impact>> {
    let mut changes = BTreeMap::new();
    let mut destinations = BTreeSet::new();
    for Replacement { prior, current } in rows {
        let kind =
            |k: &str| inputs.records.get(k).map(|r| r.kind).ok_or("replacement missing input");
        if kind(&prior)? != kind(&current)?
            || !destinations.insert(current.clone())
            || changes.contains_key(&prior)
        {
            return Err("ambiguous or incompatible replacement");
        }
        let mut affected = Vec::new();
        for (id, check) in checks {
            if let Some(control) = check.depends_on(&prior) {
                affected.push(id.clone());
                // Retain all references, but a claim from another build never
                // contributed to a current pass. Preserve failures and conflicts.
                if let Some(result) = coverage.get_mut(&control) {
                    if check.passed() && *result == "verified_pass" {
                        *result = "needs_reassessment";
                    }
                }
            }
        }
        let notes = commentary.citations(&prior);
        changes.insert(prior, Impact { current, checks: affected, notes });
    }
    for start in changes.keys() {
        let mut key = start;
        let mut seen = BTreeSet::new();
        while let Some(next) = changes.get(key) {
            if !seen.insert(key) {
                return Err("cyclic replacement");
            }
            key = &next.current;
        }
    }
    Ok(changes)
}

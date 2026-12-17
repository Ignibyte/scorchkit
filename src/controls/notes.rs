//! Saved interpretation only. No path to write a control result.
use std::collections::{BTreeMap, BTreeSet};

use super::{digest, hex, inputs::Matches, Checked, Control, Plan};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Origin {
    Human,
    Model,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Inventory,
    Policy,
    Verification,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Opinion {
    Supports,
    Disputes,
    NeedsContext,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Note {
    plan_id: String,
    control: Control,
    evidence: String,
    origin: Origin,
    author_sha256: String,
    role: Role,
    opinion: Opinion,
    rationale: String,
}

#[derive(Serialize)]
pub(super) struct Commentary {
    notes: BTreeMap<String, Note>,
    disagreements: Vec<Disagreement>,
}

#[derive(Serialize)]
struct Disagreement {
    control: Control,
    evidence: String,
    notes: Vec<String>,
}

pub(super) fn collect(
    plan: &Plan,
    pin: &str,
    inputs: &Matches,
    notes: Vec<Note>,
) -> Checked<Commentary> {
    if notes.len() > 128 {
        return Err("too many review notes");
    }
    let mut by_reference: BTreeMap<_, (BTreeSet<Opinion>, Vec<String>)> = BTreeMap::new();
    let mut accepted = BTreeMap::new();
    for mut note in notes {
        if note.plan_id != pin
            || !plan.controls.contains_key(&note.control)
            || !inputs.records.contains_key(&note.evidence)
        {
            return Err("unknown review note reference");
        }
        if !hex(&note.author_sha256, 64)
            || note.rationale.len() > 512
            || note.rationale.trim().is_empty()
            || note.rationale.chars().any(char::is_control)
        {
            return Err("invalid review note");
        }
        note.rationale = scorchkit_core::observation::redact_text(note.rationale.trim());
        let id = digest(&("scorchkit.opinion/v1", &note))?;
        let group = by_reference.entry((note.control, note.evidence.clone())).or_default();
        group.0.insert(note.opinion);
        group.1.push(id.clone());
        if accepted.insert(id, note).is_some() {
            return Err("duplicate review note");
        }
    }
    let disagreements = by_reference
        .into_iter()
        .filter(|(_, (opinions, _))| opinions.len() > 1)
        .map(|((control, evidence), (_, mut notes))| {
            notes.sort_unstable();
            Disagreement { control, evidence, notes }
        })
        .collect();
    Ok(Commentary { notes: accepted, disagreements })
}

impl Commentary {
    pub(super) fn citations(&self, input: &str) -> Vec<String> {
        self.notes.iter().filter(|(_, n)| n.evidence == input).map(|(id, _)| id.clone()).collect()
    }
    pub(super) fn disputed(&self) -> impl Iterator<Item = Control> + '_ {
        self.disagreements.iter().map(|group| group.control)
    }
}

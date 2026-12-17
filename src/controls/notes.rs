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
pub(super) enum Opinion {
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
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    superseded: BTreeMap<String, Note>,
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
    let mut result = Commentary {
        notes: BTreeMap::new(),
        superseded: BTreeMap::new(),
        disagreements: Vec::new(),
    };
    for note in notes {
        if note.plan_id != pin
            || !plan.controls.contains_key(&note.control)
            || !inputs.records.contains_key(&note.evidence)
        {
            return Err("unknown review note reference");
        }
        result.insert(note)?;
    }
    result.reconcile();
    Ok(result)
}

pub(super) fn sanitize(text: &str) -> Checked<String> {
    if text.len() > 512 || text.trim().is_empty() || text.chars().any(char::is_control) {
        return Err("invalid review note");
    }
    Ok(super::privacy::text(text))
}

impl Commentary {
    pub(super) fn ensure_room(&self, additional: usize) -> Checked<()> {
        if self.notes.len() + self.superseded.len() + additional > 128 {
            return Err("too many review notes");
        }
        Ok(())
    }

    fn insert(&mut self, mut note: Note) -> Checked<String> {
        self.ensure_room(1)?;
        if !hex(&note.author_sha256, 64) {
            return Err("invalid review note");
        }
        note.rationale = sanitize(&note.rationale)?;
        let id = digest(&("scorchkit.opinion/v1", &note))?;
        if self.superseded.contains_key(&id) || self.notes.insert(id.clone(), note).is_some() {
            return Err("duplicate review note");
        }
        Ok(id)
    }

    pub(super) fn specialist(
        &mut self,
        pin: &str,
        control: Control,
        evidence: &str,
        author_sha256: String,
        opinion: Opinion,
        rationale: String,
    ) -> Checked<String> {
        let role = match control {
            Control::Tenant => Role::Policy,
            Control::Build => Role::Inventory,
            Control::Session | Control::Audit => Role::Verification,
        };
        self.insert(Note {
            plan_id: pin.into(),
            control,
            evidence: evidence.into(),
            origin: Origin::Model,
            author_sha256,
            role,
            opinion,
            rationale,
        })
    }

    pub(super) fn supersede(&mut self, id: &str) -> Checked<()> {
        let note = self.notes.remove(id).ok_or("missing prior specialist opinion")?;
        self.superseded.insert(id.into(), note);
        Ok(())
    }

    pub(super) fn prior_citations(&self, input: &str) -> Vec<String> {
        self.superseded
            .iter()
            .filter(|(_, n)| n.evidence == input)
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub(super) fn reconcile(&mut self) {
        let mut groups: BTreeMap<_, (BTreeSet<Opinion>, Vec<String>)> = BTreeMap::new();
        for (id, note) in &self.notes {
            let group = groups.entry((note.control, note.evidence.clone())).or_default();
            group.0.insert(note.opinion);
            group.1.push(id.clone());
        }
        self.disagreements = groups
            .into_iter()
            .filter(|(_, (opinions, _))| opinions.len() > 1)
            .map(|((control, evidence), (_, notes))| Disagreement { control, evidence, notes })
            .collect();
    }

    pub(super) fn citations(&self, input: &str) -> Vec<String> {
        self.notes.iter().filter(|(_, n)| n.evidence == input).map(|(id, _)| id.clone()).collect()
    }
    pub(super) fn disputed(&self) -> impl Iterator<Item = Control> + '_ {
        self.disagreements.iter().map(|group| group.control)
    }
}

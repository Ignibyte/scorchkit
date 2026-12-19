//! One offline round. The host supplies evidence, responses and reviewer pseudonyms.
//! The engine issues no commands and never elevates a response to signed proof.
use super::{digest, hex, notes, Checked, Control, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    round_id: Uuid,
    briefs: Vec<Brief>,
    #[serde(default)]
    replies: Vec<Reply>,
    #[serde(default)]
    gaps: Vec<Gap>,
    #[serde(default)]
    reassignments: Vec<Reassignment>,
    closing: Option<Closing>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Brief {
    control: Control,
    evidence: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    assignment: String,
    control: Control,
    author_sha256: String,
    opinion: notes::Opinion,
    rationale: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reassignment {
    prior: Reply,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Gap {
    assignment: String,
    control: Control,
    reason: Pause,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Pause {
    Interrupted,
    Failed,
    Refused,
    RefusedWithoutReason,
    TimedOut,
    Unavailable,
    PolicyDenied,
    BudgetExhausted,
}

#[derive(Serialize)]
struct Change {
    control: Control,
    assignment: String,
    successor: String,
    reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Closing {
    assignment: String,
    author_sha256: String,
    summary: String,
}

#[derive(Serialize)]
struct Skill {
    skill: &'static str,
    skill_sha256: String,
}

// Include the exact shipped instructions in the assignment's identity.
macro_rules! skill {
    ($name:literal) => {
        Skill {
            skill: $name,
            skill_sha256: scorchkit_core::sha256_hex(include_bytes!(concat!(
                "../../.agents/skills/",
                $name,
                "/SKILL.md"
            ))),
        }
    };
}

fn specialist(control: Control) -> Skill {
    match control {
        Control::Session => skill!("scorchkit-review-session"),
        Control::Tenant => skill!("scorchkit-review-tenancy"),
        Control::Audit => skill!("scorchkit-review-audit"),
        Control::Build => skill!("scorchkit-review-build"),
    }
}

#[derive(Serialize)]
struct Assignment {
    id: String,
    #[serde(flatten)]
    instructions: Skill,
    evidence: String,
    note_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gap: Option<Pause>,
}

#[derive(Serialize)]
struct FinalReview {
    id: String,
    #[serde(flatten)]
    instructions: Skill,
    response: Option<Closing>,
}

#[derive(Serialize)]
pub(super) struct Panel {
    round_id: Uuid,
    assignments: BTreeMap<Control, Assignment>,
    closing: Option<FinalReview>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    history: BTreeMap<String, Change>,
}

impl Panel {
    pub(super) const fn pending(&self) -> Option<&'static str> {
        match &self.closing {
            None => Some("collect_specialist_replies"),
            Some(row) if row.response.is_none() => Some("collect_closing_review"),
            Some(_) => None,
        }
    }
}

#[derive(Serialize)]
pub(super) struct Handoff {
    // Saved exports pass projection::replay before the panel is assembled. A partial
    // page is rejected there, so an absent export and a complete empty one differ.
    source_records: Option<crate::imported::Counts>,
    pub(super) assigned: usize,
    pub(super) returned: usize,
    pub(super) superseded: usize,
    pub(super) outstanding: BTreeMap<Control, &'static str>,
    pub(super) closing: &'static str,
    verified_controls: usize,
}

impl Panel {
    pub(super) fn handoff(&self, s: &Snapshot, verified_controls: usize) -> Handoff {
        let mut outstanding = BTreeMap::new();
        for (&control, row) in &self.assignments {
            if row.note_id.is_none() {
                let state = match row.gap {
                    None => "missing",
                    Some(Pause::Failed) => "failed",
                    Some(Pause::Interrupted) => "interrupted",
                    Some(Pause::Refused) => "refused",
                    Some(Pause::RefusedWithoutReason) => "refused_without_reason",
                    Some(Pause::TimedOut) => "timed_out",
                    Some(Pause::Unavailable) => "unavailable",
                    Some(Pause::PolicyDenied) => "policy_denied",
                    Some(Pause::BudgetExhausted) => "budget_exhausted",
                };
                outstanding.insert(control, state);
            }
        }
        let assigned = self.assignments.len();
        let closing = match &self.closing {
            None => "blocked",
            Some(close) if close.response.is_none() => "pending",
            _ => "returned",
        };
        Handoff {
            source_records: s.remediation.as_ref().map(|review| review.source_records),
            assigned,
            returned: assigned - outstanding.len(),
            superseded: self.history.len(),
            outstanding,
            closing,
            verified_controls,
        }
    }

    fn record(
        &mut self,
        s: &mut Snapshot,
        reply: Reply,
        authors: &mut BTreeSet<String>,
    ) -> Checked<()> {
        let row = self.assignments.get_mut(&reply.control).ok_or("unknown specialist control")?;
        if row.id != reply.assignment
            || row.note_id.is_some()
            || !authors.insert(reply.author_sha256.clone())
        {
            return Err("stale or duplicate specialist reply or author");
        }
        row.note_id = Some(s.commentary.specialist(
            &s.plan_id,
            reply.control,
            &row.evidence,
            reply.author_sha256,
            reply.opinion,
            reply.rationale,
        )?);
        Ok(())
    }

    fn replace(&mut self, s: &mut Snapshot, control: Control, reason: &str) -> Checked<()> {
        let row = self.assignments.get_mut(&control).ok_or("unknown specialist control")?;
        let note = row.note_id.take().ok_or("missing prior specialist opinion")?;
        let reason = notes::sanitize(reason)?;
        s.commentary.supersede(&note)?;
        let successor = digest(&("scorchkit.reassignment/v1", &row.id, &note, &reason))?;
        let assignment = std::mem::replace(&mut row.id, successor.clone());
        self.history.insert(note, Change { control, assignment, successor, reason });
        Ok(())
    }

    fn pause(&mut self, gap: &Gap) -> Checked<()> {
        let row = self.assignments.get_mut(&gap.control).ok_or("unknown specialist control")?;
        if row.id != gap.assignment || row.note_id.is_some() || row.gap.is_some() {
            return Err("stale or conflicting specialist gap");
        }
        row.gap = Some(gap.reason);
        Ok(())
    }
}

pub(super) fn coordinate(s: &mut Snapshot, input: Input) -> Checked<Panel> {
    let Input { round_id, briefs, replies, gaps, reassignments, closing } = input;
    if round_id.is_nil()
        || briefs.is_empty()
        || briefs.len() > 4
        || replies.len() + gaps.len() > briefs.len()
        || reassignments.len() > 32
    {
        return Err("invalid specialist round");
    }
    // A frozen base must have room for every reply without dropping prior notes.
    s.commentary.ensure_room(briefs.len() + reassignments.len())?;
    let mut roster = BTreeMap::new();
    for Brief { control, evidence } in briefs {
        if !s.inputs.records.contains_key(&evidence)
            || s.replacements.contains_key(&evidence)
            || roster.insert(control, evidence).is_some()
        {
            return Err("invalid specialist evidence or duplicate control");
        }
    }
    let applicable = s.plan.controls.iter().filter_map(|(id, c)| c.exclude.is_none().then_some(id));
    if !roster.keys().eq(applicable) {
        return Err("expected one brief per applicable control");
    }
    // Bind the original snapshot before inserting replies. A later reply cannot
    // invalidate an outstanding sibling assignment in the same round.
    let base = digest(&("scorchkit.panel/v1", round_id, &roster, &*s))?;
    let mut assignments = BTreeMap::new();
    for (control, evidence) in roster {
        let instructions = specialist(control);
        let id = digest(&(&base, control, &instructions))?;
        assignments
            .insert(control, Assignment { id, instructions, evidence, note_id: None, gap: None });
    }
    let mut panel = Panel { round_id, assignments, history: BTreeMap::new(), closing: None };
    let mut authors = BTreeSet::new();
    // Replay earlier opinions before the current ones. A successor commits to the
    // original normalized opinion and reason without invalidating sibling work.
    for Reassignment { prior, reason } in reassignments {
        let control = prior.control;
        panel.record(s, prior, &mut authors)?;
        panel.replace(s, control, &reason)?;
    }
    for reply in replies {
        panel.record(s, reply, &mut authors)?;
    }
    for gap in &gaps {
        panel.pause(gap)?;
    }
    s.commentary.reconcile();
    panel.closing = if panel.assignments.values().all(|row| row.note_id.is_some()) {
        let instructions = skill!("scorchkit-review-close");
        let id = digest(&("scorchkit.closing/v1", &panel.assignments, &instructions))?;
        let mut response = closing;
        if let Some(reply) = &mut response {
            if reply.assignment != id
                || !hex(&reply.author_sha256, 64)
                || authors.contains(&reply.author_sha256)
            {
                return Err("invalid closing assignment or reviewer");
            }
            reply.summary = notes::sanitize(&reply.summary)?;
        }
        Some(FinalReview { id, instructions, response })
    } else {
        if closing.is_some() {
            return Err("specialist replies incomplete");
        }
        None
    };
    Ok(panel)
}

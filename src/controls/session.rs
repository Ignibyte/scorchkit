//! Replay one terminal host notification without scheduling or writing anything.
use super::{digest, Checked, Control, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Ended,
    Interrupted,
    Timeout,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub id: Uuid,
    pub revision: String,
    pub reason: Reason,
}

#[derive(Serialize)]
struct Checkpoint {
    id: String,
    notice: Notice,
}

#[derive(Serialize)]
pub(super) struct Status {
    pub(super) revision: String,
    pub(super) state: &'static str,
    pub(super) outstanding: BTreeMap<Control, &'static str>,
    pub(super) disputed: BTreeSet<Control>,
    checkpoint: Option<Checkpoint>,
    open_cases: usize,
}

pub(super) fn record(snapshot: &Snapshot, notices: Vec<Notice>) -> Checked<Status> {
    if notices.len() > 32 {
        return Err("too many stop notices");
    }
    let revision = digest(&("scorchkit.control-snapshot/v1", snapshot))?;
    let outstanding = snapshot
        .coverage
        .iter()
        .filter_map(|(&control, &result)| match result {
            "verified_pass" | "excluded" => None,
            "unexamined" => Some((control, "missing applicable citation")),
            _ => Some((control, result)),
        })
        .collect();
    let mut state = Status {
        revision,
        state: "unfinished",
        outstanding,
        disputed: snapshot.commentary.disputed().collect(),
        checkpoint: None,
        open_cases: snapshot.remediation.as_ref().map_or(0, |r| r.open_cases),
    };
    let mut deliveries = notices.into_iter();
    if let Some(notice) = deliveries.next() {
        if notice.id.is_nil() || notice.revision != state.revision {
            return Err("invalid or stale stop notice");
        }
        if deliveries.any(|n| n != notice) {
            return Err("conflicting stop notices");
        }
        state.state = match notice.reason {
            Reason::Interrupted => "interrupted",
            Reason::Timeout => "timed_out",
            Reason::Ended
                if state.outstanding.is_empty()
                    && state.disputed.is_empty()
                    && state.open_cases == 0
                    && snapshot.panel.as_ref().and_then(super::panel::Panel::pending).is_none() =>
            {
                "ended"
            }
            Reason::Ended => "ended_with_gaps",
        };
        state.checkpoint =
            Some(Checkpoint { id: digest(&("scorchkit.control-stop/v1", &notice))?, notice });
    }
    Ok(state)
}

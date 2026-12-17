//! Private text and descriptive retention decisions. There is no deletion operation.
use super::{hex, session::Status, Checked, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MASK: &str = "[REDACTED]";

// Mask a sensitive line as a whole so another encoding or an adjacent value
// cannot survive. For a path, keep only context preceding the path token.
// Consuming the rest protects filenames containing spaces and combining marks.
pub(super) fn text(value: &str) -> String {
    let line = value.trim();
    let ambiguous = line.chars().any(|c| {
        matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200b}'..='\u{200f}' | '\u{feff}')
    });
    if ambiguous || scorchkit_core::observation::redact_text(line) != line {
        return MASK.into();
    }
    let lower = line.to_ascii_lowercase();
    let start = line.char_indices().find(|&(index, c)| {
        let rest = &lower[index..];
        match c {
            '/' | '\\' | '∕' | '⁄' | '／' | '＼' => true,
            '%' => rest.starts_with("%2f") || rest.starts_with("%5c"),
            _ => false,
        }
    });
    let Some((index, _)) = start else { return line.to_owned() };
    let before = &line[..index];
    let boundary = before
        .char_indices()
        .rev()
        .find(|&(_, c)| {
            c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '=' | '(' | '[' | '{' | ',')
        })
        .map_or(0, |(offset, c)| offset + c.len_utf8());
    format!("{}{MASK}", &before[..boundary])
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inventory {
    total: u32,
    complete: bool,
    artifacts: Vec<String>,
    other_active_reviews: Option<u32>,
}

#[derive(Serialize)]
pub(super) struct Preview {
    state: &'static str,
    expected: usize,
    reported_total: u32,
    received: usize,
    inventory_complete: bool,
    other_active_reviews: Option<u32>,
    reasons: BTreeSet<&'static str>,
    deletion_authorized: bool,
}

impl Inventory {
    pub(super) fn preview(self, snapshot: &Snapshot) -> Checked<Preview> {
        if self.artifacts.len() > 128 || self.artifacts.iter().any(|key| !hex(key, 64)) {
            return Err("invalid retention inventory");
        }
        let received = self.artifacts.len();
        let inventory: BTreeSet<_> = self.artifacts.into_iter().collect();
        if received != inventory.len() {
            return Err("duplicate retention artifact");
        }
        let mut reasons = BTreeSet::new();
        if !self.complete || received != self.total as usize {
            reasons.insert("incomplete_inventory");
        }
        if snapshot.inputs.records.is_empty() {
            reasons.insert("empty_inventory");
        }
        if !snapshot.inputs.records.keys().eq(inventory.iter()) {
            reasons.insert("inventory_mismatch");
        }
        match self.other_active_reviews {
            Some(0) => {}
            Some(_) => {
                reasons.insert("other_active_reviews");
            }
            None => {
                reasons.insert("activity_unknown");
            }
        }
        Ok(Preview {
            state: "hold",
            expected: snapshot.inputs.records.len(),
            reported_total: self.total,
            received,
            inventory_complete: self.complete,
            other_active_reviews: self.other_active_reviews,
            reasons,
            deletion_authorized: false,
        })
    }
}

impl Preview {
    pub(super) fn refresh(&mut self, session: &Status, workflow: &super::coordinator::Workflow) {
        // The trusted host can attach a Stop after parsing the request. Recompute
        // only the session reason. A Stop cannot repair missing inventory.
        self.reasons.remove("active_review");
        self.reasons.remove("unresolved_review");
        if session.state == "unfinished" {
            self.reasons.insert("active_review");
        } else if workflow.decision != "declared_controls_satisfied" {
            self.reasons.insert("unresolved_review");
        }
        self.state = if self.reasons.is_empty() { "manual_review" } else { "hold" };
    }
}

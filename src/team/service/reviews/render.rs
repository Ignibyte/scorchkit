//! Read-only renderers share the same checked chronology.
use super::{Event, ReviewAction as Action, ReviewResponse, Stage};
use crate::report::{html::html_escape as esc, terminal::escape_terminal_text};
use std::fmt::Write as _;

impl Event {
    fn detail(&self) -> String {
        if let Some(denial) = &self.denial {
            return denial.clone();
        }
        match &self.action {
            Some(Action::Open { objective, linked_run, .. }) => {
                let context = format!("Review request · {objective}");
                linked_run
                    .as_ref()
                    .map_or_else(|| context.clone(), |id| format!("{context} · Linked to {id}"))
            }
            Some(Action::Select { module }) => format!("Selected {module}"),
            Some(Action::Collect { revision }) => self.observed.as_ref().map_or_else(
                || format!("No usable inventory for revision {revision}"),
                |count| {
                    let origin = match count.origin.as_str() {
                        "imported_bom" => "Imported component list",
                        "imported_spdx" => "Imported SPDX package list",
                        "observed_npm_lockfile" => "Observed npm installation paths",
                        "observed_lockfile" => "Observed in the retained lockfile",
                        _ => "Inventory",
                    };
                    format!("{origin} · {} entries · Citation {}", count.packages, count.citation)
                },
            ),
            Some(Action::Evaluate { assessment, citation }) => format!(
                "Interpretation · {assessment} · {}",
                citation.as_deref().unwrap_or("No evidence")
            ),
            Some(Action::Reopen { reason, observation, identity, .. }) => {
                format!("{reason} · Observation {observation} · {identity}")
            }
            Some(Action::Close { outcome, reason }) => format!("{outcome:?} · {reason}"),
            Some(
                Action::Detour { reason } | Action::Gap { reason } | Action::FollowUp { reason },
            ) => reason.clone(),
            _ => String::new(),
        }
    }

    fn title(&self) -> String {
        let title = match &self.action {
            Some(Action::Open { .. }) => "Opened review",
            Some(Action::Select { .. }) => "Selected module",
            Some(Action::Collect { .. }) if self.observed.is_some() => "Counted entries",
            Some(Action::Collect { .. } | Action::Gap { .. }) => "Recorded gap",
            Some(Action::Evaluate { .. }) => "Evaluated evidence",
            Some(Action::Detour { .. }) => "Returned to selection",
            Some(Action::FollowUp { .. }) => "Requested follow-up",
            Some(Action::Close { .. }) => "Closed review",
            Some(Action::Reopen { .. }) => "Reopened question",
            _ => "Denied request",
        };
        format!("{title} · r{}", self.revision)
    }
}

impl ReviewResponse {
    fn facts(&self) -> [(&'static str, String); 7] {
        let task = self.review.run.task();
        [
            ("Run", task.run_id.clone()),
            ("Engagement", task.engagement_id.clone()),
            ("Question", task.completion_criteria.clone()),
            (
                "Allowed work",
                format!(
                    "{} · {:?} · {:?} · No external execution",
                    self.review.module.id(),
                    self.review.module.capability(),
                    self.review.effect
                ),
            ),
            (
                "Outcome",
                self.review
                    .outcome
                    .map_or_else(|| "In progress".into(), |value| format!("{value:?}")),
            ),
            ("Open gap", self.review.gap.clone().unwrap_or_else(|| "None recorded".into())),
            (
                "Retained until",
                self.events.first().map_or_else(String::new, |event| event.expires.to_string()),
            ),
        ]
    }

    /// Render the checked revision as a terminal-safe plain text report.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!(
            "{} · revision {}\n{}\n",
            self.name,
            self.revision,
            escape_terminal_text(self.review.run.objective())
        );
        for (label, value) in self.facts() {
            let _ = writeln!(text, "{label} · {}", escape_terminal_text(&value));
        }
        for event in &self.events {
            let _ = writeln!(
                text,
                "\n#{} {} · {} · {}\n{}",
                event.sequence,
                event.title(),
                event.at,
                escape_terminal_text(&event.actor),
                escape_terminal_text(&event.detail())
            );
        }
        text
    }

    fn summary(&self) -> String {
        let entry = self
            .events
            .iter()
            .rev()
            .filter_map(|event| event.observed.as_ref())
            .find(|result| self.review.citation.as_ref() == Some(&result.citation));
        let missing = if self.review.stage == Stage::Closed { "Unavailable" } else { "Pending" };
        let count = entry.map_or_else(|| missing.to_string(), |result| result.packages.to_string());
        let denials = self.events.iter().filter(|event| event.denial.is_some()).count();
        let outcome = self
            .review
            .outcome
            .map_or_else(|| "In progress".to_owned(), |value| format!("{value:?}"));
        let next = match self.review.stage {
            Stage::Select => "Select the permitted module.",
            Stage::Collect => "Collect the retained input or record a gap.",
            Stage::Evaluate => "Evaluate the result or explain a change of direction.",
            Stage::Decide => "Record the decision or return to selection.",
            Stage::Closed => "The decision covers this inventory only.",
        };
        let note = self.review.gap.as_deref().unwrap_or(next);
        format!(
            r#"<section aria-label="Review summary"><div><small>Outcome</small><strong>{outcome}</strong></div>
<div><small>Inventory entries</small><strong>{count}</strong></div>
<div><small>Recorded denials</small><strong>{denials}</strong></div></section>
<p class="note">{}</p>"#,
            esc(note)
        )
    }

    /// Produce a self-contained, script-free HTML document for this revision.
    #[must_use]
    pub fn html(&self) -> String {
        let mut html = format!(
            r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'">
<title>{} · ScorchKit review</title><style>{}</style></head><body><main>
<header><strong>ScorchKit</strong><span>Investigation · revision {}</span></header>
<aside><span>{}</span><strong>{:?}</strong></aside><h1>{}</h1>{}
<details><summary>Scope, permissions and record IDs</summary><dl>"#,
            esc(&self.name),
            include_str!("timeline.css"),
            self.revision,
            esc(&self.name),
            self.review.stage,
            esc(self.review.run.objective()),
            self.summary()
        );
        for (label, value) in self.facts() {
            let _ = write!(html, "<dt>{label}</dt><dd>{}</dd>", esc(&value));
        }
        html.push_str("</dl></details><h2>Review timeline</h2><ol>");
        for event in &self.events {
            let class = if event.denial.is_some() { "denied" } else { "accepted" };
            let _ = write!(
                html,
                r#"<li class="{class}"><span>{:02}</span><div><b>{}</b><p>{}</p><small>{} · <time>{}</time></small></div></li>"#,
                event.sequence,
                esc(&event.title()),
                esc(&event.detail()),
                esc(&event.actor),
                event.at
            );
        }
        html.push_str("</ol></main></body></html>");
        html
    }
}

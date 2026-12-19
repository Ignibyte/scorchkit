//! An allowlist projection of a replay. No private record or free-form opinion is serializable
//! through this view. An interpretation is never an input to the control reader.
mod readings;
mod usage;

use std::num::NonZeroU16;

use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use super::{digest, hex, Checked, Report, Request};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    schema: String,
    #[serde(deserialize_with = "Option::deserialize")]
    record: Option<Request>,
    revision_label: Option<NonZeroU16>,
    snapshot_label: Option<NonZeroU16>,
    #[serde(deserialize_with = "Option::deserialize")]
    observed_at: Option<String>,
    readings: Vec<readings::Reading>,
    usage: Vec<usage::Sample>,
}

/// Supplied separately by the reviewer. No field of the incoming record can set these pins.
pub struct Pins<'a> {
    pub fixture: bool,
    pub implementation: Option<&'a str>,
    pub plan: Option<&'a str>,
    pub issuer: Option<&'a str>,
    pub revoked: &'a [String],
    pub current: Option<&'a str>,
}

#[derive(Serialize)]
pub struct View {
    schema: &'static str,
    pub source: &'static str,
    pub freshness: &'static str,
    pub record: Option<Facts>,
    pub readings: Vec<readings::Comparison>,
    pub usage: Vec<usage::Summary>,
}

#[derive(Serialize)]
pub struct Facts {
    pub revision_label: NonZeroU16,
    pub snapshot_label: NonZeroU16,
    pub observed_at: Option<String>,
    pub saved_cases: Option<usize>,
    pub open_cases: Option<usize>,
    pub results_pending: Option<bool>,
    pub history: &'static str,
    pub verified_controls: usize,
    pub controls: Vec<Row>,
    pub panel: Option<Progress>,
    pub session: &'static str,
    pub decision: &'static str,
    pub next: &'static str,
}

#[derive(Serialize)]
pub struct Row {
    pub control: String,
    pub outcome: &'static str,
    pub exclusion: Option<String>,
    pub outstanding: Option<&'static str>,
    pub disputed: bool,
    pub unanswered: Option<&'static str>,
}

#[derive(Serialize)]
pub struct Progress {
    pub assigned: usize,
    pub returned: usize,
    pub superseded: usize,
    pub closing: &'static str,
}

// Use the reader's wire spelling for closed enums. This is never called on input strings.
fn code(value: impl Serialize) -> Checked<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => Ok(name),
        _ => Err("invalid status code"),
    }
}

fn observation(s: &str) -> Checked<String> {
    // A calendar date alone must not turn into an invented midnight observation.
    if s.len() == 10 {
        let date = UtcTimestamp::parse_from_rfc3339(&format!("{s}T00:00:00Z"))?.date();
        if date.to_string() == s {
            return Ok(date.to_string());
        }
    }
    UtcTimestamp::parse_from_rfc3339(s).map(|t| t.to_string())
}

fn facts(
    r: &Report,
    revision_label: NonZeroU16,
    snapshot_label: NonZeroU16,
    observed_at: Option<String>,
) -> Checked<Facts> {
    let saved = r.snapshot.remediation.as_ref();
    let mut controls = Vec::new();
    for (&id, &outcome) in &r.snapshot.coverage {
        let criterion = r.snapshot.plan.controls.get(&id).ok_or("missing status criterion")?;
        controls.push(Row {
            control: code(id)?,
            outcome,
            exclusion: criterion.exclude.map(code).transpose()?,
            outstanding: r.session.outstanding.get(&id).copied(),
            disputed: r.session.disputed.contains(&id),
            unanswered: r.handoff.as_ref().and_then(|h| h.outstanding.get(&id)).copied(),
        });
    }
    Ok(Facts {
        revision_label,
        snapshot_label,
        observed_at,
        saved_cases: saved.map(|s| s.cases.len()),
        open_cases: saved.map(|s| s.open_cases),
        results_pending: saved.and_then(|s| s.results_pending),
        history: r.workflow.history,
        verified_controls: r.observations.verified_controls,
        controls,
        panel: r.handoff.as_ref().map(|h| Progress {
            assigned: h.assigned,
            returned: h.returned,
            superseded: h.superseded,
            closing: h.closing,
        }),
        session: r.session.state,
        decision: r.workflow.decision,
        next: r.workflow.next,
    })
}

pub fn project(input: Envelope, pins: &Pins<'_>) -> Checked<(Option<String>, View)> {
    if input.schema != "scorchkit.review-status/v1"
        || pins.implementation.is_some_and(|s| !hex(s, 64))
        || pins.current.is_some_and(|s| !hex(s, 64))
    {
        return Err("invalid status schema or comparison pin");
    }
    let mut view = View {
        schema: "scorchkit.shared-status/v1",
        source: if pins.fixture { "synthetic" } else { "saved" },
        freshness: "unavailable",
        record: None,
        readings: Vec::new(),
        usage: Vec::new(),
    };
    let Some(req) = input.record else {
        if input.revision_label.is_some()
            || input.snapshot_label.is_some()
            || input.observed_at.is_some()
            || !input.readings.is_empty()
            || !input.usage.is_empty()
        {
            return Err("unavailable record cannot carry observations");
        }
        return Ok((None, view));
    };
    if !pins.fixture && (pins.implementation.is_none() || pins.plan.is_none()) {
        return Err("saved status requires a pinned plan and implementation");
    }
    let report = super::review(req, pins.fixture, pins.plan, pins.issuer, pins.revoked)?;
    let record = facts(
        &report,
        input.revision_label.ok_or("missing revision label")?,
        input.snapshot_label.ok_or("missing snapshot label")?,
        input.observed_at.as_deref().map(observation).transpose()?,
    )?;
    // Include the terminal checkpoint as well as the evidence revision. Adding a reading
    // changes the shareable view but must not change the identity that the reader saw.
    let id = digest(&(
        "scorchkit.status-snapshot/v1",
        env!("CARGO_PKG_VERSION"),
        pins.implementation,
        &report,
        &record,
    ))?;
    view.freshness = match pins.current {
        None => "unconfirmed",
        Some(current) if current == id => "current",
        Some(_) => "historical",
    };
    view.readings = readings::compare(input.readings, &id, &record)?;
    view.usage = usage::summarize(input.usage, &id)?;
    view.record = Some(record);
    Ok((Some(id), view))
}

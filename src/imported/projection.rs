//! Read a minimal saved projection. No provider communication.
use crate::imported::{self, Event, Observation, Report, ReviewResult, Scope};
use scorchkit_core::{sha256_hex, Severity};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Export {
    schema: String,
    engagement_id: uuid::Uuid,
    repository: String,
    revision: String,
    fixture: bool,
    total: usize,
    offset: usize,
    #[serde(deserialize_with = "nullable")]
    results_pending: Option<bool>,
    #[serde(deserialize_with = "nullable")]
    next_cursor: Option<String>,
    items: Vec<Item>,
    #[serde(default)]
    events: Vec<Event>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    id: String,
    repository: String,
    revision: String,
    criticality: Severity,
    source: String,
    status: String,
    evidence_sha256: String,
}

// An explicit null is different from a truncated envelope with no field at all.
pub(super) fn nullable<'de, D, T>(input: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(input)
}

fn repository_name(text: &str) -> bool {
    text.split_once('/').is_some_and(|parts| {
        <[&str; 2]>::from(parts).iter().all(|part| {
            !part.is_empty()
                && part.len() <= 100
                && !matches!(*part, "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    })
}

impl Item {
    fn convert(self, scope: &Scope) -> ReviewResult<Observation> {
        if self.repository != scope.repository || self.revision != scope.revision {
            return Err("finding outside pinned scope");
        }
        if self.id.is_empty()
            || self.id.len() > 192
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.' | b'/'))
            || !matches!(
                self.source.as_str(),
                "commit_scan" | "repository_scan" | "pr_review" | "imported"
            )
            || !matches!(
                self.status.as_str(),
                "new" | "triaged" | "in_progress" | "closed" | "resolved" | "open" | "unknown"
            )
        {
            return Err("invalid provider metadata");
        }
        Ok(Observation {
            id_sha256: sha256_hex(self.id.as_bytes()),
            severity: self.criticality,
            source: self.source,
            source_status: self.status,
            evidence_sha256: self.evidence_sha256,
        })
    }
}

pub fn replay(
    export: Export,
    repository: &str,
    revision: &str,
    fixture: bool,
    expected: Option<&str>,
) -> ReviewResult<Report> {
    let origin = match export.schema.as_str() {
        "scorchkit.saved-findings/v1" => "saved",
        "scorchkit.daybreak/v1" => "daybreak",
        _ => return Err("invalid schema, fixture label or review scope"),
    };
    if export.fixture != fixture
        || export.engagement_id.is_nil()
        || !repository_name(repository)
        || repository != export.repository
        || !imported::hex(revision, 40)
        || revision != export.revision
    {
        return Err("invalid schema, fixture label or review scope");
    }
    if export.total != export.items.len()
        || export.offset != 0
        || export.next_cursor.is_some()
        || export.results_pending == Some(true)
        || (export.results_pending.is_none() && !export.items.is_empty())
    {
        return Err("incomplete export");
    }
    if export.items.len() > 128 || export.events.len() > 512 {
        return Err("review exceeds entry limit");
    }
    let scope = Scope {
        origin,
        results_pending: export.results_pending,
        engagement_id: export.engagement_id.to_string(),
        repository: export.repository,
        revision: export.revision,
        fixture,
    };
    let items =
        export.items.into_iter().map(|row| row.convert(&scope)).collect::<ReviewResult<_>>()?;
    let report = imported::review(scope, export.total, items, export.events)?;
    if expected.is_some_and(|value| value != report.head) {
        return Err("review digest mismatch");
    }
    Ok(report)
}

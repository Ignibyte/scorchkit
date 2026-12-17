//! Strict local adapter for a minimal projection of existing Daybreak records.

use std::io::{self, IsTerminal, Read, Write};

use scorchkit_core::{sha256_hex, Severity};
use serde::Deserialize;

use super::args::OutputFormat;
use crate::engine::error::{Result, ScorchError};
use crate::imported::{self, Event, Observation, Report, ReviewResult, Scope};

const INPUT_LIMIT: u64 = 512 * 1024;
const OUTPUT_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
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
fn nullable<'de, D, T>(input: D) -> std::result::Result<Option<T>, D::Error>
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

fn import(
    data: &[u8],
    repository: &str,
    revision: &str,
    fixture: bool,
    expected: Option<&str>,
) -> ReviewResult<Report> {
    let export: Export =
        serde_json::from_slice(data).map_err(|_| "invalid saved finding projection")?;
    if export.schema != "scorchkit.daybreak/v1"
        || export.fixture != fixture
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
        origin: "daybreak",
        results_pending: export.results_pending,
        engagement_id: export.engagement_id.to_string(),
        repository: export.repository,
        revision: export.revision,
        fixture,
    };
    let items =
        export.items.into_iter().map(|row| row.convert(&scope)).collect::<ReviewResult<_>>()?;
    let report = imported::review(scope, items, export.events)?;
    if expected.is_some_and(|value| value != report.head) {
        return Err("review digest mismatch");
    }
    Ok(report)
}

fn render(report: &Report, output: Option<&OutputFormat>) -> ReviewResult<Vec<u8>> {
    match output {
        None | Some(OutputFormat::Json) => {
            serde_json::to_vec(report).map_err(|_| "cannot encode report")
        }
        Some(OutputFormat::Terminal) => {
            let mut out = Vec::new();
            let label = if report.scope.fixture { "SYNTHETIC FIXTURE" } else { "SAVED RECORDS" };
            writeln!(
                out,
                "Daybreak · {label} · {} @ {}",
                report.scope.repository, report.scope.revision
            )
            .map_err(|_| "cannot render review")?;
            writeln!(
                out,
                "{} supplied · {} reported passing checks\n{}",
                report.cases.len(),
                report.checks_passed,
                report.assessment
            )
            .map_err(|_| "cannot render review")?;
            for (id, case) in &report.cases {
                writeln!(
                    out,
                    "{} {} · provider {} · {}\n  source evidence {}",
                    case.observation.severity,
                    id,
                    case.observation.source_status,
                    case.next_step(),
                    case.observation.evidence_sha256
                )
                .map_err(|_| "cannot render review")?;
                if let Some(revision) = &case.fix_revision {
                    writeln!(
                        out,
                        "  change revision {revision} · check evidence {}",
                        case.verification.as_deref().unwrap_or("pending")
                    )
                    .map_err(|_| "cannot render review")?;
                }
            }
            write!(out, "Review digest {}", report.head).map_err(|_| "cannot render review")?;
            Ok(out)
        }
        _ => Err("saved reviews support JSON or terminal output"),
    }
}

pub(super) fn read(
    repository: &str,
    revision: &str,
    fixture: bool,
    expected: Option<&str>,
    output: Option<&OutputFormat>,
) -> Result<()> {
    let error = |reason: &str| ScorchError::Config(reason.into());
    let input = io::stdin();
    if input.is_terminal() {
        return Err(error("supply a saved finding projection on stdin"));
    }
    let mut data = Vec::new();
    let n = input
        .lock()
        .take(INPUT_LIMIT + 1)
        .read_to_end(&mut data)
        .map_err(|_| error("cannot read review"))?;
    if n as u64 > INPUT_LIMIT {
        return Err(error("review exceeds input limit"));
    }
    let report = import(&data, repository, revision, fixture, expected).map_err(error)?;
    let mut bytes = render(&report, output).map_err(error)?;
    bytes.push(b'\n');
    if bytes.len() > OUTPUT_LIMIT {
        return Err(error("review exceeds output limit"));
    }
    io::stdout().lock().write_all(&bytes).map_err(|_| error("cannot write review"))
}

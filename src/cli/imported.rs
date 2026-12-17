//! Strict local adapter for a minimal projection of existing Daybreak records.

use std::io::{self, IsTerminal, Read, Write};

use super::args::OutputFormat;
use crate::engine::error::{Result, ScorchError};
use crate::imported::{projection, Report, ReviewResult};

const INPUT_LIMIT: u64 = 512 * 1024;
const OUTPUT_LIMIT: usize = 2 * 1024 * 1024;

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
    let export =
        serde_json::from_slice(&data).map_err(|_| error("invalid saved finding projection"))?;
    let report =
        projection::replay(export, repository, revision, fixture, expected).map_err(error)?;
    let mut bytes = render(&report, output).map_err(error)?;
    bytes.push(b'\n');
    if bytes.len() > OUTPUT_LIMIT {
        return Err(error("review exceeds output limit"));
    }
    io::stdout().lock().write_all(&bytes).map_err(|_| error("cannot write review"))
}

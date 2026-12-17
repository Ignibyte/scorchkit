//! Bounded review input with optional, explicit host checkpoint storage.
#[cfg(unix)]
mod host;

pub(super) fn hook(project: Option<&std::path::Path>) -> Result<()> {
    #[cfg(unix)]
    return host::callback(project).map_err(|e| ScorchError::Config(e.into()));
    #[cfg(not(unix))]
    {
        let _ = project;
        Err(ScorchError::Config("review hooks require Unix".into()))
    }
}

mod html;
use std::io::{self, IsTerminal, Read, Write};

use super::args::OutputFormat;
use crate::controls;
use crate::engine::error::{Result, ScorchError};

pub(super) fn read(
    fixture: bool,
    expected: Option<&str>,
    issuer: Option<&str>,
    revoked: &[String],
    output: Option<&OutputFormat>,
    arm: Option<&str>,
    resume: Option<&str>,
) -> Result<()> {
    const LIMIT: u64 = 512 * 1024;
    let fail = |s: &str| ScorchError::Config(s.into());
    if !matches!(output, None | Some(OutputFormat::Json | OutputFormat::Html)) {
        return Err(fail("control reviews require JSON or HTML output"));
    }
    let input = io::stdin();
    if input.is_terminal() {
        return Err(fail("supply a control review on stdin"));
    }
    let mut bytes = Vec::new();
    let n = input
        .lock()
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| fail("cannot read controls"))?;
    if n as u64 > LIMIT {
        return Err(fail("control input exceeds limit"));
    }
    let req = serde_json::from_slice(&bytes).map_err(|_| fail("invalid control document"))?;
    let report = controls::review(req, fixture, expected, issuer, revoked).map_err(fail)?;
    let report = if let Some(key) = arm.or(resume) {
        // Reserve space for the bounded host receipt and terminal notice before
        // authorizing creation of a persistent record.
        if encode(&report, output)?.len() > 2 * 1024 * 1024 - 2048 {
            return Err(fail("insufficient report space for checkpoint"));
        }
        #[cfg(unix)]
        {
            host::bind(report, key, arm.is_some()).map_err(fail)?
        }
        #[cfg(not(unix))]
        {
            let _ = key;
            return Err(fail("review hooks require Unix"));
        }
    } else {
        report
    };
    let out = encode(&report, output)?;
    io::stdout().lock().write_all(&out).map_err(|_| fail("cannot write controls"))
}

fn encode(report: &controls::Report, output: Option<&OutputFormat>) -> Result<Vec<u8>> {
    let fail = |s: &str| ScorchError::Config(s.into());
    let mut out = if matches!(output, Some(OutputFormat::Html)) {
        html::render(report).map_err(|_| fail("cannot render control report"))?
    } else {
        serde_json::to_vec(report).map_err(|_| fail("cannot encode controls"))?
    };
    out.push(b'\n');
    if out.len() > 2 * 1024 * 1024 {
        return Err(fail("control report exceeds limit"));
    }
    Ok(out)
}

//! Bounded standard streams only. No loading of project or provider configuration.

mod html;
use std::io::{self, IsTerminal, Read, Write};

use super::args::OutputFormat;
use crate::controls;
use crate::engine::error::{Result, ScorchError};

pub(super) fn read(
    fixture: bool,
    expected: Option<&str>,
    issuer: Option<&str>,
    output: Option<&OutputFormat>,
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
    let report = controls::review(req, fixture, expected, issuer).map_err(fail)?;
    let mut out = if matches!(output, Some(OutputFormat::Html)) {
        html::render(&report).map_err(|_| fail("cannot render control report"))?
    } else {
        serde_json::to_vec(&report).map_err(|_| fail("cannot encode controls"))?
    };
    out.push(b'\n');
    if out.len() > 2 * 1024 * 1024 {
        return Err(fail("control report exceeds limit"));
    }
    io::stdout().lock().write_all(&out).map_err(|_| fail("cannot write controls"))
}

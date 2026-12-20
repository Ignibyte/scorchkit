//! Private preview and approval at the CLI boundary. Neither mode reads workspace settings.
use std::io::{self, IsTerminal, Read, Write};

use scorchkit_core::sha256_hex;
use serde::Serialize;

use super::args::{OutputFormat, ReviewStatusArgs};
use crate::controls::{
    status::{self, Facts, Pins, View},
    Checked,
};
use crate::engine::error::{Result, ScorchError};

const INPUT_LIMIT: u64 = 1024 * 1024;
const OUTPUT_LIMIT: usize = 32 * 1024;

#[derive(Serialize)]
struct Preview {
    snapshot_id: Option<String>,
    approval_id: String,
    screen_sha256: String,
    screen: String,
    view: View,
}

/// Read a bounded status envelope from standard input and write the requested projection.
///
/// # Errors
///
/// Fails before display if the record, pins, approval or output format is invalid.
/// Also reports input and output errors.
pub fn read(args: &ReviewStatusArgs, output: Option<&OutputFormat>) -> Result<()> {
    let fail = |s: &str| ScorchError::Config(s.into());
    let terminal = matches!(output, Some(OutputFormat::Terminal));
    if !(matches!(output, None | Some(OutputFormat::Json)) || terminal && !args.preview) {
        return Err(fail(
            "use JSON for a private preview or JSON or terminal for an approved view",
        ));
    }
    let input = io::stdin();
    if input.is_terminal() {
        return Err(fail("supply a status envelope on stdin"));
    }
    let mut bytes = Vec::new();
    let n = input
        .lock()
        .take(INPUT_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| fail("cannot read status"))?;
    if n as u64 > INPUT_LIMIT {
        return Err(fail("status input exceeds limit"));
    }
    let preview = prepare(&bytes, args).map_err(fail)?;
    let out = if args.preview {
        encode(&preview)
    } else if args.approve.as_deref() != Some(preview.approval_id.as_str()) {
        return Err(fail("status withheld because approval does not match this version"));
    } else if terminal {
        Ok(preview.screen.into_bytes())
    } else {
        encode(&preview.view)
    }
    .map_err(fail)?;
    if out.len() > OUTPUT_LIMIT {
        return Err(fail("status output exceeds limit"));
    }
    io::stdout().lock().write_all(&out).map_err(|_| fail("cannot write status"))
}

fn prepare(bytes: &[u8], args: &ReviewStatusArgs) -> Checked<Preview> {
    let pins = Pins {
        fixture: args.fixture,
        implementation: args.implementation.as_deref(),
        plan: args.expect_plan.as_deref(),
        issuer: args.issuer_key.as_deref(),
        revoked: &args.revoked_producer,
        current: args.current.as_deref(),
    };
    let input = serde_json::from_slice(bytes).map_err(|_| "invalid status document")?;
    let (snapshot_id, view) = status::project(input, &pins)?;
    let screen = render(&view)?;
    let screen_sha256 = sha256_hex(screen.as_bytes());
    // Bind the exact private bytes, selected reference and both public renderings.
    let approval_id = sha256_hex(&encode(&(
        "scorchkit.status-approval/v1",
        sha256_hex(bytes),
        pins.current,
        &snapshot_id,
        &view,
        &screen_sha256,
    ))?);
    Ok(Preview { snapshot_id, approval_id, screen_sha256, screen, view })
}

fn encode(data: &impl Serialize) -> Checked<Vec<u8>> {
    let mut out = serde_json::to_vec(data).map_err(|_| "cannot encode status")?;
    out.push(b'\n');
    Ok(out)
}

fn shown(value: Option<impl ToString>) -> String {
    value.map_or_else(|| "unknown".into(), |n| n.to_string())
}

fn formal(rows: &mut Vec<String>, f: &Facts) {
    rows.push(format!(
        "Revision {}   Snapshot {}   Observed {}",
        f.revision_label,
        f.snapshot_label,
        f.observed_at.as_deref().unwrap_or("unknown")
    ));
    rows.push(format!(
        "Cases   saved {}   open {}   results pending {}",
        shown(f.saved_cases),
        shown(f.open_cases),
        shown(f.results_pending)
    ));
    rows.push(format!("History {}   Session {}", f.history, f.session));
    rows.push(format!("Decision {}   Next {}", f.decision, f.next));
    rows.push(format!("Verified controls {} of {}", f.verified_controls, f.controls.len()));
    for c in &f.controls {
        let reason = c.outstanding.or(c.exclusion.as_deref()).unwrap_or("");
        let dispute = if c.disputed { "  disputed" } else { "" };
        rows.push(
            format!("  {:<7}  {:<19}  {reason}{dispute}", c.control, c.outcome)
                .trim_end()
                .to_owned(),
        );
        if let Some(gap) = c.unanswered {
            rows.push(format!("           Unanswered role   {gap}"));
        }
    }
    rows.push(f.panel.as_ref().map_or_else(
        || "Panel absent".into(),
        |p| {
            format!(
                "Panel  {} of {} returned   {} superseded   Closing {}",
                p.returned, p.assigned, p.superseded, p.closing
            )
        },
    ));
}

fn render(view: &View) -> Checked<String> {
    let mut rows = vec![format!("SCORCHKIT    {}    {}    READ ONLY", view.source, view.freshness)];
    if let Some(f) = &view.record {
        formal(&mut rows, f);
        rows.push("Readings for this snapshot   Client identities unconfirmed".into());
        for r in &view.readings {
            rows.push(format!("  {:<11}  {}  {}", r.role, r.state, shown(r.observed_at)));
            if let Some(c) = &r.claims {
                rows.push(format!(
                    "    Claims  open {}   verified {}   release approved {}",
                    shown(c.open_cases),
                    c.verified_controls,
                    c.release_approved
                ));
                if !r.disagreements.is_empty() {
                    rows.push(format!("    Disagrees on {}", r.disagreements.join(", ")));
                }
            }
        }
        if view.usage.is_empty() {
            rows.push("Usage unknown".into());
        }
        for u in &view.usage {
            let warning = if u.reset { "   COUNTER RESET" } else { "" };
            rows.push(format!("{}  {}   {} period(s){warning}", u.reader, u.source, u.periods));
            rows.push(format!(
                "  Tokens in {} out {}   Charge {} micro-USD",
                shown(u.input),
                shown(u.output),
                shown(u.charge_microusd)
            ));
            rows.push(format!(
                "  Included  cached input {}   reasoning output {}",
                shown(u.cached_input),
                shown(u.reasoning_output)
            ));
            rows.push(format!(
                "  Change in {} out {}",
                shown(u.input_change),
                shown(u.output_change)
            ));
        }
    } else {
        rows.push("Record unavailable   Case and control counts unknown".into());
    }
    rows.push("This summary grants no release approval.".into());
    if rows.iter().any(|line| line.len() > 80 || !line.bytes().all(|b| (32..=126).contains(&b))) {
        return Err("cannot safely display status");
    }
    rows.push(String::new());
    Ok(rows.join("\n"))
}

//! Passive, bounded input only. No workspace or host state is needed.
use super::args::{OutputFormat, ReviewPilotArgs};
use crate::engine::error::{Result, ScorchError};
use crate::pilot::{self, Approval};
use scorchkit_time::UtcTimestamp;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};

fn denied(reason: &str, consumed: bool) -> ScorchError {
    ScorchError::Config(format!("operation=pilot decision=denied input_read={consumed} {reason}"))
}

pub(super) fn read(args: &ReviewPilotArgs, output: Option<&OutputFormat>) -> Result<()> {
    if !matches!(output, None | Some(OutputFormat::Json)) {
        return Err(denied("pilot review requires private JSON output", false));
    }
    let (Some(key), Some(pin), Some(until), Some(signature)) =
        (&args.owner_key, &args.expect_set, args.until, &args.approve_scope)
    else {
        return emit(&pilot::pending(), false);
    };

    // Check scope before touching stdin, then enforce the deadline again across the read.
    let approval = Approval::verify(key, pin, until, signature, args.fixture, UtcTimestamp::now())
        .map_err(|e| denied(e, false))?;
    let bytes = packet(&approval)?;
    let consumed = !bytes.is_empty();
    let report = approval
        .review(&bytes, args.confirm_report.as_deref(), UtcTimestamp::now())
        .map_err(|e| denied(e, consumed))?;
    approval.valid_at(UtcTimestamp::now()).map_err(|e| denied(e, consumed))?;
    emit(&report, consumed)
}

fn packet(approval: &Approval<'_>) -> Result<Vec<u8>> {
    let input = io::stdin();
    if input.is_terminal() {
        return Err(denied("supply the approved packet on stdin", false));
    }
    #[cfg(unix)]
    let handle = std::os::fd::AsFd::as_fd(&input).try_clone_to_owned();
    #[cfg(windows)]
    let handle = std::os::windows::io::AsHandle::as_handle(&input).try_clone_to_owned();
    let mut file = File::from(handle.map_err(|_| denied("cannot open pilot input", false))?);
    let kind =
        file.metadata().map_err(|_| denied("cannot inspect pilot input", false))?.file_type();
    #[cfg(unix)]
    let pipe = std::os::unix::fs::FileTypeExt::is_fifo(&kind);
    #[cfg(not(unix))]
    let pipe = false;
    if !kind.is_file() && !pipe {
        return Err(denied("expected a local pilot file", false));
    }
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 8192];
    while bytes.len() <= pilot::LIMIT {
        let fail = |e: &str| denied(e, !bytes.is_empty());
        #[cfg(unix)]
        if pipe {
            wait_for_input(&file, approval).map_err(fail)?;
        }
        approval.valid_at(UtcTimestamp::now()).map_err(fail)?;
        let size = chunk.len().min(pilot::LIMIT + 1 - bytes.len());
        let read = file.read(&mut chunk[..size]).map_err(|_| fail("cannot read pilot packet"))?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    Ok(bytes)
}

// A producer can leave its end open indefinitely. Wait only within this grant.
#[cfg(unix)]
fn wait_for_input(file: &File, approval: &Approval<'_>) -> crate::controls::Checked<()> {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let mut fds = [PollFd::new(file, PollFlags::IN)];
    loop {
        let now = UtcTimestamp::now();
        approval.valid_at(now)?;
        let timeout = Timespec::try_from(std::time::Duration::from_nanos(
            1_000_000_000 - u64::from(now.unix_parts().1),
        ))
        .map_err(|_| "invalid pilot deadline")?;
        if poll(&mut fds, Some(&timeout)).map_err(|_| "cannot wait for pilot input")? > 0 {
            return Ok(());
        }
    }
}

fn emit(value: &serde_json::Value, consumed: bool) -> Result<()> {
    let fail = |e: &str| denied(e, consumed);
    let mut out = serde_json::to_vec(value).map_err(|_| fail("cannot encode pilot report"))?;
    out.push(b'\n');
    if out.len() > 128 * 1024 {
        return Err(fail("pilot report exceeds limit"));
    }
    io::stdout().lock().write_all(&out).map_err(|_| fail("cannot write pilot report"))
}

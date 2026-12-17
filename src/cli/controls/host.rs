//! One explicitly armed Codex session maps to one immutable evidence revision.
mod store;
use crate::controls::{
    session::{Notice, Reason},
    Checked, HostReceipt, Report,
};
use crate::imported::hex;
use scorchkit_core::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use store::Store;
use uuid::Uuid;

const TTL: u64 = 3600;
const INVALID: &str = "invalid host checkpoint";
const MISSING: &str = "no registered review for this session";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    session_sha256: String,
    revision: String,
    registered_at: u64,
    expires_at: u64,
    child: Option<String>,
    terminal: Option<Notice>,
    turn_sha256: Option<String>,
}

fn key(id: &str) -> Checked<String> {
    let id = Uuid::parse_str(id).map_err(|_| "expected host session UUID")?;
    if id.is_nil() {
        return Err(INVALID);
    }
    Ok(sha256_hex(id.to_string().as_bytes()))
}

fn now() -> Checked<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|v| v.as_secs()).map_err(|_| INVALID)
}

impl Pin {
    fn validate(&self, session: &str) -> Checked<()> {
        if self.session_sha256 != session
            || !hex(&self.revision, 64)
            || self.registered_at > now()?
            || self.expires_at.checked_sub(self.registered_at) != Some(TTL)
            || self.terminal.is_some() != self.turn_sha256.is_some()
            || self.terminal.as_ref().is_some_and(|n| n.id.is_nil() || n.revision != self.revision)
            || self.child.iter().chain(&self.turn_sha256).any(|d| !hex(d, 64))
        {
            return Err(INVALID);
        }
        Ok(())
    }

    fn finish(&mut self, event: String, reason: Reason) {
        self.turn_sha256 = Some(event);
        self.terminal =
            Some(Notice { id: Uuid::new_v4(), revision: self.revision.clone(), reason });
    }

    fn expire(&mut self) -> Checked<bool> {
        if self.terminal.is_none() && now()? >= self.expires_at {
            self.finish(sha256_hex(b"deadline"), Reason::Timeout);
            return Ok(true);
        }
        Ok(false)
    }
}

pub(super) fn bind(mut report: Report, session: &str, arm: bool) -> Checked<Report> {
    let revision = report.open_revision()?;
    let session_sha256 = key(session)?;
    let store = Store::lock(arm)?.ok_or(MISSING)?;
    let mut pin = match store.load(&session_sha256)? {
        Some(p) if p.revision != revision => return Err("session snapshot mismatch"),
        Some(p) => p,
        None if arm => {
            let registered_at = now()?;
            let p = Pin {
                session_sha256,
                revision: revision.into(),
                registered_at,
                expires_at: registered_at + TTL,
                child: None,
                terminal: None,
                turn_sha256: None,
            };
            store.save(&p)?;
            p
        }
        None => return Err(MISSING),
    };
    if pin.expire()? {
        store.save(&pin)?;
    }
    let terminal = pin.terminal.is_some();
    if let Some(notice) = pin.terminal {
        report = report.with_stop(notice)?;
    }
    report.host = Some(HostReceipt {
        session_sha256: pin.session_sha256,
        expires_at: pin.expires_at,
        child_observed: pin.child.is_some(),
        terminal,
    });
    Ok(report)
}

// Ignore transcript paths, messages and every other non-routing field.
#[derive(Deserialize)]
struct Event {
    hook_event_name: String,
    session_id: String,
    turn_id: String,
    cwd: PathBuf,
}

fn receive(project: &Path) -> Checked<()> {
    let current = std::env::current_dir().map_err(|_| INVALID)?;
    if current != project {
        return Err("wrong review directory");
    }
    let mut buf = Vec::new();
    std::io::stdin().lock().take(524_289).read_to_end(&mut buf).map_err(|_| INVALID)?;
    if buf.len() > 524_288 {
        return Err("host event too large");
    }
    let event: Event = serde_json::from_slice(&buf).map_err(|_| "invalid host event")?;
    if event.cwd != current || event.turn_id.is_empty() || event.turn_id.len() > 128 {
        return Err("invalid event context");
    }
    let reason = match event.hook_event_name.as_str() {
        "Stop" => Some(Reason::Ended),
        "Interrupt" => Some(Reason::Interrupted),
        "SubagentStop" => None,
        _ => return Err("unsupported host event"),
    };
    let session = key(&event.session_id)?;
    let Some(store) = Store::lock(false)? else { return Ok(()) };
    let Some(mut pin) = store.load(&session)? else { return Ok(()) };
    if pin.expire()? {
        return store.save(&pin);
    }
    let hash = sha256_hex(event.turn_id.as_bytes());
    if let Some(previous) = &pin.turn_sha256 {
        // Subsequent turns have no authority over a closed registration.
        if *previous == hash
            && reason.is_some_and(|r| pin.terminal.as_ref().is_some_and(|n| n.reason != r))
        {
            return Err("conflicting terminal event");
        }
        return Ok(());
    }
    if let Some(reason) = reason {
        pin.finish(hash, reason);
    } else if pin.child.is_none() {
        pin.child = Some(hash);
    } else {
        return Ok(());
    }
    store.save(&pin)
}

fn quoted(p: &Path) -> Checked<String> {
    let path = p.to_str().ok_or(INVALID)?;
    if !p.is_absolute() || path.chars().any(char::is_control) {
        return Err(INVALID);
    }
    Ok(format!("'{}'", path.replace('\'', "'\\''")))
}

fn configuration() -> Checked<serde_json::Value> {
    let binary = std::env::current_exe().map_err(|_| INVALID)?;
    let root = std::env::current_dir().map_err(|_| INVALID)?;
    let command = format!("{} review-hook --project {}", quoted(&binary)?, quoted(&root)?);
    let handlers = json!([{"hooks":[{"type":"command","command":command,"timeout":3}]}]);
    Ok(json!({"hooks":{"Stop":handlers,"SubagentStop":handlers,"Interrupt":handlers}}))
}

pub(super) fn callback(project: Option<&Path>) -> Checked<()> {
    let out = if let Some(root) = project {
        receive(root)?;
        json!({})
    } else {
        configuration()?
    };
    writeln!(std::io::stdout().lock(), "{out}").map_err(|_| "cannot write hook response")
}

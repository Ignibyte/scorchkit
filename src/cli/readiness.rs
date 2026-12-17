//! Passive host preflight. Reads only a caller-supplied record and never dispatches
//! the proposed steps. See docs/architecture/host-readiness.md for the trust boundaries.
mod release;

use super::args::OutputFormat;
use crate::engine::error::{Result, ScorchError};
use release::Manifest;
use scorchkit_core::canonical_json_sha256;
use scorchkit_mcp::contract::McpToolClass;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    io::{self, IsTerminal, Read, Write},
};

type Checked<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema: String,
    files: Vec<File>,
    general_stdio: Option<Catalog>,
    managed_stdio: Option<Catalog>,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    path: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    complete: bool,
    tools: Vec<String>,
}

#[derive(PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Transport {
    Host,
    GeneralStdio,
    GeneralHttp,
    ManagedStdio,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    workflow: String,
    transport: Transport,
    operation: String,
}

#[derive(Serialize)]
struct Comparison {
    expected: usize,
    received: usize,
    missing: BTreeSet<&'static str>,
    changed: BTreeSet<&'static str>,
    extra: usize,
}

#[derive(Serialize)]
struct Outcome {
    compatible: bool,
    boundary: &'static str,
    reason: &'static str,
}

const fn stop(boundary: &'static str, reason: &'static str) -> Outcome {
    Outcome { compatible: false, boundary, reason }
}

impl Manifest {
    fn compare(&self, files: Vec<File>) -> Checked<Comparison> {
        if files.len() > 64 {
            return Err("too many host files");
        }
        let mut result = Comparison {
            expected: self.files.len(),
            received: files.len(),
            missing: self.files.keys().copied().collect(),
            changed: BTreeSet::new(),
            extra: 0,
        };
        let mut seen = BTreeSet::new();
        for file in files {
            if file.path.is_empty()
                || file.path.len() > 256
                || !crate::imported::hex(&file.sha256, 64)
                || !seen.insert(file.path.clone())
            {
                return Err("invalid or duplicate host observation");
            }
            // Only trusted, release-relative paths may appear in a diagnostic.
            if let Some((&path, digest)) = self.files.get_key_value(file.path.as_str()) {
                result.missing.remove(path);
                if &file.sha256 != digest {
                    result.changed.insert(path);
                }
            } else {
                result.extra += 1;
            }
        }
        Ok(result)
    }

    fn check(&self, step: &Step, general: &str, managed: &str) -> Outcome {
        let op = step.operation.as_str();
        let Some(role) = self.workflows.get(step.workflow.as_str()) else {
            return stop("host", "unknown_workflow");
        };
        if self.retired.contains(op) {
            return stop("server", "retired_operation");
        }
        if step.transport != role.transport
            || (self.managed_stdio.contains_key(op) && step.transport != Transport::ManagedStdio)
            || (self.general_stdio.contains_key(op) && step.transport != Transport::GeneralStdio)
        {
            return stop("transport", "wrong_transport");
        }
        let (class, status) = match step.transport {
            Transport::GeneralStdio => (self.general_stdio.get(op), general),
            Transport::ManagedStdio => (self.managed_stdio.get(op), managed),
            Transport::Host if role.operations.contains(&op) => {
                return Outcome { compatible: true, boundary: "host", reason: "host_step_only" };
            }
            _ => return stop("client", "outside_workflow"),
        };
        let Some(class) = class else { return stop("server", "unknown_operation") };
        if !role.operations.contains(&op) {
            return stop("client", "outside_workflow");
        }
        if status != "matched" {
            return stop("transport", "catalog_unconfirmed");
        }
        if *class != McpToolClass::Read {
            return stop("backend", "independent_authorization_required");
        }
        Outcome { compatible: true, boundary: "server", reason: "published_read" }
    }
}

fn catalog(
    observed: Option<Catalog>,
    expected: impl Iterator<Item = &'static str>,
) -> Checked<&'static str> {
    let Some(observed) = observed else { return Ok("not_supplied") };
    if observed.tools.len() > 64 || observed.tools.iter().any(|t| t.is_empty() || t.len() > 100) {
        return Err("invalid tool inventory");
    }
    let names: BTreeSet<_> = observed.tools.iter().map(String::as_str).collect();
    if names.len() != observed.tools.len() {
        return Err("duplicate host operation");
    }
    Ok(if !observed.complete {
        "incomplete"
    } else if names.into_iter().eq(expected) {
        "matched"
    } else {
        "different"
    })
}

impl Inventory {
    fn review(self, manifest: &Manifest, id: &str) -> Checked<(Value, bool)> {
        if self.schema != "scorchkit.host-inventory/v1" || !(1..=64).contains(&self.steps.len()) {
            return Err("invalid host inventory schema or step count");
        }
        let files = manifest.compare(self.files)?;
        let general = catalog(self.general_stdio, manifest.general_stdio.keys().copied())?;
        let managed = catalog(self.managed_stdio, manifest.managed_stdio.keys().copied())?;
        let matched = files.missing.is_empty() && files.changed.is_empty() && files.extra == 0;
        let mut blocked = false;
        let mut outcomes = Vec::new();
        for step in self.steps {
            let result = if blocked {
                stop("client", "previous_stop")
            } else if !matched {
                stop("host", "file_inventory_mismatch")
            } else {
                manifest.check(&step, general, managed)
            };
            blocked |= !result.compatible;
            outcomes.push(result);
        }
        Ok((
            json!({"schema":"scorchkit.host-report/v1","manifest_id":id,
            "files":files,"general_stdio":general,"managed_stdio":managed,
            "steps":outcomes,"compatible":!blocked,"authorization_granted":false,"dispatched":false}),
            blocked,
        ))
    }
}

fn decode(data: &[u8]) -> Checked<Inventory> {
    const INVALID: &str = "invalid host inventory document";
    // Parse the bounded bytes directly so duplicate fields are rejected. Serde also accepts
    // positional structs and object-form unit variants, which this named JSON format excludes.
    let input: Inventory = serde_json::from_slice(data).map_err(|_| INVALID)?;
    let document: Value = serde_json::from_slice(data).map_err(|_| INVALID)?;
    let files = document["files"].as_array().ok_or(INVALID)?;
    let steps = document["steps"].as_array().ok_or(INVALID)?;
    if !files.iter().all(Value::is_object)
        || steps.iter().any(|step| !step["transport"].is_string())
        || ["general_stdio", "managed_stdio"]
            .iter()
            .any(|name| !matches!(document[*name], Value::Null | Value::Object(_)))
    {
        return Err(INVALID);
    }
    Ok(input)
}

fn inspect(show: bool, expected: Option<&str>) -> Checked<(Value, bool)> {
    const LIMIT: u64 = 64 * 1024;
    let manifest = release::reviewed();
    let content = serde_json::to_value(&manifest).map_err(|_| "cannot encode host manifest")?;
    let id = canonical_json_sha256(&content);
    if show {
        return Ok((json!({"manifest_id":id,"manifest":content}), false));
    }
    if expected != Some(id.as_str()) {
        return Err("reviewed host manifest mismatch");
    }
    let input = io::stdin();
    if input.is_terminal() {
        return Err("supply a host inventory on stdin");
    }
    let mut data = Vec::new();
    let bytes_read = input
        .lock()
        .take(LIMIT + 1)
        .read_to_end(&mut data)
        .map_err(|_| "cannot read host inventory")?;
    if bytes_read as u64 > LIMIT {
        return Err("host inventory exceeds limit");
    }
    let inventory = decode(&data)?;
    let (mut report, blocked) = inventory.review(&manifest, &id)?;
    report["inventory_sha256"] = Value::String(scorchkit_core::sha256_hex(&data));
    Ok((report, blocked))
}

pub(super) fn read(
    show: bool,
    expected: Option<&str>,
    output: Option<&OutputFormat>,
) -> Result<()> {
    let fail = |message: &str| ScorchError::Config(message.to_owned());
    if !matches!(output, None | Some(OutputFormat::Json)) {
        return Err(fail("host readiness requires JSON output"));
    }
    let (record, blocked) = inspect(show, expected).map_err(fail)?;
    let mut bytes = serde_json::to_vec(&record).map_err(|_| fail("cannot encode host report"))?;
    if bytes.len() >= 128 * 1024 {
        return Err(fail("host report exceeds limit"));
    }
    bytes.push(b'\n');
    io::stdout().lock().write_all(&bytes).map_err(|_| fail("cannot write host report"))?;
    if blocked {
        return Err(fail("host preflight stopped"));
    }
    Ok(())
}

//! One declared producer per bounded summary. Text, instructions and locations are inert.
use super::{
    canonical_json_sha256, imported, json, sha256_hex, BTreeMap, Ids, Origin, Read, Value,
};

fn text(value: &Value) -> Read<&str> {
    value
        .as_str()
        .filter(|s| {
            !s.is_empty() && s.trim() == *s && s.len() <= 192 && !s.chars().any(char::is_control)
        })
        .ok_or("missing_identity")
}

fn scope(
    run: &Value,
    origin: &Origin,
    revision: &Value,
    release: &Value,
    subject: &str,
) -> Read<&'static str> {
    let props = &run["properties"];
    if props["scorchkit/origin"] != json!(origin) {
        return Err("unknown_source");
    }
    if let Some(vcs) = run.get("versionControlProvenance") {
        let Some([info]) = vcs.as_array().map(Vec::as_slice) else {
            return Err("missing_scope");
        };
        if !revision.is_string() || info["revisionId"] != *revision {
            return Err("wrong_revision");
        }
    }
    if let Some(build) = props.get("scorchkit/build") {
        if !build.is_string() || *build != release["build"]["id"] {
            return Err("wrong_build");
        }
    }
    match origin {
        Origin::Static => {
            if run.get("versionControlProvenance").is_none() {
                return Err("missing_scope");
            }
            Ok("source_revision")
        }
        Origin::Runtime => {
            let deployment = &release["deployment"];
            if !deployment["id"].is_string()
                || !deployment["environment"].is_string()
                || !deployment["build"].is_string()
                || deployment["build"] != release["build"]["id"]
                || !release["build"]["components"]
                    .as_array()
                    .is_some_and(|cs| cs.iter().any(|c| c == subject))
            {
                return Err("missing_scope");
            }
            if props["scorchkit/deployment"] != deployment["id"] {
                return Err("wrong_deployment");
            }
            if props["scorchkit/environment"] != deployment["environment"] {
                return Err("wrong_environment");
            }
            Ok("deployment_environment")
        }
        Origin::Unknown => Err("unknown_source"),
    }
}

#[derive(Default)]
struct Progress {
    completed: usize,
    unknown: usize,
    incomplete: usize,
    omitted: u64,
    unspecified: usize,
}

impl Progress {
    fn record(&mut self, run: &Value) -> Read<()> {
        match run["properties"].get("scorchkit/omitted") {
            None => self.unspecified += 1,
            Some(v) => {
                self.omitted +=
                    v.as_u64().filter(|n| *n <= u64::from(u32::MAX)).ok_or("invalid_omissions")?
            }
        }
        let Some(invocations) = run["invocations"].as_array() else {
            self.unknown += 1;
            return Ok(());
        };
        if invocations.len() > 16 {
            return Err("entry_limit");
        }
        let mut unknown = invocations.is_empty();
        let mut failed = false;
        for invocation in invocations {
            match invocation["executionSuccessful"].as_bool() {
                Some(true) => {}
                Some(false) => failed = true,
                None => unknown = true,
            }
            if invocation
                .get("properties")
                .and_then(|p| p.get("scorchkit/executionStatus"))
                .is_some_and(|v| v != "complete")
            {
                failed = true;
            }
        }
        if failed {
            self.incomplete += 1;
        } else if unknown {
            self.unknown += 1;
        } else {
            self.completed += 1;
        }
        Ok(())
    }

    fn publish(&self, out: &mut Value) -> Read<()> {
        out["completed"] = json!(self.completed);
        out["incomplete"] = json!(self.incomplete);
        out["unknown_runs"] = json!(self.unknown);
        out["omitted"] = json!(self.omitted);
        out["unknown_omissions"] = json!(self.unspecified);
        if self.incomplete > 0 || self.omitted > 0 {
            out["collection"] = json!("incomplete");
            return Err("incomplete_collection");
        }
        if self.unknown > 0 {
            return Err("completion_unknown");
        }
        if self.unspecified > 0 {
            return Err("omissions_unknown");
        }
        out["collection"] = json!("complete");
        Ok(())
    }
}

fn id(row: &Value) -> Read<Option<String>> {
    // Prefer the declared ScorchKit identity to the per-occurrence SARIF GUID.
    if let Some(raw) = row["partialFingerprints"].get("scorchkitFinding/v2") {
        let key = text(raw)?;
        if !imported::hex(key, 64) {
            return Err("invalid_identifier");
        }
        return Ok(Some(canonical_json_sha256(&json!(["scorchkitFinding/v2", key]))));
    }
    if let Some(guid) = row.get("guid") {
        let value = uuid::Uuid::parse_str(text(guid)?).map_err(|_| "invalid_identifier")?;
        if value.is_nil() {
            return Err("invalid_identifier");
        }
        return Ok(Some(sha256_hex(value.to_string().as_bytes())));
    }
    Ok(None)
}

pub(super) fn read(
    doc: &Value,
    origin: &Origin,
    revision: &Value,
    release: &Value,
    subject: &str,
    out: &mut Value,
    ids: &mut Ids,
) -> Read<()> {
    if doc["version"] != "2.1.0" {
        return Err("unsupported_version");
    }
    let runs = doc["runs"].as_array().ok_or("malformed_report")?;
    if runs.is_empty() || runs.len() > 16 {
        return Err("invalid_run_count");
    }
    let mut counts = BTreeMap::new();
    let (mut total, mut missing) = (0, 0);
    let mut progress = Progress::default();
    let mut owner = None;
    for run in runs {
        let driver = &run["tool"]["driver"];
        let name = sha256_hex(text(&driver["name"])?.as_bytes());
        let version = sha256_hex(text(&driver["version"])?.as_bytes());
        let verified = scope(run, origin, revision, release, subject)?;
        let key = (name, version, verified);
        if owner.as_ref().is_some_and(|v| v != &key) {
            return Err("mixed_producers");
        }
        owner = Some(key);
        let results = run["results"].as_array().ok_or("missing_results")?;
        total += results.len();
        if total > 128 {
            return Err("entry_limit");
        }
        for item in results {
            let message = &item["message"];
            if !["text", "markdown", "id"].iter().any(|key| message[key].is_string()) {
                return Err("malformed_report");
            }
            let level = match item.get("level") {
                None => "unspecified",
                Some(value) => match value.as_str() {
                    Some(s @ ("none" | "note" | "warning" | "error")) => s,
                    _ => return Err("invalid_label"),
                },
            };
            *counts.entry(level).or_insert(0usize) += 1;
            if let Some(key) = id(item)? {
                ids.insert(key);
            } else {
                missing += 1;
            }
        }
        progress.record(run)?;
    }
    let (producer, version, verified) = owner.ok_or("missing_identity")?;
    out["producer"] = json!(producer);
    out["version"] = json!(version);
    out["scope"] = json!(verified);
    out["schema_version"] = json!("2.1.0");
    if *origin == Origin::Static {
        out["revision"] = revision.clone();
    } else {
        let dep = &release["deployment"];
        out["deployment"] =
            json!(canonical_json_sha256(&json!([dep["id"], dep["environment"], dep["build"]])));
    }
    out["total"] = json!(total);
    out["runs"] = json!(runs.len());
    out["labels"] = json!(counts);
    out["unidentified"] = json!(missing);
    out["duplicates"] = json!(total - missing - ids.len());
    progress.publish(out)
}

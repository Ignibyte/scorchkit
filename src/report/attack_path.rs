//! Security-safe projections of canonical source-to-runtime attack paths.

use std::fmt::Write;

use crate::engine::attack_path::{
    AttackPathCorrelation, AttackPathCorrelationStatus, ATTACK_PATH_CORRELATION_SCHEMA_V1,
};
use crate::engine::observation::{redact_text, redact_url};

/// Projection error for a malformed canonical contract or JSON failure.
#[derive(Debug)]
pub enum AttackPathReportError {
    /// The supplied correlation or nested path violates the canonical contract.
    NonCanonical(&'static str),
    /// JSON serialization failed.
    Json(serde_json::Error),
}

impl std::fmt::Display for AttackPathReportError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonCanonical(reason) => write!(formatter, "non-canonical attack paths: {reason}"),
            Self::Json(error) => write!(formatter, "attack-path JSON failure: {error}"),
        }
    }
}

impl std::error::Error for AttackPathReportError {}

impl From<serde_json::Error> for AttackPathReportError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

/// Render the complete versioned correlation contract as redacted, pretty JSON.
///
/// # Errors
///
/// Returns an error if the canonical contract cannot be serialized.
pub fn render_attack_paths_json(
    correlation: &AttackPathCorrelation,
) -> Result<String, AttackPathReportError> {
    validate_correlation(correlation)?;
    let mut value = serde_json::to_value(correlation)?;
    redact_json_strings(&mut value);
    Ok(serde_json::to_string_pretty(&value)?)
}

/// Render a terminal-safe summary followed by the complete canonical JSON projection.
#[must_use]
pub fn format_attack_paths(correlation: &AttackPathCorrelation) -> String {
    let json = match render_attack_paths_json(correlation) {
        Ok(json) => json,
        Err(error) => {
            return format!(
                "Attack-path report unavailable: {}\n",
                safe_inline(&error.to_string())
            );
        }
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Attack paths: {} | status: {} | schema: {}",
        correlation.paths.len(),
        correlation_status(correlation.status),
        safe_inline(&correlation.schema)
    );
    for path in &correlation.paths {
        let _ = writeln!(
            out,
            "- {} | {} | severity {} | confidence {}",
            safe_inline(&path.identity.value),
            path.state.as_str(),
            path.severity,
            path.path_confidence
        );
    }
    out.push_str("\nCanonical record:\n");
    out.push_str(&json);
    out.push('\n');
    out
}

/// Render an escaped Mermaid flowchart without embedding executable HTML or arbitrary node IDs.
///
/// # Errors
///
/// Returns an error if the correlation or a nested path is non-canonical.
pub fn render_attack_paths_mermaid(
    correlation: &AttackPathCorrelation,
) -> Result<String, AttackPathReportError> {
    validate_correlation(correlation)?;
    let mut out = String::from("flowchart LR\n");
    for (path_index, path) in correlation.paths.iter().enumerate() {
        let path_node = format!("path_{path_index}");
        let identity = path.identity.value.get(..12).unwrap_or(&path.identity.value);
        let label = mermaid_label(&format!("{} {}", path.state.as_str(), identity));
        let _ = writeln!(out, "  {path_node}[\"{label}\"]");
        for (member_index, member) in path.members.iter().enumerate() {
            let member_node = format!("path_{path_index}_member_{member_index}");
            let member_label = mermaid_label(&format!(
                "{} {}",
                member.role.as_str(),
                safe_inline(&member.module_id)
            ));
            let _ = writeln!(out, "  {member_node}[\"{member_label}\"]");
            let _ = writeln!(out, "  {member_node} --> {path_node}");
        }
    }
    Ok(out)
}

fn validate_correlation(correlation: &AttackPathCorrelation) -> Result<(), AttackPathReportError> {
    if correlation.schema != ATTACK_PATH_CORRELATION_SCHEMA_V1 {
        return Err(AttackPathReportError::NonCanonical("correlation schema"));
    }
    if !correlation
        .paths
        .windows(2)
        .all(|window| window[0].identity.value < window[1].identity.value)
        || !correlation.gaps.windows(2).all(|window| window[0] < window[1])
    {
        return Err(AttackPathReportError::NonCanonical("ordering or duplicate identity"));
    }
    if (correlation.status == AttackPathCorrelationStatus::Complete) != correlation.gaps.is_empty()
    {
        return Err(AttackPathReportError::NonCanonical("status and coverage gaps disagree"));
    }
    if correlation.paths.iter().any(|path| path.validate().is_err()) {
        return Err(AttackPathReportError::NonCanonical("nested path validation"));
    }
    Ok(())
}

const fn correlation_status(status: AttackPathCorrelationStatus) -> &'static str {
    match status {
        AttackPathCorrelationStatus::Complete => "complete",
        AttackPathCorrelationStatus::Incomplete => "incomplete",
    }
}

fn redact_json_strings(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => *text = safe_string(text),
        serde_json::Value::Array(values) => values.iter_mut().for_each(redact_json_strings),
        serde_json::Value::Object(values) => values.values_mut().for_each(redact_json_strings),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn safe_string(value: &str) -> String {
    let (url, _) = redact_url(value);
    redact_text(&url)
}

fn safe_inline(value: &str) -> String {
    safe_string(value)
        .chars()
        .map(|character| if character.is_control() { ' ' } else { character })
        .collect()
}

fn mermaid_label(value: &str) -> String {
    safe_inline(value)
        .chars()
        .map(|character| match character {
            '"' | '\\' | '`' | '<' | '>' | '&' | '[' | ']' | '{' | '}' | '|' | ';' => ' ',
            _ => character,
        })
        .collect()
}

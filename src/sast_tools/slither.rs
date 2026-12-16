//! `slither` wrapper — Solidity static analyzer.
//!
//! Wraps [slither](https://github.com/crytic/slither) — the
//! Trail of Bits Solidity static analysis framework. Detects
//! common smart-contract vulnerabilities (reentrancy, integer
//! overflow patterns, locked ether, suicidal contracts).

use std::time::Duration;

use async_trait::async_trait;

use crate::engine::code_context::CodeContext;
use crate::engine::code_module::{CodeCategory, CodeModule};
use crate::engine::error::Result;
use crate::engine::finding::Finding;
use crate::engine::severity::Severity;

/// Solidity static analysis via slither.
#[derive(Debug)]
pub struct SlitherModule;

#[async_trait]
impl CodeModule for SlitherModule {
    fn name(&self) -> &'static str {
        "slither Solidity SAST"
    }
    fn id(&self) -> &'static str {
        "slither"
    }
    fn category(&self) -> CodeCategory {
        CodeCategory::Sast
    }
    fn description(&self) -> &'static str {
        "Solidity static analysis: reentrancy, integer issues, locked ether, suicidal contracts"
    }
    fn languages(&self) -> &[&str] {
        &["solidity"]
    }
    fn requires_external_tool(&self) -> bool {
        true
    }
    fn required_tool(&self) -> Option<&str> {
        Some("slither")
    }

    async fn run(&self, ctx: &CodeContext) -> Result<Vec<Finding>> {
        let path_str = ctx.path.display().to_string();
        let output = ctx
            .run_tool_lenient("slither", &[&path_str, "--json", "-"], Duration::from_mins(3))
            .await?;
        Ok(parse_slither_output(&output.stdout))
    }
}

/// Parse slither JSON output into findings.
///
/// Format: `{"results": {"detectors": [{"check": "...", "impact": "...",
/// "confidence": "...", "description": "...", "elements": [{"source_mapping": {...}}]}]}}`.
#[must_use]
pub fn parse_slither_output(stdout: &str) -> Vec<Finding> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(v): std::result::Result<serde_json::Value, _> = serde_json::from_str(trimmed) else {
        return Vec::new();
    };
    let Some(detectors) = v["results"]["detectors"].as_array() else {
        return Vec::new();
    };
    detectors
        .iter()
        .map(|d| {
            let check = d["check"].as_str().unwrap_or("?");
            let description = d["description"].as_str().unwrap_or("");
            let impact = d["impact"].as_str().unwrap_or("Informational");
            let severity = match impact {
                "High" => Severity::High,
                "Medium" => Severity::Medium,
                "Low" => Severity::Low,
                _ => Severity::Info,
            };
            let location =
                d["elements"][0]["source_mapping"]["filename_relative"].as_str().unwrap_or("?");
            Finding::new(
                "slither",
                severity,
                format!("slither {check}"),
                description.lines().next().unwrap_or("").to_string(),
                location.to_string(),
            )
            .with_evidence(format!("check={check} impact={impact}"))
            .with_owasp("A04:2021 Insecure Design")
            .with_confidence(0.85)
        })
        .collect()
}

//! `Trufflehog` wrapper for secret scanning.
//!
//! Wraps the `trufflehog` tool which scans filesystems, git repositories,
//! and other sources for leaked secrets, API keys, and credentials.

use std::time::Duration;

use async_trait::async_trait;

use crate::engine::error::Result;
use crate::engine::finding::Finding;
use crate::engine::module_trait::{ModuleCategory, ScanModule};
use crate::engine::scan_context::ScanContext;
use crate::engine::severity::Severity;

/// Secret scanning via Trufflehog (API keys, credentials, tokens).
#[derive(Debug)]
pub struct TrufflehogModule;

#[async_trait]
impl ScanModule for TrufflehogModule {
    fn name(&self) -> &'static str {
        "Trufflehog Secret Scanner"
    }

    fn id(&self) -> &'static str {
        "trufflehog"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::Scanner
    }

    fn description(&self) -> &'static str {
        "Secret scanning for API keys, credentials, and tokens via Trufflehog"
    }

    fn requires_external_tool(&self) -> bool {
        true
    }

    fn required_tool(&self) -> Option<&str> {
        Some("trufflehog")
    }

    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>> {
        let target = ctx.target.domain.as_deref().unwrap_or(ctx.target.url.as_str());

        let output = ctx
            .run_tool(
                "trufflehog",
                &["filesystem", "--json", "--no-update", target],
                Duration::from_mins(5),
            )
            .await?;

        Ok(parse_trufflehog_output(&output.stdout, ctx.target.url.as_str()))
    }
}

/// Parse Trufflehog JSON-lines output into findings.
///
/// Each line is a JSON object with `DetectorName`, `Verified`, `Raw`,
/// and `SourceMetadata` fields. Verified secrets are High severity,
/// unverified are Medium.
#[must_use]
fn parse_trufflehog_output(stdout: &str, target_url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        let Ok(obj) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };

        let detector = obj["DetectorName"].as_str().unwrap_or("unknown");
        let verified = obj["Verified"].as_bool().unwrap_or(false);
        let raw = obj["Raw"].as_str().unwrap_or("");
        let source_file =
            obj["SourceMetadata"]["Data"]["Filesystem"]["file"].as_str().unwrap_or("unknown");

        let severity = if verified { Severity::High } else { Severity::Medium };

        let status = if verified { "VERIFIED" } else { "unverified" };

        // Redact the raw secret for safe reporting
        let redacted = if raw.len() > 8 {
            format!("{}...{}", &raw[..4], &raw[raw.len() - 4..])
        } else {
            "***REDACTED***".to_string()
        };

        findings.push(
            Finding::new(
                "trufflehog",
                severity,
                format!("Secret Detected: {detector} ({status})"),
                format!(
                    "Trufflehog detected a {status} {detector} secret in {source_file}. \
                     Redacted value: {redacted}"
                ),
                target_url,
            )
            .with_evidence(format!(
                "Detector: {detector} | Verified: {verified} | File: {source_file}"
            ))
            .with_remediation(
                "Rotate the exposed credential immediately. Remove from source code \
                 and use environment variables or a secrets manager instead.",
            )
            .with_owasp("A07:2021 Identification and Authentication Failures")
            .with_cwe(798)
            .with_confidence(0.8),
        );
    }

    findings
}

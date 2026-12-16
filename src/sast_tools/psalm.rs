//! Psalm taint-analysis adapter for deep PHP SAST.

use std::time::Duration;

use async_trait::async_trait;
use scorchkit_core::AdapterParseOutcome;

use super::sarif::{parse_sarif_output, read_bounded_sarif, SarifAdapter};
use crate::engine::code_context::CodeContext;
use crate::engine::code_module::{CodeAnalysisDepth, CodeCategory, CodeModule};
use crate::engine::error::{Result, ScorchError};
use crate::engine::finding::Finding;
use crate::runner::subprocess::ToolInvocation;

/// Deep PHP source-to-sink analysis using Psalm.
#[derive(Debug)]
pub struct PsalmModule;

#[async_trait]
impl CodeModule for PsalmModule {
    fn name(&self) -> &'static str {
        "Psalm PHP Taint Analysis"
    }

    fn id(&self) -> &'static str {
        "psalm"
    }

    fn category(&self) -> CodeCategory {
        CodeCategory::Sast
    }

    fn depth(&self) -> CodeAnalysisDepth {
        CodeAnalysisDepth::Deep
    }

    fn description(&self) -> &'static str {
        "PHP source-to-sink taint analysis with SARIF flow evidence"
    }

    fn languages(&self) -> &'static [&'static str] {
        &["php"]
    }

    fn requires_external_tool(&self) -> bool {
        true
    }

    fn required_tool(&self) -> Option<&'static str> {
        Some("psalm")
    }

    async fn run(&self, ctx: &CodeContext) -> Result<Vec<Finding>> {
        let artifacts = tempfile::tempdir()?;
        let report = artifacts.path().join("psalm-taint.sarif");
        let config = artifacts.path().join("psalm.xml");
        let cache = artifacts.path().join("cache");
        let home = artifacts.path().join("home");
        std::fs::create_dir_all(&cache)?;
        std::fs::create_dir_all(&home)?;
        write_psalm_config(&ctx.path, &config, &cache)?;
        let output =
            ctx.run_invocation(psalm_invocation(artifacts.path(), &config, &report, &home)).await?;
        if !matches!(output.exit_code, 0 | 2) {
            return Err(ScorchError::ToolFailed {
                tool: "psalm".to_string(),
                status: output.exit_code,
                stderr: crate::engine::observation::redact_text(&output.stderr),
            });
        }
        let sarif = read_bounded_sarif(&report, "psalm")?;
        parse_psalm_sarif(&sarif).into_result("psalm")
    }
}

fn psalm_invocation(
    sandbox: &std::path::Path,
    config: &std::path::Path,
    report: &std::path::Path,
    home: &std::path::Path,
) -> ToolInvocation {
    let config_arg = format!("--config={}", config.display());
    let report_arg = format!("--report={}", report.display());
    let sandbox_value = sandbox.to_string_lossy().into_owned();
    let home_value = home.to_string_lossy().into_owned();
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_string());
    ToolInvocation::lenient(
        "psalm",
        &["--taint-analysis", "--no-progress", "--no-cache", "--no-diff", &config_arg, &report_arg],
        Duration::from_mins(15),
    )
    .with_clean_environment()
    .with_environment("PATH", path)
    .with_environment("HOME", &home_value)
    .with_environment("XDG_CACHE_HOME", &sandbox_value)
    .with_environment("COMPOSER_HOME", &home_value)
    .with_environment("TMPDIR", &sandbox_value)
    .with_working_directory(sandbox)
}

fn write_psalm_config(
    root: &std::path::Path,
    config: &std::path::Path,
    cache: &std::path::Path,
) -> Result<()> {
    let root = root
        .to_str()
        .ok_or_else(|| ScorchError::Config("Psalm target path is not valid UTF-8".to_string()))?;
    let cache = cache
        .to_str()
        .ok_or_else(|| ScorchError::Config("Psalm cache path is not valid UTF-8".to_string()))?;
    let xml = format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<psalm xmlns=\"https://getpsalm.org/schema/config\" ",
            "errorLevel=\"2\" resolveFromConfigFile=\"true\" noCache=\"true\" ",
            "runTaintAnalysis=\"true\" allowFileIncludes=\"false\" ",
            "ignoreIncludeSideEffects=\"true\" cacheDirectory=\"{}\">\n",
            "  <projectFiles><directory name=\"{}\" /></projectFiles>\n",
            "</psalm>\n"
        ),
        xml_attribute(cache),
        xml_attribute(root),
    );
    std::fs::write(config, xml)?;
    Ok(())
}

fn xml_attribute(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\'', "&apos;")
}

fn parse_psalm_sarif(sarif: &str) -> AdapterParseOutcome<Vec<Finding>> {
    parse_sarif_output(
        sarif,
        SarifAdapter {
            scanner_id: "psalm",
            config_identity: "psalm-taint-analysis/sarif",
            default_confidence: 0.85,
        },
    )
}

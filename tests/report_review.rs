//! Exercise the handoff from a stored assessment to human and machine review surfaces.

use std::fs;

use scorchkit::config::ReportConfig;
use scorchkit::engine::compliance::compliance_for_owasp;
use scorchkit::engine::compliance_framework::{
    assess_compliance, compliance_report_to_json, default_registry, format_compliance_report,
};
use scorchkit::engine::observation::{
    AgentAnalysisRecord, CodeFlow, CodeFlowStep, ObservationLocation, SourceRegion, ThreadFlow,
};
use scorchkit::engine::scan_result::{ModuleOutcome, ModuleOutcomeReason};
use scorchkit::report::{dashboard, html, json, pdf, sarif};
use scorchkit::{Finding, ScanResult, Severity, Target, UtcTimestamp};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn assessment(id: &str, findings: Vec<Finding>) -> TestResult<ScanResult> {
    let modules = findings.iter().map(|f| f.module_id.clone()).collect();
    let mut scan = ScanResult::new(
        id.into(),
        Target::parse("https://review.invalid/")?,
        UtcTimestamp::parse_from_rfc3339("2026-02-01T00:59:59Z")?,
        findings,
        modules,
        vec![],
    );
    scan.completed_at = UtcTimestamp::parse_from_rfc3339("2026-02-01T01:01:01Z")?;
    Ok(scan)
}

fn source_observation() -> Finding {
    let source = ObservationLocation::Source {
        path: "src/settings.rs".into(),
        region: Some(SourceRegion {
            start_line: 12,
            start_column: Some(3),
            end_line: Some(13),
            end_column: Some(9),
        }),
    };
    let mut step = CodeFlowStep::new(source.clone());
    step.kinds.push("source".into());
    step.message = Some("Read settings".into());
    step.nesting_level = Some(0);
    step.execution_order = Some(1);
    let flow = CodeFlow {
        message: Some("Configuration path".into()),
        thread_flows: vec![ThreadFlow {
            message: Some("Startup".into()),
            steps: vec![
                step,
                CodeFlowStep::new(ObservationLocation::Source {
                    path: "src/render.rs".into(),
                    region: Some(SourceRegion::new(31)),
                }),
            ],
        }],
    };
    let finding = Finding::new(
        "settings",
        Severity::High,
        "Review <defaults>",
        "Check A & B",
        "src/settings.rs",
    )
    .with_location(source)
    .with_code_flows(vec![flow])
    .with_cwe(16)
    .with_owasp("A05:2021")
    .with_compliance(compliance_for_owasp("A05:2021").into_iter().map(str::to_owned).collect())
    .with_remediation("Verify <configuration>")
    .with_evidence("mode=preview")
    .with_structured_evidence(json!({"metadata":{"password":"private-fixture-value","version":2}}));
    let analysis = AgentAnalysisRecord::new(
        "local",
        Some("reviewer".into()),
        "Confirm <scope>",
        vec![finding.appsec.evidence[0].identity.clone()],
        finding.timestamp,
    );
    finding.with_agent_analysis(analysis)
}

fn review_findings() -> Vec<Finding> {
    vec![
        source_observation(),
        Finding::new("headers", Severity::Medium, "Header", "Review policy", "/settings")
            .with_location(ObservationLocation::Runtime {
                uri: "https://review.invalid/settings".into(),
                route: Some("/settings".into()),
                parameter: None,
            }),
        Finding::new("dependencies", Severity::Critical, "Dependency", "Update", "Cargo.lock")
            .with_location(ObservationLocation::Package {
                ecosystem: "cargo".into(),
                name: "demo".into(),
                version: Some("1.0".into()),
                manifest_path: Some("Cargo.lock".into()),
            }),
        Finding::new("image", Severity::Low, "Build", "Review digest", "demo.tar").with_location(
            ObservationLocation::Artifact {
                uri: "demo.tar".into(),
                digest: Some("fixture-digest".into()),
            },
        ),
        Finding::new("inventory", Severity::Info, "Note", "Manual record", "local inventory"),
    ]
}

#[test]
fn reopened_evidence_retains_identity_and_separate_interpretation_in_exports() -> TestResult {
    let dir = tempfile::tempdir()?;
    let config = ReportConfig { output_dir: dir.path().join("reports"), ..ReportConfig::default() };
    let result = assessment("review", review_findings())?;
    let path = json::save_report(&result, &config)?;
    let reopened = json::load_report(&path)?;
    assert_eq!(serde_json::to_value(&result)?, serde_json::to_value(&reopened)?);
    let html = fs::read_to_string(html::save_report(&reopened, &config)?)?;
    let print = pdf::render_pdf_html(&reopened);
    let interchange = fs::read_to_string(sarif::save_report(&reopened, &config)?)?;
    for output in [&fs::read_to_string(path)?, &html, &print, &interchange] {
        assert!(!output.contains("private-fixture-value"));
    }
    for page in [&html, &print] {
        for expected in [
            "Review &lt;defaults&gt;",
            "Check A &amp; B",
            "Verify &lt;configuration&gt;",
            "mode=preview",
            "Agent analysis [local/reviewer]",
            "Confirm &lt;scope&gt;",
            "CWE-16",
            "2026-02-01 00:59:59 UTC",
            "1m 2s",
        ] {
            assert!(page.contains(expected), "missing {expected}");
        }
        assert!(!page.contains("<scope>"));
    }
    let sarif: Value = serde_json::from_str(&interchange)?;
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    assert_eq!(run["invocations"][0]["startTimeUtc"], "2026-02-01T00:59:59+00:00");
    assert_eq!(run["invocations"][0]["executionSuccessful"], true);
    let rows = run["results"].as_array().ok_or("results")?;
    assert_eq!(rows.len(), result.findings.len());
    for ((row, finding), level) in
        rows.iter().zip(&result.findings).zip(["error", "warning", "error", "note", "note"])
    {
        let canonical = finding.canonical_appsec();
        assert_eq!(row["partialFingerprints"]["scorchkitFinding/v2"], canonical.identity.value);
        assert_eq!(
            row["properties"]["scorchkit/evidence"],
            serde_json::to_value(canonical.evidence)?
        );
        assert_eq!(
            row["properties"]["scorchkit/agentAnalysis"],
            serde_json::to_value(canonical.agent_analysis)?
        );
        assert_eq!(row["level"], level);
    }
    assert_eq!(
        rows[0]["locations"][0]["physicalLocation"]["region"],
        json!({"startLine":12,"startColumn":3,"endLine":13,"endColumn":9})
    );
    let steps = &rows[0]["codeFlows"][0]["threadFlows"][0]["locations"];
    assert_eq!(steps[0]["kinds"], json!(["source"]));
    assert_eq!(steps[0]["executionOrder"], 1);
    assert_eq!(
        steps[1]["location"]["physicalLocation"]["artifactLocation"]["uri"],
        "src/render.rs"
    );
    assert_eq!(rows[1]["locations"][0]["logicalLocations"][0]["name"], "/settings");
    assert_eq!(
        rows[2]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
        "pkg:cargo/demo@1.0"
    );
    assert_eq!(rows[3]["locations"][0]["properties"]["digest"], "fixture-digest");
    assert_eq!(
        rows[4]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "local inventory"
    );
    Ok(())
}

#[test]
fn empty_results_cannot_hide_missing_or_failed_work_in_any_export() -> TestResult {
    let dir = tempfile::tempdir()?;
    let config = ReportConfig { output_dir: dir.path().into(), ..ReportConfig::default() };
    let missing = ModuleOutcome::skipped(
        "inventory",
        ModuleOutcomeReason::MissingTool { tool: "inventory".into() },
    );
    let failed = ModuleOutcome::failed(
        "settings",
        ModuleOutcomeReason::ExecutionFailed { message: "Malformed report".into() },
    );
    for (status, outcomes) in
        [("incomplete", vec![missing.clone()]), ("degraded", vec![failed, missing])]
    {
        let scan = assessment(status, vec![])?.with_module_outcomes(outcomes);
        let reopened = json::load_report(&json::save_report(&scan, &config)?)?;
        let report: Value =
            serde_json::from_slice(&fs::read(sarif::save_report(&reopened, &config)?)?)?;
        let run = &report["runs"][0];
        let invocation = &run["invocations"][0];
        assert_eq!(run["results"], json!([]));
        assert_eq!(invocation["executionSuccessful"], false);
        assert_eq!(invocation["properties"]["scorchkit/executionStatus"], status);
        assert_eq!(
            invocation["properties"]["scorchkit/moduleOutcomes"],
            serde_json::to_value(&scan.module_outcomes)?
        );
        assert!(fs::read_to_string(html::save_report(&reopened, &config)?)?
            .contains(&format!("Execution: {status}")));
        assert!(pdf::render_pdf_html(&reopened)
            .to_lowercase()
            .contains(&format!("<td>{status}</td>")));
    }
    Ok(())
}

#[test]
fn dashboard_and_compliance_exports_agree_on_reopened_findings() -> TestResult {
    let dir = tempfile::tempdir()?;
    let config = ReportConfig { output_dir: dir.path().into(), ..ReportConfig::default() };
    let mut findings = review_findings();
    findings.push(
        Finding::new("extra", Severity::Info, "Extra note", "Manual review", "notes")
            .with_compliance(vec!["NIST CM-6".into()]),
    );
    let scan = json::load_report(&json::save_report(&assessment("summary", findings)?, &config)?)?;
    let compliance = assess_compliance(&scan.findings, &default_registry());
    let report: Value = serde_json::from_str(&compliance_report_to_json(&compliance)?)?;
    assert_eq!(report["total_findings"], 6);
    let text = format_compliance_report(&compliance);
    assert!(text.contains("[FAIL] CM-6 — Configuration Settings (2 findings)"));
    assert!(text.contains("[FAIL] CM-7 — Least Functionality (1 finding)"));
    let summary = dashboard::build_dashboard(&scan.findings, Some(&compliance), &[]);
    assert_eq!(summary.severity_counts.info, 2);
    assert_eq!(summary.top_findings.len(), 5);
    assert!(summary.top_findings.windows(2).all(|pair| pair[0].risk_score >= pair[1].risk_score));
    let view = dashboard::format_dashboard(&summary);
    assert!(view.contains("Critical: 1  High: 1  Medium: 1"));
    assert_eq!(summary.compliance_summary.len(), compliance.frameworks.len());
    for (index, row) in summary.compliance_summary.iter().enumerate() {
        let framework = &report["frameworks"][index];
        assert_eq!(framework["framework_name"], row.framework);
        assert_eq!(framework["fail_count"], row.fail_count);
        assert!(view.contains(&format!(
            "{}: {:.1}% ({} fail)",
            row.framework, row.compliance_pct, row.fail_count
        )));
    }
    Ok(())
}

#[test]
fn operator_compares_saved_reports_in_both_directions_and_rejects_bad_input() -> TestResult {
    let dir = tempfile::tempdir()?;
    let config = ReportConfig { output_dir: dir.path().into(), ..ReportConfig::default() };
    let common = source_observation();
    let baseline = assessment(
        "earlier",
        vec![common.clone(), Finding::new("old", Severity::Low, "Old record", "First", "one")],
    )?;
    let current = assessment(
        "later",
        vec![
            common,
            Finding::new("new", Severity::Low, "New\u{202e} record", "Second", "two"),
            Finding::new("other", Severity::Medium, "Other record", "Third", "three"),
        ],
    )?;
    let a = json::save_report(&baseline, &config)?;
    let b = json::save_report(&current, &config)?;
    for (before, after, trend, counts) in [
        (
            &a,
            &b,
            "+1 more findings",
            ["2 new findings", "1 resolved finding", "1 unchanged finding"],
        ),
        (
            &b,
            &a,
            "-1 fewer findings",
            ["1 new finding", "2 resolved findings", "1 unchanged finding"],
        ),
        (
            &a,
            &a,
            "Trend: unchanged",
            ["2 unchanged findings", "Baseline: earlier", "Current:  earlier"],
        ),
    ] {
        let response = std::process::Command::new(env!("CARGO_BIN_EXE_scorchkit"))
            .current_dir(dir.path())
            .env("NO_COLOR", "1")
            .arg("diff")
            .arg(before)
            .arg(after)
            .output()?;
        assert!(response.status.success(), "{}", String::from_utf8_lossy(&response.stderr));
        let text = String::from_utf8(response.stdout)?;
        for expected in counts.into_iter().chain([trend]) {
            assert!(text.contains(expected), "missing {expected} in {text}");
        }
        assert!(!text.contains('\u{202e}'));
        if before != after {
            assert!(text.contains(r"New\u{202e} record"));
        }
    }
    fs::write(&b, b"{")?;
    let response = std::process::Command::new(env!("CARGO_BIN_EXE_scorchkit"))
        .current_dir(dir.path())
        .arg("diff")
        .arg(a)
        .arg(b)
        .output()?;
    assert!(!response.status.success());
    assert!(!String::from_utf8(response.stdout)?.contains("SCAN COMPARISON"));
    Ok(())
}

#[cfg(unix)]
#[path = "report_review/analysis.rs"]
mod analysis;

#[path = "report_review/imports.rs"]
mod imports;

#[test]
fn reopened_adapter_and_inventory_gaps_keep_their_own_provenance_in_each_format() -> TestResult {
    use scorchkit_core::{
        AdapterExecutionAssessment, AdapterExecutionGap, AdapterExecutionGapKind,
        AdapterExecutionStatus, AdapterInputIdentity, SupplyChainAssessment,
        SupplyChainCoverageGap, SupplyChainGapKind, SupplyChainPhase, SupplyChainTarget,
        SupplyChainTargetKind,
    };
    let dir = tempfile::tempdir()?;
    let config = ReportConfig { output_dir: dir.path().into(), ..ReportConfig::default() };
    let mut inventory = SupplyChainAssessment::new(SupplyChainTarget {
        kind: SupplyChainTargetKind::SourceDirectory,
        canonical_path: dir.path().canonicalize()?,
        revision: Some("review-3".into()),
        sha256: None,
    });
    inventory.record_gap(SupplyChainCoverageGap::new(
        SupplyChainPhase::SourceDiscovery,
        SupplyChainGapKind::NoSupportedManifest,
        Some("metadata".into()),
        "No manifest for <theme>",
    ));
    let input = AdapterInputIdentity::new("fixture", "palette", "a".repeat(64))
        .with_signer("Fixture <reviewer>");
    let mut adapter = AdapterExecutionAssessment::new("settings");
    adapter.inputs.push(input);
    adapter.tool_version = Some("2.1.0".into());
    adapter.strongest_effect = Some("passive".into());
    adapter.configuration_identity = Some("settings-revision-3".into());
    for (status, kind, expected) in [
        (
            AdapterExecutionStatus::Incomplete,
            AdapterExecutionGapKind::ConfigurationUnavailable,
            "incomplete",
        ),
        (AdapterExecutionStatus::Degraded, AdapterExecutionGapKind::OutputInvalid, "degraded"),
    ] {
        let gap = AdapterExecutionGap::new(
            kind,
            "local",
            "Unusable <item> password=fixture-private-value",
        );
        let result = assessment(expected, vec![])?
            .with_supply_chain(inventory.clone())
            .with_adapter_executions(vec![adapter.clone().with_gap(status, gap)]);
        let reopened = json::load_report(&json::save_report(&result, &config)?)?;
        assert_eq!(reopened.adapter_executions, result.adapter_executions);
        assert_eq!(reopened.supply_chain.as_ref(), Some(&inventory));
        let report: Value =
            serde_json::from_slice(&fs::read(sarif::save_report(&reopened, &config)?)?)?;
        let record = &report["runs"][0]["invocations"][0];
        assert_eq!(record["executionSuccessful"], false);
        let props = &record["properties"];
        assert_eq!(props["scorchkit/executionStatus"], expected);
        assert_eq!(
            props["scorchkit/adapterExecutions"],
            serde_json::to_value(&result.adapter_executions)?
        );
        assert_eq!(props["scorchkit/supplyChain"], serde_json::to_value(&inventory)?);
        assert!(!report.to_string().contains("fixture-private-value"));
        for rendered in [
            fs::read_to_string(html::save_report(&reopened, &config)?)?,
            pdf::render_pdf_html(&reopened),
        ] {
            for field in [
                "settings-revision-3",
                "fixture/palette",
                "&lt;reviewer&gt;",
                "&lt;item&gt;",
                "&lt;theme&gt;",
                "no_supported_manifest",
            ] {
                assert!(rendered.contains(field), "missing {field}");
            }
            assert!(rendered.contains(&"a".repeat(64)));
            assert!(!rendered.contains("fixture-private-value"));
        }
    }
    Ok(())
}

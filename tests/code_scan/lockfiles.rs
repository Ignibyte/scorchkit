//! Read-only dependency reviews of synthetic manifests. No package manager is invoked.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use scorchkit::config::AppConfig;
use scorchkit::engine::code_module::CodeCategory;
use scorchkit::runner::code_orchestrator::CodeOrchestrator;
use scorchkit::{
    Capability, EffectClass, Engagement, EngagementPolicy, Engine, ScanResult, ScopeRule, Severity,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

async fn review(root: &Path) -> TestResult<ScanResult> {
    let policy = EngagementPolicy::default()
        .allow_scope(ScopeRule::path_prefix(root)?)
        .allow_capability(Capability::CodeScan)
        .allow_capability(Capability::ExternalTool)
        .allow_effect(EffectClass::Passive);
    let engine = Engine::for_engagement(
        Arc::new(AppConfig::default()),
        Arc::new(Engagement::new("manifest-review", policy)),
    );
    let mut runner = CodeOrchestrator::new(engine.code_context(root, None)?);
    runner.register_default_modules();
    runner.filter_by_category(CodeCategory::Sca);
    runner.apply_selection("standard", Some(&["dep-audit".into()]));
    let report = runner.run_quiet(true).await?;
    assert_eq!(report.modules_run, ["dep-audit"]);
    assert!(report.modules_skipped.is_empty());
    assert_eq!(report.summary.total_findings, report.findings.len());
    Ok(report)
}

#[tokio::test]
async fn version_conflicts_keep_their_source_and_identity_across_reordering() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let cargo = root.join("Cargo.lock");
    let go = root.join("go.sum");
    let first = "[[package]]\nname = 'sample'\nversion = '1.0.0'\n";
    let second = "[[package]]\nname = 'sample'\nversion = '2.0.0'\n";
    fs::write(&cargo, format!("{second}{first}{first}"))?;
    let checksums = "example.invalid/sample v2.0.0 h1:B\nexample.invalid/sample v1.0.0 h1:A\nexample.invalid/sample v1.0.0/go.mod h1:C\n";
    fs::write(&go, checksums)?;
    // An identically named package in another ecosystem is independent.
    fs::write(root.join("requirements.txt"), "sample==3.0.0\n")?;
    let before = review(&root).await?;
    assert_eq!(before.findings.len(), 2);
    assert_eq!(fs::read_to_string(&go)?, checksums);
    assert_eq!(fs::read_to_string(&cargo)?, format!("{second}{first}{first}"));
    fs::write(&cargo, format!("{first}{second}"))?;
    fs::write(&go, checksums.lines().rev().collect::<Vec<_>>().join("\n"))?;
    let after = review(&root).await?;
    assert_eq!(after.findings.len(), 2);
    for (source, expected) in [
        (&cargo, "Ecosystem: cargo | Versions: 1.0.0, 2.0.0"),
        (&go, "Ecosystem: go | Versions: v1.0.0, v2.0.0"),
    ] {
        let finding = before
            .findings
            .iter()
            .find(|f| Path::new(&f.affected_target) == source)
            .ok_or("missing lockfile")?;
        assert_eq!(finding.cwe_id, Some(1104));
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(finding.evidence.as_deref(), Some(expected));
        assert!(after.findings.iter().any(
            |f| f.appsec.identity == finding.appsec.identity && f.evidence == finding.evidence
        ));
    }
    fs::write(cargo, first)?;
    fs::write(
        go,
        "example.invalid/sample v1.0.0/go.mod h1:C\nexample.invalid/sample v1.0.0 h1:A\n",
    )?;
    assert!(review(&root).await?.findings.is_empty());
    Ok(())
}

#[tokio::test]
async fn only_unpinned_requirements_are_reported_and_comments_stay_out_of_evidence() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let path = root.join("requirements.txt");
    let ranges = ["", ">=2", "~=3", "<=4", ">5", "<6", "!=7"];
    let mut input = String::from("# sample\n\n-r other.txt\nfixed == 2.0\n");
    for (i, range) in ranges.iter().enumerate() {
        writeln!(input, "item{i}{range} # local note")?;
    }
    fs::write(&path, &input)?;
    let report = review(&root).await?;
    assert_eq!(report.summary.medium, ranges.len());
    assert_eq!(report.findings.len(), ranges.len());
    for (i, range) in ranges.iter().enumerate() {
        let name = format!("item{i}");
        let finding =
            report.findings.iter().find(|f| f.title.ends_with(&name)).ok_or("missing package")?;
        assert_eq!(finding.cwe_id, Some(829));
        assert_eq!(Path::new(&finding.affected_target), path);
        let info = if range.is_empty() {
            "no version specified".to_owned()
        } else {
            format!("version range: {range}")
        };
        assert_eq!(
            finding.evidence.as_ref(),
            Some(&format!("Ecosystem: pip | Package: {name} | {info}"))
        );
        assert!(finding.remediation.as_ref().is_some_and(|s| s.contains(&format!("{name}=="))));
    }
    assert_eq!(fs::read_to_string(path)?, input);
    Ok(())
}

#[tokio::test]
async fn npm_formats_agree_and_malformed_siblings_do_not_erase_valid_evidence() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    fs::write(root.join("Cargo.lock"), "[broken")?;
    fs::write(root.join("go.sum"), [0xff])?;
    fs::write(root.join("requirements.txt"), "colors==1.0.0\n")?;
    let path = root.join("package-lock.json");
    for manifest in [
        r#"{"lockfileVersion":1,"dependencies":{"colors":{"version":"1.0.0"},"sample":{}}}"#,
        r#"{"lockfileVersion":3,"packages":{"":{"version":"0.1.0"},"node_modules/colors":{"version":"1.0.0"}},"dependencies":{"colors":{"version":"2.0.0"}}}"#,
    ] {
        fs::write(&path, manifest)?;
        let report = review(&root).await?;
        let [finding] = report.findings.as_slice() else {
            return Err("expected one npm observation".into());
        };
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.cwe_id, Some(506));
        assert_eq!(Path::new(&finding.affected_target), path);
        assert!(finding
            .evidence
            .as_ref()
            .is_some_and(|e| e.contains("Ecosystem: npm | Package: colors@1.0.0")));
        assert_eq!(fs::read_to_string(&path)?, manifest);
    }
    Ok(())
}

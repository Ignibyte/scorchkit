//! Replay inert reports through the CLI with only file-copy helpers on PATH.
//! Each process has a private home, synthetic input, and no network grant.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use scorchkit::config::AppConfig;
use scorchkit::engine::observation::sha256_hex;
use scorchkit::engine::scan_result::ModuleOutcomeStatus;
use scorchkit::{
    Capability, EffectClass, Engagement, EngagementPolicy, Finding, ScanResult, ScopeRule, Severity,
};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Replay {
    _home: tempfile::TempDir,
    root: PathBuf,
    config: AppConfig,
}

impl Replay {
    fn new() -> TestResult<Self> {
        let home = tempfile::tempdir()?;
        let root = home.path().canonicalize()?;
        let cache = root.join("cache");
        let source = root.join("project & notes");
        for path in [&source, &cache] {
            fs::create_dir(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        fs::write(source.join("README.md"), "Sample project\n")?;
        let policy = EngagementPolicy::default()
            .allow_scope(ScopeRule::path_prefix(&source)?)
            .allow_scope(ScopeRule::path_prefix(&cache)?)
            .allow_capability(Capability::CodeScan)
            .allow_capability(Capability::ExternalTool)
            .allow_capability(Capability::LocalState)
            .allow_effect(EffectClass::Passive);
        let mut config = AppConfig {
            engagement: Some(Engagement::new("recorded reports", policy)),
            ..AppConfig::default()
        };
        config.supply_chain.cache_root = cache;
        config.report.output_dir = root.join("reports");
        Ok(Self { _home: home, root, config })
    }

    fn record(&self, name: &str, data: &Value) -> TestResult {
        let path = self.root.join(name);
        let script = r#"#!/bin/sh
set -eu
printf 'opened\n' >> "$0.calls"
case "$0" in
    */psalm)
        test -f "$PWD/psalm.xml"
        test "$6" = "--report=$PWD/psalm-taint.sarif"
        /bin/cat "$0.data" > "$PWD/psalm-taint.sarif"
        printf '%s' "$PWD" > "$0.workspace"
        exit 2 ;;
    */semgrep)
        test -s "$3"
        printf '%s' "$3" > "$0.rules" ;;
esac
/bin/cat "$0.data"
"#;
        fs::write(&path, script)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        fs::write(self.root.join(format!("{name}.data")), serde_json::to_vec(data)?)?;
        Ok(())
    }

    fn command(&self) -> TestResult<Command> {
        fs::write(self.root.join("review.toml"), toml::to_string(&self.config)?)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_scorchkit"));
        command
            .current_dir(&self.root)
            .env_clear()
            .envs(std::env::vars_os().filter(|(name, _)| name == "LLVM_PROFILE_FILE"))
            .env("PATH", &self.root)
            .env("HOME", &self.root)
            .env("TMPDIR", &self.root)
            .env("NO_COLOR", "1")
            .args(["--config", "review.toml"]);
        Ok(command)
    }

    fn run(&self, language: &str, modules: &str) -> TestResult<ScanResult> {
        let output = self
            .command()?
            .args([
                "--quiet",
                "--output",
                "json",
                "code",
                "project & notes",
                "--language",
                language,
                "--profile",
                "quick",
                "--modules",
                modules,
            ])
            .output()?;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let result: ScanResult = serde_json::from_slice(&output.stdout)?;
        let path = self.config.report.output_dir.join(format!("scorchkit-{}.json", result.scan_id));
        let saved: Value = serde_json::from_slice(&fs::read(path)?)?;
        assert_eq!(saved, serde_json::from_slice::<Value>(&output.stdout)?);
        assert_eq!(fs::read_dir(self.root.join("project & notes"))?.count(), 1);
        Ok(result)
    }

    fn assert_cleaned(&self, file: &str) -> TestResult {
        let path = fs::read_to_string(self.root.join(file))?;
        assert!(Path::new(&path).starts_with(&self.root));
        assert!(!Path::new(&path).exists(), "temporary artifact survived replay");
        Ok(())
    }
}

fn observation<'a>(report: &'a ScanResult, module: &str) -> TestResult<&'a Finding> {
    let row = report.module_outcomes.iter().find(|o| o.module_id == module).ok_or("no outcome")?;
    assert_eq!(row.findings_count, Some(1), "{row:?}");
    report
        .findings
        .iter()
        .find(|f| f.module_id == module)
        .ok_or_else(|| "missing observation".into())
}

fn rejected(report: &ScanResult, module: &str) -> TestResult {
    let row =
        report.module_outcomes.iter().find(|o| o.module_id == module).ok_or("missing outcome")?;
    assert_eq!(row.status, ModuleOutcomeStatus::Failed, "{row:?}");
    assert!(!report.findings.iter().any(|f| f.module_id == module));
    assert!(!report.execution_successful());
    Ok(())
}

fn semgrep() -> Value {
    let loc = |line: u32| json!({"path":"theme.php","start":{"line":line,"col":2},"end":{"line":line,"col":4}});
    json!({
    "version":"1.2.3","git_meta":{"commit":"review-12"},"errors":[],
    "results":[{"check_id":"local.theme","path":"theme.php","start":{"line":8,"col":2},"end":{"line":8,"col":4},
    "extra":{"message":"Theme setting","severity":"WARNING","lines":"display theme",
    "metadata":{"cwe":["CWE-20"],"owasp":["A04"]},
    "dataflow_trace":{
        "taint_source":["CliCall",[[loc(1),"selection"],[{"location":loc(2),"content":"copy"}],["CliLoc",[loc(3),"setting"]]]],
        "intermediate_vars":[{"location":loc(5),"content":"theme"}],
        "taint_sink":["CliLoc",[loc(8),"display"]]
    }}}]})
}

fn phpstan() -> Value {
    json!({"totals":{"errors":0,"file_errors":1},"errors":[],
        "files":{"theme.php":{"errors":1,"messages":[{"message":"Unused palette","line":2,"identifier":"palette.unused","tip":"Remove the unused palette."}]}}})
}

fn sarif() -> Value {
    let location = |line: u32| json!({"physicalLocation":{"artifactLocation":{"uri":"theme.php"},"region":{"startLine":line}}});
    json!({"version":"2.1.0","runs":[{
        "tool":{"driver":{"name":"Psalm","version":"2.0.0","rules":[{"id":"local.color","shortDescription":{"text":"Unused color"}}]}},
        "invocations":[{"executionSuccessful":true}],
        "versionControlProvenance":[{"revisionId":"review-12"}],
        "results":[{"ruleId":"local.color","level":"note","message":{"text":"Review theme"},
        "codeFlows":[{"threadFlows":[{"locations":[{"location":location(3)},{"location":location(7)}]}]}]}]
    }]})
}

#[test]
fn independently_recorded_locations_and_flow_order_survive_json_export() -> TestResult {
    let fixture = Replay::new()?;
    fixture.record("phpstan", &phpstan())?;
    fixture.record("semgrep", &semgrep())?;
    fixture.record("psalm", &sarif())?;
    let result = fixture.run("php", "semgrep,phpstan,psalm")?;
    let palette = observation(&result, "phpstan")?;
    assert_eq!(palette.affected_target, "theme.php:2");
    assert_eq!(palette.appsec.provenance.rule_id.as_deref(), Some("palette.unused"));
    assert_eq!(palette.remediation.as_deref(), Some("Remove the unused palette."));
    let theme = observation(&result, "semgrep")?;
    assert_eq!(theme.appsec.provenance.scanner_version.as_deref(), Some("1.2.3"));
    assert_eq!(theme.cwe_id, Some(20));
    assert_eq!(theme.affected_target, "theme.php:8");
    let color = observation(&result, "psalm")?;
    assert_eq!(color.affected_target, "theme.php:7");
    assert_eq!(color.appsec.provenance.rule_id.as_deref(), Some("local.color"));
    assert!(color.appsec.provenance.rule_digest.is_some());
    for (finding, count) in [(theme, 5), (color, 2)] {
        assert_eq!(finding.appsec.provenance.target_revision.as_deref(), Some("review-12"));
        let [flow] = finding.appsec.code_flows.as_slice() else { return Err("flow lost".into()) };
        let [thread] = flow.thread_flows.as_slice() else { return Err("thread lost".into()) };
        assert_eq!(thread.steps.len(), count);
        if finding.module_id == "semgrep" {
            let labels: Vec<_> = thread.steps.iter().filter_map(|s| s.message.as_deref()).collect();
            assert_eq!(labels, ["selection", "copy", "setting", "theme", "display"]);
        }
    }
    fixture.assert_cleaned("semgrep.rules")?;
    fixture.assert_cleaned("psalm.workspace")
}

#[test]
fn inconsistent_reports_discard_partial_rows_without_discarding_a_valid_peer() -> TestResult {
    let fixture = Replay::new()?;
    let mut malformed = semgrep();
    malformed["results"].as_array_mut().ok_or("results")?.push(json!({"path":"unverified"}));
    fixture.record("semgrep", &malformed)?;
    let mut incomplete = sarif();
    incomplete["runs"][0]["invocations"][0]["executionSuccessful"] = false.into();
    fixture.record("psalm", &incomplete)?;
    fixture.record("phpstan", &phpstan())?;
    let first = fixture.run("php", "semgrep,psalm,phpstan")?;
    rejected(&first, "semgrep")?;
    rejected(&first, "psalm")?;
    assert_eq!(observation(&first, "phpstan")?.affected_target, "theme.php:2");
    fixture.record("semgrep", &semgrep())?;
    for pointer in
        ["/totals/file_errors", "/files/theme.php/errors", "/files/theme.php/messages/0/line"]
    {
        let mut wrong = phpstan();
        *wrong.pointer_mut(pointer).ok_or("field")? = 0.into();
        fixture.record("phpstan", &wrong)?;
        let next = fixture.run("php", "semgrep,phpstan")?;
        rejected(&next, "phpstan")?;
        assert_eq!(observation(&next, "semgrep")?.severity, Severity::Medium);
    }
    Ok(())
}

#[test]
fn changed_configuration_is_refused_before_reopening_a_report() -> TestResult {
    let mut fixture = Replay::new()?;
    let file = fixture.root.join("rules.yml");
    let original = "rules:\n  - id: local.theme\n";
    let digest = sha256_hex(original.as_bytes());
    fs::write(&file, original)?;
    fixture.config.sast.semgrep.local_rule_file = Some(file.clone());
    fixture.config.sast.semgrep.local_rule_sha256 = Some(digest.clone());
    fixture.record("semgrep", &semgrep())?;
    let first = fixture.run("php", "semgrep")?;
    assert_eq!(
        observation(&first, "semgrep")?.appsec.provenance.config_identity.as_ref(),
        Some(&format!("local-semgrep-rules@sha256:{digest}"))
    );
    fixture.assert_cleaned("semgrep.rules")?;
    fs::write(&file, "rules:\n  - id: changed\n")?;
    rejected(&fixture.run("php", "semgrep")?, "semgrep")?;
    let invalid = "rules: []\n";
    fs::write(&file, invalid)?;
    fixture.config.sast.semgrep.local_rule_sha256 = Some(sha256_hex(invalid.as_bytes()));
    rejected(&fixture.run("php", "semgrep")?, "semgrep")?;
    assert_eq!(fs::read_to_string(fixture.root.join("semgrep.calls"))?, "opened\n");
    Ok(())
}

#[test]
fn recorded_diagnostics_keep_distinct_locations_and_respect_language_selection() -> TestResult {
    let fixture = Replay::new()?;
    fixture.record("gosec",&json!({"Issues":[{"rule_id":"sample","details":"Formatting","file":"palette.go","line":"5","code":"theme","severity":"LOW","confidence":"HIGH","cwe":{"id":"CWE-20"}}]}))?;
    fixture.record("snyk",&json!({"runs":[{"results":[{"ruleId":"sample","message":{"text":"Width"},"properties":{"priorityScore":3},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"palette.go"},"region":{"startLine":9}}}]}]}]}))?;
    fixture.record("checkov",&json!([{"check_type":"local","results":{"failed_checks":[{"check_id":"sample","name":"Palette","resource":"theme","file_path":"theme.yml","file_line_range":[3,4],"severity":"MEDIUM"}]}}]))?;
    fixture.record("phpstan", &phpstan())?;
    let result = fixture.run("go", "gosec,snyk-code,checkov,phpstan")?;
    for (module, target, severity) in [
        ("gosec", "palette.go:5", Severity::Low),
        ("snyk-code", "palette.go:9", Severity::High),
        ("checkov", "theme.yml:3", Severity::Medium),
    ] {
        let finding = observation(&result, module)?;
        assert_eq!(finding.affected_target, target);
        assert_eq!(finding.severity, severity);
    }
    assert!(!fixture.root.join("phpstan.calls").exists());
    assert!(result
        .module_outcomes
        .iter()
        .any(|o| o.module_id == "phpstan" && o.status == ModuleOutcomeStatus::NotApplicable));
    Ok(())
}

#[cfg(all(feature = "infra", feature = "cloud"))]
#[test]
fn an_authorized_local_review_preserves_denied_families_in_json_and_terminal_output() -> TestResult
{
    let fixture = Replay::new()?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let url = format!("http://{}/", listener.local_addr()?);
    let args = [
        "assess",
        "--profile",
        "quick",
        "--url",
        &url,
        "--infra",
        "127.0.0.1",
        "--cloud",
        "k8s:scorchkit-fixture",
    ];
    let code = ["--code", "project & notes"];
    let none = fixture.command()?.args(["assess"]).output()?;
    assert!(!none.status.success());
    assert!(String::from_utf8(none.stderr)?.contains("at least one"));
    let denied = fixture.command()?.args(args).output()?;
    assert!(!denied.status.success());
    assert!(String::from_utf8(denied.stderr)?.contains("denied"));
    assert!(!fixture.config.report.output_dir.exists());

    let mixed =
        fixture.command()?.args(["--quiet", "--output", "json"]).args(args).args(code).output()?;
    assert!(mixed.status.success(), "{}", String::from_utf8_lossy(&mixed.stderr));
    // The default tracing subscriber may write warnings before the JSON.
    // Verify the persisted document and compare its exact bytes with the CLI's final report.
    let saved_path =
        fs::read_dir(&fixture.config.report.output_dir)?.next().ok_or("no saved report")??.path();
    let saved = fs::read_to_string(saved_path)?;
    assert!(String::from_utf8(mixed.stdout)?.trim_end().ends_with(&saved));
    let result: ScanResult = serde_json::from_str(&saved)?;
    assert!(!result.execution_successful());
    assert!(result.supply_chain.is_some());
    for family in ["dast-scan", "infra-scan", "cloud-scan"] {
        rejected(&result, family)?;
        assert!(result
            .modules_skipped
            .iter()
            .any(|(name, detail)| name == family && detail.contains("denied")));
    }
    let terminal =
        fixture.command()?.args(["--output", "terminal"]).args(args).args(code).output()?;
    assert!(terminal.status.success());
    let text = String::from_utf8(terminal.stdout)?;
    assert!(text.contains("DEGRADED") && text.contains("3 execution failures"), "{text}");
    assert!(text.contains("Supply chain:"));
    assert_eq!(fs::read_dir(&fixture.config.report.output_dir)?.count(), 1);
    assert!(matches!(listener.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    Ok(())
}

#[test]
fn changing_the_selected_language_replaces_only_applicable_diagnostics() -> TestResult {
    let fixture = Replay::new()?;
    fixture.record("bandit",&json!({"results":[{"test_id":"layout","test_name":"Theme","issue_text":"Line length","filename":"theme.py","line_number":3,"issue_severity":"LOW","code":"theme"}]}))?;
    fixture.record("brakeman",&json!({"warnings":[{"warning_type":"Layout","message":"Line length","file":"theme.rb","line":5,"confidence":"High"}]}))?;
    fixture.record("eslint",&json!([{"filePath":"theme.js","messages":[{"ruleId":"layout","message":"Line length","severity":2,"line":7}]}]))?;
    let modules = "bandit,brakeman,eslint-security";
    let mut ids = std::collections::BTreeSet::new();
    for (language, module, target) in [
        ("python", "bandit", "theme.py:3"),
        ("javascript", "eslint-security", "theme.js:7"),
        ("ruby", "brakeman", "theme.rb:5"),
    ] {
        let run = fixture.run(language, modules)?;
        let finding = observation(&run, module)?;
        assert_eq!(finding.affected_target, target);
        assert!(ids.insert(finding.appsec.identity.value.clone()));
        for other in modules.split(',').filter(|name| *name != module) {
            assert!(run
                .module_outcomes
                .iter()
                .any(|row| row.module_id == other
                    && row.status == ModuleOutcomeStatus::NotApplicable));
        }
    }
    for name in ["bandit", "brakeman", "eslint"] {
        assert_eq!(fs::read_to_string(fixture.root.join(format!("{name}.calls")))?, "opened\n");
    }
    Ok(())
}

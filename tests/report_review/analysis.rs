//! Exercise saved-report analysis with fixture executables only. Never start an AI host.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use scorchkit::ai::contracts::AI_CONTRACT_SCHEMA;
use scorchkit::config::{AiProviderKind, AppConfig};
use scorchkit::{
    Capability, EffectClass, Engagement, EngagementPolicy, Finding, ScopeRule, Severity,
};
use serde_json::{json, Value};

use super::{assessment, TestResult};

struct Review {
    dir: tempfile::TempDir,
    config: AppConfig,
    report: PathBuf,
}

impl Review {
    fn new(provider: AiProviderKind) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let binary = root.join("fixture");
        fs::write(
            &binary,
            r#"#!/bin/sh
set -eu
root=${0%/*}
printf '%s\n' "$@" > "$root/arguments"
if [ "$1" != "-p" ]; then /bin/cat > "$root/request"; fi
/bin/cat "$root/reply"
"#,
        )?;
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))?;
        let policy = EngagementPolicy::default()
            .allow_scope(ScopeRule::Exact("review.invalid".into()))
            .allow_capability(Capability::ExternalTool)
            .allow_effect(EffectClass::Passive);
        let mut config = AppConfig {
            engagement: Some(Engagement::new("Local review", policy)),
            ..AppConfig::default()
        };
        config.ai.binary = Some(binary.display().to_string());
        config.ai.provider = provider;
        config.ai.model = Some("review-v1".into());
        config.ai.max_budget_usd = Some(0.25);
        let report = root.join("report.json");
        let observation =
            Finding::new("settings", Severity::Low, "Check defaults", "Review", "config.toml")
                .with_evidence("password=fixture-private-value");
        fs::write(&report, serde_json::to_vec(&assessment("saved", vec![observation])?)?)?;
        Ok(Self { dir, config, report })
    }

    fn run(&self, focus: &str, reply: &str, success: bool) -> TestResult<String> {
        let root = self.dir.path();
        fs::write(root.join("scorchkit.toml"), toml::to_string(&self.config)?)?;
        fs::write(root.join("reply"), reply)?;
        let before = fs::read(&self.report)?;
        let output = Command::new(env!("CARGO_BIN_EXE_scorchkit"))
            .current_dir(root)
            .env_clear()
            // Keep the caller's instrumentation destination when running in a temporary home.
            .envs(std::env::vars_os().filter(|(name, _)| name == "LLVM_PROFILE_FILE"))
            .env("HOME", root)
            .env("PATH", "/usr/bin:/bin")
            .env("NO_COLOR", "1")
            .args(["--config", "scorchkit.toml", "analyze"])
            .arg(&self.report)
            .args(["--focus", focus])
            .output()?;
        let text =
            format!("{}{}", String::from_utf8(output.stdout)?, String::from_utf8(output.stderr)?);
        assert_eq!(output.status.success(), success, "{text}");
        assert_eq!(fs::read(&self.report)?, before);
        assert!(!text.contains("fixture-private-value"));
        assert!(!text.contains('\x1b'));
        Ok(text)
    }
}

fn envelope(task: &str, payload: &Value) -> String {
    json!({"schema":AI_CONTRACT_SCHEMA,"task":task,"payload":payload}).to_string()
}

fn summary() -> Value {
    json!({
        "type":"summary", "risk_score":2.5, "executive_summary":"Review\u{1b}[31m preferences",
        "key_findings":[{"finding_index":0,"severity":"low","title":"Default setting",
            "business_impact":"Unclear owner","exploitability":"theoretical"}],
        "attack_surface":"Settings","business_impact":"Documentation"
    })
}

#[test]
fn typed_review_modes_keep_the_original_report_and_use_read_only_stdin() -> TestResult {
    let review = Review::new(AiProviderKind::Codex)?;
    let priority = json!({
        "type":"prioritized", "prioritized_findings":[{"finding_index":0,"title":"Defaults",
            "severity":"low","exploitability":"low","business_impact_score":1.5,
            "effort_to_exploit":"major","rationale":"Confirm intent"}],
        "attack_chains":[],"recommended_fix_order":[0]
    });
    let remediation = json!({
        "remediations":[{"finding_index":0,"title":"Defaults","severity":"low",
            "fix_description":"Document the setting","code_example":"mode = 'preview'",
            "effort":"low","priority":1,"verification_steps":["Reopen preferences"]}],
        "quick_wins":[0],"total_estimated_effort":"One review"
    });
    let filter = json!({
        "type":"filter","findings":[{"finding_index":0,"title":"Defaults",
            "classification":"uncertain","confidence":0.5,"rationale":"Owner needed"}],
        "false_positive_count":0,"confirmed_count":0,"uncertain_count":1
    });
    for (focus, task, payload, expected) in [
        ("summary", "analyze", summary(), "Unclear owner"),
        ("prioritize", "analyze", priority, "Confirm intent"),
        ("remediate", "remediate", remediation, "Reopen preferences"),
        ("filter", "analyze", filter, "Owner needed"),
    ] {
        let text = review.run(focus, &envelope(task, &payload), true)?;
        assert!(text.contains(expected), "{text}");
        assert!(text.contains("Model: review-v1"));
        let args = fs::read_to_string(review.dir.path().join("arguments"))?;
        assert!(args.contains("--sandbox\nread-only\n"));
        assert!(args.contains("--ignore-user-config\n"));
        assert!(!args.contains("Check defaults"));
        assert!(args.ends_with("--model\nreview-v1\n-\n"));
        let request = fs::read_to_string(review.dir.path().join("request"))?;
        assert!(request.contains(AI_CONTRACT_SCHEMA));
        assert!(request.contains("Check defaults"));
        assert!(!request.contains("fixture-private-value"));
    }
    Ok(())
}

#[test]
fn alternate_host_envelope_reports_cost_and_escapes_host_control_characters() -> TestResult {
    let review = Review::new(AiProviderKind::Claude)?;
    let payload = envelope("analyze", &summary());
    for key in ["result", "content"] {
        let reply = json!({(key):payload, "model":"fixture\u{1b}[2Jtwo","cost_usd":0.0625});
        let text = review.run("summary", &reply.to_string(), true)?;
        for expected in ["Unclear owner", "Cost: $0.0625", "Model: fixture", "two"] {
            assert!(text.contains(expected), "{text}");
        }
        let args = fs::read_to_string(review.dir.path().join("arguments"))?;
        assert!(args.contains("Check defaults"));
        assert!(args.contains("--max-turns\n1\n"));
        assert!(args.contains("--max-budget-usd\n0.25\n"));
        assert!(!args.contains("fixture-private-value"));
        assert!(!review.dir.path().join("request").exists());
    }
    Ok(())
}

#[test]
fn invalid_or_mislabelled_host_data_cannot_be_rendered_as_analysis() -> TestResult {
    let review = Review::new(AiProviderKind::Codex)?;
    let valid = json!({"schema":AI_CONTRACT_SCHEMA});
    for (body, diagnostic) in [
        ("malformed".to_string(), "did not contain a JSON object"),
        ("{}".into(), "omitted schema"),
        (json!({"schema":"future/v9"}).to_string(), "unsupported"),
        (valid.to_string(), "omitted task"),
        (envelope("other", &summary()), "invalid"),
        (envelope("remediate", &summary()), "does not match"),
        (json!({"schema":AI_CONTRACT_SCHEMA,"task":"analyze"}).to_string(), "omitted payload"),
        (envelope("analyze", &json!({"type":"summary"})), "response payload"),
        (
            envelope("analyze", &json!({"type":"raw","content":"unverified host content"})),
            "variant does not match",
        ),
    ] {
        let text = review.run("summary", &body, true)?;
        // Analysis is optional for an already valid report. Its failure must still be visible.
        assert!(text.contains("AI analysis failed") && text.contains(diagnostic), "{text}");
        assert!(!text.contains("unverified host content"));
        assert!(!text.contains("Unclear owner"));
    }
    Ok(())
}

#[test]
fn disabled_empty_and_unauthorized_reviews_never_launch_the_host() -> TestResult {
    let mut review = Review::new(AiProviderKind::Codex)?;
    review.config.ai.enabled = false;
    assert!(review.run("summary", "", true)?.contains("disabled"));
    review.config.ai.enabled = true;
    let engagement = review.config.engagement.take();
    let denial = review.run("summary", "", false)?;
    assert!(denial.to_lowercase().contains("engagement"), "{denial}");
    review.config.engagement = engagement;
    fs::write(&review.report, serde_json::to_vec(&assessment("empty", vec![])?)?)?;
    assert!(review.run("summary", "", true)?.contains("No findings"));
    review.config.ai.binary = Some(review.dir.path().join("missing").display().to_string());
    assert!(review.run("summary", "", true)?.contains("not found"));
    assert!(!review.dir.path().join("arguments").exists());
    Ok(())
}

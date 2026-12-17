//! Public contract of the offline policy review.
use assert_cmd::Command;
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const EXAMPLE: &str = include_str!("../fixtures/controls/plan.json");

fn invoke(input: &str, extra: &[&str], ok: bool) -> TestResult<String> {
    let result = Command::cargo_bin("scorchkit")?
        .env_clear()
        .envs(std::env::vars_os().filter(|(key, _)| key == "LLVM_PROFILE_FILE"))
        .args(["review-controls", "--config", "/nonexistent-sc-fixture.toml"])
        .args(extra)
        .write_stdin(input.as_bytes())
        .output()?;
    assert_eq!(result.status.success(), ok, "{}", String::from_utf8_lossy(&result.stderr));
    if ok {
        assert!(result.stderr.is_empty());
        Ok(String::from_utf8(result.stdout)?)
    } else {
        assert!(result.stdout.is_empty());
        let msg = String::from_utf8(result.stderr)?;
        assert!(!msg.contains("private-sentinel"));
        Ok(msg)
    }
}
fn run(input: &Value) -> TestResult<Value> {
    Ok(serde_json::from_str(&invoke(&input.to_string(), &["--fixture"], true)?)?)
}
fn reject(input: &Value) -> TestResult<String> {
    invoke(&input.to_string(), &["--fixture"], false)
}
fn example() -> TestResult<Value> {
    Ok(serde_json::from_str(EXAMPLE)?)
}

#[test]
fn plan_is_stable_and_separate_from_evidence() -> TestResult {
    let mut input = example()?;
    let report = run(&input)?;
    assert_eq!(report["coverage"].as_object().ok_or("coverage")?.len(), 4);
    for id in ["TENANT", "SESSION", "AUDIT", "BUILD"] {
        assert_eq!(report["coverage"][id], "unexamined");
        for key in ["expected", "proof"] {
            assert!(report["plan"]["controls"][id][key].as_str().is_some_and(|s| !s.is_empty()));
        }
    }
    input["controls"].as_array_mut().ok_or("array")?.reverse();
    assert_eq!(run(&input)?, report);
    input["artifacts"] = json!(["cargo_lock", "npm_lock", "spdx", "empty_findings"]
        .iter()
        .enumerate()
        .map(|(i, kind)| json!({"kind":kind,"name":"sample","sha256":format!("{:064x}",i+1)}))
        .collect::<Vec<_>>());
    let with_records = run(&input)?;
    assert_eq!(with_records["coverage"], report["coverage"]);
    assert_eq!(with_records["plan_id"], report["plan_id"]);
    let pin = report["plan_id"].as_str().ok_or("id")?;
    invoke(&input.to_string(), &["--fixture", "--expect-plan", pin], true)?;
    input["revision"] = json!("b".repeat(40));
    assert_ne!(run(&input)?["plan_id"], pin);
    invoke(&input.to_string(), &["--fixture", "--expect-plan", pin], false)?;
    Ok(())
}
#[test]
fn context_is_mandatory_and_a_url_is_inert() -> TestResult {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    assert!(reject(&json!({"url":format!("http://{}",listener.local_addr()?)}))?
        .contains("missing context"));
    assert_eq!(
        listener.accept().err().ok_or("unexpected connection")?.kind(),
        std::io::ErrorKind::WouldBlock
    );
    for (key, reason) in [
        ("project", "project"),
        ("policy_version", "policy version"),
        ("revision", "revision"),
        ("engagement_id", "engagement"),
        ("purpose", "purpose"),
    ] {
        let mut v = example()?;
        v.as_object_mut().ok_or("object")?.remove(key);
        assert!(reject(&v)?.contains(reason));
    }
    invoke(EXAMPLE, &[], false)?;
    invoke(EXAMPLE, &["--fixture", "--output", "sarif"], false)?;
    invoke(&" ".repeat(512 * 1024 + 1), &[], false)?;
    reject(&json!({"private-sentinel":true}))?;
    Ok(())
}
#[test]
fn exclusions_are_explicit_and_scoped() -> TestResult {
    let mut v = example()?;
    v["controls"] = json!([{"id":"TENANT","exclude":"single_tenant"},{"id":"TENANT"}]);
    assert!(reject(&v)?.contains("duplicate"));
    v["controls"] = json!([{"id":"BUILD","exclude":"single_tenant"}]);
    reject(&v)?;
    v["controls"] = json!([{"id":"TENANT","exclude":"single_tenant"}]);
    assert_eq!(run(&v)?["coverage"]["TENANT"], "excluded");
    v["artifacts"] = json!([{"kind":"other","sha256":"0".repeat(64),"name":"invalid"}]);
    reject(&v)?;
    v["controls"] = json!([]);
    v["artifacts"] = json!([]);
    reject(&v)?;
    Ok(())
}

const INPUTS: &str = include_str!("../fixtures/controls/inputs.json");
#[test]
fn availability_is_not_control_evidence() -> TestResult {
    let mut input: Value = serde_json::from_str(INPUTS)?;
    let report = run(&input)?;
    let inputs = &report["inputs"];
    assert_eq!(inputs["source"], "missing");
    assert_eq!(inputs["inventory"], "compatible format");
    let rows = &inputs["records"];
    assert_eq!(rows["1".repeat(64)]["reader"], "spdx");
    assert_eq!(rows["1".repeat(64)]["controls"]["BUILD"], "needs linked provenance");
    assert_eq!(rows["2".repeat(64)], rows["3".repeat(64)]);
    assert_eq!(rows.as_object().ok_or("records")?.len(), 4);
    assert_eq!(report["coverage"]["BUILD"], "unexamined");
    input["artifacts"].as_array_mut().ok_or("artifacts")?.reverse();
    assert_eq!(run(&input)?, report);
    input["artifacts"][0]["sha256"] = json!("1".repeat(64));
    assert!(reject(&input)?.contains("duplicate artifact"));
    Ok(())
}

#[test]
fn format_matching_only_selects_candidates() -> TestResult {
    let mut input = example()?;
    let kinds = ["source", "cyclone_dx", "control_test", "build_provenance", "empty_findings"];
    input["artifacts"] = json!(kinds
        .iter()
        .enumerate()
        .map(|(i, k)| json!({"kind":k,"name":"alias","sha256":format!("{:064x}",i+1)}))
        .collect::<Vec<_>>());
    input["controls"][2]["exclude"] = json!("no_admin_changes");
    let report = run(&input)?;
    let inputs = &report["inputs"];
    assert_eq!(inputs["source"], "declared");
    let rows = &inputs["records"];
    assert_eq!(rows[format!("{:064x}", 3)]["controls"]["SESSION"], "candidate");
    assert_eq!(rows[format!("{:064x}", 3)]["controls"]["AUDIT"], "excluded");
    assert_eq!(rows[format!("{:064x}", 4)]["controls"]["BUILD"], "candidate");
    assert_eq!(rows[format!("{:064x}", 5)]["reader"], "review-findings");
    Ok(())
}

#[cfg(unix)]
#[test]
fn unsupported_input_never_launches_its_name() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let probe = dir.path().join("sentinel");
    std::fs::write(&probe, "#!/bin/sh\n: > launched\n")?;
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o700))?;
    let result = Command::cargo_bin("scorchkit")?
        .current_dir(dir.path())
        .env_clear()
        .envs(std::env::vars_os().filter(|(key, _)| key == "LLVM_PROFILE_FILE"))
        .env("PATH", dir.path())
        .args(["review-controls", "--fixture"])
        .write_stdin(INPUTS)
        .output()?;
    assert!(result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(report["inputs"]["records"]["4".repeat(64)]["reason"], "unsupported format");
    assert!(!dir.path().join("launched").exists());
    Ok(())
}

const CASES: &str = include_str!("../fixtures/controls/cases.json");
const ISSUER: &str = include_str!("../fixtures/controls/issuer.pub");
fn signed(v: &Value) -> TestResult<Value> {
    Ok(serde_json::from_str(&invoke(
        &v.to_string(),
        &["--fixture", "--issuer-key", ISSUER.trim()],
        true,
    )?)?)
}

#[test]
fn only_matching_attested_cases_can_pass() -> TestResult {
    let mut v: Value = serde_json::from_str(CASES)?;
    let report = signed(&v)?;
    assert_eq!(
        report["coverage"],
        json!({"TENANT":"verified_pass","SESSION":"reported_failure","AUDIT":"verified_pass","BUILD":"verified_pass"})
    );
    assert_eq!(run(&v)?["coverage"]["TENANT"], "unverified");
    v["checks"][0]["claim"]["cases"].as_array_mut().ok_or("cases")?.pop();
    let partial = signed(&v)?;
    assert_eq!(partial["coverage"]["TENANT"], "incomplete");
    assert!(partial["checks"]
        .as_object()
        .ok_or("checks")?
        .values()
        .any(|c| c["missing"] == json!(["deny"])));
    v["checks"][2]["claim"]["cases"][0]["result"] = json!("skipped");
    v["checks"][3]["claim"]["build"] = json!("9".repeat(64));
    let skipped = signed(&v)?;
    assert_eq!(skipped["coverage"]["AUDIT"], "incomplete");
    assert_eq!(skipped["coverage"]["BUILD"], "unexamined");
    assert!(skipped["checks"]
        .as_object()
        .ok_or("checks")?
        .values()
        .any(|c| c["decision"] == "wrong_build"));
    v["checks"][3]["claim"]["build"] = v["release_sha256"].clone();
    v["artifacts"].as_array_mut().ok_or("inputs")?.pop();
    assert_eq!(signed(&v)?["coverage"]["BUILD"], "unexamined");
    Ok(())
}

#[test]
fn retain_contradictions_and_reject_ambiguous_checks() -> TestResult {
    let mut v: Value = serde_json::from_str(CASES)?;
    let mut failed = v["checks"][0].clone();
    v["checks"].as_array_mut().ok_or("checks")?.push(failed.clone());
    reject(&v)?;
    failed["claim"]["cases"][0]["result"] = json!("failed");
    v["checks"][4] = failed;
    assert_eq!(signed(&v)?["coverage"]["TENANT"], "conflict");
    v["checks"][4]["claim"]["cases"][0]["case"] = json!("deny");
    reject(&v)?;
    v["checks"] = json!([]);
    v["release_sha256"] = json!("no");
    reject(&v)?;
    invoke(CASES, &["--fixture", "--issuer-key", "bad"], false)?;
    let mut v: Value = serde_json::from_str(CASES)?;
    v["revision"] = json!("d".repeat(40));
    assert_eq!(signed(&v)?["coverage"]["SESSION"], "unexamined");
    Ok(())
}

const NOTES: &str = include_str!("../fixtures/controls/opinions.json");

#[test]
fn attributed_opinions_never_change_proof() -> TestResult {
    let mut v: Value = serde_json::from_str(NOTES)?;
    let before: Value = serde_json::from_str(INPUTS)?;
    let report = run(&v)?;
    let plain = run(&before)?;
    for k in ["plan", "plan_id", "coverage", "inputs", "checks"] {
        assert_eq!(report[k], plain[k]);
    }
    assert_eq!(report["commentary"]["notes"].as_object().ok_or("notes")?.len(), 2);
    let conflict = &report["commentary"]["disagreements"][0];
    assert_eq!(conflict["control"], "BUILD");
    assert_eq!(conflict["notes"].as_array().ok_or("references")?.len(), 2);
    v["notes"].as_array_mut().ok_or("notes")?.reverse();
    assert_eq!(report, run(&v)?);
    v["notes"][1]["evidence"] = json!("2".repeat(64));
    assert_eq!(run(&v)?["commentary"]["disagreements"], json!([]));
    v["notes"][1]["evidence"] = json!("9".repeat(64));
    assert!(reject(&v)?.contains("unknown review note reference"));
    Ok(())
}

#[test]
fn notes_are_bounded_redacted_and_plan_specific() -> TestResult {
    let mut v: Value = serde_json::from_str(NOTES)?;
    v["notes"][0]["rationale"] = json!("password=private-sentinel");
    let report = run(&v)?;
    assert!(!report.to_string().contains("private-sentinel"));
    let mut other = v.clone();
    other["revision"] = json!("b".repeat(40));
    reject(&other)?;
    v["notes"][1] = v["notes"][0].clone();
    assert!(reject(&v)?.contains("duplicate review note"));
    v["notes"][0]["rationale"] = json!("a".repeat(513));
    reject(&v)?;
    Ok(())
}

const STOPPED: &str = include_str!("../fixtures/controls/stopped.json");
#[test]
fn stop_replay_pins_unanswered_questions() -> TestResult {
    let mut v: Value = serde_json::from_str(STOPPED)?;
    let stopped = run(&v)?;
    let state = &stopped["session"];
    assert_eq!(state["state"], "ended_with_gaps");
    assert_eq!(state["outstanding"]["BUILD"], "missing applicable citation");
    assert_eq!(state["disputed"], json!(["BUILD"]));
    let repeated = v["stops"][0].clone();
    v["stops"].as_array_mut().ok_or("notices")?.push(repeated);
    assert_eq!(run(&v)?, stopped);
    v["stops"][1]["reason"] = json!("timeout");
    assert!(reject(&v)?.contains("conflicting stop"));
    v["stops"].as_array_mut().ok_or("notices")?.pop();
    v["notes"] = json!([]);
    assert!(reject(&v)?.contains("stale stop"));
    Ok(())
}

#[test]
fn interruption_timeout_and_absent_notice_do_not_complete_work() -> TestResult {
    let mut v: Value = serde_json::from_str(STOPPED)?;
    let mut missing = v.clone();
    missing["stops"] = json!([]);
    let unfinished = run(&missing)?;
    assert!(unfinished["session"]["checkpoint"].is_null());
    assert_eq!(unfinished["session"]["state"], "unfinished");
    assert_eq!(run(&missing)?, unfinished);
    for (reason, label) in [("interrupted", "interrupted"), ("timeout", "timed_out")] {
        v["stops"][0]["reason"] = json!(reason);
        let stopped = run(&v)?;
        assert_eq!(stopped["session"]["state"], label);
        assert_eq!(stopped["session"]["revision"], unfinished["session"]["revision"]);
        assert_eq!(stopped["coverage"], unfinished["coverage"]);
        assert_eq!(stopped["session"]["checkpoint"]["notice"], v["stops"][0]);
    }
    Ok(())
}

const REMEDIATION: &str = include_str!("../fixtures/controls/remediation.json");
const VERIFIER: &str = include_str!("../fixtures/controls/verifier.pub");

fn verify_case(input: &Value, ok: bool) -> TestResult<String> {
    invoke(&input.to_string(), &["--fixture", "--issuer-key", VERIFIER.trim()], ok)
}
#[test]
fn self_review_is_not_confirmation_and_later_failure_reopens() -> TestResult {
    let full: Value = serde_json::from_str(REMEDIATION)?;
    let case = full["remediation"]["decisions"][0]["claim"]["case_id"].as_str().ok_or("case")?;
    for (count, expected) in [
        "missing_independent_confirmation",
        "missing_independent_confirmation",
        "independently_confirmed",
        "reopened",
    ]
    .iter()
    .enumerate()
    {
        let mut v = full.clone();
        v["remediation"]["decisions"].as_array_mut().ok_or("records")?.truncate(count);
        let result: Value = serde_json::from_str(&verify_case(&v, true)?)?;
        let review = &result["remediation"];
        assert_eq!(review["cases"][case]["observation"]["source_status"], "closed");
        assert_eq!(review["events"], full["remediation"]["review"]["events"]);
        assert_eq!(review["decisions"][case], *expected);
        assert_eq!(review["history"].as_array().ok_or("history")?.len(), count);
        assert_eq!(result["session"]["open_cases"], if count == 2 { 1 } else { 2 });
        if count == 3 {
            assert_eq!(review["history"][1]["disposition"], "independently_confirmed");
            assert_eq!(review["history"][2]["claim"]["parent"], review["history"][1]["id"]);
            assert_eq!(review["history"][2]["claim"]["result"], "failed");
        }
    }
    Ok(())
}

#[test]
fn signed_wrong_revision_and_tampered_receipts_are_rejected() -> TestResult {
    let bad: Value =
        serde_json::from_str(include_str!("../fixtures/controls/wrong-revision.json"))?;
    let original: Value = serde_json::from_str(REMEDIATION)?;
    let mut v = original.clone();
    v["remediation"]["decisions"] = json!([bad]);
    assert!(verify_case(&v, false)?.contains("outside accepted change"));
    assert!(reject(&original)?.contains("trusted signature"));
    let mut v = original.clone();
    v["remediation"]["decisions"][2]["claim"]["result"] = json!("passed");
    assert!(verify_case(&v, false)?.contains("trusted signature"));
    let mut v = original.clone();
    v["remediation"]["decisions"].as_array_mut().ok_or("records")?.remove(1);
    verify_case(&v, false)?;
    let mut v = original;
    v["engagement_id"] = json!("9a50d5fd-000a-42b2-bcb7-950b4cea9195");
    verify_case(&v, false)?;
    Ok(())
}

const INVENTORY: &str = include_str!("../fixtures/controls/inventory.json");

fn compare_html(v: &Value, issuer: Option<&str>) -> TestResult<String> {
    let mut args = vec!["--fixture"];
    if let Some(key) = issuer {
        args.extend(["--issuer-key", key.trim()]);
    }
    let expected: Value = serde_json::from_str(&invoke(&v.to_string(), &args, true)?)?;
    args.extend(["--output", "html"]);
    let html = invoke(&v.to_string(), &args, true)?;
    let dom = scraper::Html::parse_document(&html);
    let selector = scraper::Selector::parse("pre#record").map_err(|_| "record selector")?;
    let raw = dom.select(&selector).next().ok_or("missing review")?.text().collect::<String>();
    assert_eq!(serde_json::from_str::<Value>(&raw)?, expected);
    let active = scraper::Selector::parse(
        "script, link, img, iframe, object, form, [src], [onload], a:not([href^='#'])",
    )
    .map_err(|_| "active selector")?;
    assert!(dom.select(&active).next().is_none());
    assert!(html.contains("default-src 'none'"));
    Ok(html)
}

#[test]
fn inventory_counts_do_not_certify_a_release() -> TestResult {
    let mut v: Value = serde_json::from_str(INVENTORY)?;
    let html = compare_html(&v, None)?;
    for n in [12, 7, 2] {
        assert!(html.contains(&format!("{n} recorded entries")));
    }
    assert!(html.contains("Empty export"));
    assert!(html.contains("4 open controls"));
    v["counts"][0]["label"] = json!("<img src='/sentinel'> & </pre>");
    let escaped = compare_html(&v, None)?;
    assert!(escaped.contains("&lt;img"));
    let mut duplicate = v.clone();
    let first = duplicate["counts"][0].clone();
    duplicate["counts"].as_array_mut().ok_or("counts")?.push(first);
    assert!(reject(&duplicate)?.contains("duplicate inventory"));
    v["counts"][0]["packages"] = json!(1000);
    assert!(reject(&v)?.contains("citation"));
    Ok(())
}

#[test]
fn replacements_link_affected_checks_and_leave_unrelated_results_alone() -> TestResult {
    let mut v: Value = serde_json::from_str(CASES)?;
    let prior = "5".repeat(64);
    let current = "7".repeat(64);
    let original = signed(&v)?;
    v["artifacts"]
        .as_array_mut()
        .ok_or("inputs")?
        .push(json!({"kind":"spdx","name":"new","sha256":current}));
    let mut other = v.clone();
    let mut foreign = other["checks"][3].clone();
    foreign["claim"]["build"] = json!("9".repeat(64));
    foreign["claim"]["inventory"] = json!(current);
    foreign["signature"] = Value::Null;
    other["checks"].as_array_mut().ok_or("checks")?.push(foreign);
    other["replacements"] = json!([{"prior":current,"current":prior}]);
    let unchanged = signed(&other)?;
    assert_eq!(unchanged["coverage"]["BUILD"], "verified_pass");
    let excluded = unchanged["replacements"][&current]["checks"][0].as_str().ok_or("link")?;
    assert_eq!(unchanged["checks"][excluded]["decision"], "wrong_build");

    v["replacements"] = json!([{"prior":prior,"current":current}]);
    let new = signed(&v)?;
    assert_eq!(new["checks"], original["checks"]);
    assert_eq!(new["coverage"]["TENANT"], "verified_pass");
    assert_eq!(new["coverage"]["BUILD"], "needs_reassessment");
    let link = new["replacements"][&prior]["checks"][0].as_str().ok_or("missing link")?;
    assert_eq!(original["checks"][link]["claim"]["control"], "BUILD");
    assert!(compare_html(&v, Some(ISSUER))?.contains(&format!("#checks-{link}")));
    v["replacements"].as_array_mut().ok_or("links")?.push(json!({"prior":current,"current":prior}));
    assert!(reject(&v)?.contains("cyclic"));
    v["replacements"] =
        json!([{"prior":prior,"current":current},{"prior":prior,"current":current}]);
    assert!(reject(&v)?.contains("ambiguous"));
    v["replacements"] = json!([{"prior":prior,"current":"1".repeat(64)}]);
    reject(&v)?;
    Ok(())
}

#[test]
fn exported_review_preserves_conflicts_and_decision_history() -> TestResult {
    let mut v: Value = serde_json::from_str(CASES)?;
    let mut failed = v["checks"][0].clone();
    failed["claim"]["summary"] = json!("failed");
    failed["signature"] = Value::Null;
    v["checks"].as_array_mut().ok_or("checks")?.push(failed);
    let html = compare_html(&v, Some(ISSUER))?;
    assert!(html.contains("conflict"));
    let history: Value = serde_json::from_str(REMEDIATION)?;
    assert!(compare_html(&history, Some(VERIFIER))?.contains("reopened"));
    let mut v: Value = serde_json::from_str(NOTES)?;
    v["artifacts"]
        .as_array_mut()
        .ok_or("inputs")?
        .push(json!({"name":"new","kind":"spdx","sha256":"9".repeat(64)}));
    v["replacements"] = json!([{"prior":"1".repeat(64),"current":"9".repeat(64)}]);
    let html = compare_html(&v, None)?;
    assert!(html.contains("Unresolved disagreement"));
    assert!(html.contains("#notes-"));
    Ok(())
}

#[test]
fn coordinator_orders_evidence_and_preserves_gaps() -> TestResult {
    let mut v: Value = serde_json::from_str(INVENTORY)?;
    let before = run(&v)?;
    let flow = &before["workflow"];
    assert_eq!(flow["decision"], "awaiting_evidence");
    assert_eq!(flow["inventory"].as_array().ok_or("steps")?.len(), 3);
    assert_eq!(flow["next"], "supply_proof");
    for key in ["artifacts", "controls", "counts"] {
        v[key].as_array_mut().ok_or("rows")?.reverse();
    }
    assert_eq!(&run(&v)?["workflow"], flow);
    v["counts"].as_array_mut().ok_or("counts")?.pop();
    assert_eq!(run(&v)?["workflow"]["next"], "supply_inventory_citation");
    let stopped: Value = serde_json::from_str(include_str!("../fixtures/controls/stopped.json"))?;
    assert_eq!(run(&stopped)?["workflow"]["decision"], "ended_with_gaps");
    let cases: Value = serde_json::from_str(CASES)?;
    assert_eq!(signed(&cases)?["workflow"]["next"], "review_failure");
    let mut excluded = example()?;
    excluded["controls"] = json!([{"id":"TENANT","exclude":"single_tenant"}]);
    assert_eq!(run(&excluded)?["workflow"]["next"], "confirm_applicable_controls");
    Ok(())
}

#[test]
fn daybreak_history_is_scoped_and_never_certifies_a_control() -> TestResult {
    let mut v: Value = serde_json::from_str(INVENTORY)?;
    let collection = json!({
        "repository":v["project"],"revision":v["revision"], "repository_id_sha256":"1".repeat(64),
        "history_sha256":"2".repeat(64),"findings_sha256":"3".repeat(64),
        "findings_total":0, "outside_revision":0, "next_cursor":null,
        "repository_scans":[],"commit_scans":[]
    });
    v["remediation"]["collection"] = collection;
    assert_eq!(run(&v)?["workflow"]["history"], "no_visible_runs");
    let row = json!({"revision":v["revision"],"id_sha256":"4".repeat(64),"status":"completed"});
    for (status, state) in [
        ("failed", "no_completed_run"),
        ("running", "pending_or_unknown"),
        ("completed", "completed_runs"),
    ] {
        v["remediation"]["collection"]["repository_scans"] = json!([row]);
        v["remediation"]["collection"]["repository_scans"][0]["status"] = json!(status);
        assert_eq!(run(&v)?["workflow"]["history"], state);
        assert!(compare_html(&v, None)?.contains("4 open controls"));
    }
    v["remediation"]["collection"]["repository_scans"][0]["revision"] = json!("b".repeat(40));
    assert_eq!(run(&v)?["workflow"]["history"], "no_matching_revision");
    v["remediation"]["collection"]["commit_scans"] = json!([row]);
    assert!(reject(&v)?.contains("duplicate history"));
    v["remediation"]["collection"]["commit_scans"] = json!([]);
    for (k, value) in [
        ("repository", json!("other/project")),
        ("revision", json!("b".repeat(40))),
        ("next_cursor", json!("more")),
        ("findings_total", json!(2)),
        ("outside_revision", json!(1)),
    ] {
        let mut bad = v.clone();
        bad["remediation"]["collection"][k] = value;
        reject(&bad)?;
    }
    v["remediation"]["collection"].as_object_mut().ok_or("history")?.remove("next_cursor");
    reject(&v)?;
    Ok(())
}

#[cfg(unix)]
mod host {
    use super::{example, run, Command, TestResult};
    use serde_json::{json, Value};
    use std::fs;
    use std::path::Path;
    const SESSION: &str = "b72abe58-b6aa-45f8-8bef-8055b07c0413";

    fn call(root: &Path, args: &[&str], input: &Value, ok: bool) -> TestResult<Value> {
        let out = Command::cargo_bin("scorchkit")?
            .current_dir(root)
            .args(args)
            .write_stdin(input.to_string())
            .output()?;
        assert_eq!(out.status.success(), ok, "{}", String::from_utf8_lossy(&out.stderr));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("private-sentinel"));
        if ok {
            Ok(serde_json::from_slice(&out.stdout)?)
        } else {
            assert!(out.stdout.is_empty());
            Ok(Value::Null)
        }
    }

    fn bind(root: &Path, action: &str, input: &Value, ok: bool) -> TestResult<Value> {
        let plan = run(input)?;
        call(
            root,
            &[
                "review-controls",
                "--fixture",
                "--expect-plan",
                plan["plan_id"].as_str().ok_or("plan")?,
                action,
                SESSION,
            ],
            input,
            ok,
        )
    }

    fn event(root: &Path, name: &str, session: &str, ok: bool) -> TestResult<Value> {
        let notice = json!({"cwd":root,"session_id":session,"turn_id":"one","hook_event_name":name,
            "last_assistant_message":"private-sentinel","stop_hook_active":true});
        call(root, &["review-hook", "--project", root.to_str().ok_or("root")?], &notice, ok)
    }

    #[test]
    fn callbacks_are_opt_in_and_replay_once_across_processes() -> TestResult {
        let dir = tempfile::tempdir()?;
        let root = &dir.path().canonicalize()?;
        let config = call(root, &["review-hook", "--print-config"], &Value::Null, true)?;
        for name in ["Stop", "Interrupt", "SubagentStop"] {
            assert!(config["hooks"][name][0]["hooks"][0]["command"]
                .as_str()
                .ok_or("cmd")?
                .contains("review-hook --project"));
        }
        let mut input = example()?;
        assert_eq!(event(root, "Stop", SESSION, true)?, json!({}));
        assert!(!root.join(".scorchkit-stops").exists());
        bind(root, "--resume-session", &input, false)?;
        let first = bind(root, "--arm-session", &input, true)?;
        assert_eq!(first["host"]["terminal"], false);
        event(root, "Interrupt", "36874fef-748c-4765-878f-4249bc1b8496", true)?;
        event(root, "SubagentStop", SESSION, true)?;
        let child = bind(root, "--resume-session", &input, true)?;
        assert_eq!(child["host"]["child_observed"], true);
        assert_eq!(child["session"], first["session"]);
        event(root, "Stop", SESSION, true)?;
        let done = bind(root, "--resume-session", &input, true)?;
        assert_eq!(done["session"]["state"], "ended_with_gaps");
        assert_eq!(done["session"]["revision"], first["session"]["revision"]);
        event(root, "Stop", SESSION, true)?;
        event(root, "Interrupt", SESSION, false)?;
        assert_eq!(bind(root, "--arm-session", &input, true)?, done);
        let file = root
            .join(".scorchkit-stops")
            .join(done["host"]["session_sha256"].as_str().ok_or("pin")?);
        let saved = fs::read_to_string(file)?;
        assert!(!saved.contains("private-sentinel"));
        assert!(!saved.contains(SESSION));
        input["artifacts"] = json!([{"name":"new","kind":"other","sha256":"4".repeat(64)}]);
        bind(root, "--resume-session", &input, false)?;
        Ok(())
    }

    #[test]
    fn interruptions_expiry_and_private_storage_fail_closed() -> TestResult {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir()?;
        let root = &dir.path().canonicalize()?;
        let input = example()?;
        let path = root.join(".scorchkit-stops");
        let outside = tempfile::tempdir()?;
        symlink(outside.path(), &path)?;
        bind(root, "--arm-session", &input, false)?;
        assert_eq!(fs::read_dir(outside.path())?.count(), 0);
        fs::remove_file(&path)?;
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        bind(root, "--arm-session", &input, false)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        let report = bind(root, "--arm-session", &input, true)?;
        let pin = path.join(report["host"]["session_sha256"].as_str().ok_or("pin")?);
        let mut saved: Value = serde_json::from_slice(&fs::read(&pin)?)?;
        event(root, "Interrupt", SESSION, true)?;
        assert_eq!(
            bind(root, "--resume-session", &input, true)?["workflow"]["decision"],
            "interrupted"
        );
        saved["registered_at"] = json!(1);
        saved["expires_at"] = json!(3601);
        fs::write(&pin, serde_json::to_vec(&saved)?)?;
        assert_eq!(bind(root, "--resume-session", &input, true)?["session"]["state"], "timed_out");
        fs::remove_file(&pin)?;
        symlink(outside.path(), &pin)?;
        event(root, "Stop", SESSION, false)?;
        Ok(())
    }
}

//! End-to-end offline review through the same pipe an operator uses.

use assert_cmd::Command;
use scorchkit_core::exploration::{
    ExplorationLedger, InvestigationRun, EXPLORATION_LEDGER_SCHEMA_V1,
};
use serde_json::{json, Value};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SAMPLE: &str = include_str!("../fixtures/reviews/daybreak.json");
const REV: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FIX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Use the same saved-review CLI for the original bytes in remediation scenarios.
pub fn invoke(input: &str, extra: &[&str], success: bool) -> TestResult<String> {
    let mut cmd = Command::cargo_bin("scorchkit")?;
    let output = cmd
        .env_clear()
        .envs(std::env::vars_os().filter(|(name, _)| name == "LLVM_PROFILE_FILE"))
        .args(["review-findings", "--repository", "sample/checkout", "--revision", REV])
        .args(extra)
        .write_stdin(input.as_bytes())
        .output()?;
    assert_eq!(output.status.success(), success, "{}", String::from_utf8_lossy(&output.stderr));
    if success {
        assert!(output.stderr.is_empty());
        Ok(String::from_utf8(output.stdout)?)
    } else {
        assert!(output.stdout.is_empty());
        let err = String::from_utf8(output.stderr)?;
        assert!(!err.contains("private-sentinel"));
        Ok(err)
    }
}

fn load(input: &Value) -> TestResult<Value> {
    Ok(serde_json::from_str(&invoke(&input.to_string(), &["--fixture"], true)?)?)
}

fn refuse(input: &Value) -> TestResult<String> {
    invoke(&input.to_string(), &["--fixture"], false)
}

fn append(doc: &mut Value, report: &Value, id: &str, token: &str, decision: &Value) -> TestResult {
    doc["events"].as_array_mut().ok_or("events")?.push(json!({
        "parent":report["head"],"case_id":id,"reviewer_sha256":"9".repeat(64),
        "evidence_sha256":token.repeat(64),"decision":decision
    }));
    Ok(())
}

fn check(id: &str, change: &Value, result: &str, token: &str) -> Value {
    let receipt =
        json!(["scorchkit.check/v1", id, FIX, change, result, token.repeat(64)]).to_string();
    json!({"kind":"verify","revision":FIX,"change":change,"result":result,
           "receipt_sha256":scorchkit_core::sha256_hex(receipt.as_bytes())})
}

fn high(report: &Value) -> TestResult<String> {
    Ok(report["cases"]
        .as_object()
        .ok_or("cases")?
        .iter()
        .find(|(_, v)| v["observation"]["severity"] == "high")
        .ok_or("high case")?
        .0
        .clone())
}

#[test]
fn saved_findings_are_external_and_replayable() -> TestResult {
    let mut doc: Value = serde_json::from_str(SAMPLE).unwrap();
    let start = load(&doc)?;
    let id = high(&start)?;
    assert_eq!(start["cases"][&id]["observation"]["source_status"], "closed");
    assert_eq!(start["cases"][&id]["state"], "needs_triage");
    assert!(!start.to_string().contains("demo-one"));
    assert_eq!(start["run"]["task"]["purpose"]["kind"], "finding_review");
    doc["items"].as_array_mut().unwrap().reverse();
    assert_eq!(start, load(&doc)?);
    append(&mut doc, &start, &id, "3", &json!({"kind":"request_context"}))?;
    let context = load(&doc)?;
    assert_eq!(context["cases"][&id]["state"], "needs_context");
    append(&mut doc, &context, &id, "4", &json!({"kind":"confirm"}))?;
    let triage = load(&doc)?;
    assert_eq!(triage["cases"][&id]["state"], "needs_remediation");
    append(&mut doc, &triage, &id, "5", &json!({"kind":"remediate","revision":FIX}))?;
    let changed = load(&doc)?;
    assert_eq!(changed["cases"][&id]["state"], "needs_verification");
    assert_eq!(changed["checks_passed"], 0);
    let head = &changed["head"];
    append(&mut doc, &changed, &id, "6", &check(&id, head, "passed", "6"))?;
    let checked = load(&doc)?;
    assert_eq!(checked["checks_passed"], 1);
    assert_eq!(checked["cases"][&id]["state"], "check_passed");
    assert_eq!(checked["ledger"]["coverage"]["state"], "incomplete");
    let ledger = ExplorationLedger::from_json_bytes(
        &serde_json::to_vec(&checked["ledger"]).unwrap(),
        EXPLORATION_LEDGER_SCHEMA_V1,
        checked["ledger"]["identity"].as_str().unwrap(),
    )
    .unwrap();
    let run = InvestigationRun::from_json_bytes(
        &serde_json::to_vec(&checked["run"]).unwrap(),
        checked["run_digest"].as_str().unwrap(),
        &ledger,
    )
    .unwrap();
    assert_eq!(run.task().run_id, start["head"]);
    let pin = checked["head"].as_str().unwrap();
    let args = ["--fixture", "--expect", pin];
    assert_eq!(
        serde_json::from_str::<Value>(&invoke(&doc.to_string(), &args, true)?).unwrap(),
        checked
    );
    append(&mut doc, &checked, &id, "7", &check(&id, head, "failed", "7"))?;
    let failed = load(&doc)?;
    assert_eq!(failed["cases"][&id]["state"], "check_failed");
    assert_eq!(failed["checks_passed"], 0);
    let summary = &failed["reconciliation"];
    assert_eq!(summary["failed_checks"], 1);
    assert_eq!(summary["cases_needing_action"], 2);
    assert_eq!(summary["by_case"][&id], json!({"expected":1,"received":1,"accepted":0}));
    assert_eq!(summary["current_check_claims"], json!({"expected":2,"received":1,"accepted":0}));
    assert!(invoke(&doc.to_string(), &args, false)?.contains("digest mismatch"));
    let text = invoke(&doc.to_string(), &["--fixture", "--output", "terminal"], true)?;
    assert!(text.contains("SYNTHETIC FIXTURE") && text.contains("check failed"));
    append(&mut doc, &failed, &id, "8", &json!({"kind":"remediate","revision":FIX}))?;
    assert!(refuse(&doc)?.contains("new full revision"));
    doc["events"][5]["decision"]["revision"] = json!("c".repeat(40));
    let again = load(&doc)?;
    assert!(again["cases"][&id]["verification"].is_null());
    assert_eq!(again["reconciliation"]["by_case"][&id]["received"], 0);
    assert_eq!(again["reconciliation"]["failed_checks"], 0);
    assert_eq!(again["events"].as_array().unwrap().len(), 6);
    Ok(())
}

#[test]
fn invalid_or_mixed_claims_never_advance() -> TestResult {
    let mut doc: Value = serde_json::from_str(SAMPLE).unwrap();
    let start = load(&doc)?;
    let id = high(&start)?;
    append(&mut doc, &start, &id, "3", &json!({"kind":"remediate","revision":FIX}))?;
    assert!(refuse(&doc)?.contains("order"));
    doc["events"][0]["decision"] = json!({"kind":"confirm"});
    let confirmed = load(&doc)?;
    append(&mut doc, &confirmed, &id, "4", &json!({"kind":"remediate","revision":FIX}))?;
    let change = load(&doc)?;
    append(&mut doc, &change, &id, "5", &check(&id, &change["head"], "failed", "5"))?;
    let _ = load(&doc)?;
    for (pointer, value) in [
        ("/events/2/decision/result", json!("passed")),
        ("/events/2/decision/revision", json!(REV)),
        ("/events/2/decision/change", confirmed["head"].clone()),
        ("/events/2/evidence_sha256", json!("1".repeat(64))),
        ("/events/1/case_id", json!("f".repeat(64))),
        ("/events/1/parent", start["head"].clone()),
        ("/events/0/reviewer_sha256", json!("not-a-digest")),
        ("/items/0/status", json!("new")),
        ("/engagement_id", json!("dc43cc8f-73d5-432c-acf3-b799d66a61b3")),
    ] {
        let mut bad = doc.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        refuse(&bad)?;
    }
    Ok(())
}

#[test]
fn empty_and_incomplete_saved_exports_remain_distinct() -> TestResult {
    let doc: Value = serde_json::from_str(SAMPLE).unwrap();
    for (pointer, value) in [
        ("/items/1/id", doc["items"][0]["id"].clone()),
        ("/items/0/repository", json!("sample/other")),
        ("/items/0/revision", json!(FIX)),
        ("/items/0/evidence_sha256", json!("0".repeat(64))),
        ("/items/0/status", json!("private-sentinel")),
        ("/repository", json!("sample/other")),
        ("/revision", json!(FIX)),
        ("/results_pending", json!(true)),
        ("/results_pending", Value::Null),
        ("/offset", json!(1)),
        ("/next_cursor", json!("private-sentinel")),
        ("/total", json!(12)),
        ("/fixture", json!(false)),
        ("/schema", json!("private-sentinel")),
    ] {
        let mut bad = doc.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        refuse(&bad)?;
    }
    for field in ["next_cursor", "results_pending"] {
        let mut omitted = doc.clone();
        omitted.as_object_mut().ok_or("document")?.remove(field);
        refuse(&omitted)?;
    }
    let mut empty = doc;
    empty["items"] = json!([]);
    empty["total"] = json!(0);
    empty["fixture"] = json!(false);
    let text = invoke(&empty.to_string(), &["--output", "terminal"], true)?;
    assert!(text.contains("No saved findings") && text.contains("unknown"));
    let json: Value = serde_json::from_str(&invoke(&empty.to_string(), &[], true)?).unwrap();
    assert_eq!(json["ledger"]["coverage"]["state"], "incomplete");
    assert_eq!(json["checks_passed"], 0);
    assert_eq!(json["reconciliation"]["independent_unexamined"], 1);
    assert_eq!(
        json["reconciliation"]["source_records"],
        json!({"expected":0,"received":0,"accepted":0})
    );
    assert_eq!(json["reconciliation"]["by_case"], json!({}));
    empty["results_pending"] = Value::Null;
    let pending = invoke(&empty.to_string(), &["--output", "terminal"], true)?;
    assert!(pending.contains("Processing status"));
    empty["private-sentinel"] = json!("do not reflect");
    invoke(&empty.to_string(), &[], false)?;
    invoke(&SAMPLE.replacen('{', "{\"fixture\":false,", 1), &["--fixture"], false)?;
    invoke(SAMPLE, &["--fixture", "--output", "sarif"], false)?;
    assert!(invoke(&" ".repeat(524_289), &[], false)?.contains("input limit"));
    Ok(())
}
#[test]
fn documented_review_replays_with_one_open_case() -> TestResult {
    let fixture = include_str!("../fixtures/reviews/checked.json");
    let report: Value = serde_json::from_str(&invoke(
        fixture,
        &[
            "--fixture",
            "--expect",
            "c13c1ad6d8467f863a0c15a87a5468f1f95f82666d2976111c6e787c15b9be13",
        ],
        true,
    )?)?;
    assert_eq!(report["checks_passed"], 1);
    let summary = &report["reconciliation"];
    assert_eq!(summary["decisions_replayed"], 5);
    assert_eq!(summary["cases_needing_action"], 1);
    assert_eq!(summary["context_requests"], 1);
    assert_eq!(summary["independent_unexamined"], 3);
    assert_eq!(summary["source_records"], json!({"expected":2,"received":2,"accepted":2}));
    assert_eq!(summary["current_check_claims"], json!({"expected":2,"received":1,"accepted":1}));
    for (id, case) in report["cases"].as_object().ok_or("cases")? {
        let claim = usize::from(case["state"] == "check_passed");
        assert_eq!(summary["by_case"][id], json!({"expected":1,"received":claim,"accepted":claim}));
    }
    let text = invoke(fixture, &["--fixture", "--output", "terminal"], true)?;
    assert!(text.contains("2 expected · 2 received · 2 accepted · distinct evidence digests 2"));
    assert!(
        text.contains("decisions 5 · cases needing action 1 (awaiting context 1, failed checks 0)")
    );
    assert!(text.contains("Current check claims · 2 expected · 1 received · reported passes 1"));
    assert!(text.contains("unexamined requirements 3"));
    assert!(report["cases"]
        .as_object()
        .ok_or("cases")?
        .values()
        .any(|case| case["state"] == "needs_context"));
    assert!(report["events"].as_array().is_some_and(|events| events.len() == 5));
    let mut bad: Value = serde_json::from_str(fixture)?;
    bad["items"] = Value::Array(vec![bad["items"][0].clone(); 129]);
    bad["total"] = json!(129);
    assert!(refuse(&bad)?.contains("entry limit"));
    let mut excess: Value = serde_json::from_str(fixture)?;
    excess["events"] = Value::Array(vec![excess["events"][0].clone(); 513]);
    assert!(refuse(&excess)?.contains("entry limit"));
    Ok(())
}

#[test]
fn two_saved_cases_can_share_one_observation_without_supplying_proof() -> TestResult {
    let mut input: Value = serde_json::from_str(SAMPLE)?;
    input["items"][1]["evidence_sha256"] = input["items"][0]["evidence_sha256"].clone();
    let result = load(&input)?;
    let summary = &result["reconciliation"];
    assert_eq!(summary["source_records"]["accepted"], 2);
    assert_eq!(summary["distinct_source_digests"], 1);
    assert_eq!(summary["cases_needing_action"], 2);
    assert_eq!(summary["independent_unexamined"], 3);
    input["items"].as_array_mut().ok_or("items")?.pop();
    assert!(refuse(&input)?.contains("incomplete export"));
    Ok(())
}

#[test]
fn saved_findings_preserve_historical_origin_and_separate_new_pins() -> TestResult {
    let mut input: Value = serde_json::from_str(SAMPLE)?;
    let legacy = load(&input)?;
    assert_eq!(legacy["scope"]["origin"], "daybreak");
    input["schema"] = json!("scorchkit.saved-findings/v1");
    let current = load(&input)?;
    assert_eq!(current["scope"]["origin"], "saved");
    assert_ne!(current["head"], legacy["head"]);
    let summary = |report: &Value| -> TestResult<Value> {
        let mut totals = report["reconciliation"].clone();
        let cases = totals["by_case"].as_object().ok_or("case counts")?;
        assert_eq!(cases.len(), 2);
        for counts in cases.values() {
            assert_eq!(counts, &json!({"expected":1,"received":0,"accepted":0}));
        }
        totals["by_case"] = json!(cases.len());
        Ok(totals)
    };
    assert_ne!(current["reconciliation"]["by_case"], legacy["reconciliation"]["by_case"]);
    assert_eq!(summary(&current)?, summary(&legacy)?);
    assert_eq!(load(&input)?, current);
    input["schema"] = json!("scorchkit.saved-findings/v2");
    assert!(refuse(&input)?.contains("invalid schema"));
    Ok(())
}

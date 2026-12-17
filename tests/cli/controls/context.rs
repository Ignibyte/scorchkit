//! Public private-export, retention and dated local context scenarios.
use super::{
    compare_html, invoke, opinions,
    provenance::{checked, signer},
    reject, run, TestResult, INVENTORY, NOTES, PANEL,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::signature::KeyPair;
use scorchkit_core::{canonical_json_sha256, sha256_hex};
use serde_json::{json, Value};

fn safe_text(doc: &Value) -> TestResult<Value> {
    let report = run(doc)?;
    let json = report.to_string();
    let html = compare_html(doc, None)?;
    for unsafe_text in [
        "Ωmega",
        "synthé",
        "/Users/",
        "private-sentinel",
        "%2Ftmp",
        "%CE%A9",
        "tests/browser",
        "私有",
    ] {
        assert!(!json.contains(unsafe_text) && !html.contains(unsafe_text), "marker in exports");
    }
    assert!(json.contains("[REDACTED]") && html.contains("[REDACTED]"));
    Ok(report)
}

#[test]
fn private_review_text_redacts_twice_without_changing_the_safe_record() -> TestResult {
    let mut notes: Value = serde_json::from_str(NOTES)?;
    for raw in [
        "password=Ωmega",
        "token=私有",
        "/Users/Ωmega/file name with spaces",
        "See C:\\Users\\private-sentinel\\synthé",
        "See %2Ftmp%2Fprivate-sentinel",
        "private-sentinel\u{202e}txt",
        "input ∕私有∕synthé",
        "logs/Ωmega/私有",
        "  Authorization: Bearer private-sentinel  ",
    ] {
        notes["notes"][0]["rationale"] = json!(raw);
        let first = safe_text(&notes)?;
        let sanitized = first["commentary"]["notes"]
            .as_object()
            .ok_or("notes")?
            .values()
            .find(|n| n["author_sha256"] == notes["notes"][0]["author_sha256"])
            .ok_or("note")?;
        notes["notes"][0]["rationale"] = sanitized["rationale"].clone();
        assert_eq!(safe_text(&notes)?, first);
    }
    let mut input: Value = serde_json::from_str(INVENTORY)?;
    input["counts"][0]["label"] = json!("Local /Users/Ωmega/Saved plan");
    let first = safe_text(&input)?;
    for row in input["counts"].as_array_mut().ok_or("counts")? {
        let key = row["artifact"].as_str().ok_or("artifact")?;
        row["label"] = first["counts"][key]["label"].clone();
    }
    assert_eq!(safe_text(&input)?, first);
    Ok(())
}

#[test]
fn redaction_covers_superseded_opinions_reasons_and_closing_review() -> TestResult {
    let mut input: Value = serde_json::from_str(PANEL)?;
    let mut replies = opinions(&run(&input)?)?;
    let mut prior = replies.remove(0);
    prior["rationale"] = json!("Private /Users/私有/Ωmega");
    input["panel"]["reassignments"] =
        json!([{"prior":prior,"reason":"path ~/synthé/private-sentinel"}]);
    let pending = safe_text(&input)?;
    let role = prior["control"].as_str().ok_or("role")?;
    replies.push(json!({"control":role,"assignment":pending["panel"]["assignments"][role]["id"],
        "author_sha256":"e".repeat(64),"opinion":"needs_context","rationale":"token=Ωmega"}));
    input["panel"]["replies"] = json!(replies);
    let ready = safe_text(&input)?;
    input["panel"]["closing"] = json!({"assignment":ready["panel"]["closing"]["id"],"author_sha256":"f".repeat(64),
        "summary":"See file:///Users/synthé/private-sentinel"});
    let finished = safe_text(&input)?;
    assert_eq!(finished["handoff"]["closing"], "returned");
    assert_eq!(finished["panel"]["closing"]["response"]["summary"], "See [REDACTED]");
    assert_eq!(finished["observations"]["opinions"], 4);
    Ok(())
}

#[test]
fn retention_holds_on_partial_missing_or_active_inventory_and_never_authorizes_deletion(
) -> TestResult {
    let issuer = signer()?;
    let key = STANDARD.encode(issuer.public_key().as_ref());
    let mut doc = checked(&issuer)?;
    let pin = doc["checks"][0]["claim"]["plan_id"].as_str().ok_or("pin")?.to_owned();
    let args = ["--fixture", "--expect-plan", &pin, "--issuer-key", &key];
    let read = |input: &Value| -> TestResult<Value> {
        Ok(serde_json::from_str(&invoke(&input.to_string(), &args, true)?)?)
    };
    let before = read(&doc)?;
    doc["retention"] = json!({"total":1,"complete":true,
        "other_active_reviews":0,"artifacts":[doc["artifacts"][0]["sha256"]]});
    let active = read(&doc)?;
    assert_eq!(active["retention"]["reasons"], json!(["active_review"]));
    assert_eq!(active["session"], before["session"]);
    doc["stops"] = json!([{"id":"64ad4693-6b63-4199-9233-1f4c67e03a1c",
        "reason":"ended","revision":before["session"]["revision"]}]);
    let eligible = read(&doc)?;
    assert_eq!(eligible["retention"]["state"], "manual_review");
    assert_eq!(eligible["retention"]["deletion_authorized"], false);
    for (key, value, why) in [
        ("total", json!(2), "incomplete_inventory"),
        ("complete", json!(false), "incomplete_inventory"),
        ("artifacts", json!(["d".repeat(64)]), "inventory_mismatch"),
        ("other_active_reviews", json!(1), "other_active_reviews"),
        ("other_active_reviews", Value::Null, "activity_unknown"),
    ] {
        let mut paused = doc.clone();
        paused["retention"][key] = value;
        let hold = read(&paused)?;
        assert_eq!(hold["retention"]["state"], "hold");
        assert_eq!(hold["retention"]["reasons"], json!([why]));
        assert_eq!(hold["retention"]["deletion_authorized"], false);
        assert_eq!(hold["session"], eligible["session"]);
    }
    doc["stops"][0]["reason"] = json!("timeout");
    assert_eq!(read(&doc)?["retention"]["reasons"], json!(["unresolved_review"]));
    doc["retention"]["artifacts"] = json!(["e".repeat(64), "e".repeat(64)]);
    invoke(&doc.to_string(), &args, false)?;
    Ok(())
}

#[test]
fn a_retention_preview_leaves_the_private_directory_unchanged() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut input: Value = serde_json::from_str(INVENTORY)?;
    input["retention"] = json!({"total":3,"artifacts":[],"complete":false});
    let report = safe_text(&input)?;
    assert_eq!(report["retention"]["state"], "hold");
    let page = compare_html(&input, None)?;
    assert!(page.contains("Hold · incomplete_inventory"));
    let file = dir.path().join("record");
    std::fs::write(&file, b"synthetic retained evidence")?;
    let result = assert_cmd::Command::cargo_bin("scorchkit")?
        .env_clear()
        .envs(std::env::vars_os().filter(|(k, _)| k == "LLVM_PROFILE_FILE"))
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .args(["review-controls", "--fixture", "--config", "/nonexistent-sc-fixture.toml"])
        .write_stdin(input.to_string())
        .output()?;
    assert!(result.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&result.stdout)?, report);
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
    assert_eq!(std::fs::read(&file)?, b"synthetic retained evidence");
    Ok(())
}

const ORIGINAL: &str = include_str!("../../fixtures/reviews/daybreak.json");

fn sample() -> TestResult<(Value, String)> {
    let mut doc: Value = serde_json::from_str(INVENTORY)?;
    let mut saved: Value = serde_json::from_str(ORIGINAL)?;
    let record = &doc["counts"][0];
    let package = sha256_hex(b"synthetic@1.0");
    let advisory = sha256_hex(b"local-notice-7");
    let evidence = canonical_json_sha256(&json!([
        "scorchkit.package-match/v1",
        record["artifact"],
        record["citation"],
        package,
        advisory
    ]));
    saved["items"][0]["evidence_sha256"] = json!(evidence);
    doc["remediation"] = json!({"review":saved,"decisions":[]});
    let base = run(&doc)?;
    let case = base["remediation"]["cases"]
        .as_object()
        .ok_or("cases")?
        .iter()
        .find(|(_, c)| c["observation"]["evidence_sha256"] == evidence)
        .ok_or("matched case")?
        .0
        .clone();
    doc["advisory_context"] = json!({"as_of":"2026-12-12T00:00:00Z","matches":[{
        "case_id":case,"artifact":doc["counts"][0]["artifact"],"package_sha256":package,"advisory_sha256":advisory
    }],"snapshots":[]});
    Ok((doc, case))
}

fn bulletin(doc: &Value, date: &str, listed: bool) -> Value {
    json!({"source":"fixture-catalog","published_at":date,"valid_until":"2026-12-15T00:00:00Z",
        "entries":[{"advisory_sha256":doc["advisory_context"]["matches"][0]["advisory_sha256"],"listed":listed}]})
}

#[test]
fn advisory_priority_is_dated_replayable_context_separate_from_case_state() -> TestResult {
    let (mut doc, id) = sample()?;
    let missing = run(&doc)?;
    assert_eq!(missing["advisory_context"]["by_case"][&id]["priority"], "unknown");
    assert_eq!(missing["advisory_context"]["by_case"][&id]["reason"], "missing_snapshot");
    let one = bulletin(&doc, "2026-12-09T10:00:00Z", false);
    let two = bulletin(&doc, "2026-12-11T10:00:00Z", true);
    doc["advisory_context"]["snapshots"] = json!([one]);
    let prior = doc.clone();
    let first = run(&doc)?;
    assert_eq!(first["advisory_context"]["by_case"][&id]["priority"], "baseline");
    doc["advisory_context"]["snapshots"] = json!([one, two]);
    let changed = run(&doc)?;
    let current = &changed["advisory_context"];
    assert_eq!(current["by_case"][&id]["previous"], "baseline");
    assert_eq!(current["by_case"][&id]["priority"], "elevated");
    assert_eq!(current["by_case"][&id]["reason"], "listed");
    assert_eq!(
        current["snapshots"][1]["snapshot_sha256"],
        canonical_json_sha256(&json!(["scorchkit.local-bulletin/v1", two]))
    );
    for key in ["coverage", "checks", "remediation", "plan", "session", "workflow", "observations"]
    {
        assert_eq!(changed[key], missing[key]);
    }
    let html = compare_html(&doc, None)?;
    assert!(html.contains("Previous priority · baseline"));
    assert!(html.contains("Priority · elevated"));
    assert!(html.contains("fixture-catalog"));
    doc["advisory_context"]["as_of"] = json!("2026-12-15T00:00:00Z");
    let expired = run(&doc)?;
    assert_eq!(expired["advisory_context"]["by_case"][&id]["priority"], "unknown");
    assert_eq!(expired["advisory_context"]["by_case"][&id]["reason"], "expired_snapshot");
    doc["advisory_context"]["as_of"] = json!("2026-12-12T00:00:00Z");
    doc["advisory_context"]["snapshots"][1]["entries"] = json!([]);
    let absent = run(&doc)?;
    assert_eq!(absent["advisory_context"]["by_case"][&id]["reason"], "missing_entry");
    assert_eq!(run(&prior)?, first);
    Ok(())
}

#[test]
fn local_context_rejects_unbound_replaced_duplicate_or_future_entries() -> TestResult {
    let (mut doc, _) = sample()?;
    let sheet = bulletin(&doc, "2026-12-11T10:00:00Z", true);
    doc["advisory_context"]["snapshots"] = json!([sheet]);
    for (key, value) in [
        ("case_id", json!("d".repeat(64))),
        ("artifact", json!("2".repeat(64))),
        ("package_sha256", json!("a".repeat(64))),
        ("advisory_sha256", json!("f".repeat(64))),
    ] {
        let mut changed = doc.clone();
        changed["advisory_context"]["matches"][0][key] = value;
        reject(&changed)?;
    }
    let mut replaced = doc.clone();
    replaced["artifacts"].as_array_mut().ok_or("records")?.push(json!({
        "kind":"cargo_lock","name":"revised.lock","sha256":"f".repeat(64)
    }));
    replaced["replacements"] = json!([{"prior":"1".repeat(64),"current":"f".repeat(64)}]);
    assert!(reject(&replaced)?.contains("current counted inventory"));
    let mut repeated = sheet.clone();
    repeated["entries"] = json!([sheet["entries"][0], sheet["entries"][0]]);
    for records in [json!([repeated]), json!([sheet, sheet]), json!([sheet, sheet, sheet])] {
        doc["advisory_context"]["snapshots"] = records;
        reject(&doc)?;
    }
    doc["advisory_context"]["snapshots"] = json!([sheet]);
    doc["advisory_context"]["as_of"] = json!("2026-12-09T10:00:00Z");
    reject(&doc)?;
    Ok(())
}

#[test]
fn documented_context_packet_matches_its_saved_evidence_and_holds_cleanup() -> TestResult {
    let mut packet: Value =
        serde_json::from_str(include_str!("../../fixtures/controls/context.json"))?;
    let output = safe_text(&packet)?;
    let key = packet["advisory_context"]["matches"][0]["case_id"].as_str().ok_or("case")?;
    let row = &output["advisory_context"]["by_case"][key];
    assert_eq!(
        row["match_sha256"],
        output["remediation"]["cases"][key]["observation"]["evidence_sha256"]
    );
    assert_eq!(row["previous"], "baseline");
    assert_eq!(row["priority"], "elevated");
    assert_eq!(
        output["retention"]["reasons"],
        json!(["active_review", "incomplete_inventory", "inventory_mismatch"])
    );
    packet.as_object_mut().ok_or("request")?.remove("advisory_context");
    assert_eq!(run(&packet)?["remediation"], output["remediation"]);
    let mut empty = super::example()?;
    empty["retention"] = json!({"total":0,"complete":true,"artifacts":[],"other_active_reviews":0});
    assert_eq!(run(&empty)?["retention"]["reasons"], json!(["active_review", "empty_inventory"]));
    Ok(())
}

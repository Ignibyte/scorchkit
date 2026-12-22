//! Public offline command, ephemeral owner approvals and the same fictional repair issuer.
use super::super::run;
use super::{signer, Review, TestResult};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::signature::{Ed25519KeyPair, KeyPair};
use scorchkit_core::{canonical_json_sha256, sha256_hex};
use serde_json::{json, Value};
use std::io::{Seek, Write};
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> TestResult<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn confirm(key: &Ed25519KeyPair, message: &str) -> String {
    STANDARD.encode(key.sign(message.as_bytes()))
}

fn scope(key: &Ed25519KeyPair, data: &[u8], until: u64) -> Vec<String> {
    let pin = sha256_hex(data);
    let signature = confirm(key, &format!("scorchkit.pilot-scope/v1:fixture:{pin}:{until}"));
    vec![
        "--fixture".into(),
        "--owner-key".into(),
        STANDARD.encode(key.public_key().as_ref()),
        "--expect-set".into(),
        pin,
        "--until".into(),
        until.to_string(),
        "--approve-scope".into(),
        signature,
    ]
}

fn invoke(data: &str, args: &[String], ok: bool) -> TestResult<Value> {
    let mut source = tempfile::tempfile()?;
    source.write_all(data.as_bytes())?;
    source.rewind()?;
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_scorchkit"))
        .args(["review-pilot", "--config", "/nonexistent-sc-fixture.toml"])
        .args(args)
        .stdin(Stdio::from(source))
        .output()?;
    let err = String::from_utf8(result.stderr)?;
    assert_eq!(result.status.success(), ok, "{err}");
    if !ok {
        assert!(result.stdout.is_empty());
        assert!(!err.contains("private-sentinel"));
        assert!(err.contains("operation=pilot decision=denied input_read=true"), "{err}");
        return Ok(Value::Null);
    }
    assert!(err.is_empty());
    let out = String::from_utf8(result.stdout)?;
    for secret in [
        "sample/checkout",
        "private-sentinel",
        "commit:demo",
        "author_sha256",
        "signature",
        "document_base64",
        "server_state",
        "client_state",
    ] {
        assert!(!out.contains(secret));
    }
    let result: Value = serde_json::from_str(&out)?;
    for boundary in ["local_use", "live_manager", "distribution"] {
        assert_eq!(result["rollout"][boundary]["decision"], "hold");
        assert!(result["rollout"][boundary]["requires"].as_array().is_some_and(|r| !r.is_empty()));
    }
    assert_eq!(result["rollout"]["authorized"], false);
    Ok(result)
}

fn current() -> TestResult<Value> {
    let data = include_str!("../../fixtures/controls/cases.json");
    let doc: Value = serde_json::from_str(data)?;
    Ok(json!({"schema":"scorchkit.pilot/v1","fixture":true,
        "deployment_sha256":"c".repeat(64),"environment_sha256":"d".repeat(64),
        "captured_at":now()?,"retain_until":now()?+86400,"recipients":["e".repeat(64)],
        "current":{"document_base64":STANDARD.encode(data),"plan_id":run(&doc)?["plan_id"],
                   "issuer_key":include_str!("../../fixtures/controls/issuer.pub").trim(),
                   "revoked_producers":[]}}))
}

fn evaluate(packet: &Value, ok: bool) -> TestResult<Value> {
    let raw = packet.to_string();
    invoke(&raw, &scope(&signer()?, raw.as_bytes(), now()? + 600), ok)
}

#[test]
fn pending_or_rejected_pilot_never_consumes_stdin() -> TestResult {
    let key = signer()?;
    let args = scope(&key, b"private-sentinel", now()? + 60);
    let mut invalid = args.clone();
    invalid[4] = "a".repeat(64);
    let expired = scope(&key, b"private-sentinel", now()? - 1);
    let mut private = args.clone();
    private.remove(0);
    for (flags, pending) in [
        (&args[..0], true),
        (&args[..7], true),
        (&invalid[..], false),
        (&expired[..], false),
        (&private[..], false),
    ] {
        let mut source = tempfile::tempfile()?;
        source.write_all(b"private-sentinel")?;
        source.rewind()?;
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_scorchkit"))
            .arg("review-pilot")
            .args(flags)
            .args(["--config", "/nonexistent-sc-fixture.toml"])
            .stdin(Stdio::from(source.try_clone()?))
            .output()?;
        assert_eq!(source.stream_position()?, 0);
        assert_eq!(result.status.success(), pending);
        assert!(!String::from_utf8_lossy(&result.stderr).contains("private-sentinel"));
        if pending {
            let out: Value = serde_json::from_slice(&result.stdout)?;
            assert_eq!(out["pilot"], "pending");
            assert_eq!(out["audit"]["input_read"], false);
            assert_eq!(out["verification"]["state"], "unresolved");
            assert!(out["requires"].as_array().is_some_and(|a| a.len() >= 6));
        } else {
            assert!(result.stdout.is_empty());
            assert!(String::from_utf8_lossy(&result.stderr)
                .contains("decision=denied input_read=false"));
        }
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn pilot_expires_while_the_pipe_is_still_open() -> TestResult {
    use std::time::{Duration, Instant};
    let raw = current()?.to_string();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_scorchkit"))
        .arg("review-pilot")
        .args(scope(&signer()?, raw.as_bytes(), now()? + 2))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut pipe = child.stdin.take().ok_or("missing pilot input")?;
    pipe.write_all(b"{")?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(6) && child.try_wait()?.is_none() {
        std::thread::sleep(Duration::from_millis(40));
    }
    let expired = child.try_wait()?.is_some();
    drop(pipe);
    let result = child.wait_with_output()?;
    assert!(expired && !result.status.success() && result.stdout.is_empty());
    let err = String::from_utf8(result.stderr)?;
    assert!(err.contains("input_read=true expired pilot scope approval"), "{err}");
    Ok(())
}

#[test]
fn owner_confirms_the_same_private_scope_citations_and_open_questions() -> TestResult {
    let owner = signer()?;
    let packet = current()?;
    let raw = packet.to_string();
    let mut args = scope(&owner, raw.as_bytes(), now()? + 600);
    let initial = invoke(&raw, &args, true)?;
    assert_eq!(initial["pilot"], "fictional_rehearsal");
    assert_eq!(initial["owner_confirmation"], "required");
    assert_eq!(initial["verification"]["state"], "unresolved");
    let release = &initial["release"];
    assert!(release["open_cases"].is_null());
    assert_eq!(release["declared_workflow"]["next"], "review_failure");
    assert_eq!(release["established"].as_array().ok_or("facts")?.len(), 3);
    assert_eq!(
        release["open_questions"],
        json!([{"control":"SESSION","coverage":"reported_failure"}])
    );
    assert_eq!(
        release["issuer_sha256"],
        sha256_hex(&STANDARD.decode(include_str!("../../fixtures/controls/issuer.pub").trim())?)
    );
    assert_eq!(release["checks"].as_array().ok_or("checks")?.len(), 4);
    assert!(release["checks"]
        .as_array()
        .is_some_and(|a| a.iter().all(|r| r["issuer_verified"] == true)));
    assert_eq!(invoke(&raw, &args, true)?, initial);
    invoke(&(raw.clone() + " "), &args, false)?;
    let id = initial["report_id"].as_str().ok_or("id")?;
    let message = format!("scorchkit.pilot-report/v1:{id}");
    args.extend(["--confirm-report".into(), confirm(&signer()?, &message)]);
    invoke(&raw, &args, false)?;
    args.pop();
    args.push(confirm(&owner, &message));
    let confirmed = invoke(&raw, &args, true)?;
    assert_eq!(confirmed["owner_confirmation"], "acknowledged");
    assert_eq!(confirmed["pilot"], "fictional_rehearsal");
    assert_eq!(confirmed["release"], *release);
    assert_eq!(confirmed["report_id"], id);
    let mut moved = packet;
    moved["environment_sha256"] = json!("3".repeat(64));
    let changed = moved.to_string();
    let mut other = scope(&owner, changed.as_bytes(), now()? + 600);
    other.extend_from_slice(&args[9..]);
    invoke(&changed, &other, false)?;
    Ok(())
}

#[test]
fn pilot_separates_issuer_history_from_current_coverage() -> TestResult {
    let issuer = signer()?;
    let mut doc = super::super::provenance::checked(&issuer)?;
    let mut check = doc["checks"][0].take();
    doc["checks"] = json!([]);
    doc["controls"]
        .as_array_mut()
        .ok_or("controls")?
        .push(json!({"id":"TENANT","exclude":"single_tenant"}));
    doc["release_sha256"] = json!("d".repeat(64));
    let pin = run(&doc)?["plan_id"].clone();
    check["claim"]["plan_id"] = pin.clone();
    check["claim"]["build"] = doc["release_sha256"].clone();
    let producer = check["claim"]["producer_id"].as_str().ok_or("missing producer")?.to_owned();
    let id = canonical_json_sha256(&json!(["scorchkit.control-check/v1", check["claim"]]));
    check["signature"] = json!(confirm(&issuer, &id));
    doc["checks"] = json!([check]);
    let mut packet = current()?;
    packet["current"] = json!({"document_base64":STANDARD.encode(doc.to_string()),"plan_id":pin,
        "issuer_key":STANDARD.encode(issuer.public_key().as_ref()),"revoked_producers":[]});
    let report = evaluate(&packet, true)?;
    assert_eq!(report["release"]["established"][0]["control"], "SESSION");
    assert_eq!(
        report["release"]["excluded"],
        json!([{"control":"TENANT","reason":"single_tenant"}])
    );
    assert_eq!(report["release"]["open_questions"].as_array().ok_or("missing")?.len(), 2);
    assert_eq!(report["release"]["declared_workflow"]["next"], "none");
    assert_eq!(report["owner_review"][0], "resolve_control_gaps_or_confirm_scope");
    packet["current"]["revoked_producers"] = json!([producer]);
    let revised = evaluate(&packet, true)?;
    let release = &revised["release"];
    assert_eq!(release["established"], json!([]));
    assert_eq!(release["withdrawals"][&producer], json!([id]));
    assert_eq!(release["checks"][0]["original_decision"], "verified_pass");
    assert_eq!(release["checks"][0]["current_coverage"], "needs_reassessment");
    assert_ne!(report["report_id"], revised["report_id"]);
    Ok(())
}

#[test]
fn pilot_rejects_ambiguous_mixed_or_oversized_records() -> TestResult {
    let packet = current()?;
    let mut mixed = packet.clone();
    mixed["fixture"] = json!(false);
    let raw = mixed.to_string();
    let owner = signer()?;
    let until = now()? + 600;
    let mut private = scope(&owner, raw.as_bytes(), until);
    private[8] =
        confirm(&owner, &format!("scorchkit.pilot-scope/v1:private:{}:{until}", private[4]));
    invoke(&raw, &private[1..], false)?;
    for (field, invalid) in [
        ("fixture", json!(false)),
        ("retain_until", json!(0)),
        ("captured_at", json!(now()? + 3600)),
        ("recipients", json!([])),
        ("recipients", json!(["e".repeat(64), "e".repeat(64)])),
        ("path", json!("private-sentinel")),
    ] {
        let mut changed = packet.clone();
        changed[field] = invalid;
        evaluate(&changed, false)?;
    }
    for (field, invalid) in [
        ("plan_id", "d".repeat(64)),
        ("issuer_key", "private-sentinel".into()),
        ("document_base64", STANDARD.encode(vec![b' '; 512 * 1024 + 1])),
    ] {
        let mut changed = packet.clone();
        changed["current"][field] = json!(invalid);
        evaluate(&changed, false)?;
    }
    let key = signer()?;
    for raw in
        [packet.to_string().replacen('{', "{\"fixture\":true,", 1), " ".repeat(1536 * 1024 + 1)]
    {
        invoke(&raw, &scope(&key, raw.as_bytes(), now()? + 600), false)?;
    }
    Ok(())
}

fn repair_packet(review: &Review, revision: &str) -> TestResult<Value> {
    let mut packet = current()?;
    let mut doc: Value = serde_json::from_str(include_str!("../../fixtures/controls/cases.json"))?;
    doc["revision"] = json!(revision);
    doc["checks"] = json!([]);
    packet["current"]["plan_id"] = run(&doc)?["plan_id"].clone();
    packet["current"]["document_base64"] = json!(STANDARD.encode(doc.to_string()));
    let prior = review.read()?;
    packet["change"] = json!({"case_id":review.case,
        "scope_id":prior["remediation"]["repairs"][&review.case]["scope_id"],
        "prior":{"document_base64":STANDARD.encode(review.doc.to_string()),"plan_id":review.pin,
                 "issuer_key":review.key,"revoked_producers":[]}});
    Ok(packet)
}

#[test]
fn pilot_uses_selected_receipts_even_when_another_case_is_last() -> TestResult {
    let mut doc: Value = serde_json::from_str(super::REMEDIATION)?;
    let source = &mut doc["remediation"]["review"];
    let other = source["events"][4]["case_id"].clone();
    let revision = "b".repeat(40);
    for decision in [json!({"kind":"confirm"}), json!({"kind":"remediate","revision":revision})] {
        let replay: Value = serde_json::from_str(&super::super::super::imported::invoke(
            &source.to_string(),
            &["--fixture"],
            true,
        )?)?;
        let event = json!({"case_id":other,"decision":decision,"parent":replay["head"],
            "reviewer_sha256":"5".repeat(64),"evidence_sha256":canonical_json_sha256(&decision)});
        source["events"].as_array_mut().ok_or("events")?.push(event);
    }
    let mut review = Review::with_repair(doc)?;
    review.add(&review.next("client_state", "passed")?)?;
    let saved = review.add(&review.next("server_state", "passed")?)?;
    let selected = evaluate(&repair_packet(&review, &revision)?, true)?;
    let mut tail = review.next("client_state", "failed")?;
    tail.as_object_mut().ok_or("tail")?.remove("retest");
    tail["case_id"] = other.clone();
    tail["change"] = saved["remediation"]["cases"][other.as_str().ok_or("case")?]["change"].clone();
    let final_state = review.add(&tail)?;
    let later = evaluate(&repair_packet(&review, &revision)?, true)?;
    assert_eq!(later["verification"]["state"], "independently_confirmed");
    assert_eq!(later["verification"]["parts"], selected["verification"]["parts"]);
    assert_eq!(later["verification"]["history_head"], final_state["remediation"]["head"]);
    assert_ne!(later["verification"]["history_head"], selected["verification"]["history_head"]);
    Ok(())
}

#[test]
fn pilot_requires_a_current_independent_scoped_retest() -> TestResult {
    let mut review = Review::new()?;
    let revision = "b".repeat(40);
    let no_receipt = evaluate(&repair_packet(&review, &revision)?, true)?;
    assert_eq!(no_receipt["verification"]["reason"], "missing_retest");
    let first = review.add(&review.next("server_state", "passed")?)?;
    let partial = evaluate(&repair_packet(&review, &revision)?, true)?;
    assert_eq!(partial["verification"]["reason"], "partially_confirmed");
    assert_eq!(
        partial["verification"]["parts"][1]["receipts"],
        json!([first["remediation"]["head"]])
    );
    assert_eq!(partial["verification"]["parts"][0]["outcome"], "unexamined");
    review.add(&review.next("client_state", "passed")?)?;
    let matched = evaluate(&repair_packet(&review, &revision)?, true)?;
    assert_eq!(matched["verification"]["state"], "independently_confirmed");
    assert_eq!(matched["verification"]["prior_open_cases"], 1);
    assert_eq!(matched["release"]["open_questions"].as_array().ok_or("unknown")?.len(), 4);
    let stale = evaluate(&repair_packet(&review, &"c".repeat(40))?, true)?;
    assert_eq!(stale["verification"]["reason"], "stale_or_different_scope");
    assert_eq!(stale["verification"]["state"], "unresolved");
    let mut wrong = repair_packet(&review, &revision)?;
    wrong["change"]["scope_id"] = json!("a".repeat(64));
    assert_eq!(evaluate(&wrong, true)?["verification"]["state"], "unresolved");
    let mut future = repair_packet(&review, &revision)?;
    future["captured_at"] = json!(1);
    assert_eq!(evaluate(&future, true)?["verification"]["reason"], "after_capture");
    let failed = review.add(&review.next("client_state", "failed")?)?;
    review.add(&review.next("client_state", "passed")?)?;
    let reopened = evaluate(&repair_packet(&review, &revision)?, true)?;
    assert_eq!(reopened["verification"]["reason"], "reopened");
    assert_eq!(reopened["verification"]["state"], "unresolved");
    assert_eq!(reopened["verification"]["parts"][0]["outcome"], "reopened");
    assert_eq!(reopened["verification"]["parts"][0]["receipts"][1], failed["remediation"]["head"]);
    Ok(())
}

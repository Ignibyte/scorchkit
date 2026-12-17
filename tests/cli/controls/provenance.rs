//! Synthetic producers and issuer, exercised only through the public reader.
use super::{example, invoke, opinions, reject, run, TestResult, PANEL};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use scorchkit_core::{canonical_json_sha256, sha256_hex};
use serde_json::{json, Value};

pub(super) fn signer() -> TestResult<Ed25519KeyPair> {
    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| "test key")?;
    Ed25519KeyPair::from_pkcs8(doc.as_ref()).map_err(|_| "issuer".into())
}

fn test_input() -> TestResult<Value> {
    let mut input = example()?;
    input["controls"] = json!([{"id":"SESSION"}]);
    input["artifacts"] = json!([{"kind":"control_test","name":"session.json",
        "sha256":sha256_hex(b"synthetic sign-out receipt")}]);
    input["approved_producers"] = json!([{
        "identity_sha256":sha256_hex(b"synthetic producer"),
        "executable_sha256":sha256_hex(b"version=1;example=A"),
        "rules_sha256":sha256_hex(b"policy A")
    }]);
    Ok(input)
}

fn sign(doc: &mut Value, issuer: &Ed25519KeyPair) -> String {
    let id =
        canonical_json_sha256(&json!(["scorchkit.control-check/v1", doc["checks"][0]["claim"]]));
    doc["checks"][0]["signature"] = json!(STANDARD.encode(issuer.sign(id.as_bytes())));
    id
}

pub(super) fn checked(issuer: &Ed25519KeyPair) -> TestResult<Value> {
    let mut input = test_input()?;
    let producer =
        canonical_json_sha256(&json!(["scorchkit.producer/v1", input["approved_producers"][0]]));
    let plan = run(&input)?;
    assert_eq!(plan["plan"]["approved_producers"][&producer], input["approved_producers"][0]);
    input["checks"] = json!([{"claim":{
        "control":"SESSION","plan_id":plan["plan_id"],"producer_id":producer,
        "evidence": input["artifacts"][0]["sha256"], "build":null,"inventory":null,
        "summary":"passed","cases":[{"case":"sign_out","result":"passed"}]
    }}]);
    sign(&mut input, issuer);
    Ok(input)
}

fn read(input: &Value, args: &[&str]) -> TestResult<Value> {
    Ok(serde_json::from_str(&invoke(&input.to_string(), args, true)?)?)
}

#[test]
fn approval_identifies_actual_bytes_and_rules() -> TestResult {
    let input = checked(&signer()?)?;
    let pin = input["checks"][0]["claim"]["plan_id"].as_str().ok_or("plan")?;
    let args = ["--fixture", "--expect-plan", pin];
    assert!(reject(&input)?.contains("pinned plan"));
    for (field, bytes) in [
        ("executable_sha256", "version=1;example=B"),
        ("rules_sha256", "policy B"),
        ("identity_sha256", "another producer"),
    ] {
        let mut changed = input.clone();
        changed["approved_producers"][0][field] = json!(sha256_hex(bytes.as_bytes()));
        assert!(invoke(&changed.to_string(), &args, false)?.contains("plan mismatch"));
    }
    for producer in [Value::Null, json!("a".repeat(64))] {
        let mut changed = input.clone();
        changed["checks"][0]["claim"]["producer_id"] = producer;
        invoke(&changed.to_string(), &args, false)?;
    }
    let mut missing = input.clone();
    missing["checks"][0]["claim"].as_object_mut().ok_or("claim")?.remove("producer_id");
    invoke(&missing.to_string(), &args, false)?;
    let mut invalid = test_input()?;
    let original = invalid["approved_producers"][0].clone();
    invalid["approved_producers"] = json!([original, original]);
    reject(&invalid)?;
    invalid["approved_producers"] = json!(vec![original; 33]);
    reject(&invalid)?;
    invalid["approved_producers"] = json!([{"identity_sha256":"0".repeat(64),
        "rules_sha256":"a".repeat(64),"executable_sha256":"b".repeat(64)}]);
    reject(&invalid)?;
    Ok(())
}

#[test]
fn signed_producer_requires_matching_issuer_plan_artifact_and_cases() -> TestResult {
    let issuer = signer()?;
    let key = STANDARD.encode(issuer.public_key().as_ref());
    let mut input = checked(&issuer)?;
    let pin = input["checks"][0]["claim"]["plan_id"].as_str().ok_or("plan")?.to_owned();
    let args = ["--fixture", "--expect-plan", &pin, "--issuer-key", &key];
    let report = read(&input, &args)?;
    assert_eq!(report["coverage"]["SESSION"], "verified_pass");
    assert_eq!(report["observations"]["verified_controls"], 1);
    assert_eq!(read(&input, &args[..3])?["coverage"]["SESSION"], "unverified");
    let other = STANDARD.encode(signer()?.public_key().as_ref());
    let wrong = ["--fixture", "--expect-plan", &pin, "--issuer-key", &other];
    assert_eq!(read(&input, &wrong)?["coverage"]["SESSION"], "unverified");
    for (field, bad, decision) in [
        ("cases", json!([]), "incomplete"),
        ("plan_id", json!("2".repeat(64)), "wrong_plan"),
        ("evidence", json!("1".repeat(64)), "missing_test_binding"),
    ] {
        let mut foreign = input.clone();
        foreign["checks"][0]["claim"][field] = bad;
        let id = sign(&mut foreign, &issuer);
        let rejected = read(&foreign, &args)?;
        assert_eq!(rejected["checks"][&id]["verified_issuer"], true);
        assert_eq!(rejected["checks"][&id]["decision"], decision);
        assert_eq!(rejected["observations"]["verified_controls"], 0);
    }
    input["checks"][0].as_object_mut().ok_or("check")?.remove("signature");
    assert_eq!(read(&input, &args)?["coverage"]["SESSION"], "unverified");
    input["revision"] = json!("c".repeat(40));
    invoke(&input.to_string(), &args, false)?;
    Ok(())
}

#[test]
fn producer_revocation_invalidates_checkpoint_but_keeps_signed_history() -> TestResult {
    let issuer = signer()?;
    let key = STANDARD.encode(issuer.public_key().as_ref());
    let mut input = checked(&issuer)?;
    let id = sign(&mut input, &issuer);
    let claim = input["checks"][0]["claim"].clone();
    let pin = claim["plan_id"].as_str().ok_or("plan")?;
    let producer = claim["producer_id"].as_str().ok_or("producer")?;
    let mut args = vec!["--fixture", "--expect-plan", pin, "--issuer-key", &key];
    let before = read(&input, &args)?;
    args.extend(["--revoked-producer", producer]);
    let after = read(&input, &args)?;
    assert_eq!(after["coverage"]["SESSION"], "needs_reassessment");
    assert_eq!(after["checks"], before["checks"]);
    assert_eq!(after["revoked_producers"][producer], json!([id]));
    assert_eq!(after["observations"]["verified_controls"], 0);
    assert_ne!(after["session"]["revision"], before["session"]["revision"]);
    let mut stopped = input.clone();
    stopped["stops"] = json!([{"id":"64ad4693-6b63-4199-9233-1f4c67e03a1c",
        "reason":"ended","revision":before["session"]["revision"]}]);
    assert!(invoke(&stopped.to_string(), &args, false)?.contains("stale stop"));
    let mut html = args.clone();
    html.extend(["--output", "html"]);
    let page = invoke(&input.to_string(), &html, true)?;
    assert!(page.contains("Revoked producer") && page.contains(&format!("href='#checks-{id}'")));
    let mut failed = input["checks"][0].clone();
    failed["claim"]["summary"] = json!("failed");
    input["checks"].as_array_mut().ok_or("checks")?.push(failed);
    assert_eq!(read(&input, &args)?["coverage"]["SESSION"], "conflict");
    args.extend(["--revoked-producer", producer]);
    invoke(&input.to_string(), &args, false)?;
    args.pop();
    args.push("unknown");
    invoke(&input.to_string(), &args, false)?;
    Ok(())
}

#[test]
fn two_opinions_share_one_observation_without_increasing_coverage() -> TestResult {
    let mut doc: Value = serde_json::from_str(PANEL)?;
    let source = doc["panel"]["briefs"][0]["evidence"].clone();
    doc["panel"]["briefs"][1]["evidence"] = source.clone();
    let replies = opinions(&run(&doc)?)?;
    doc["panel"]["replies"] = json!(replies
        .into_iter()
        .filter(|r| r["control"] == "TENANT" || r["control"] == "SESSION")
        .collect::<Vec<_>>());
    let report = run(&doc)?;
    let totals = &report["observations"];
    assert_eq!(totals["opinions"], 2);
    assert_eq!(totals["distinct_artifacts"], 1);
    assert_eq!(totals["verified_controls"], 0);
    let citations = &totals["by_artifact"][source.as_str().ok_or("source")?];
    assert_eq!(citations["opinions"].as_array().ok_or("notes")?.len(), 2);
    assert_eq!(citations["checks"], json!([]));
    let page = invoke(&doc.to_string(), &["--fixture", "--output", "html"], true)?;
    assert!(page.contains("Distinct cited artifacts · 1<br>Opinions · 2<br>Verified controls · 0"));
    for id in citations["opinions"].as_array().ok_or("notes")? {
        assert!(page.contains(&format!("href='#notes-{}'", id.as_str().ok_or("id")?)));
    }
    Ok(())
}

#[test]
fn a_signature_cannot_move_between_two_allowed_producers() -> TestResult {
    let issuer = signer()?;
    let key = STANDARD.encode(issuer.public_key().as_ref());
    let mut input = checked(&issuer)?;
    let mut second = input["approved_producers"][0].clone();
    second["rules_sha256"] = json!(sha256_hex(b"policy B"));
    let other = canonical_json_sha256(&json!(["scorchkit.producer/v1", second]));
    input["approved_producers"].as_array_mut().ok_or("set")?.push(second);
    let mut plan = input.clone();
    plan.as_object_mut().ok_or("object")?.remove("checks");
    let base = run(&plan)?;
    let pin = base["plan_id"].as_str().ok_or("pin")?;
    input["approved_producers"].as_array_mut().ok_or("set")?.reverse();
    input["checks"][0]["claim"]["plan_id"] = json!(pin);
    let args =
        ["--fixture", "--expect-plan", pin, "--issuer-key", &key, "--revoked-producer", &other];
    sign(&mut input, &issuer);
    let original = read(&input, &args)?;
    assert_eq!(original["coverage"]["SESSION"], "verified_pass");
    assert_eq!(original["revoked_producers"][&other], json!([]));
    input["checks"][0]["claim"]["producer_id"] = json!(other);
    assert_eq!(read(&input, &args[..5])?["coverage"]["SESSION"], "unverified");
    Ok(())
}

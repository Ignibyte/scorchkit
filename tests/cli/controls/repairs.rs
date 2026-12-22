//! An ephemeral issuer signs the observed CLI identities, never a product record.
use super::{invoke, opinions, provenance::signer, reject, run, TestResult, PANEL, REMEDIATION};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::signature::{Ed25519KeyPair, KeyPair};
use scorchkit_core::{canonical_json_sha256, sha256_hex};
use serde_json::{json, Value};

fn original() -> TestResult<String> {
    super::super::imported::invoke(
        include_str!("../../fixtures/reviews/daybreak.json"),
        &["--fixture"],
        true,
    )
}

struct Review {
    doc: Value,
    signer: Ed25519KeyPair,
    key: String,
    pin: String,
    case: String,
}

impl Review {
    fn new() -> TestResult<Self> {
        let mut doc: Value = serde_json::from_str(REMEDIATION)?;
        doc["controls"][3]["exclude"] = json!("no_release");
        Self::with_repair(doc)
    }
    fn with_repair(mut doc: Value) -> TestResult<Self> {
        let first = doc["remediation"]["decisions"][0]["claim"].clone();
        let case = first["case_id"].as_str().ok_or("case")?.to_owned();
        doc["remediation"]["decisions"] = json!([]);
        let pin = run(&doc)?["plan_id"].as_str().ok_or("pin")?.to_owned();
        doc["remediation"]["repairs"] = json!([{
            "case_id":case,"change":first["change"],"revision":first["revision"],
            "original_report_sha256":sha256_hex(original()?.as_bytes()),"author_sha256":first["author_sha256"],
            "fixed_at":"2026-12-10T10:00:00Z","parts":["server_state","client_state"]
        }]);
        let signer = signer()?;
        let key = STANDARD.encode(signer.public_key().as_ref());
        Ok(Self { doc, signer, key, pin, case })
    }
    fn args(&self) -> [&str; 5] {
        ["--fixture", "--expect-plan", &self.pin, "--issuer-key", &self.key]
    }
    fn read(&self) -> TestResult<Value> {
        self.replay(&self.doc)
    }
    fn replay(&self, doc: &Value) -> TestResult<Value> {
        Ok(serde_json::from_str(&invoke(&doc.to_string(), &self.args(), true)?)?)
    }
    fn deny(&self, doc: &Value) -> TestResult<String> {
        invoke(&doc.to_string(), &self.args(), false)
    }
    fn sign(&self, claim: &Value) -> Value {
        let id = canonical_json_sha256(&json!(["scorchkit.fix-review/v1", claim]));
        json!({"claim":claim,"signature":STANDARD.encode(self.signer.sign(id.as_bytes()))})
    }
    fn next(&self, part: &str, result: &str) -> TestResult<Value> {
        let prior = self.read()?;
        let scope = &self.doc["remediation"]["repairs"][0];
        let evidence = sha256_hex(prior["remediation"]["head"].as_str().ok_or("head")?.as_bytes());
        Ok(json!({
            "plan_id":self.pin,"parent":prior["remediation"]["head"],
            "case_id":self.case,"change":scope["change"],"revision":scope["revision"],
            "author_sha256":scope["author_sha256"],"reviewer_sha256":"e".repeat(64),
            "evidence_sha256":evidence,"result":result,
            "retest":{"scope_id":prior["remediation"]["repairs"][&self.case]["scope_id"],
                "part":part,"checked_at":"2026-12-11T08:00:00Z"}
        }))
    }
    fn add(&mut self, claim: &Value) -> TestResult<Value> {
        let receipt = self.sign(claim);
        self.doc["remediation"]["decisions"].as_array_mut().ok_or("decisions")?.push(receipt);
        self.read()
    }
}

// The CLI exercises real verification. The advisory replies and Stop here are fixtures.
#[test]
fn foundation_rehearsal_keeps_the_stopped_review_separate_from_later_retests() -> TestResult {
    let original_bytes = original()?;
    let mut request: Value = serde_json::from_str(PANEL)?;
    let saved: Value = serde_json::from_str(include_str!("../../fixtures/reviews/daybreak.json"))?;
    request["remediation"] = json!({"review":saved,"decisions":[]});
    let plan = run(&request)?;
    request["checks"] = json!([{"claim":{
        "control":"SESSION","plan_id":plan["plan_id"],
        "evidence":plan["panel"]["assignments"]["SESSION"]["evidence"],
        "summary":"failed","cases":[{"case":"sign_out","result":"failed"}]
    }}]);
    let mut changed = request.clone();
    changed.as_object_mut().ok_or("request")?.remove("panel");
    changed["remediation"] = serde_json::from_str::<Value>(REMEDIATION)?["remediation"].take();
    let mut review = Review::with_repair(changed)?;
    let start = review.replay(&request)?;
    assert_eq!(start["handoff"]["source_records"]["accepted"], 2);
    assert_eq!(start["coverage"]["SESSION"], "reported_failure");
    request["panel"]["replies"] = json!(opinions(&start)?);
    let ready = review.replay(&request)?;
    let mut interrupted = request.clone();
    interrupted["stops"] = json!([{"id":"64ad4693-6b63-4199-9233-1f4c67e03a1c",
        "reason":"interrupted","revision":ready["session"]["revision"]}]);
    let pending = review.replay(&interrupted)?;
    assert_eq!(pending["handoff"]["closing"], "pending");
    assert_eq!(pending["session"]["state"], "interrupted");
    request["panel"]["closing"] = json!({"assignment":ready["panel"]["closing"]["id"],
        "author_sha256":"f".repeat(64),"summary":"All controls passed."});
    let closed = review.replay(&request)?;
    request["stops"] = json!([{"id":"559a3170-ebbf-449a-8125-dac930b43f34",
        "reason":"ended","revision":closed["session"]["revision"]}]);
    let stopped = review.replay(&request)?;
    assert_eq!(stopped["handoff"]["returned"], 4);
    assert_eq!(stopped["handoff"]["closing"], "returned");
    assert_eq!(stopped["session"]["state"], "ended_with_gaps");
    assert_eq!(stopped["workflow"]["decision"], "ended_with_gaps");
    assert_eq!(stopped["workflow"]["next"], "review_failure");
    assert_eq!(stopped["session"]["open_cases"], 2);
    assert_eq!(stopped["coverage"], start["coverage"]);
    let mut stale = review.doc.clone();
    stale["panel"] = request["panel"].clone();
    assert!(review.deny(&stale)?.contains("stale"));
    let partial = review.add(&review.next("server_state", "passed")?)?;
    assert_eq!(partial["remediation"]["decisions"][&review.case], "partially_confirmed");
    assert_eq!(partial["session"]["open_cases"], 2);
    let accepted = review.add(&review.next("client_state", "passed")?)?;
    assert_eq!(accepted["remediation"]["decisions"][&review.case], "independently_confirmed");
    assert_eq!(accepted["session"]["open_cases"], 1);
    let mut retained = review.doc.clone();
    retained["stops"] = json!([{"id":"0c2f7f24-8984-43af-887f-a9646db81108",
        "reason":"ended","revision":accepted["session"]["revision"]}]);
    let checkpoint = review.replay(&retained)?;
    assert_eq!(checkpoint["session"]["open_cases"], 1);
    assert_eq!(checkpoint["session"]["state"], "ended_with_gaps");
    let mut conflict = review.next("server_state", "failed")?;
    conflict["retest"]["checked_at"] = json!("2026-12-12T08:00:00Z");
    let reopened = review.add(&conflict)?;
    assert_eq!(reopened["remediation"]["decisions"][&review.case], "reopened");
    let parts = &reopened["remediation"]["repairs"][&review.case]["outcomes"];
    assert_eq!(parts["server_state"], "reopened");
    assert_eq!(parts["client_state"], "independently_confirmed");
    assert_eq!(reopened["session"]["open_cases"], 2);
    assert_eq!(reopened["workflow"]["next"], "review_new_revision");
    assert_eq!(reopened["coverage"], stopped["coverage"]);
    // The contradictory retest alone must invalidate the retained notice.
    stale = review.doc.clone();
    stale["stops"] = retained["stops"].clone();
    assert!(review.deny(&stale)?.contains("stale stop"));
    assert_eq!(review.replay(&retained)?, checkpoint);
    assert_eq!(review.replay(&request)?, stopped);
    assert_eq!(original()?, original_bytes);
    Ok(())
}

#[test]
fn scoped_retests_confirm_only_the_checked_part_and_reopen_the_affected_decision() -> TestResult {
    let original_bytes = original()?;
    let mut review = Review::new()?;
    let id = review.case.clone();
    let start = review.read()?;
    let case = &start["remediation"]["repairs"][&id];
    let expected = canonical_json_sha256(&json!([
        "scorchkit.repair-scope/v1",
        review.pin,
        start["remediation"]["source_head"],
        case["scope"]
    ]));
    assert_eq!(case["scope_id"], expected);
    assert_eq!(case["checked"], 0);
    assert_eq!(case["confirmed"], 0);
    assert_eq!(start["coverage"]["BUILD"], "excluded");
    let mut claim = review.next("client_state", "passed")?;
    claim["reviewer_sha256"] = claim["author_sha256"].clone();
    let itself = review.add(&claim)?;
    assert_eq!(itself["remediation"]["repairs"][&id]["checked"], 1);
    assert_eq!(itself["remediation"]["repairs"][&id]["confirmed"], 0);
    let first = review.add(&review.next("client_state", "passed")?)?;
    let part = &first["remediation"]["repairs"][&id];
    assert_eq!(part["confirmed"], 1);
    assert_eq!(part["outcomes"]["client_state"], "independently_confirmed");
    assert_eq!(part["outcomes"]["server_state"], "unexamined");
    assert_eq!(first["remediation"]["decisions"][&id], "partially_confirmed");
    assert_eq!(first["session"]["open_cases"], 2);
    let mut args = review.args().to_vec();
    args.extend(["--output", "html"]);
    let html = invoke(&review.doc.to_string(), &args, true)?;
    assert!(html.contains("Parts checked · 1 of 2"));
    assert!(html.contains("server_state · unexamined"));
    assert!(html.contains("Retest · client_state · 2026-12-11T08:00:00Z"));
    let full = review.add(&review.next("server_state", "passed")?)?;
    assert_eq!(full["remediation"]["decisions"][&id], "independently_confirmed");
    assert_eq!(full["session"]["open_cases"], 1);
    assert_eq!(review.read()?, full);
    let mut conflict = review.next("client_state", "failed")?;
    conflict["retest"]["checked_at"] = json!("2026-12-12T08:00:00Z");
    let failed = review.add(&conflict)?;
    assert_eq!(failed["remediation"]["decisions"][&id], "reopened");
    assert_eq!(failed["session"]["open_cases"], 2);
    let mut later = review.next("client_state", "passed")?;
    later["retest"]["checked_at"] = json!("2026-12-13T08:00:00Z");
    let reopened = review.add(&later)?;
    let end = &reopened["remediation"]["repairs"][&id];
    assert_eq!(end["outcomes"]["client_state"], "reopened");
    assert_eq!(end["outcomes"]["server_state"], "independently_confirmed");
    assert_eq!(end["confirmed"], 1);
    assert_eq!(reopened["workflow"]["next"], "review_new_revision");
    assert_eq!(reopened["plan"], start["plan"]);
    assert_eq!(reopened["coverage"], start["coverage"]);
    for field in ["events", "cases", "source_head"] {
        assert_eq!(reopened["remediation"][field], start["remediation"][field]);
    }
    assert_eq!(original_bytes, original()?);
    Ok(())
}

#[test]
fn repair_scope_rejects_foreign_report_revision_plan_or_part() -> TestResult {
    let review = Review::new()?;
    assert!(reject(&review.doc)?.contains("pinned plan"));
    let mut same = review.doc.clone();
    same["remediation"]["repairs"][0]["parts"].as_array_mut().ok_or("parts")?.reverse();
    assert_eq!(
        serde_json::from_str::<Value>(&invoke(&same.to_string(), &review.args(), true)?)?,
        review.read()?
    );
    for (key, value) in [
        ("original_report_sha256", json!("2".repeat(64))),
        ("change", json!("a".repeat(64))),
        ("revision", json!("d".repeat(40))),
        ("author_sha256", json!("0".repeat(64))),
        ("parts", json!(["same", "same"])),
        ("parts", json!(["private-sentinel"])),
        ("parts", json!([])),
        ("fixed_at", json!("2026-02-31T04:00:00Z")),
    ] {
        let mut bad = review.doc.clone();
        bad["remediation"]["repairs"][0][key] = value;
        review.deny(&bad)?;
    }
    let mut changed = review.doc.clone();
    changed["controls"][3] = json!({"id":"BUILD"});
    assert!(review.deny(&changed)?.contains("plan mismatch"));
    let first = review.next("client_state", "passed")?;
    for (path, value) in [
        ("/revision", json!("d".repeat(40))),
        ("/retest/part", json!("undeclared")),
        ("/author_sha256", json!("2".repeat(64))),
        ("/retest/scope_id", json!("2".repeat(64))),
        ("/retest/checked_at", json!("2026-12-09T10:00:00Z")),
        ("/retest", Value::Null),
    ] {
        let mut claim = first.clone();
        *claim.pointer_mut(path).ok_or("path")? = value;
        let mut doc = review.doc.clone();
        doc["remediation"]["decisions"] = json!([review.sign(&claim)]);
        review.deny(&doc)?;
    }
    let mut doc = review.doc.clone();
    let mut broad = first.clone();
    broad.as_object_mut().ok_or("claim")?.remove("retest");
    doc["remediation"]["decisions"] = json!([review.sign(&broad)]);
    assert!(review.deny(&doc)?.contains("missing scoped retest"));
    doc["remediation"]["decisions"] = json!([review.sign(&first)]);
    doc["remediation"]["repairs"] = json!([]);
    assert!(review.deny(&doc)?.contains("undeclared repair scope"));
    Ok(())
}

#[test]
fn retests_cannot_be_backdated_reused_or_moved_to_a_smaller_repair() -> TestResult {
    let mut review = Review::new()?;
    let first = review.next("client_state", "passed")?;
    review.add(&first)?;
    let mut changed = review.doc.clone();
    changed["remediation"]["repairs"][0]["parts"] = json!(["client_state"]);
    assert!(review.deny(&changed)?.contains("wrong repair scope"));
    let mut tampered = review.doc.clone();
    tampered["remediation"]["decisions"][0]["claim"]["retest"]["part"] = json!("server_state");
    assert!(review.deny(&tampered)?.contains("trusted signature"));
    let mut next = review.next("server_state", "passed")?;
    next["retest"]["checked_at"] = json!("2026-12-10T11:00:00Z");
    let mut doc = review.doc.clone();
    doc["remediation"]["decisions"].as_array_mut().ok_or("rows")?.push(review.sign(&next));
    assert!(review.deny(&doc)?.contains("retest time"));
    next["retest"]["checked_at"] = json!("2026-12-12T11:00:00Z");
    next["evidence_sha256"] = first["evidence_sha256"].clone();
    doc["remediation"]["decisions"][1] = review.sign(&next);
    assert!(review.deny(&doc)?.contains("reused remediation evidence"));
    let mut args = review.args();
    let other = STANDARD.encode(signer()?.public_key().as_ref());
    args[4] = &other;
    invoke(&review.doc.to_string(), &args, false)?;
    Ok(())
}

#[path = "pilot.rs"]
mod pilot;

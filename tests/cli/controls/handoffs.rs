//! Handoffs are cumulative saved requests. Each invocation is a fresh CLI.
use super::{compare_html, opinions, reject, run, TestResult, PANEL};
use serde_json::{json, Value};

fn with_review() -> TestResult<Value> {
    let mut doc: Value = serde_json::from_str(PANEL)?;
    let saved: Value = serde_json::from_str(include_str!("../../fixtures/reviews/checked.json"))?;
    doc["remediation"] = json!({"review":saved, "decisions":[]});
    Ok(doc)
}

#[test]
fn handoff_preserves_two_of_four_on_interruption_and_explains_pending_work() -> TestResult {
    let mut doc = with_review()?;
    let initial = run(&doc)?;
    let replies = opinions(&initial)?;
    doc["panel"]["replies"] = json!(&replies[0..2]);
    doc["panel"]["gaps"] = json!([
        {"control":replies[2]["control"],"assignment":replies[2]["assignment"],"reason":"interrupted"},
        {"control":replies[3]["control"],"assignment":replies[3]["assignment"],"reason":"budget_exhausted"}
    ]);
    let report = run(&doc)?;
    let data = &report["handoff"];
    assert_eq!(data["source_records"], json!({"expected":2,"received":2,"accepted":2}));
    assert_eq!(data["assigned"], 4);
    assert_eq!(data["returned"], 2);
    assert_eq!(data["verified_controls"], 0);
    assert_eq!(data["closing"], "blocked");
    assert_eq!(data["outstanding"].as_object().ok_or("pending")?.len(), 2);
    assert_eq!(data["outstanding"][replies[2]["control"].as_str().ok_or("role")?], "interrupted");
    assert_eq!(
        data["outstanding"][replies[3]["control"].as_str().ok_or("role")?],
        "budget_exhausted"
    );
    let mut stopped = doc.clone();
    stopped["stops"] = json!([{"id":"64ad4693-6b63-4199-9233-1f4c67e03a1c",
        "reason":"interrupted","revision":report["session"]["revision"]}]);
    let resumed = run(&stopped)?;
    assert_eq!(run(&stopped)?, resumed);
    assert_eq!(resumed["handoff"], *data);
    assert_eq!(resumed["commentary"], report["commentary"]);
    assert_eq!(resumed["workflow"]["decision"], "interrupted");
    stopped["panel"]["gaps"][0]["reason"] = json!("failed");
    assert!(reject(&stopped)?.contains("stale stop"));
    let mut closing = doc.clone();
    closing["panel"]["closing"] = json!({"assignment":"a".repeat(64),
        "author_sha256":"d".repeat(64),"summary":"All finished."});
    assert!(reject(&closing)?.contains("incomplete"));
    let mut failed = doc.clone();
    failed["panel"]["gaps"][0]["reason"] = json!("failed");
    assert!(compare_html(&failed, None)?.contains(" · failed"));
    let html = compare_html(&doc, None)?;
    assert!(html.contains("Current replies · 2 of 4"));
    assert!(html.contains(" · interrupted") && html.contains(" · budget_exhausted"));
    doc["panel"]["gaps"] = json!([]);
    doc["panel"]["replies"] = json!(replies);
    let ready = run(&doc)?;
    assert_eq!(ready["handoff"]["returned"], 4);
    assert_eq!(ready["handoff"]["closing"], "pending");
    assert_eq!(ready["coverage"], initial["coverage"]);
    Ok(())
}

#[test]
fn handoff_requires_complete_source_even_when_one_specialist_is_missing() -> TestResult {
    let mut doc = with_review()?;
    let replies = opinions(&run(&doc)?)?;
    doc["panel"]["replies"] = json!(&replies[..3]);
    let report = run(&doc)?;
    let role = replies[3]["control"].as_str().ok_or("role")?;
    assert_eq!(
        report["handoff"]["source_records"],
        json!({"expected":2,"received":2,"accepted":2})
    );
    assert_eq!(report["handoff"]["returned"], 3);
    assert_eq!(report["handoff"]["outstanding"][role], "missing");
    let html = compare_html(&doc, None)?;
    assert!(html.contains("Saved source records · 2 of 2"));
    assert!(html.contains(&format!("Outstanding · {role} · missing")));
    doc["remediation"]["review"]["next_cursor"] = json!("more");
    assert!(reject(&doc)?.contains("incomplete export"));
    doc["remediation"]["review"]["next_cursor"] = Value::Null;
    doc["remediation"]["review"]["items"].as_array_mut().ok_or("items")?.pop();
    assert!(reject(&doc)?.contains("incomplete export"));
    let panel: Value = serde_json::from_str(PANEL)?;
    assert!(run(&panel)?["handoff"]["source_records"].is_null());
    assert!(compare_html(&panel, None)?.contains("no export supplied"));
    Ok(())
}

fn disputed() -> TestResult<(Value, Value, Value)> {
    let mut doc: Value = serde_json::from_str(PANEL)?;
    let mut replies = opinions(&run(&doc)?)?;
    let ix = replies.iter().position(|r| r["control"] == "SESSION").ok_or("session")?;
    replies[ix]["opinion"] = json!("disputes");
    doc["panel"]["replies"] = json!(replies);
    let old = run(&doc)?;
    let prior = replies.remove(ix);
    doc["panel"]["replies"] = json!(replies);
    doc["panel"]["reassignments"] = json!([{"prior":prior,"reason":"Second look at <scope>."}]);
    Ok((doc, old, prior))
}

#[test]
fn disputed_reassignment_keeps_source_and_authors_outside_the_current_tally() -> TestResult {
    let (mut doc, old, prior) = disputed()?;
    let pending = run(&doc)?;
    let note = old["panel"]["assignments"]["SESSION"]["note_id"].as_str().ok_or("note")?;
    let next = &pending["panel"]["assignments"]["SESSION"];
    let link = &pending["panel"]["history"][note];
    assert_eq!(link["assignment"], prior["assignment"]);
    assert_eq!(link["successor"], next["id"]);
    assert_ne!(link["assignment"], next["id"]);
    assert_eq!(link["reason"], "Second look at <scope>.");
    assert_eq!(pending["panel"]["assignments"]["TENANT"], old["panel"]["assignments"]["TENANT"]);
    assert_eq!(pending["commentary"]["superseded"][note], old["commentary"]["notes"][note]);
    assert!(pending["commentary"]["notes"].get(note).is_none());
    assert_eq!(pending["handoff"]["returned"], 3);
    assert_eq!(pending["handoff"]["superseded"], 1);
    assert_eq!(pending["handoff"]["closing"], "blocked");
    assert_eq!(pending["observations"]["opinions"], 3);
    assert_eq!(pending["observations"]["distinct_artifacts"], 4);
    assert_eq!(
        pending["observations"]["by_artifact"][next["evidence"].as_str().ok_or("source")?]
            ["superseded"],
        json!([note])
    );
    let mut replacement = prior;
    replacement["assignment"] = next["id"].clone();
    replacement["opinion"] = json!("supports");
    replacement["author_sha256"] = json!("e".repeat(64));
    doc["panel"]["replies"].as_array_mut().ok_or("replies")?.push(replacement);
    let new = run(&doc)?;
    assert_eq!(new["handoff"]["returned"], 4);
    assert_eq!(new["handoff"]["verified_controls"], 0);
    assert_eq!(new["observations"]["opinions"], 4);
    assert_eq!(new["commentary"]["disagreements"], json!([]));
    assert_ne!(new["panel"]["closing"]["id"], old["panel"]["closing"]["id"]);
    assert_eq!(new["coverage"], old["coverage"]);
    let html = compare_html(&doc, None)?;
    assert!(html.contains("Second look at &lt;scope&gt;"));
    assert!(html.contains("Superseded · SESSION · disputes"));
    assert!(html.contains(&format!("href='#notes-{note}'")));
    doc["panel"]["closing"] = json!({"assignment":new["panel"]["closing"]["id"],
      "author_sha256":doc["panel"]["reassignments"][0]["prior"]["author_sha256"],"summary":"Reviewed."});
    reject(&doc)?;
    doc["panel"]["closing"]["author_sha256"] = json!("f".repeat(64));
    assert_eq!(run(&doc)?["handoff"]["closing"], "returned");
    doc["panel"]["reassignments"][0]["reason"] = json!("Changed reason.");
    reject(&doc)?;
    Ok(())
}

#[test]
fn specialist_history_and_gaps_cannot_replay_stale_or_duplicate_assignments() -> TestResult {
    let (doc, _, prior) = disputed()?;
    let next = run(&doc)?["panel"]["assignments"]["SESSION"]["id"].clone();
    let mut stale = doc.clone();
    stale["panel"]["replies"].as_array_mut().ok_or("replies")?.push(prior.clone());
    reject(&stale)?;
    stale["panel"]["replies"][3]["assignment"] = next.clone();
    reject(&stale)?;
    let mut invalid = doc.clone();
    invalid["panel"]["reassignments"][0]["reason"] = json!("private-sentinel\n");
    reject(&invalid)?;
    invalid["panel"]["reassignments"] = json!(vec![doc["panel"]["reassignments"][0].clone(); 33]);
    reject(&invalid)?;
    let mut next_reply = prior.clone();
    next_reply["assignment"] = next.clone();
    next_reply["author_sha256"] = json!("c".repeat(64));
    let mut twice = doc.clone();
    twice["panel"]["reassignments"].as_array_mut().ok_or("changes")?.push(json!({
        "prior":next_reply,"reason":"Different reviewer needed."
    }));
    let again = run(&twice)?;
    assert_eq!(again["handoff"]["superseded"], 2);
    assert_ne!(again["panel"]["assignments"]["SESSION"]["id"], next);
    twice["panel"]["reassignments"].as_array_mut().ok_or("changes")?.reverse();
    reject(&twice)?;
    for (assignment, control, reason) in [
        (&prior["assignment"], "SESSION", "failed"),
        (&next, "SESSION", "unknown"),
        (
            &doc["panel"]["replies"][0]["assignment"],
            doc["panel"]["replies"][0]["control"].as_str().ok_or("role")?,
            "interrupted",
        ),
    ] {
        let mut gap = doc.clone();
        gap["panel"]["gaps"] = json!([{"control":control,"assignment":assignment,"reason":reason}]);
        reject(&gap)?;
    }
    Ok(())
}

#[test]
fn explicit_refusal_and_service_gaps_preserve_partial_work_on_replay() -> TestResult {
    let mut doc = with_review()?;
    let replies = opinions(&run(&doc)?)?;
    doc["panel"]["replies"] = json!(&replies[0..3]);
    let pending = &replies[3];
    let role = pending["control"].as_str().ok_or("missing role")?;
    assert_eq!(run(&doc)?["handoff"]["outstanding"][role], "missing");
    for reason in ["refused", "refused_without_reason", "timed_out", "unavailable", "policy_denied"]
    {
        doc["panel"]["gaps"] = json!([{
            "assignment":pending["assignment"], "control":role, "reason":reason
        }]);
        let report = run(&doc)?;
        let handoff = &report["handoff"];
        assert_eq!(handoff["outstanding"][role], reason);
        assert_eq!(handoff["returned"], 3);
        assert_eq!(handoff["closing"], "blocked");
        assert_eq!(run(&doc)?, report);
    }
    doc["panel"]["gaps"][0]["reason"] = json!("untrusted provider message");
    reject(&doc)?;
    Ok(())
}

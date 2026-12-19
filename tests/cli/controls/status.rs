//! Public sharing behavior. Reconstruct every preview through the installed CLI contract.
use super::{example, invoke_reader, opinions, run, TestResult, CASES, ISSUER, PANEL};
use scorchkit_core::sha256_hex;
use serde_json::{json, Value};

const EMPTY: &str = include_str!("../../fixtures/controls/status-empty.json");
const FINISHED: &str = include_str!("../../fixtures/controls/status-panel.json");
const PREVIEW: &[&str] = &["--fixture", "--preview"];

fn call(input: &str, args: &[&str], ok: bool) -> TestResult<String> {
    invoke_reader("review-status", input, args, ok)
}

fn read(v: &Value, args: &[&str]) -> TestResult<Value> {
    Ok(serde_json::from_str(&call(&v.to_string(), args, true)?)?)
}

fn reject(v: &Value) -> TestResult<String> {
    call(&v.to_string(), PREVIEW, false)
}

fn label<'a>(v: &'a Value, key: &str) -> TestResult<&'a str> {
    v[key].as_str().ok_or_else(|| "missing comparison pin".into())
}

fn inspect(v: &Value) -> TestResult<Value> {
    let preview = read(v, PREVIEW)?;
    let approval = label(&preview, "approval_id")?;
    let public = read(v, &["--fixture", "--approve", approval])?;
    assert_eq!(public, preview["view"]);
    let text =
        call(&v.to_string(), &["--fixture", "--approve", approval, "--output", "terminal"], true)?;
    assert_eq!(text, preview["screen"]);
    assert_eq!(sha256_hex(text.as_bytes()), preview["screen_sha256"]);
    assert!(text.lines().all(|l| l.len() <= 80 && l.bytes().all(|c| (32..=126).contains(&c))));
    for private in [
        approval,
        "snapshot_id",
        "sample/checkout",
        "aaaaaaa",
        "commit:demo",
        "audit evidence",
        "A click alone",
        "private-sentinel",
        "boundary.json",
        "engagement_id",
    ] {
        assert!(!text.contains(private) && !public.to_string().contains(private));
    }
    Ok(preview)
}

#[test]
fn missing_empty_and_open_are_three_different_records() -> TestResult {
    let mut v = json!({"schema":"scorchkit.review-status/v1","record":null,
        "observed_at":null,"readings":[],"usage":[]});
    let missing = inspect(&v)?;
    assert!(missing["snapshot_id"].is_null() && missing["view"]["record"].is_null());
    assert!(label(&missing, "screen")?.contains("Record unavailable"));
    v["snapshot_label"] = json!(2);
    reject(&v)?;
    let a: Value = serde_json::from_str(EMPTY)?;
    let b: Value = serde_json::from_str(FINISHED)?;
    let first = inspect(&a)?;
    let second = inspect(&b)?;
    assert_ne!(first["snapshot_id"], second["snapshot_id"]);
    for (input, preview, count) in [(&a, &first, 0), (&b, &second, 2)] {
        let f = &preview["view"]["record"];
        assert_eq!(f["open_cases"], count);
        assert_eq!(f["saved_cases"], count);
        assert_eq!(f["verified_controls"], 0);
        assert_eq!(preview["view"]["freshness"], "unconfirmed");
        let rows = f["controls"].as_array().ok_or("controls")?;
        assert_eq!(rows.len(), 4);
        assert!(rows
            .iter()
            .all(|c| c["outcome"] == "unexamined"
                && c["outstanding"] == "missing applicable citation"));
        assert_eq!(f["decision"], run(&input["record"])?["workflow"]["decision"]);
        for role in [0, 1] {
            assert_eq!(preview["view"]["readings"][role]["state"], "absent");
        }
    }
    let empty = &first["view"]["record"];
    assert!(empty["observed_at"].is_null() && empty["results_pending"].is_null());
    assert_eq!(empty["session"], "ended_with_gaps");
    assert_eq!(empty["history"], "no_visible_runs");
    let panel = &second["view"]["record"];
    assert_eq!(panel["observed_at"], "2026-12-19");
    assert_eq!(panel["panel"]["returned"], 4);
    assert_eq!(panel["panel"]["closing"], "returned");
    assert_eq!(panel["decision"], "awaiting_evidence");
    Ok(())
}

fn observation(id: &Value, role: &str, state: &str, claims: &Value) -> Value {
    json!({"role":role,"snapshot_id":id,"state":state,"observed_at":"2026-12-19T09:00:00-06:00",
        "claims":claims})
}

#[test]
fn late_readings_stay_on_their_own_version() -> TestResult {
    let mut a: Value = serde_json::from_str(EMPTY)?;
    let mut b: Value = serde_json::from_str(FINISHED)?;
    let before = run(&a["record"])?;
    let first = inspect(&a)?;
    let second = inspect(&b)?;
    let id = label(&first, "snapshot_id")?;
    let latest = label(&second, "snapshot_id")?;
    let wrong = json!({"open_cases":2,"verified_controls":4,"release_approved":true});
    a["readings"] = json!([
        observation(&first["snapshot_id"], "independent", "client_reply", &wrong),
        observation(&first["snapshot_id"], "manager", "simulated_reply", &wrong)
    ]);
    let edited = inspect(&a)?;
    assert_eq!(edited["snapshot_id"], id);
    assert_eq!(edited["view"]["record"], first["view"]["record"]);
    for i in [0, 1] {
        assert_eq!(
            edited["view"]["readings"][i]["disagreements"],
            json!(["open_cases", "verified_controls", "release_approved"])
        );
    }
    assert_eq!(label(&edited, "screen")?.matches("Disagrees on").count(), 2);
    let now = ["--fixture", "--preview", "--current", id];
    let later = ["--fixture", "--preview", "--current", latest];
    assert_eq!(read(&a, &now)?["view"]["freshness"], "current");
    let history = read(&a, &later)?;
    assert_eq!(history["view"]["freshness"], "historical");
    assert_eq!(history["view"]["readings"], edited["view"]["readings"]);
    assert_eq!(read(&b, &later)?["view"]["freshness"], "current");
    b["readings"] = a["readings"].clone();
    assert!(reject(&b)?.contains("original snapshot"));
    for stale in [&first, &history] {
        call(&a.to_string(), &["--fixture", "--approve", label(stale, "approval_id")?], false)?;
    }
    assert_eq!(run(&a["record"])?, before);
    Ok(())
}

#[test]
fn outcomes_and_absent_readers_cannot_supply_an_opinion() -> TestResult {
    let mut b: Value = serde_json::from_str(FINISHED)?;
    let baseline = read(&b, PREVIEW)?;
    let id = &baseline["snapshot_id"];
    let claim = json!({"open_cases":2,"verified_controls":0,"release_approved":false});
    let manager = observation(id, "manager", "client_reply", &claim);
    for state in [
        "listed",
        "requested",
        "chat_only",
        "declined",
        "refused_without_reason",
        "policy_denied",
        "unavailable",
        "interrupted",
        "timed_out",
        "budget_exhausted",
        "failed",
    ] {
        b["readings"] = json!([manager, observation(id, "independent", state, &Value::Null)]);
        let result = read(&b, PREVIEW)?;
        assert_eq!(result["view"]["record"], baseline["view"]["record"]);
        assert_eq!(result["view"]["readings"][0]["disagreements"], json!([]));
        assert_eq!(result["view"]["readings"][1]["state"], state);
        assert!(label(&result, "screen")?.contains(state));
    }
    for rows in [
        json!([manager, manager]),
        json!([observation(id, "manager", "client_reply", &Value::Null)]),
        json!([observation(id, "independent", "declined", &claim)]),
        json!([observation(id, "independent", "private-sentinel", &Value::Null)]),
    ] {
        b["readings"] = rows;
        reject(&b)?;
    }
    Ok(())
}

#[test]
fn prior_approval_does_not_transfer_across_observations_or_scope() -> TestResult {
    let mut v: Value = serde_json::from_str(EMPTY)?;
    v["record"] = example()?;
    let first = inspect(&v)?;
    assert!(first["view"]["record"]["open_cases"].is_null());
    let approval = label(&first, "approval_id")?;
    let current = label(&first, "snapshot_id")?;
    let args = ["--fixture", "--preview", "--current", current];
    for (pointer, value) in [
        ("/observed_at", json!("2026-12-19T19:45:00Z")),
        ("/revision_label", json!(2)),
        ("/snapshot_label", json!(2)),
        ("/record/revision", json!("b".repeat(40))),
        ("/record/project", json!("private-sentinel/checkout")),
        ("/record/policy_version", json!(2)),
    ] {
        let mut changed = v.clone();
        *changed.pointer_mut(pointer).ok_or("field")? = value;
        let old = read(&changed, &args)?;
        assert_eq!(old["view"]["freshness"], "historical");
        assert!(!old.to_string().contains("private-sentinel"));
        call(&changed.to_string(), &["--fixture", "--approve", approval], false)?;
    }
    v["record"]["fixture"] = json!(false);
    let plan: Value = serde_json::from_str(&super::invoke(&v["record"].to_string(), &[], true)?)?;
    let pin = label(&plan, "plan_id")?;
    let release = "c".repeat(64);
    call(&v.to_string(), &["--preview", "--expect-plan", pin], false)?;
    call(&v.to_string(), &["--preview", "--implementation", &release], false)?;
    call(
        &v.to_string(),
        &["--preview", "--expect-plan", &release, "--implementation", &release],
        false,
    )?;
    let pinned = read(&v, &["--preview", "--expect-plan", pin, "--implementation", &release])?;
    assert_eq!(pinned["view"]["source"], "saved");
    let later = read(
        &v,
        &[
            "--preview",
            "--expect-plan",
            pin,
            "--implementation",
            &"d".repeat(64),
            "--current",
            label(&pinned, "snapshot_id")?,
        ],
    )?;
    assert_eq!(later["view"]["freshness"], "historical");
    Ok(())
}

#[test]
fn partial_panel_proof_and_exclusions_survive_redaction() -> TestResult {
    let mut v: Value = serde_json::from_str(EMPTY)?;
    v["record"] = serde_json::from_str(PANEL)?;
    let baseline = run(&v["record"])?;
    let mut replies = opinions(&baseline)?;
    replies.retain(|r| r["control"] != "SESSION");
    replies[0]["rationale"] = json!("private-sentinel");
    v["record"]["panel"]["replies"] = json!(replies);
    v["record"]["panel"]["gaps"] = json!([{"control":"SESSION",
        "assignment":baseline["panel"]["assignments"]["SESSION"]["id"],"reason":"policy_denied"}]);
    let partial = inspect(&v)?;
    let screen = label(&partial, "screen")?;
    assert!(
        screen.contains("policy_denied")
            && screen.contains("3 of 4 returned")
            && screen.contains("Closing blocked")
    );
    v["record"] = serde_json::from_str(CASES)?;
    let signed = read(&v, &["--fixture", "--preview", "--issuer-key", ISSUER.trim()])?;
    assert_eq!(signed["view"]["record"]["verified_controls"], 3);
    assert!(label(&signed, "screen")?.contains("reported_failure"));
    assert_eq!(inspect(&v)?["view"]["record"]["verified_controls"], 0);
    v["record"] = example()?;
    v["record"]["controls"] = json!([{"id":"TENANT","exclude":"single_tenant"}]);
    assert!(label(&inspect(&v)?, "screen")?.contains("single_tenant"));
    Ok(())
}

fn sample(id: &Value, sequence: u16, input: u32, output: u32) -> Value {
    json!({"snapshot_id":id,"reader":"panel","source":"simulation_estimate",
        "session":42069,"period":52069,"sequence":sequence,
        "counters":{"input":input,"output":output,"charge_microusd":0}})
}

#[test]
fn usage_replays_once_and_counter_resets_leave_totals_unknown() -> TestResult {
    let mut v: Value = serde_json::from_str(FINISHED)?;
    let baseline = read(&v, PREVIEW)?;
    let id = &baseline["snapshot_id"];
    let first = sample(id, 1, 7665, 214);
    let last = sample(id, 2, 11052, 317);
    v["usage"] = json!([last, first, last]);
    let observed = inspect(&v)?;
    let out = &observed["view"]["usage"][0];
    assert_eq!(out["input"], 11052);
    assert_eq!(out["output"], 317);
    assert_eq!(out["input_change"], 3387);
    assert_eq!(out["output_change"], 103);
    assert_eq!(out["charge_microusd"], 0);
    assert_eq!(observed["snapshot_id"], baseline["snapshot_id"]);
    let public = observed["view"].to_string();
    assert!(!public.contains("42069") && !public.contains("52069"));
    v["usage"] = json!([first, last, sample(id, 3, 11052, 317)]);
    assert_eq!(read(&v, PREVIEW)?["view"], observed["view"]);
    for field in ["session", "period"] {
        v["usage"] = json!([last, last]);
        v["usage"][1][field] = json!(2);
        let separate = read(&v, PREVIEW)?;
        let combined = &separate["view"]["usage"][0];
        assert_eq!(combined["periods"], 2);
        assert_eq!(combined["input"], 22104);
        assert_eq!(combined["output"], 634);
        assert!(combined["input_change"].is_null());
    }
    v["usage"] = json!([first, sample(id, 2, 1, 1), sample(id, 3, 11052, 317)]);
    let reset = inspect(&v)?;
    let counts = &reset["view"]["usage"][0];
    assert_eq!(counts["reset"], true);
    assert!(counts["input"].is_null() && counts["output_change"].is_null());
    assert!(label(&reset, "screen")?.contains("COUNTER RESET"));
    Ok(())
}

#[test]
fn missing_cost_and_subsets_are_distinct_from_zero() -> TestResult {
    let mut v: Value = serde_json::from_str(FINISHED)?;
    let baseline = read(&v, PREVIEW)?;
    let id = &baseline["snapshot_id"];
    let mut client = sample(id, 1, 10096, 121);
    client["reader"] = json!("independent");
    client["source"] = json!("client_report");
    client["counters"]["cached_input"] = json!(2000);
    client["counters"]["reasoning_output"] = json!(58);
    client["counters"]["charge_microusd"] = Value::Null;
    let mut bill = client.clone();
    bill["source"] = json!("billing_statement");
    bill["counters"]["charge_microusd"] = json!(25);
    v["usage"] = json!([bill, client]);
    let result = inspect(&v)?;
    let rows = &result["view"]["usage"];
    assert_eq!(rows[0]["source"], "client_report");
    assert!(rows[0]["charge_microusd"].is_null());
    assert_eq!(rows[0]["input"], 10096);
    assert_eq!(rows[0]["cached_input"], 2000);
    assert_eq!(rows[0]["output"], 121);
    assert_eq!(rows[0]["reasoning_output"], 58);
    let text = label(&result, "screen")?;
    assert!(text.contains("cached input 2000") && text.contains("reasoning output 58"));
    assert_eq!(rows[1]["charge_microusd"], 25);
    for (k, n) in [("cached_input", 10097), ("reasoning_output", 122)] {
        v["usage"] = json!([client]);
        v["usage"][0]["counters"][k] = json!(n);
        reject(&v)?;
    }
    v["usage"] = json!([client, client]);
    v["usage"][1]["counters"]["input"] = json!(5555);
    assert!(reject(&v)?.contains("conflicting"));
    v["usage"] = json!([client]);
    v["usage"][0]["snapshot_id"] = json!("c".repeat(64));
    reject(&v)?;
    v["usage"] = json!(vec![client; 65]);
    reject(&v)?;
    Ok(())
}

#[test]
fn malformed_or_unapproved_input_emits_no_partial_summary() -> TestResult {
    for extra in [
        &["--fixture"][..],
        &["--preview"],
        &["--fixture", "--preview", "--approve", "1"],
        &["--fixture", "--preview", "--output", "html"],
        &["--fixture", "--preview", "--output", "terminal"],
        &["--fixture", "--preview", "--current", "bad"],
        &["--fixture", "--approve", "bad"],
    ] {
        call(EMPTY, extra, false)?;
    }
    for raw in [
        "{".to_owned(),
        "{}".into(),
        " ".repeat(1024 * 1024 + 1),
        EMPTY.replacen('{', "{\"record\":null,", 1),
    ] {
        call(&raw, PREVIEW, false)?;
    }
    for (key, value) in [
        ("schema", json!("other")),
        ("observed_at", json!("2026-02-30")),
        ("observed_at", json!("private-sentinel\n")),
        ("revision_label", json!(0)),
        ("snapshot_label", json!("private-sentinel")),
        ("comment", json!("private-sentinel")),
    ] {
        let mut invalid: Value = serde_json::from_str(EMPTY)?;
        invalid[key] = value;
        reject(&invalid)?;
    }
    let mut v: Value = serde_json::from_str(EMPTY)?;
    let base = read(&v, PREVIEW)?;
    let notice = v["record"]["stops"][0].clone();
    v["record"]["stops"] = json!([notice, notice]);
    let repeated = read(&v, PREVIEW)?;
    assert_eq!(repeated["snapshot_id"], base["snapshot_id"]);
    assert_eq!(repeated["view"], base["view"]);
    assert_ne!(repeated["approval_id"], base["approval_id"]);
    v["record"]["stops"][0]["reason"] = json!("timeout");
    reject(&v)?;
    Ok(())
}

#[test]
fn hidden_evidence_change_requires_a_new_sharing_decision() -> TestResult {
    let mut input: Value = serde_json::from_str(EMPTY)?;
    input["record"] = serde_json::from_str(PANEL)?;
    let original = inspect(&input)?;
    let replacement = json!(sha256_hex(b"new test record"));
    input["record"]["artifacts"][0]["sha256"] = replacement.clone();
    input["record"]["panel"]["briefs"][0]["evidence"] = replacement;
    let revised = inspect(&input)?;
    assert_eq!(revised["view"], original["view"]);
    assert_ne!(revised["snapshot_id"], original["snapshot_id"]);
    let old = label(&original, "approval_id")?;
    assert!(call(&input.to_string(), &["--fixture", "--approve", old], false)?.contains("withheld"));
    Ok(())
}

#[test]
fn decreases_in_derived_counters_also_mark_resets() -> TestResult {
    let mut v: Value = serde_json::from_str(FINISHED)?;
    let id = &read(&v, PREVIEW)?["snapshot_id"];
    for subset in ["cached_input", "reasoning_output"] {
        v["usage"] =
            json!([sample(id, 1, 100, 100), sample(id, 2, 105, 105), sample(id, 3, 110, 110)]);
        v["usage"][0]["counters"][subset] = json!(20);
        v["usage"][2]["counters"][subset] = json!(50);
        let result = inspect(&v)?;
        let row = &result["view"]["usage"][0];
        assert_eq!(row["reset"], true);
        assert!(row["input"].is_null() && row["output_change"].is_null());
    }
    Ok(())
}

//! Release compatibility has no dispatch or grant path.
#[path = "../support/host_inventory.rs"]
mod host_inventory;
use host_inventory::{compare, invoke, observe, TestResult};
use scorchkit_mcp::contract::{tool_contract, McpToolClass, PUBLISHED_TOOLS};
use serde_json::{json, Value};
use std::{collections::BTreeSet, fs};

fn step(workflow: &str, transport: &str, operation: &str) -> Value {
    json!({"workflow":workflow, "transport":transport, "operation":operation})
}
fn general() -> TestResult<(Value, Value)> {
    let (release, mut host) = observe()?;
    host["general_stdio"] = json!({"complete":true,"tools":PUBLISHED_TOOLS});
    host["steps"] = json!([step("plan-security-engagement", "general_stdio", "list_modules")]);
    Ok((release, host))
}

#[test]
fn released_skill_instructions_match_the_router_and_the_panel() -> TestResult {
    let (release, mut host) = general()?;
    let manifest = &release["manifest"];
    assert_eq!(manifest["workflows"].as_object().ok_or("map")?.len(), 15);
    let mut counts = (0, 0);
    for path in manifest["files"].as_object().ok_or("files")?.keys() {
        let Some(skill) = path.strip_suffix("/SKILL.md") else { continue };
        let name = skill.rsplit('/').next().ok_or("workflow")?;
        let role = &manifest["workflows"][name];
        let ops = role["operations"].as_array().ok_or("operations")?;
        if path.starts_with(".agents/") {
            counts.0 += 1;
            assert_eq!(role["transport"], "host");
            for op in ops {
                host["steps"] = json!([step(name, "host", op.as_str().ok_or("host operation")?)]);
                assert_eq!(compare(&release, &host, true)?["steps"][0]["reason"], "host_step_only");
            }
        } else {
            counts.1 += 1;
            assert_eq!(role["transport"], "general_stdio");
            let text = fs::read_to_string(path)?;
            let (_, steps) = text.split_once("## Workflow").ok_or("missing skill steps")?;
            let actual: BTreeSet<_> = steps.split('`').skip(1).step_by(2).collect();
            let expected: BTreeSet<_> = ops.iter().filter_map(Value::as_str).collect();
            assert_eq!(actual, expected, "{path}");
            assert_eq!(expected.len(), ops.len());
            for op in expected {
                assert!(PUBLISHED_TOOLS.contains(&op));
                let class = tool_contract(op).ok_or("published class")?.tool_class;
                assert_eq!(manifest["general_stdio"][op], json!(class));
                let read = class == McpToolClass::Read;
                host["steps"] = json!([step(name, "general_stdio", op)]);
                let checked = compare(&release, &host, read)?;
                assert_eq!(
                    checked["steps"][0]["boundary"],
                    if read { "server" } else { "backend" }
                );
            }
        }
    }
    assert_eq!(counts, (8, 6));
    Ok(())
}

#[test]
fn daybreak_maps_the_named_readers_without_granting_connector_access() -> TestResult {
    let (release, mut host) = observe()?;
    let name = "scorchkit-daybreak-review";
    let skill = fs::read_to_string(".agents/skills/scorchkit-daybreak-review/SKILL.md")?;
    let readers: BTreeSet<_> = skill
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|word| word.starts_with("defense_factory_"))
        .collect();
    assert_eq!(
        readers,
        BTreeSet::from([
            "defense_factory_bootstrap",
            "defense_factory_github_search",
            "defense_factory_scan_history",
            "defense_factory_canonical_findings_list",
            "defense_factory_workflow_get",
            "defense_factory_monitoring_scan_get",
        ])
    );
    let expected =
        readers.into_iter().chain(["review-findings", "review-controls"]).collect::<BTreeSet<_>>();
    let declared =
        release["manifest"]["workflows"][name]["operations"].as_array().ok_or("host map")?;
    assert_eq!(declared.iter().filter_map(Value::as_str).collect::<BTreeSet<_>>(), expected);
    host["steps"] = json!([step(name, "host", "defense_factory_workflow_launch")]);
    assert_eq!(compare(&release, &host, false)?["steps"][0]["reason"], "outside_workflow");
    Ok(())
}

#[test]
fn ordered_requests_stop_at_the_responsible_boundary() -> TestResult {
    let (release, mut host) = general()?;
    let ok = host["steps"][0].clone();
    let report = compare(&release, &host, true)?;
    assert_eq!(report["general_stdio"], "matched");
    assert_eq!(report["managed_stdio"], "not_supplied");
    assert_eq!(report["steps"][0]["reason"], "published_read");
    let plan = "plan-security-engagement";
    let main = "general_stdio";
    for (bad, boundary, reason) in [
        (step("private-sentinel", main, "list_modules"), "host", "unknown_workflow"),
        (step(plan, main, "plan_scan"), "server", "retired_operation"),
        (step(plan, main, "review_step"), "transport", "wrong_transport"),
        (step(plan, "general_http", "list_modules"), "transport", "wrong_transport"),
        (step(plan, main, "private-sentinel"), "server", "unknown_operation"),
        (step(plan, main, "project_delete"), "client", "outside_workflow"),
        (step("scorchkit-review-build", "host", "SESSION"), "client", "outside_workflow"),
        (
            step("prepare-security-engagement", main, "target_add"),
            "backend",
            "independent_authorization_required",
        ),
    ] {
        host["steps"] = json!([ok, bad, ok]);
        let stopped = compare(&release, &host, false)?;
        assert_eq!(stopped["steps"][0], report["steps"][0]);
        assert_eq!(
            stopped["steps"][1],
            json!({"compatible":false,"boundary":boundary,"reason":reason})
        );
        assert_eq!(stopped["steps"][2]["reason"], "previous_stop");
    }
    Ok(())
}

#[test]
fn separate_catalogs_cannot_substitute_for_each_other_or_confer_authority() -> TestResult {
    let (release, base) = general()?;
    let managed = json!({"complete":true,"tools":["review_step","review_catalog"]});
    for (catalog, status) in [
        (Value::Null, "not_supplied"),
        (json!({"complete":false,"tools":PUBLISHED_TOOLS}), "incomplete"),
        (json!({"complete":true,"tools":["list_modules"]}), "different"),
        (managed.clone(), "different"),
    ] {
        let mut host = base.clone();
        host["general_stdio"] = catalog;
        host["managed_stdio"] = managed.clone();
        let stopped = compare(&release, &host, false)?;
        assert_eq!(stopped["general_stdio"], status);
        assert_eq!(stopped["managed_stdio"], "matched");
        assert_eq!(stopped["steps"][0]["reason"], "catalog_unconfirmed");
    }
    let mut host = base;
    host["steps"] = json!([step("managed-review", "managed_stdio", "review_catalog")]);
    assert_eq!(compare(&release, &host, false)?["managed_stdio"], "not_supplied");
    host["managed_stdio"] = managed;
    assert_eq!(compare(&release, &host, true)?["steps"][0]["reason"], "published_read");
    for (op, reason) in
        [("review_step", "independent_authorization_required"), ("list_modules", "wrong_transport")]
    {
        host["steps"][0]["operation"] = json!(op);
        assert_eq!(compare(&release, &host, false)?["steps"][0]["reason"], reason);
    }
    Ok(())
}

#[test]
fn file_observations_detect_replacement_and_hide_untrusted_paths() -> TestResult {
    let (release, original) = general()?;
    let mut host = original.clone();
    let files = host["files"].as_array_mut().ok_or("list")?;
    files.reverse();
    let observed = compare(&release, &host, true)?;
    assert_eq!(observed["files"]["received"], 23);
    let files = host["files"].as_array_mut().ok_or("list")?;
    let skill = ".agents/skills/scorchkit-review-session/SKILL.md";
    let row = files.iter_mut().find(|file| file["path"] == skill).ok_or("role")?;
    row["sha256"] = json!("b".repeat(64));
    let changed = compare(&release, &host, false)?;
    assert_eq!(changed["files"]["changed"], json!([skill]));
    assert_eq!(changed["steps"][0]["reason"], "file_inventory_mismatch");
    let files = host["files"].as_array_mut().ok_or("list")?;
    files.retain(|file| file["path"] != skill);
    files.push(json!({"path":"/private-sentinel","sha256":"c".repeat(64)}));
    let missing = compare(&release, &host, false)?;
    assert_eq!(missing["files"]["missing"], json!([skill]));
    assert_eq!(missing["files"]["extra"], 1);
    let restored = compare(&release, &original, true)?;
    assert_eq!(observed["steps"], restored["steps"]);
    assert_ne!(observed["inventory_sha256"], restored["inventory_sha256"]);
    Ok(())
}

#[test]
fn malformed_inventories_and_wrong_pins_produce_no_report() -> TestResult {
    let (release, host) = general()?;
    let pin = release["manifest_id"].as_str().ok_or("pin")?;
    let reject = |args: &[&str], input: &str| -> TestResult {
        let out = invoke(args, input.as_bytes())?;
        assert!(!out.status.success() && out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("private-sentinel"));
        Ok(())
    };
    let options = ["--expect-manifest", pin];
    for (field, contents) in [
        ("schema", json!("unknown")),
        ("client", json!("private-sentinel")),
        ("approved", json!(true)),
        ("steps", json!([])),
        ("steps", json!([["plan-security-engagement", "general_stdio", "list_modules"]])),
        ("general_stdio", json!([true, PUBLISHED_TOOLS])),
        ("steps", json!(vec![host["steps"][0].clone(); 65])),
        ("files", json!([host["files"][0], host["files"][0]])),
        ("files", json!([{"path":"private-sentinel","sha256":"wrong"}])),
        ("general_stdio", json!({"complete":true,"tools":["list_modules","list_modules"]})),
        ("managed_stdio", json!({"complete":true,"tools":[""]})),
    ] {
        let mut changed = host.clone();
        changed[field] = contents;
        reject(&options, &changed.to_string())?;
    }
    let positional =
        json!([host["schema"], host["files"], host["general_stdio"], null, host["steps"]]);
    reject(&options, &positional.to_string())?;
    let mut row = host.clone();
    row["files"][0] = json!([host["files"][0]["path"], host["files"][0]["sha256"]]);
    reject(&options, &row.to_string())?;
    let mut variant = host.clone();
    variant["steps"][0]["transport"] = json!({"general_stdio":null});
    reject(&options, &variant.to_string())?;
    let duplicate = host.to_string().replacen('{', r#"{"files":[],"#, 1);
    reject(&options, &duplicate)?;
    let mut spoofed = host.clone();
    spoofed["steps"][0]["taxonomy"] = json!("private-sentinel");
    reject(&options, &spoofed.to_string())?;
    reject(&options, &" ".repeat(64 * 1024 + 1))?;
    reject(&["--expect-manifest", &"a".repeat(64)], &host.to_string())?;
    reject(&["--manifest", "--expect-manifest", pin], "")?;
    reject(&["--manifest", "--output", "html"], "")?;
    reject(&[], "")?;
    Ok(())
}

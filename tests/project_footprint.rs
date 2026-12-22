//! Exercise the public project declaration and replay contract independently of the service.
use scorchkit_core::footprint::{Observation, Snapshot, MAX_BYTES};
use serde_json::{json, Value};

const PROJECT: &str = "00000000000000000000000000000001";

fn declaration() -> Value {
    json!({
        "schema":"scorchkit.footprint/v1", "project":PROJECT, "release":"r1", "policy":"v1",
        "components":[{"id":"web","source":"a".repeat(40)},{"id":"api"}],
        "build":{"id":"one","components":["web","api"]},
        "deployment":{"id":"staging-1","build":"one","environment":"staging"},
        "inventory":{"position":1,"citation":"c".repeat(64),"sha256":"b".repeat(64),"build":"one"}
    })
}

#[test]
fn replay_preserves_only_scoped_measurements() -> Result<(), Box<dyn std::error::Error>> {
    let evidence = [Observation {
        citation: &"c".repeat(64),
        digest: &"b".repeat(64),
        locally_measured: true,
    }];
    let mut input = declaration();
    let raw = serde_json::to_vec(&input)?;
    let first = Snapshot::propose(&raw, PROJECT, None, &evidence)?;
    let document = json!(first);
    let id = first.identity();
    assert_eq!(document["links"]["inventory_digest"], "corroborated");
    assert_eq!(document["links"]["inventory_build"], "declared");
    assert_eq!(document["links"]["components"][0]["source"], "unknown");
    assert_eq!(document["links"]["components"][1]["source"], "declared");
    assert_eq!(Snapshot::restore(&document, &id, PROJECT, None, &evidence)?.identity(), id);
    assert!(Snapshot::restore(&document, &id, PROJECT, Some(&id), &evidence).is_err());
    assert!(Snapshot::restore(&document, &id, PROJECT, None, &[]).is_err());
    assert!(Snapshot::propose(&raw, &"f".repeat(32), None, &evidence).is_err());
    let mut altered = document;
    altered["links"]["deployment_build"] = json!("corroborated");
    let forged = scorchkit_core::observation::canonical_json_sha256(&altered);
    assert!(Snapshot::restore(&altered, &forged, PROJECT, None, &evidence).is_err());

    input["inventory"]["sha256"] = json!("d".repeat(64));
    let second = Snapshot::propose(&serde_json::to_vec(&input)?, PROJECT, Some(&id), &evidence)?;
    assert_eq!(json!(second)["links"]["inventory_digest"], "conflicting");
    assert_eq!(second.changes(Some(&first))["inventory"]["after"], input["inventory"]);
    input["inventory"] = Value::Null;
    input["build"] = Value::Null;
    input["deployment"]["build"] = Value::Null;
    let third = Snapshot::propose(&serde_json::to_vec(&input)?, PROJECT, None, &[])?;
    assert_eq!(json!(third)["links"]["deployment_build"], "unknown");
    assert_eq!(json!(third)["links"]["inventory_digest"], "unknown");
    Ok(())
}

#[test]
fn invalid_or_ambiguous_declarations_never_become_snapshots() {
    let evidence = [Observation {
        citation: &"c".repeat(64),
        digest: &"b".repeat(64),
        locally_measured: true,
    }];
    for (pointer, invalid) in [
        ("/components/0", json!(["web", null])),
        ("/build", json!(["one", ["web", "api"]])),
        ("/components/0/id", json!("api")),
        ("/components/1/id", json!("API")),
        ("/components/0/source", json!("latest")),
        ("/build/components/0", json!("missing")),
        ("/build/components/1", json!("web")),
        ("/deployment/build", json!("other")),
        ("/inventory/position", json!(0)),
        ("/inventory/citation", json!("e".repeat(64))),
        ("/release", json!("../private")),
        ("/policy", json!("v1\n")),
        ("/components", json!(vec![json!({"id":"a"}); 33])),
    ] {
        let mut input = declaration();
        if let Some(field) = input.pointer_mut(pointer) {
            *field = invalid;
        }
        assert!(Snapshot::propose(input.to_string().as_bytes(), PROJECT, None, &evidence).is_err());
    }
    let valid = declaration();
    let positional: Vec<_> = [
        "schema",
        "project",
        "release",
        "policy",
        "components",
        "build",
        "deployment",
        "inventory",
    ]
    .iter()
    .map(|key| &valid[key])
    .collect();
    assert!(Snapshot::propose(json!(positional).to_string().as_bytes(), PROJECT, None, &evidence)
        .is_err());
    let original = valid.to_string();
    let repeated = original.replace(r#""id":"web""#, r#""id":"web","\u0069d":"web""#);
    assert!(Snapshot::propose(repeated.as_bytes(), PROJECT, None, &evidence).is_err());
    let mut raw = original.into_bytes();
    raw.resize(MAX_BYTES, b' ');
    assert!(Snapshot::propose(&raw, PROJECT, None, &evidence).is_ok());
    raw.push(b' ');
    assert!(Snapshot::propose(&raw, PROJECT, None, &evidence).is_err());
}

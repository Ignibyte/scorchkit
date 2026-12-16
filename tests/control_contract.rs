//! External-consumer compatibility checks for the stable control package.

use scorchkit_control::{description_v1, ControlEventV1, ControlQueryV1, ControlRequestV1};
use sha2::{Digest, Sha256};

#[test]
fn v1_description_matches_the_external_compatibility_fixture() {
    let description = description_v1().expect("generate public control description");
    let schemas = serde_json::to_vec(&description.schemas).expect("encode generated schemas");
    let actual = serde_json::json!({
        "schemaVersion": description.schema_version,
        "apiSchemaVersion": description.api_schema_version,
        "eventSchemaVersion": description.event_schema_version,
        "operations": description
            .operations
            .into_iter()
            .map(|operation| serde_json::json!([
                operation.name,
                operation.class,
                operation.behavior,
                operation.engagement_required,
            ]))
            .collect::<Vec<_>>(),
        "schemas": description
            .schemas
            .into_iter()
            .map(|schema| schema.name)
            .collect::<Vec<_>>(),
        "schemaSha256": format!("{:x}", Sha256::digest(schemas)),
    });
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/control/v1-description.json"))
            .expect("decode checked-in control fixture");
    assert_eq!(actual, expected);
}

#[test]
fn storage_cli_adapter_has_no_direct_canonical_storage_dependency() {
    let source = include_str!("../src/cli/control_adapter.rs");
    assert!(!source.contains("crate::storage"));
    assert!(!source.contains("sqlx::"));
    assert!(source.contains("ControlService"));
}

#[test]
fn external_package_consumer_can_round_trip_a_v1_request() {
    let request = ControlRequestV1::query(ControlQueryV1::Describe, None);
    let encoded = serde_json::to_vec(&request).expect("encode request");
    let decoded: ControlRequestV1 = serde_json::from_slice(&encoded).expect("decode request");
    assert_eq!(decoded, request);
    decoded.validate().expect("validate external request");
}

#[test]
fn v1_event_replay_preserves_utc_wire_precision() {
    for (incoming, canonical) in [
        ("2026-12-01T01:00:00+01:00", "2026-12-01T00:00:00Z"),
        ("2026-12-01T00:00:00.1Z", "2026-12-01T00:00:00.100Z"),
        ("2026-12-01T00:00:00.1234Z", "2026-12-01T00:00:00.123400Z"),
        ("1969-12-31T23:59:59.999999999Z", "1969-12-31T23:59:59.999999999Z"),
        ("2016-12-31T23:59:60Z", "2016-12-31T23:59:60Z"),
        ("2017-01-01T00:59:60.000000001+01:00", "2016-12-31T23:59:60.000000001Z"),
        ("+10000-01-01T00:30:00+01:00", "9999-12-31T23:30:00Z"),
        ("+10001-01-01T00:00:00Z", "+10001-01-01T00:00:00Z"),
        ("-0001-01-01T00:00:00Z", "-0001-01-01T00:00:00Z"),
        ("-262143-01-01T00:00:00Z", "-262143-01-01T00:00:00Z"),
        ("+262142-12-31T23:59:59.999999999Z", "+262142-12-31T23:59:59.999999999Z"),
        (" 2000- 2-29 3: 4:5.123456789012 UTC ", "2000-02-29T03:04:05.123456789Z"),
        ("1970-1-1t0:0:0−0130", "1970-01-01T01:30:00Z"),
    ] {
        let mut wire = serde_json::json!({
            "schemaVersion": "scorchkit.control.event/v1",
            "sequence": 1,
            "kind": "job_changed",
            "resourceType": "job",
            "resourceId": "00000000-0000-0000-0000-000000000001",
            "resourceRevision": 2,
            "occurredAt": incoming,
            "payload": {}
        });
        let event: ControlEventV1 = serde_json::from_value(wire.clone()).expect("read v1 event");
        wire["occurredAt"] = serde_json::json!(canonical);
        assert_eq!(serde_json::to_value(event).expect("write v1 event"), wire);
    }
}

#[test]
fn timestamp_rejects_invalid_inputs_and_orders_the_entire_leap_second() {
    use scorchkit_control::ControlTimestampV1;

    for invalid in [
        "2001-02-29T00:00:00Z",
        "2000-01-01T00:00:61Z",
        "2000-01-01T24:00:00Z",
        "2000-01-01T00:00:00+01:60",
        "2000-01-01T00:00:00+24:00",
        "2000-01-01T00:00:00.",
        "2000-01-01T00:00:00.Z",
        "2000-01-01T00:00:00Z trailing",
        "2000-01-01T00:00:00",
        "10000-01-01T00:00:00Z",
        "+262143-01-01T00:00:00Z",
        "-262143-01-01T00:00:00+00:01",
    ] {
        assert!(invalid.parse::<ControlTimestampV1>().is_err(), "{invalid}");
    }
    let instants = [
        "2016-12-31T23:59:59.999999999Z",
        "2016-12-31T23:59:60Z",
        "2016-12-31T23:59:60.999999999Z",
        "2017-01-01T00:00:00Z",
    ]
    .map(|s| s.parse::<ControlTimestampV1>().expect("valid leap boundary"));
    assert!(instants.windows(2).all(|pair| pair[0] < pair[1]));
    let (seconds, nanos) = instants[2].unix_parts();
    assert_eq!(nanos, 1_999_999_999);
    assert_eq!(ControlTimestampV1::from_unix_parts(seconds, nanos), Some(instants[2]));
    assert_eq!(ControlTimestampV1::from_unix_parts(seconds + 1, nanos), None);
    assert_eq!(ControlTimestampV1::from_unix_parts(seconds, 2_000_000_000), None);
}

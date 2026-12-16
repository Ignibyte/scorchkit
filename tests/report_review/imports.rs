//! Import local records only. An exchange is a file, never a request to replay.

use std::fs;
use std::sync::Arc;

use scorchkit::config::AppConfig;
use scorchkit::engine::observation::EvidencePayload;
use scorchkit::{
    ApplicationEvidenceFormat as Format, ApplicationEvidenceImportRequest as Import,
    ApplicationEvidenceSourceKind as Source, Capability, EffectClass, Engagement, EngagementPolicy,
    Engine, ManualApplicationFinding, ScopeRule, Severity, UtcTimestamp,
};
use serde_json::{json, Value};
use uuid::Uuid;

use super::TestResult;

struct Archive {
    root: tempfile::TempDir,
    reader: Engine,
}

impl Archive {
    fn new() -> TestResult<Self> {
        let root = tempfile::tempdir()?;
        let policy = EngagementPolicy::default()
            .allow_scope(ScopeRule::path_prefix(&root.path().canonicalize()?)?)
            .allow_capability(Capability::LocalState)
            .allow_effect(EffectClass::Passive);
        let reader = Engine::for_engagement(
            Arc::new(AppConfig::default()),
            Arc::new(Engagement::new("Stored evidence", policy)),
        );
        Ok(Self { root, reader })
    }

    fn save(&self, format: Format, document: &Value) -> TestResult<Import> {
        let path = self.root.path().join("archive.json");
        let bytes = serde_json::to_vec(document)?;
        fs::write(&path, &bytes)?;
        Ok(Import {
            target: "http://127.0.0.1/review".into(),
            path,
            format,
            expected_sha256: scorchkit_core::sha256_hex(&bytes),
            source_kind: Source::Human,
            source_label: " local-review ".into(),
            finding_id: None,
            new_finding: Some(ManualApplicationFinding {
                severity: Severity::Low,
                title: "Check the selected setting".into(),
                description: "Review the stored response".into(),
                remediation: Some("Confirm the default".into()),
                cwe_id: Some(16),
            }),
        })
    }
}

fn exchange() -> Value {
    json!({
        "startedDateTime":"2026-01-01T00:00:00Z","persona":"reviewer",
        "request":{"method":"post","url":"http://127.0.0.1/review/settings?token=fixture-private-query",
            "headers":{"X-Context":"preview","Cookie":"session=fixture-private-cookie"},
            "postData":{"text":"password=fixture-private-body"}},
        "response":{"status":200,"headers":[{"name":"Set-Cookie","value":"user=fixture-private-response"}],
            "content":{"text":"token=fixture-private-content"}}
    })
}

#[test]
fn imported_exchange_reopens_with_original_provenance_and_redacted_evidence() -> TestResult {
    let archive = Archive::new()?;
    let mut request = archive.save(Format::HttpExchange, &exchange())?;
    request.expected_sha256.make_ascii_uppercase();
    let bytes = fs::read(&request.path)?;
    let saved = archive.reader.prepare_application_evidence_import(&request)?;
    let reopened = archive.reader.prepare_application_evidence_import(&request)?;
    assert_eq!(saved.assessment, reopened.assessment);
    assert_eq!(saved.evidence, reopened.evidence);
    assert_eq!(saved.assessment.source_label, "local-review");
    assert_eq!(saved.assessment.input_sha256, scorchkit_core::sha256_hex(&bytes));
    assert_eq!(saved.assessment.entries_imported, 1);
    let finding = saved.new_finding.ok_or("missing imported finding")?;
    let canonical = finding.canonical_appsec();
    assert_eq!(
        saved.assessment.finding_identity.as_deref(),
        Some(canonical.identity.value.as_str())
    );
    assert_eq!(canonical.evidence, saved.evidence);
    let proof = &saved.evidence[0];
    assert_eq!(proof.provenance.scanner_id, "manual-human");
    assert_eq!(
        proof.provenance.collected_at,
        UtcTimestamp::parse_from_rfc3339("2026-01-01T00:00:00Z")?
    );
    assert!(proof.redaction.applied);
    let EvidencePayload::Http { exchange } = &proof.payload else {
        return Err("missing exchange".into());
    };
    assert_eq!(exchange.method, "POST");
    assert_eq!(exchange.route.as_deref(), Some("/review/settings"));
    assert_eq!(exchange.authentication_persona.as_deref(), Some("reviewer"));
    assert!(exchange.request_headers.values().any(|v| v == "preview"));
    let serialized = serde_json::to_string(&finding)?;
    assert!(!serialized.contains("fixture-private"));
    assert!(serialized.contains("REDACTED"));
    assert_eq!(fs::read(request.path)?, bytes);
    Ok(())
}

#[test]
fn har_attachment_is_all_or_nothing_and_preserves_the_existing_finding_link() -> TestResult {
    let archive = Archive::new()?;
    let mut second = exchange();
    second["request"]["url"] = json!("http://127.0.0.1/review/summary");
    second["response"]["status"] = json!(204);
    let mut document = json!({"log":{"entries":[exchange(),second]}});
    let id = Uuid::new_v4();
    let mut request = archive.save(Format::Har, &document)?;
    request.source_kind = Source::Proxy;
    request.finding_id = Some(id);
    assert!(archive.reader.prepare_application_evidence_import(&request).is_err());
    request.new_finding = None;
    let first = archive.reader.prepare_application_evidence_import(&request)?;
    assert_eq!(first.existing_finding_id, Some(id));
    assert!(first.new_finding.is_none());
    assert_eq!(first.assessment.entries_imported, 2);
    assert!(first.evidence.iter().all(|r| r.provenance.scanner_id == "manual-proxy"));
    assert_eq!(
        first.assessment.evidence_identities,
        first.evidence.iter().map(|r| r.identity.clone()).collect::<Vec<_>>()
    );
    for outside in [
        "http://127.0.0.1/reviewed/summary",
        "http://127.0.0.1:8080/review",
        "http://127.0.0.2/review",
        "https://127.0.0.1/review",
    ] {
        document["log"]["entries"][1]["request"]["url"] = json!(outside);
        let changed = archive.save(Format::Har, &document)?;
        assert!(archive.reader.prepare_application_evidence_import(&changed).is_err(), "{outside}");
    }
    // Restoring the original linkage without restoring the original bytes must fail too.
    assert!(archive.reader.prepare_application_evidence_import(&request).is_err());
    Ok(())
}

#[test]
fn malformed_or_oversized_fields_do_not_turn_into_partial_evidence() -> TestResult {
    let archive = Archive::new()?;
    for (path, replacement) in [
        ("/startedDateTime", json!("yesterday")),
        ("/startedDateTime", json!(true)),
        ("/request/method", json!("post now")),
        ("/request/headers", json!({"x-origin":"a","X-Origin":"b"})),
        ("/request/headers", json!({"context":false})),
        ("/request/headers", json!(42)),
        ("/request/postData", json!({"encoding":"base64","text":"YQ=="})),
        ("/response/status", json!(600)),
        ("/response/headers", json!([{"name":"x\nfield","value":"unexpected"}])),
        ("/response/headers", json!([{"name":"context","value":"x".repeat(16*1024+1)}])),
        ("/response/content/text", json!(false)),
        ("/response/content/text", json!("x".repeat(64 * 1024 + 1))),
        ("/persona", json!(" ")),
    ] {
        let mut item = exchange();
        *item.pointer_mut(path).ok_or("fixture field missing")? = replacement;
        let request = archive.save(Format::HttpExchange, &item)?;
        let error = archive
            .reader
            .prepare_application_evidence_import(&request)
            .err()
            .ok_or_else(|| format!("accepted {path}"))?;
        assert!(!error.to_string().contains("fixture-private"));
    }
    let mut large = exchange();
    large["response"]["content"]["text"] = json!("x".repeat(64 * 1024));
    for entries in [vec![], vec![exchange(); 65], vec![large; 17]] {
        let request = archive.save(Format::Har, &json!({"log":{"entries":entries}}))?;
        assert!(archive.reader.prepare_application_evidence_import(&request).is_err());
    }
    Ok(())
}

#[test]
fn archive_access_requires_the_authorized_file_and_valid_link_metadata() -> TestResult {
    let archive = Archive::new()?;
    let mut request = archive.save(Format::HttpExchange, &exchange())?;
    let other = Archive::new()?;
    assert!(other.reader.prepare_application_evidence_import(&request).is_err());
    #[cfg(unix)]
    {
        let mut alias = request.clone();
        alias.path = archive.root.path().join("alias");
        std::os::unix::fs::symlink(&request.path, &alias.path)?;
        assert!(archive.reader.prepare_application_evidence_import(&alias).is_err());
    }
    let good = request.clone();
    request.source_kind = Source::Tool;
    let prepared = archive.reader.prepare_application_evidence_import(&request)?;
    assert_eq!(prepared.evidence[0].provenance.scanner_id, "manual-tool");
    request.new_finding.as_mut().ok_or("missing fixture")?.cwe_id = Some(0);
    assert!(archive.reader.prepare_application_evidence_import(&request).is_err());
    for invalid in [
        Import { expected_sha256: "short".into(), ..good.clone() },
        Import { expected_sha256: "0".repeat(64), ..good.clone() },
        Import { path: archive.root.path().into(), ..good.clone() },
        Import { target: "http://127.0.0.1/review?extra=true".into(), ..good.clone() },
        Import { source_label: " ".into(), ..good.clone() },
        Import { new_finding: None, ..good },
    ] {
        assert!(archive.reader.prepare_application_evidence_import(&invalid).is_err());
    }
    Ok(())
}

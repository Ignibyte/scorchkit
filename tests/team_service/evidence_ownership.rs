//! Exercise the authenticated evidence reads that saved reviews will need.

use super::{other_error, request};
use scorchkit::control_contract::{
    ControlErrorCodeV1, ControlQueryV1, ControlResponseOutcomeV1, ControlResultV1, EvidenceViewV1,
    PageRequestV1, PageV1,
};
use scorchkit::engine::{finding::Finding, observation::ScannerProvenance, severity::Severity};
use scorchkit::storage::{findings, scans};
use scorchkit::team::TeamSession;
use std::error::Error;
use uuid::Uuid;

pub async fn record_observations(
    url: &str,
    reader: &TeamSession,
    stamps: &[&str],
) -> Result<(Uuid, Vec<Uuid>), Box<dyn Error>> {
    let project = reader.principal().project_id;
    let pool = scorchkit::storage::connect(url).await?;
    let mut scan_ids = Vec::new();
    for stamp in stamps {
        let observed: scorchkit::UtcTimestamp = stamp.parse()?;
        let scan = scans::save_scan(
            &pool,
            project,
            "src/fixture.rs",
            "fixture",
            observed,
            Some(observed),
            &[],
            &[],
            &serde_json::json!({}),
        )
        .await?;
        let finding = Finding::new(
            "fixture",
            Severity::Info,
            "Review fixture",
            "Stored observation",
            "src/fixture.rs:1",
        )
        .with_provenance(ScannerProvenance::new("fixture", observed))
        .with_evidence("same observation");
        findings::save_findings(&pool, project, scan.id, &[finding]).await?;
        scan_ids.push(scan.id);
    }
    let rows = findings::list_findings(&pool, project).await?;
    let [finding] = rows.as_slice() else {
        return Err(other_error("expected one tracked finding after repeated observations").into());
    };
    pool.close().await;
    Ok((finding.id, scan_ids))
}

const fn evidence_query(finding_id: Uuid, cursor: Option<String>) -> ControlQueryV1 {
    ControlQueryV1::ListEvidence { finding_id, page: PageRequestV1 { limit: 1, cursor } }
}

async fn read_page(
    reader: &TeamSession,
    query: ControlQueryV1,
) -> Result<PageV1<EvidenceViewV1>, Box<dyn Error>> {
    let response = reader.execute_control(request(query, reader.principal().engagement_id)).await;
    let ControlResponseOutcomeV1::Success(result) = response.result else {
        return Err(other_error("authenticated evidence query failed").into());
    };
    let ControlResultV1::Evidence(page) = *result else {
        return Err(other_error("evidence query returned a different resource").into());
    };
    assert_eq!(page.items.len(), 1);
    Ok(page)
}

pub async fn check(
    alpha: &TeamSession,
    beta: &TeamSession,
    urls: [&str; 2],
) -> Result<(), Box<dyn Error>> {
    let (alpha_finding, alpha_scans) =
        record_observations(urls[0], alpha, &["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"])
            .await?;
    let (beta_finding, beta_scans) =
        record_observations(urls[1], beta, &["2026-01-03T00:00:00Z"]).await?;
    let first = read_page(alpha, evidence_query(alpha_finding, None)).await?;
    let cursor = first.next_cursor.ok_or_else(|| other_error("missing second observation"))?;
    let second = read_page(alpha, evidence_query(alpha_finding, Some(cursor.clone()))).await?;
    let third = read_page(beta, evidence_query(beta_finding, None)).await?;
    assert!(second.next_cursor.is_none() && third.next_cursor.is_none());
    let observations = [&first.items[0], &second.items[0], &third.items[0]];
    let source = [
        (alpha_finding, alpha_scans[0], "2026-01-01T00:00:00Z"),
        (alpha_finding, alpha_scans[1], "2026-01-02T00:00:00Z"),
        (beta_finding, beta_scans[0], "2026-01-03T00:00:00Z"),
    ];
    for (row, (parent, scan_id, stamp)) in observations.into_iter().zip(source) {
        assert_eq!((row.finding_id, row.scan_id), (parent, scan_id));
        assert_eq!(row.canonical["provenance"]["collected_at"], stamp);
        assert_eq!(row.evidence_identity, first.items[0].evidence_identity);
    }
    assert_ne!(first.items[0].id, second.items[0].id);
    assert_ne!(alpha_finding, beta_finding);

    let own_engagement = beta.principal().engagement_id;
    for (query, engagement, code) in [
        (evidence_query(alpha_finding, None), own_engagement, ControlErrorCodeV1::NotFound),
        (
            evidence_query(beta_finding, Some(cursor)),
            own_engagement,
            ControlErrorCodeV1::InvalidRequest,
        ),
        (
            evidence_query(beta_finding, None),
            alpha.principal().engagement_id,
            ControlErrorCodeV1::PrincipalBindingMismatch,
        ),
    ] {
        let result = beta.execute_control(request(query, engagement)).await;
        assert!(
            matches!(result.result, ControlResponseOutcomeV1::Error(error) if error.code == code)
        );
    }
    Ok(())
}

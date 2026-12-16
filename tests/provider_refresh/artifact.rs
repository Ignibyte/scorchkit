//! A fixture database and two local executables exercise the entire offline SBOM handoff.

use super::{download, fs, refresh, Fixture, MockServer, TestResult};
use scorchkit::{
    DependencyEvidenceKind, ProviderSnapshotState, SupplyChainCoverageStatus, SupplyChainGapKind,
    SupplyChainProvider, SupplyChainTargetKind,
};
use sha2::{Digest, Sha256};

const SYFT: &str = r#"
if [ "$1" = --version ]; then echo 'syft 1.50.0'; exit 0; fi
test "$1" = --config && test -s "$2" && test "$4" = scan || exit 41
test "$7" = cyclonedx-json@1.6
case "$5" in
    dir:*|oci-dir:*) test -d "${5#*:}" ;;
    file:*|oci-archive:*) test -f "${5#*:}" ;;
    *) exit 42 ;;
esac
printf '%s\n' '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
"components":[{"type":"library","bom-ref":"demo","name":"demo","version":"1.0.0","purl":"pkg:cargo/demo@1.0.0"}],
"dependencies":[{"ref":"demo"}]}'
"#;

const GRYPE: &str = r#"
case "$1" in
    --version) echo 'grype 0.116.1' ;;
    --config)
        test -f "$2" && test "$4" = db || exit 51
        cache="${2%/*}/cache"
        case "$5" in
            import) test -s "$6"; printf 'fixture' > "$cache/data.db" ;;
            status) printf '{"valid":true,"schemaVersion":"6","path":"%s/data.db"}\n' "$cache" ;;
            *) exit 52 ;;
        esac ;;
    sbom:*)
        test "$2" = --config && test -s "$3" || exit 53
        test -s "${1#sbom:}"
        printf '%s\n' '{"descriptor":{"name":"grype","version":"0.116.1"},"matches":[{
          "artifact":{"type":"rust-crate","name":"demo","version":"1.0.0","purl":"pkg:cargo/demo@1.0.0","locations":[{"path":"app/lib"}]},
          "vulnerability":{"id":"LOCAL-1","severity":"critical","namespace":"local","fix":{"versions":["1.1.0"]}}
        }]}' ;;
    *) exit 54 ;;
esac
"#;

fn database_archive() -> TestResult<Vec<u8>> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    let bytes = b"fixture";
    header.set_mode(0o600);
    header.set_size(u64::try_from(bytes.len())?);
    header.set_cksum();
    tar.append_data(&mut header, "data.db", &bytes[..])?;
    Ok(zstd::stream::encode_all(tar.into_inner()?.as_slice(), 1)?)
}

pub async fn install(fixture: &Fixture) -> TestResult {
    let server = MockServer::start();
    let body = database_archive()?;
    let endpoint = server.mock(|when, then| {
        when.path("/archive");
        then.status(200).body(body.clone());
    });
    let mut request =
        refresh("database", download(&server, "/archive", "downloads/local.tar.zst", &body)?);
    request.provider = SupplyChainProvider::Grype;
    fixture.tool("grype", GRYPE)?;
    fixture.tool("syft", SYFT)?;
    let selected = fixture.engine(true)?.supply_chain_cache_refresh(&request).await?;
    assert_eq!(selected.state, ProviderSnapshotState::Ready);
    assert_eq!(fixture.status("grype")?, selected);
    assert_eq!(fs::read(selected.consumer_path.join("data.db"))?, b"fixture");
    assert!(!selected.canonical_path.join("downloads").exists());
    assert!(!selected.canonical_path.join("work").exists());
    endpoint.assert_calls(1);
    Ok(())
}

#[tokio::test]
async fn owned_inventory_is_reusable_without_recataloging_the_target() -> TestResult {
    let fixture = Fixture::new()?;
    install(&fixture).await?;
    let engine = fixture.engine(false)?;
    let file = fixture.source.join("app.tar");
    fs::write(&file, b"application fixture")?;
    let mut inventory = None;
    for (kind, path) in [
        (SupplyChainTargetKind::DirectoryArtifact, &fixture.source),
        (SupplyChainTargetKind::FileArtifact, &file),
        (SupplyChainTargetKind::OciArchive, &file),
        (SupplyChainTargetKind::OciLayout, &fixture.source),
    ] {
        let scan = engine
            .supply_chain_scan_with_profile(path, kind, "standard", Some("build-42".into()))
            .await?;
        let evidence = scan.supply_chain.ok_or("assessment")?;
        assert_eq!(
            evidence.coverage_status,
            SupplyChainCoverageStatus::Complete,
            "{:?}",
            evidence.gaps
        );
        assert_eq!(evidence.target.kind, kind);
        let sbom = evidence.sbom.ok_or("inventory")?;
        assert_eq!(sbom.producer, "syft");
        let bytes = fs::read(&sbom.canonical_path)?;
        assert_eq!(sbom.sha256, format!("{:x}", Sha256::digest(&bytes)));
        assert_eq!(sbom.size_bytes, u64::try_from(bytes.len())?);
        assert_eq!(scan.findings.len(), 1);
        assert!(scan.findings[0].remediation.as_deref().is_some_and(|text| text.contains("1.1.0")));
        assert_eq!(evidence.observations.len(), 1);
        let record = &evidence.observations[0];
        assert_eq!(record.package.evidence_kind, DependencyEvidenceKind::BuiltArtifactComponent);
        assert_eq!(record.package.purl.as_deref(), Some("pkg:cargo/demo@1.0.0"));
        assert_eq!(record.provider_snapshot_id.as_deref(), Some("database"));
        assert_eq!(record.target_revision, "build-42");
        assert_eq!(
            record.raw_evidence_sha256,
            format!("{:x}", Sha256::digest(fs::read(&record.raw_evidence_path)?))
        );
        inventory = Some(bytes);
    }
    fixture.tool("syft", "exit 99")?;
    let imported = fixture.source.join("saved.cdx.json");
    let original = inventory.ok_or("inventory bytes")?;
    fs::write(&imported, &original)?;
    let scan = engine
        .supply_chain_scan_with_profile(
            &imported,
            SupplyChainTargetKind::CycloneDxSbom,
            "thorough",
            Some("build-42".into()),
        )
        .await?;
    assert!(!scan.execution_successful());
    let evidence = scan.supply_chain.ok_or("assessment")?;
    let sbom = evidence.sbom.ok_or("import")?;
    assert_eq!(sbom.producer, "supplied");
    assert_ne!(sbom.canonical_path, imported);
    assert_eq!(fs::read(sbom.canonical_path)?, original);
    assert_eq!(evidence.observations.len(), 1);
    assert_eq!(evidence.gaps.len(), 1);
    assert_eq!(evidence.gaps[0].component.as_deref(), Some("trivy"));
    assert_eq!(evidence.gaps[0].kind, SupplyChainGapKind::MissingTool);
    Ok(())
}

#[tokio::test]
async fn changed_inventory_or_invalid_consumer_output_is_never_reported_as_clean() -> TestResult {
    let fixture = Fixture::new()?;
    install(&fixture).await?;
    let engine = fixture.engine(false)?;
    for (script, expected) in [
        ("echo '0.116.10'", SupplyChainGapKind::IncompatibleToolVersion),
        (
            r#"if [ "$1" = --version ]; then echo '0.116.1'; else echo '{"matches":[]}'; fi"#,
            SupplyChainGapKind::OutputInvalid,
        ),
        (
            r#"if [ "$1" = --version ]; then echo '0.116.1'; else echo '{}' > "${1#sbom:}"; echo '{}'; fi"#,
            SupplyChainGapKind::ArtifactUnavailable,
        ),
        (
            r#"if [ "$1" = --version ]; then echo '0.116.1'; else exit 2; fi"#,
            SupplyChainGapKind::ConsumerFailed,
        ),
    ] {
        fixture.tool("grype", script)?;
        let result = engine
            .supply_chain_scan_with_profile(
                &fixture.source,
                SupplyChainTargetKind::DirectoryArtifact,
                "standard",
                None,
            )
            .await?;
        assert!(!result.execution_successful());
        assert!(result.findings.is_empty());
        let evidence = result.supply_chain.ok_or("assessment")?;
        assert!(evidence.observations.is_empty());
        assert_eq!(evidence.gaps.len(), 1);
        assert_eq!(evidence.gaps[0].kind, expected, "{:?}", evidence.gaps);
    }
    Ok(())
}

#[tokio::test]
async fn producer_failures_block_both_consumers_until_a_valid_inventory_is_available() -> TestResult
{
    use SupplyChainGapKind as Gap;

    let fixture = Fixture::new()?;
    install(&fixture).await?;
    let engine = fixture.engine(false)?;
    let path = fixture.root.path().join("syft");
    let marker = fixture.root.path().join("grype.calls");
    fixture.tool("grype", r#"printf 'unexpected' >> "$0.calls"; exit 30"#)?;
    fs::remove_file(&path)?;
    for (reply, kind) in [
        (None, Gap::MissingTool),
        (Some("echo '1.50.1'"), Gap::IncompatibleToolVersion),
        (
            Some(r#"if [ "$1" = --version ]; then echo '1.50.0'; else exit 3; fi"#),
            Gap::ProducerFailed,
        ),
        (
            Some(r#"if [ "$1" = --version ]; then echo '1.50.0'; else echo '{}'; fi"#),
            Gap::OutputInvalid,
        ),
    ] {
        if let Some(reply) = reply {
            fixture.tool("syft", reply)?;
        }
        let result = engine
            .supply_chain_scan_with_profile(
                &fixture.source,
                SupplyChainTargetKind::DirectoryArtifact,
                "thorough",
                None,
            )
            .await?;
        assert!(!result.execution_successful());
        let data = result.supply_chain.ok_or("missing assessment")?;
        assert!(data.sbom.is_none());
        assert!(data.observations.is_empty());
        assert_eq!(data.gaps.len(), 3);
        for (component, expected) in [
            ("syft", kind),
            ("grype", Gap::UpstreamUnavailable),
            ("trivy", Gap::UpstreamUnavailable),
        ] {
            assert!(
                data.gaps
                    .iter()
                    .any(|g| g.component.as_deref() == Some(component) && g.kind == expected),
                "{:?}",
                data.gaps
            );
        }
        assert!(!marker.exists());
    }
    fixture.tool("syft", SYFT)?;
    fixture.tool("grype", GRYPE)?;
    let healthy = engine
        .supply_chain_scan_with_profile(
            &fixture.source,
            SupplyChainTargetKind::DirectoryArtifact,
            "standard",
            None,
        )
        .await?;
    assert!(healthy.execution_successful());
    assert_eq!(healthy.findings.len(), 1);
    Ok(())
}

#[tokio::test]
async fn source_review_distinguishes_an_absent_tool_from_a_failed_or_unreadable_report(
) -> TestResult {
    use super::{advisory, OSV_PATH};
    use SupplyChainGapKind as Gap;

    let fixture = Fixture::new()?;
    let server = MockServer::start();
    let data = advisory()?;
    let endpoint = server.mock(|when, then| {
        when.path("/source");
        then.status(200).body(data.clone());
    });
    let request = refresh("immutable", download(&server, "/source", OSV_PATH, &data)?);
    let snapshot = fixture.engine(true)?.supply_chain_cache_refresh(&request).await?;
    let engine = fixture.engine(false)?;
    let path = fixture.source.join("Cargo.lock");
    fs::write(&path, "version = 4\n")?;
    for (reply, kind) in [
        (None, Gap::MissingTool),
        (Some("echo '2.3.80'"), Gap::IncompatibleToolVersion),
        (
            Some(
                r#"if [ "$1" = --version ]; then echo '2.3.8'; else echo '{"results":"incomplete"}'; fi"#,
            ),
            Gap::OutputInvalid,
        ),
    ] {
        if let Some(reply) = reply {
            fixture.tool("osv-scanner", reply)?;
        }
        let result = engine
            .supply_chain_scan_with_profile(
                &fixture.source,
                SupplyChainTargetKind::SourceDirectory,
                "quick",
                None,
            )
            .await?;
        assert!(!result.execution_successful());
        let report = result.supply_chain.ok_or("missing source assessment")?;
        assert!(report.observations.is_empty());
        assert_eq!(report.gaps.len(), 1);
        assert_eq!(report.gaps[0].kind, kind);
        assert_eq!(fs::read_to_string(&path)?, "version = 4\n");
        assert_eq!(fixture.status("osv")?, snapshot);
    }
    endpoint.assert_calls(1);
    Ok(())
}

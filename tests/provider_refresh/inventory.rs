//! A pre-provisioned secondary snapshot must validate before an offline consumer can run.

use std::path::{Path, PathBuf};

use scorchkit::{
    ProviderSnapshotState, ScanResult, SupplyChainCoverageStatus, SupplyChainGapKind as Gap,
    SupplyChainTargetKind, UtcTimestamp,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{artifact, fs, Fixture, TestResult};

const CONSUMER: &str = r#"
root=${0%/*}
if [ "$1" = --version ]; then echo 'trivy 0.74.0'; exit 0; fi
test "$1" = --config && test -s "$2" && test "$3" = --cache-dir || exit 41
test -s "$4/db/data" && test "$8" = sbom || exit 42
for option in --skip-db-update --skip-java-db-update --skip-vex-repo-update --offline-scan --disable-telemetry; do
    case " $* " in *" $option "*) ;; *) exit 43 ;; esac
done
for arg do inventory=$arg; done
/bin/cat "$inventory" > "$root/consumed"
/bin/cat "$root/secondary.json"
"#;

fn provision(fixture: &Fixture) -> TestResult<PathBuf> {
    let store = fixture.cache.join("trivy");
    let snapshot = store.join("snapshots/secondary");
    fs::create_dir_all(snapshot.join("cache/db"))?;
    let data = b"fixture database";
    fs::write(snapshot.join("cache/db/data"), data)?;
    let manifest = json!({
        "provider":"trivy", "snapshot_id":"secondary", "schema_version":"fixture-v1",
        "consumer_relative_path":"cache", "checked_at":UtcTimestamp::now(),
        "maximum_age_seconds":3600, "artifacts":[
            {"relative_path":"cache/db/data", "sha256":format!("{:x}",Sha256::digest(data))}
        ]
    });
    select_manifest(&store, &manifest)?;
    let selected = fixture.status("trivy")?;
    assert_eq!(selected.state, ProviderSnapshotState::Ready, "{selected:?}");
    assert_eq!(selected.consumer_path, snapshot.join("cache"));
    fixture.tool("trivy", CONSUMER)?;
    Ok(snapshot)
}

fn select_manifest(store: &Path, manifest: &Value) -> TestResult {
    let bytes = serde_json::to_vec(manifest)?;
    fs::write(store.join("snapshots/secondary/manifest.json"), &bytes)?;
    let pointer =
        json!({"snapshot_id":"secondary","manifest_sha256":format!("{:x}",Sha256::digest(&bytes))});
    fs::write(store.join("current.json"), serde_json::to_vec(&pointer)?)?;
    Ok(())
}

fn inventory() -> Value {
    json!({
        "bomFormat":"CycloneDX", "specVersion":"1.6", "version":1,
        "metadata":{"component":{"type":"application","name":"sample","bom-ref":"app"}},
        "components":[{"type":"library","bom-ref":"lib","name":"demo",
            "version":"1.0.0","purl":"pkg:cargo/demo@1.0.0"}],
        "dependencies":[{"ref":"app","dependsOn":["lib"]},{"ref":"lib"}]
    })
}

async fn review(fixture: &Fixture, bytes: &[u8]) -> TestResult<ScanResult> {
    let input = fixture.source.join("sample.cdx.json");
    fs::write(&input, bytes)?;
    let result = fixture
        .engine(false)?
        .supply_chain_scan_with_profile(
            &input,
            SupplyChainTargetKind::CycloneDxSbom,
            "thorough",
            Some("revision-7".into()),
        )
        .await?;
    assert_eq!(fs::read(input)?, bytes);
    Ok(result)
}

#[tokio::test]
async fn independent_consumers_share_one_inventory_and_retain_both_source_reports() -> TestResult {
    let fixture = Fixture::new()?;
    artifact::install(&fixture).await?;
    provision(&fixture)?;
    let body = json!({"SchemaVersion":2, "Results":[{"Target":"inventory","Class":"cargo",
        "Vulnerabilities":[{"VulnerabilityID":"LOCAL-1","PkgName":"demo",
            "InstalledVersion":"1.0.0","FixedVersion":"1.1.0","Severity":"LOW",
            "Title":"Review the example","PkgIdentifier":{"PURL":"pkg:cargo/demo@1.0.0"},
            "DataSource":{"Name":"fixture"}}]}]});
    let response = serde_json::to_vec(&body)?;
    fs::write(fixture.root.path().join("secondary.json"), &response)?;
    let bytes = serde_json::to_vec(&inventory())?;
    let result = review(&fixture, &bytes).await?;
    let restored: ScanResult = serde_json::from_slice(&serde_json::to_vec(&result)?)?;
    let evidence = restored.supply_chain.ok_or("assessment missing")?;
    assert_eq!(
        evidence.coverage_status,
        SupplyChainCoverageStatus::Complete,
        "{:?}",
        evidence.gaps
    );
    assert_eq!(fs::read(fixture.root.path().join("consumed"))?, bytes);
    assert_eq!(evidence.observations.len(), 2);
    assert_eq!(evidence.correlations.len(), 1);
    let group = &evidence.correlations[0];
    assert_eq!(group.target_revision, "revision-7");
    assert_eq!(group.observation_indexes, [0, 1]);
    assert_eq!(group.purl, "pkg:cargo/demo@1.0.0");
    assert!(group.advisory_ids.contains("LOCAL-1"));
    let primary = &evidence.observations[0];
    let secondary = &evidence.observations[1];
    assert_eq!(primary.tool, "grype");
    assert_eq!(secondary.tool, "trivy");
    assert_ne!(primary.severity, secondary.severity);
    assert_ne!(primary.raw_evidence_path, secondary.raw_evidence_path);
    assert_eq!(secondary.data_source.as_deref(), Some("fixture"));
    assert_eq!(secondary.provider_snapshot_id.as_deref(), Some("secondary"));
    assert_eq!(secondary.package.fixed_version.as_deref(), Some("1.1.0"));
    assert_eq!(fs::read(&secondary.raw_evidence_path)?, response);
    assert_eq!(secondary.raw_evidence_sha256, format!("{:x}", Sha256::digest(&response)));
    Ok(())
}

#[tokio::test]
async fn malformed_inventory_reports_both_unavailable_consumers_and_keeps_input_intact(
) -> TestResult {
    let fixture = Fixture::new()?;
    let mut dangling = inventory();
    dangling["dependencies"][0]["dependsOn"] = json!(["unlisted"]);
    let mut outdated = inventory();
    outdated["specVersion"] = json!("1.5");
    let mut invalid = inventory();
    invalid["components"][0]["type"] = json!("unsupported");
    for body in [
        b"malformed".to_vec(),
        serde_json::to_vec(&dangling)?,
        serde_json::to_vec(&outdated)?,
        serde_json::to_vec(&invalid)?,
    ] {
        let result = review(&fixture, &body).await?;
        assert!(!result.execution_successful());
        let assessment = result.supply_chain.ok_or("assessment missing")?;
        assert!(assessment.sbom.is_none());
        assert!(assessment.observations.is_empty());
        assert_eq!(assessment.gaps.len(), 3);
        for (component, kind) in [
            ("cyclonedx-import", Gap::OutputInvalid),
            ("grype", Gap::UpstreamUnavailable),
            ("trivy", Gap::UpstreamUnavailable),
        ] {
            assert!(
                assessment
                    .gaps
                    .iter()
                    .any(|gap| gap.component.as_deref() == Some(component) && gap.kind == kind),
                "{:?}",
                assessment.gaps
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn invalid_secondary_reports_keep_the_primary_result_and_an_explicit_gap() -> TestResult {
    let fixture = Fixture::new()?;
    artifact::install(&fixture).await?;
    provision(&fixture)?;
    let bytes = serde_json::to_vec(&inventory())?;
    for report in [
        json!({"Results":[]}),
        json!({"SchemaVersion":2,"Results":[{"Target":"app","Vulnerabilities":"invalid"}]}),
        json!({"SchemaVersion":2,"Results":[{"Target":"app","Vulnerabilities":[{"PkgName":"demo"}]}]}),
    ] {
        fs::write(fixture.root.path().join("secondary.json"), serde_json::to_vec(&report)?)?;
        let result = review(&fixture, &bytes).await?;
        assert!(!result.execution_successful());
        assert_eq!(result.findings.len(), 1);
        let evidence = result.supply_chain.ok_or("assessment")?;
        assert_eq!(evidence.observations.len(), 1);
        assert_eq!(evidence.observations[0].tool, "grype");
        assert_eq!(evidence.gaps.len(), 1);
        assert_eq!(evidence.gaps[0].kind, Gap::OutputInvalid, "{:?}", evidence.gaps);
        assert_eq!(evidence.gaps[0].component.as_deref(), Some("trivy"));
    }
    Ok(())
}

#[tokio::test]
async fn reopened_snapshot_rechecks_inventory_even_if_the_pointer_digest_is_current() -> TestResult
{
    let fixture = Fixture::new()?;
    let snapshot = provision(&fixture)?;
    let store = fixture.cache.join("trivy");
    let manifest: Value = serde_json::from_slice(&fs::read(snapshot.join("manifest.json"))?)?;
    let entry = &manifest["artifacts"][0];
    for artifacts in [
        json!([entry, entry]),
        json!([{"relative_path":"../data","sha256":entry["sha256"]}]),
        json!([{"relative_path":"cache/db/data","sha256":"0".repeat(64)}]),
    ] {
        let mut changed = manifest.clone();
        changed["artifacts"] = artifacts;
        select_manifest(&store, &changed)?;
        assert_eq!(fixture.status("trivy")?.state, ProviderSnapshotState::Invalid);
    }
    select_manifest(&store, &manifest)?;
    assert_eq!(fixture.status("trivy")?.state, ProviderSnapshotState::Ready);
    fs::write(snapshot.join("cache/extra"), b"not in manifest")?;
    let result = review(&fixture, &serde_json::to_vec(&inventory())?).await?;
    let assessment = result.supply_chain.ok_or("assessment")?;
    assert!(assessment
        .gaps
        .iter()
        .any(|gap| gap.component.as_deref() == Some("trivy")
            && gap.kind == Gap::InvalidProviderSnapshot));
    assert!(!fixture.root.path().join("consumed").exists());
    Ok(())
}

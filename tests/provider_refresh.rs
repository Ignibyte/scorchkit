//! Follow local provider data from a loopback download into an offline assessment.

use std::fs;
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::sync::Arc;

use httpmock::MockServer;
use scorchkit::config::AppConfig;
use scorchkit::{
    Capability, EffectClass, Engagement, EngagementPolicy, Engine, ProviderDownload,
    ProviderRefreshRequest, ProviderSnapshot, ProviderSnapshotState, ScopeRule,
    SupplyChainProvider, UtcTimestamp,
};
use sha2::{Digest, Sha256};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const OSV_PATH: &str = "cache/osv-scanner/crates.io/all.zip";

struct Fixture {
    root: tempfile::TempDir,
    cache: PathBuf,
    source: PathBuf,
    config: AppConfig,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let root = tempfile::tempdir()?;
        let base = root.path().canonicalize()?;
        let cache = base.join("cache");
        let source = base.join("source");
        fs::create_dir(&cache)?;
        fs::create_dir(&source)?;
        #[cfg(unix)]
        fs::set_permissions(&cache, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let mut config = AppConfig::default();
        config.supply_chain.cache_root.clone_from(&cache);
        config.supply_chain.osv_maximum_age_seconds = 3600;
        config.supply_chain.provider_download_limit_bytes = 64 * 1024;
        config.tools.osv_scanner = Some(base.join("osv-scanner").display().to_string());
        config.tools.grype = Some(base.join("grype").display().to_string());
        config.tools.syft = Some(base.join("syft").display().to_string());
        config.tools.trivy = Some(base.join("trivy").display().to_string());
        Ok(Self { root, cache, source, config })
    }

    fn engagement(&self, allow_download: bool) -> TestResult<Engagement> {
        let mut policy = EngagementPolicy::default()
            .allow_scope(ScopeRule::path_prefix(&self.cache)?)
            .allow_scope(ScopeRule::path_prefix(&self.source)?)
            .allow_scope(ScopeRule::Exact("127.0.0.1".into()))
            .allow_capability(Capability::CodeScan)
            .allow_capability(Capability::ExternalTool)
            .allow_capability(Capability::LocalState)
            .allow_effect(EffectClass::Passive);
        if allow_download {
            policy = policy.allow_capability(Capability::ProviderRefresh);
        }
        Ok(Engagement::new("local provider review", policy))
    }

    fn engine(&self, allow_download: bool) -> TestResult<Engine> {
        Ok(Engine::for_engagement(
            Arc::new(self.config.clone()),
            Arc::new(self.engagement(allow_download)?),
        ))
    }

    fn status(&self, provider: &str) -> TestResult<ProviderSnapshot> {
        self.engine(false)?
            .supply_chain_cache_status()?
            .into_iter()
            .find(|s| s.provider == provider)
            .ok_or_else(|| "provider missing".into())
    }

    fn assert_clean_stage(&self, request: &ProviderRefreshRequest) {
        let path =
            self.cache.join(request.provider.id()).join("staging").join(&request.snapshot_id);
        assert!(!path.exists(), "staging directory left at {}", path.display());
    }

    #[cfg(unix)]
    fn tool(&self, name: &str, script: &str) -> TestResult {
        let path = self.root.path().join(name);
        fs::write(&path, format!("#!/bin/sh\nset -eu\n{script}\n"))?;
        fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        Ok(())
    }
}

fn archive(name: &str, record: &[u8]) -> TestResult<Vec<u8>> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file(name, zip::write::SimpleFileOptions::default())?;
    writer.write_all(record)?;
    Ok(writer.finish()?.into_inner())
}

fn advisory() -> TestResult<Vec<u8>> {
    archive("LOCAL-1.json", br#"{"id":"LOCAL-1","modified":"2025-01-01T00:00:00Z","affected":[]}"#)
}

fn download(
    server: &MockServer,
    endpoint: &str,
    file: &str,
    body: &[u8],
) -> TestResult<ProviderDownload> {
    Ok(ProviderDownload {
        url: server.url(endpoint).parse()?,
        relative_path: file.into(),
        sha256: format!("{:x}", Sha256::digest(body)),
    })
}

fn refresh(id: &str, file: ProviderDownload) -> ProviderRefreshRequest {
    ProviderRefreshRequest {
        provider: SupplyChainProvider::Osv,
        snapshot_id: id.into(),
        schema_version: "fixture-v1".into(),
        downloads: vec![file],
        upstream_built_at: None,
        maximum_age_seconds: 7200,
    }
}

#[tokio::test]
async fn refresh_requires_permission_and_valid_layout_before_download() -> TestResult {
    let fixture = Fixture::new()?;
    let server = MockServer::start();
    let bytes = advisory()?;
    let endpoint = server.mock(|when, then| {
        when.path("/db");
        then.status(200).body(bytes.clone());
    });
    let request = refresh("denied", download(&server, "/db", OSV_PATH, &bytes)?);
    assert!(fixture.engine(false)?.supply_chain_cache_refresh(&request).await.is_err());
    fixture.assert_clean_stage(&request);
    let engine = fixture.engine(true)?;
    let mut duplicate = request.clone();
    duplicate.downloads.push(request.downloads[0].clone());
    let mut bad_digest = request.clone();
    bad_digest.downloads[0].sha256 = "bad".into();
    let mut wrong_provider = request.clone();
    wrong_provider.provider = SupplyChainProvider::Trivy;
    let mut expired = request.clone();
    expired.maximum_age_seconds = 0;
    let mut invalid = vec![
        (duplicate, "duplicate"),
        (bad_digest, "invalid artifact"),
        (wrong_provider, "unavailable"),
        (expired, "requires snapshot"),
    ];
    for (path, detail) in [
        ("../outside", "invalid artifact"),
        ("elsewhere/all.zip", "outside its owned layout"),
        ("cache/osv-scanner/crates.io/partial.zip", "all.zip"),
    ] {
        let mut malformed = request.clone();
        malformed.downloads[0].relative_path = path.into();
        invalid.push((malformed, detail));
    }
    for (attempt, detail) in invalid {
        let error = engine.supply_chain_cache_refresh(&attempt).await.expect_err("invalid request");
        assert!(error.to_string().contains(detail), "{error}");
        fixture.assert_clean_stage(&attempt);
    }
    endpoint.assert_calls(0);
    assert_eq!(fixture.status("osv")?.state, ProviderSnapshotState::Missing);
    assert!(!fixture.root.path().join("outside").exists());
    Ok(())
}

#[tokio::test]
async fn selected_snapshot_survives_rejected_updates_and_reopen_detects_drift() -> TestResult {
    let fixture = Fixture::new()?;
    let engine = fixture.engine(true)?;
    let server = MockServer::start();
    let valid = advisory()?;
    let endpoint = server.mock(|when, then| {
        when.path("/valid");
        then.status(200).body(valid.clone());
    });
    let request = refresh("initial", download(&server, "/valid", OSV_PATH, &valid)?);
    let selected = engine.supply_chain_cache_refresh(&request).await?;
    assert_eq!(selected.state, ProviderSnapshotState::Ready);
    assert_eq!(selected.maximum_age_seconds, 3600);
    assert_eq!(selected.computed_sha256.as_ref(), Some(&selected.expected_sha256));
    assert_eq!(fixture.status("osv")?, selected);
    fixture.assert_clean_stage(&request);
    let stored = selected.canonical_path.join(OSV_PATH);
    assert_eq!(fs::read(&stored)?, valid);
    let mut mismatch = request.clone();
    mismatch.snapshot_id = "mismatch".into();
    mismatch.downloads[0].sha256 = "0".repeat(64);
    for (attempt, detail) in [(&mismatch, "digest mismatch"), (&request, "already exists")] {
        let error = engine.supply_chain_cache_refresh(attempt).await.expect_err("failed update");
        assert!(error.to_string().contains(detail), "{error}");
        fixture.assert_clean_stage(attempt);
        assert_eq!(fixture.status("osv")?, selected);
    }
    endpoint.assert_calls(3);
    for (name, bytes, expected) in [
        ("truncated", vec![1, 2], "truncated"),
        ("invalid-json", archive("LOCAL-1.json", b"{")?, "not valid JSON"),
        (
            "wrong-id",
            archive("LOCAL-2.json", br#"{"id":"LOCAL-1","modified":"today","affected":[]}"#)?,
            "record contract",
        ),
        ("nested", archive("other/advisory.json", b"{}")?, "invalid advisory entry"),
    ] {
        let path = format!("/{name}");
        let bad = server.mock(|when, then| {
            when.path(&path);
            then.status(200).body(bytes.clone());
        });
        let attempt = refresh(name, download(&server, &path, OSV_PATH, &bytes)?);
        let error = engine.supply_chain_cache_refresh(&attempt).await.expect_err("invalid archive");
        assert!(error.to_string().contains(expected), "{error}");
        bad.assert_calls(1);
        fixture.assert_clean_stage(&attempt);
        assert_eq!(fixture.status("osv")?, selected);
    }
    fs::write(&stored, b"invalid")?;
    let invalid = fixture.status("osv")?;
    assert_eq!(invalid.state, ProviderSnapshotState::Invalid);
    assert!(invalid.validation_error.is_some());
    fs::write(&stored, valid)?;
    assert_eq!(fixture.status("osv")?, selected);
    fs::write(selected.canonical_path.join("manifest.json"), b"{}")?;
    let invalid = fixture.status("osv")?;
    assert_eq!(invalid.state, ProviderSnapshotState::Invalid);
    assert!(invalid
        .validation_error
        .as_deref()
        .is_some_and(|error| error.contains("manifest digest")));
    Ok(())
}

#[tokio::test]
async fn two_individually_valid_downloads_cannot_exceed_the_shared_budget() -> TestResult {
    let mut fixture = Fixture::new()?;
    let server = MockServer::start();
    let bytes = advisory()?;
    let endpoint = server.mock(|when, then| {
        when.path("/db");
        then.status(200).body(bytes.clone());
    });
    let mut request = refresh("multi", download(&server, "/db", OSV_PATH, &bytes)?);
    request.downloads.push(download(&server, "/db", "cache/osv-scanner/npm/all.zip", &bytes)?);
    let exact = bytes.len() * 2;
    fixture.config.supply_chain.provider_download_limit_bytes = exact - 1;
    let error =
        fixture.engine(true)?.supply_chain_cache_refresh(&request).await.expect_err("over budget");
    assert!(
        matches!(error, scorchkit::ScorchError::ProviderDownloadLimit { limit_bytes, .. } if limit_bytes == exact - 1)
    );
    fixture.assert_clean_stage(&request);
    assert_eq!(fixture.status("osv")?.state, ProviderSnapshotState::Missing);
    fixture.config.supply_chain.provider_download_limit_bytes = exact;
    let snapshot = fixture.engine(true)?.supply_chain_cache_refresh(&request).await?;
    for file in &request.downloads {
        assert_eq!(fs::read(snapshot.canonical_path.join(&file.relative_path))?, bytes);
    }
    assert_eq!(fixture.status("osv")?.state, ProviderSnapshotState::Ready);
    endpoint.assert_calls(4);
    Ok(())
}

#[tokio::test]
async fn old_upstream_data_stays_stale_after_a_recent_download() -> TestResult {
    let fixture = Fixture::new()?;
    let server = MockServer::start();
    let body = advisory()?;
    let endpoint = server.mock(|when, then| {
        when.path("/db");
        then.status(200).body(body.clone());
    });
    let mut request = refresh("archived", download(&server, "/db", OSV_PATH, &body)?);
    request.upstream_built_at = Some(UtcTimestamp::parse_from_rfc3339("2001-01-01T00:00:00Z")?);
    let stale = fixture.engine(true)?.supply_chain_cache_refresh(&request).await?;
    assert_eq!(stale.state, ProviderSnapshotState::Stale);
    assert_eq!(fixture.status("osv")?, stale);
    request.upstream_built_at = None;
    request.snapshot_id = "replacement".into();
    request.maximum_age_seconds = 600;
    let renewed = fixture.engine(true)?.supply_chain_cache_refresh(&request).await?;
    assert_eq!(renewed.state, ProviderSnapshotState::Ready);
    assert_eq!(renewed.maximum_age_seconds, 600);
    assert_eq!(fixture.status("osv")?, renewed);
    assert_eq!(fs::read(stale.canonical_path.join(OSV_PATH))?, body);
    endpoint.assert_calls(2);
    Ok(())
}

#[cfg(unix)]
mod offline {
    use super::{advisory, download, fs, refresh, Fixture, MockServer, TestResult, OSV_PATH};
    use scorchkit::{
        DependencyEvidenceKind, Severity, SupplyChainCoverageStatus, SupplyChainGapKind,
        SupplyChainTargetKind,
    };
    use sha2::{Digest, Sha256};

    pub const OSV: &str = r#"
if [ "$1" = --version ]; then echo 'osv-scanner 2.3.8'; exit 0; fi
test -s "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scanner/crates.io/all.zip"
test -f "$HOME/../osv-config.toml"
case " $* " in
    *" --offline --offline-vulnerabilities --no-resolve "*" --lockfile "*/Cargo.lock" "*) ;;
    *) exit 81 ;;
esac
printf '%s\n' '{"results":[{"source":{"path":"Cargo.lock"},"packages":[{
    "package":{"ecosystem":"crates.io","name":"demo","version":"1.0.0"},
    "vulnerabilities":[{"id":"LOCAL-1","aliases":["LOCAL-2"],"summary":"Fixture update","database_specific":{"severity":"HIGH"}}]
}]}]}'
exit 1
"#;

    #[tokio::test]
    async fn source_review_rechecks_provider_integrity_even_when_downloads_are_revoked(
    ) -> TestResult {
        let fixture = Fixture::new()?;
        let server = MockServer::start();
        let bytes = advisory()?;
        let endpoint = server.mock(|when, then| {
            when.path("/db");
            then.status(200).body(bytes.clone());
        });
        let request = refresh("pinned", download(&server, "/db", OSV_PATH, &bytes)?);
        let snapshot = fixture.engine(true)?.supply_chain_cache_refresh(&request).await?;
        fixture.tool("osv-scanner", OSV)?;
        fs::write(fixture.source.join("Cargo.lock"), "version = 4\n")?;
        let engine = fixture.engine(false)?;
        let run = || {
            engine.supply_chain_scan_with_profile(
                &fixture.source,
                SupplyChainTargetKind::SourceDirectory,
                "quick",
                Some("review-revision".into()),
            )
        };
        let first = run().await?;
        let evidence = first.supply_chain.ok_or("missing assessment")?;
        assert_eq!(
            evidence.coverage_status,
            SupplyChainCoverageStatus::Complete,
            "{:?}",
            evidence.gaps
        );
        assert_eq!(evidence.provider_snapshots, std::slice::from_ref(&snapshot));
        assert_eq!(first.findings.len(), 1);
        assert_eq!(first.findings[0].severity, Severity::High);
        assert_eq!(evidence.observations.len(), 1);
        let record = &evidence.observations[0];
        assert_eq!(record.provider_snapshot_id.as_deref(), Some("pinned"));
        assert_eq!(record.target_revision, "review-revision");
        assert_eq!(record.package.evidence_kind, DependencyEvidenceKind::DeclaredSourceDependency);
        assert_eq!(record.package.source_location.as_deref(), Some("Cargo.lock"));
        assert_eq!(record.advisory.primary_id, "LOCAL-1");
        assert!(record.advisory.aliases.contains("LOCAL-2"));
        assert_eq!(
            record.raw_evidence_sha256,
            format!("{:x}", Sha256::digest(fs::read(&record.raw_evidence_path)?))
        );
        fs::write(snapshot.canonical_path.join(OSV_PATH), b"corrupt")?;
        let second = run().await?;
        assert!(second.findings.is_empty());
        assert!(!second.execution_successful());
        let blocked = second.supply_chain.ok_or("missing assessment")?;
        assert_eq!(blocked.gaps.len(), 1);
        assert_eq!(blocked.gaps[0].kind, SupplyChainGapKind::InvalidProviderSnapshot);
        assert!(blocked.observations.is_empty());
        endpoint.assert_calls(1);
        Ok(())
    }
}

#[cfg(unix)]
#[path = "provider_refresh/artifact.rs"]
mod artifact;

#[cfg(unix)]
#[path = "provider_refresh/inventory.rs"]
mod inventory;

#[cfg(all(feature = "mcp", unix))]
#[path = "provider_refresh/handoff.rs"]
mod handoff;

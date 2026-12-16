//! Local provider state must survive handoffs between independently configured clients.

use super::{
    advisory, download, fs, offline, refresh, Fixture, MockServer, ProviderSnapshot,
    ProviderSnapshotState, TestResult, OSV_PATH,
};
use scorchkit::mcp::server::ScorchKitServer;
use scorchkit::mcp::types::{CodeScanParams, SupplyChainScanParams};
use scorchkit::ScanResult;
use std::sync::Arc;

fn client(fixture: &Fixture, refresh: bool) -> TestResult<ScorchKitServer> {
    let mut config = fixture.config.clone();
    config.engagement = Some(fixture.engagement(refresh)?);
    fs::write(fixture.root.path().join("review.toml"), toml::to_string(&config)?)?;
    Ok(ScorchKitServer::new_stateless(Arc::new(config)))
}

async fn cli(fixture: &Fixture, args: &[&str], success: bool) -> TestResult<String> {
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_scorchkit"))
        .current_dir(fixture.root.path())
        .env_remove("DATABASE_URL")
        .env("HOME", fixture.root.path())
        .env("XDG_CONFIG_HOME", fixture.root.path())
        .env("NO_PROXY", "127.0.0.1")
        .args(["--config", "review.toml", "--quiet", "--output", "json", "supply-chain"])
        .args(args)
        .kill_on_drop(true)
        .output()
        .await?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    assert_eq!(output.status.success(), success, "{args:?} {stdout} {stderr}");
    Ok(if success { stdout } else { stderr })
}

#[tokio::test]
async fn invalid_refresh_metadata_is_rejected_before_download_or_activation() -> TestResult {
    let fixture = Fixture::new()?;
    let mcp = client(&fixture, true)?;
    let server = MockServer::start();
    let body = advisory()?;
    let endpoint = server.mock(|when, then| {
        when.path("/meta");
        then.status(200).body(body.clone());
    });
    let request = refresh("candidate", download(&server, "/meta", OSV_PATH, &body)?);
    for (field, invalid, detail) in [
        ("/provider", "unknown", "unknown supply-chain provider"),
        ("/downloads/0/url", "relative", "invalid provider URL"),
        ("/upstream_built_at", "yesterday", "invalid upstream build time"),
    ] {
        let mut input = serde_json::to_value(&request)?;
        input["upstream_built_at"] = serde_json::Value::Null;
        *input.pointer_mut(field).ok_or("fixture field")? = invalid.into();
        let error = mcp
            .do_supply_chain_cache_refresh(serde_json::from_value(input)?)
            .await
            .expect_err("bad metadata");
        assert!(error.contains(detail), "{error}");
    }
    let file = fixture.root.path().join("request.json");
    let mut bytes = serde_json::to_vec(&request)?;
    bytes.resize(1024 * 1024 + 1, b' ');
    fs::write(&file, bytes)?;
    let error = cli(&fixture, &["cache-refresh", "request.json"], false).await?;
    assert!(error.contains("exceeds the 1 MiB metadata limit"), "{error}");
    assert_eq!(fixture.status("osv")?.state, ProviderSnapshotState::Missing);
    fixture.assert_clean_stage(&request);
    endpoint.assert_calls(0);
    Ok(())
}

#[tokio::test]
async fn a_cli_refresh_replaces_stale_mcp_data_and_both_readers_use_the_new_revision() -> TestResult
{
    let fixture = Fixture::new()?;
    let mcp = client(&fixture, true)?;
    let server = MockServer::start();
    let body = advisory()?;
    let endpoint = server.mock(|when, then| {
        when.path("/source");
        then.status(200).body(body.clone());
    });
    let request = refresh("current", download(&server, "/source", OSV_PATH, &body)?);
    let mut old = serde_json::to_value(&request)?;
    old["snapshot_id"] = "archived".into();
    old["upstream_built_at"] = "2001-01-01T00:00:00Z".into();
    let reply = mcp.do_supply_chain_cache_refresh(serde_json::from_value(old)?).await?;
    let stale: ProviderSnapshot = serde_json::from_str(&reply)?;
    assert_eq!(stale.state, ProviderSnapshotState::Stale);
    let states: Vec<ProviderSnapshot> =
        serde_json::from_str(&cli(&fixture, &["cache-status"], true).await?)?;
    assert!(states.contains(&stale));
    fs::write(fixture.root.path().join("request.json"), serde_json::to_vec(&request)?)?;
    let selected: ProviderSnapshot =
        serde_json::from_str(&cli(&fixture, &["cache-refresh", "request.json"], true).await?)?;
    assert_eq!(selected.state, ProviderSnapshotState::Ready);
    assert_eq!(fs::read(stale.canonical_path.join(OSV_PATH))?, body);
    let reader = client(&fixture, false)?;
    let states: Vec<ProviderSnapshot> =
        serde_json::from_str(&reader.do_supply_chain_cache_status()?)?;
    assert!(states.contains(&selected));
    assert!(!states.contains(&stale));
    let denied = reader
        .do_supply_chain_cache_refresh(serde_json::from_value(serde_json::to_value(&request)?)?)
        .await
        .expect_err("refresh revoked");
    assert!(denied.contains("denied ProviderRefresh/Passive"), "{denied}");
    fixture.tool("osv-scanner", offline::OSV)?;
    fs::write(fixture.source.join("Cargo.lock"), "version = 4\n")?;
    let path = fixture.source.to_str().ok_or("fixture path")?;
    let json = cli(
        &fixture,
        &[
            "scan",
            path,
            "--kind",
            "source-directory",
            "--profile",
            "quick",
            "--revision",
            "sample-01",
        ],
        true,
    )
    .await?;
    let from_cli: ScanResult = serde_json::from_str(&json)?;
    let reply = reader
        .do_supply_chain_scan(SupplyChainScanParams {
            path: path.into(),
            kind: "source_directory".into(),
            profile: "quick".into(),
            revision: Some("sample-01".into()),
        })
        .await?;
    let from_mcp: ScanResult = serde_json::from_str(&reply)?;
    assert_ne!(from_cli.scan_id, from_mcp.scan_id);
    for result in [from_cli, from_mcp] {
        assert!(result.execution_successful());
        let data = result.supply_chain.ok_or("missing supply chain evidence")?;
        assert_eq!(data.provider_snapshots, std::slice::from_ref(&selected));
        let [observation] = data.observations.as_slice() else {
            return Err("expected one observation".into());
        };
        assert_eq!(observation.provider_snapshot_id.as_deref(), Some("current"));
        assert_eq!(observation.target_revision, "sample-01");
        assert_eq!(observation.advisory.primary_id, "LOCAL-1");
    }
    assert_eq!(fixture.status("osv")?, selected);
    endpoint.assert_calls(2);
    Ok(())
}

#[tokio::test]
async fn excluding_a_code_module_does_not_erase_independent_provider_evidence() -> TestResult {
    let fixture = Fixture::new()?;
    let server = MockServer::start();
    let bytes = advisory()?;
    let endpoint = server.mock(|when, then| {
        when.path("/db");
        then.status(200).body(bytes.clone());
    });
    let request = refresh("offline", download(&server, "/db", OSV_PATH, &bytes)?);
    fixture.engine(true)?.supply_chain_cache_refresh(&request).await?;
    fixture.tool("osv-scanner", offline::OSV)?;
    fs::write(fixture.source.join("Cargo.lock"), "version = 4\n")?;
    fs::write(fixture.source.join("requirements.txt"), "unpinned\n")?;
    let reader = client(&fixture, false)?;
    for selected in [true, false] {
        let reply = reader
            .do_scan_code(CodeScanParams {
                path: fixture.source.display().to_string(),
                language: Some("rust".into()),
                profile: "quick".into(),
                modules: Some("dep-audit".into()),
                skip: (!selected).then(|| "dep-audit".into()),
            })
            .await?;
        let run: ScanResult = serde_json::from_str(&reply)?;
        assert_eq!(run.modules_run.iter().any(|m| m == "dep-audit"), selected);
        assert_eq!(run.findings.iter().any(|f| f.module_id == "dep-audit"), selected);
        let data = run.supply_chain.ok_or("supply-chain review lost")?;
        assert!(data.observations.iter().any(|o| o.advisory.primary_id == "LOCAL-1"));
    }
    endpoint.assert_calls(1);
    Ok(())
}

//! Two signed local fixture releases. Only the digest-bound catalog is consulted.

use super::{fixture, release, write_catalog, CatalogLifecycle, ExtensionApprovalV1};
use scorchkit::config::AppConfig;
use serde_json::Value;
use std::path::Path;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn invoke(root: &Path, args: &[&str], success: bool) -> TestResult<String> {
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_scorchkit"))
        .current_dir(root)
        .env_clear()
        .envs(std::env::vars_os().filter(|(name, _)| name == "LLVM_PROFILE_FILE"))
        .env("HOME", root)
        .env("PATH", root)
        .args(["--config", "local.toml"])
        .args(args)
        .output()?;
    let out = String::from_utf8(result.stdout)?;
    let err = String::from_utf8(result.stderr)?;
    assert_eq!(result.status.success(), success, "{args:?}: {out} {err}");
    Ok(if success { out } else { err })
}

fn status(root: &Path) -> TestResult<Value> {
    Ok(serde_json::from_str(&invoke(root, &["catalog", "status"], true)?)?)
}

fn activate(root: &Path, catalog: &str, release: &str) -> TestResult<String> {
    let previous = status(root)?;
    let inspection: Value =
        serde_json::from_str(&invoke(root, &["catalog", "inspect", catalog, release], true)?)?;
    assert_eq!(inspection["release_id"], release);
    assert_eq!(inspection["extension_id"], "fixture.extension");
    let approve = |digest: &str, success| {
        invoke(
            root,
            &[
                "catalog",
                "approve",
                catalog,
                release,
                "--payload-sha256",
                inspection["payload_sha256"].as_str().ok_or("no subject")?,
                "--permission-diff-sha256",
                digest,
            ],
            success,
        )
    };
    let denial = approve(&"0".repeat(64), false)?;
    assert!(denial.contains("permission"), "{denial}");
    assert_eq!(status(root)?, previous);
    let digest = inspection["permission_diff_sha256"].as_str().ok_or("missing review")?;
    let approved: ExtensionApprovalV1 = serde_json::from_str(&approve(digest, true)?)?;
    assert_eq!(status(root)?["active"], previous["active"]);
    invoke(root, &["catalog", "activate", &approved.approval_id], true)?;
    assert_eq!(status(root)?["active"]["fixture.extension"], approved.approval_id);
    Ok(approved.approval_id)
}

#[test]
fn cli_approval_is_bound_to_review_and_rollback_keeps_both_decisions() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let mut sample = fixture(&root)?;
    sample.payload.releases.push(release(
        &root,
        "fixture.release-2",
        "1.1.0",
        "release-2.json",
        "release-2.wasm",
    )?);
    write_catalog(&sample.catalog_path, &sample.signing_key, &sample.payload)?;
    let config = AppConfig {
        engagement: Some(sample.engagement.clone()),
        extensions: sample.config.clone(),
        ..AppConfig::default()
    };
    std::fs::write(root.join("local.toml"), toml::to_string(&config)?)?;
    let file = sample.catalog_path.to_str().ok_or("path")?;
    let old = activate(&root, file, "fixture.release-1")?;
    let new = activate(&root, file, "fixture.release-2")?;
    assert_ne!(old, new);
    let before = status(&root)?;
    invoke(&root, &["catalog", "rollback", "other.extension", &old], false)?;
    assert_eq!(status(&root)?, before);
    invoke(&root, &["catalog", "rollback", "fixture.extension", &old], true)?;
    let listed = invoke(&root, &["modules"], true)?;
    assert_eq!(
        listed
            .lines()
            .filter(|l| l.contains("fixture.extension") && l.contains("approved catalog wasm"))
            .count(),
        1
    );
    let after = status(&root)?;
    let history = after["transitions"].as_array().ok_or("history")?;
    let initial = before["transitions"].as_array().ok_or("prior history")?;
    assert!(history.starts_with(initial));
    assert_eq!(history.len(), initial.len() + 1);
    assert_eq!(history.last().ok_or("missing transition")?["action"], "rollback");
    assert_eq!(after["active"]["fixture.extension"], old);
    let lifecycle = CatalogLifecycle::new(&sample.config, &sample.engagement);
    assert_eq!(after, serde_json::to_value(lifecycle.status()?)?);
    Ok(())
}

//! Observe the files independently of the compiled release. Exercise only the public CLI.
use assert_cmd::Command;
use scorchkit_core::{canonical_json_sha256, sha256_hex};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::Path, process::Output};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn discover(path: &Path, files: &mut BTreeMap<String, String>) -> TestResult {
    let kind = fs::symlink_metadata(path)?.file_type();
    if kind.is_dir() {
        for child in fs::read_dir(path)? {
            discover(&child?.path(), files)?;
        }
    } else {
        assert!(kind.is_file());
        let name = path.to_str().ok_or("asset name")?.replace('\\', "/");
        assert!(files.insert(name, sha256_hex(&fs::read(path)?)).is_none());
    }
    Ok(())
}

pub fn invoke(args: &[&str], input: &[u8]) -> TestResult<Output> {
    Ok(Command::cargo_bin("scorchkit")?
        .env_clear()
        .envs(std::env::vars_os().filter(|(name, _)| name == "LLVM_PROFILE_FILE"))
        .args(["review-host", "--config", "/nonexistent-sc-fixture.toml"])
        .args(args)
        .write_stdin(input)
        .output()?)
}

pub fn observe() -> TestResult<(Value, Value)> {
    let out = invoke(&["--manifest"], b"")?;
    assert!(out.status.success() && out.stderr.is_empty());
    let reviewed: Value = serde_json::from_slice(&out.stdout)?;
    let manifest = &reviewed["manifest"];
    assert_eq!(manifest["schema"], "scorchkit.host-manifest/v1");
    assert_eq!(reviewed["manifest_id"], canonical_json_sha256(manifest));
    let mut files = BTreeMap::new();
    discover(Path::new("plugins/scorchkit"), &mut files)?;
    discover(Path::new(".agents/skills"), &mut files)?;
    assert_eq!(files.len(), 23);
    assert_eq!(manifest["files"], json!(files));
    let rows: Vec<_> =
        files.into_iter().map(|(path, sha256)| json!({"path":path, "sha256":sha256})).collect();
    Ok((reviewed, json!({"schema":"scorchkit.host-inventory/v1", "files":rows, "steps":[]})))
}

pub fn compare(reviewed: &Value, subject: &Value, allowed: bool) -> TestResult<Value> {
    let id = reviewed["manifest_id"].as_str().ok_or("manifest ID")?;
    let bytes = serde_json::to_vec(subject)?;
    let out = invoke(&["--expect-manifest", id], &bytes)?;
    assert_eq!(out.status.success(), allowed, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stderr.is_empty(), allowed);
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert!(!report.to_string().contains("private-sentinel"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("private-sentinel"));
    assert_eq!(report["schema"], "scorchkit.host-report/v1");
    assert_eq!(report["manifest_id"], id);
    assert_eq!(report["inventory_sha256"], sha256_hex(&bytes));
    assert_eq!(report["compatible"], allowed);
    assert_eq!(report["authorization_granted"], false);
    assert_eq!(report["dispatched"], false);
    Ok(report)
}

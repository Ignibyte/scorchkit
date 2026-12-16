//! Regression tests for the repository-owned quality-gate contract.
//!
//! These tests intentionally inspect the policy and automation as data. A gate
//! edit that changes numbering, turns a real check into a skip, or disconnects
//! CI from the canonical helpers must fail in the ordinary Rust test suite.

use std::{fs, path::Path};

const DELIVERY_UI_GATES: [u8; 3] = [17, 18, 19];

fn repository_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    fs::read_to_string(repository_root().join(relative))
        .unwrap_or_else(|error| panic!("failed to read {relative}: {error}"))
}

fn lockfile_has_package(lockfile: &str, name: &str) -> bool {
    let expected = format!("name = \"{name}\"");
    lockfile
        .split("[[package]]")
        .skip(1)
        .any(|package| package.lines().any(|line| line == expected))
}

#[test]
fn constitution_and_runner_keep_stable_gate_ids() {
    let constitution = read("CONSTITUTION.md");
    let runner = read("bin/gate.sh");

    for gate in (1_u8..=22).filter(|gate| ![16, 20].contains(gate)) {
        let policy_prefix = format!("{gate}. ");
        let policy_count =
            constitution.lines().filter(|line| line.starts_with(&policy_prefix)).count();
        assert_eq!(policy_count, 1, "gate:{gate} must occur once in the Constitution");

        let executable = format!("run_gate \"gate:{gate} ");
        let skipped = format!("skip_gate \"gate:{gate} ");
        assert!(runner.contains(&executable), "gate:{gate} is not executable");
        if DELIVERY_UI_GATES.contains(&gate) {
            assert!(runner.contains(&skipped), "delivery UI gate:{gate} needs a fast-mode skip");
        }
    }
}

#[test]
fn local_and_ci_gates_share_the_canonical_helpers() {
    let runner = read("bin/gate.sh");
    let ci = read(".github/workflows/ci.yml");
    let manifest = read("Cargo.toml");
    let gitleaks = read(".gitleaks.toml");

    assert!(runner.contains("bash bin/feature-states.sh"));
    assert!(runner.contains("bash bin/release.sh --selftest"));
    assert!(runner.contains("cargo clippy --workspace --all-targets"));
    assert!(runner.contains("just integration"));
    assert!(runner.contains("cargo doc --workspace --all-features"));
    assert!(read("bin/integration.sh").contains("cargo llvm-cov --workspace --all-features"));
    assert!(runner.contains("COVERAGE_FLOOR=62"));
    assert!(runner.contains("scorchkit_write_gate_receipt"));
    assert!(runner.contains("STATIC_FAILURES=\"$FAIL\""));
    assert!(runner.contains("\"static prerequisite failed\""));
    assert!(runner.contains("node tests/conversation_workbench_ui.mjs browser"));
    assert!(runner.contains("node tests/conversation_workbench_ui.mjs render"));
    assert!(runner.contains("node tests/conversation_workbench_ui.mjs css"));
    assert!(runner.contains("bash bin/console.sh check"));
    assert!(runner.contains("bash bin/console.sh build"));
    assert!(runner.contains("node tests/rustal_console_ui.mjs browser"));
    assert!(runner.contains("node tests/rustal_console_ui.mjs render"));
    assert!(runner.contains("node tests/rustal_console_ui.mjs css"));
    assert!(runner.contains("cargo audit --no-fetch --file apps/scorchkit-console/Cargo.lock"));
    assert!(runner.contains("cargo sort --check --no-format apps/scorchkit-console"));
    assert!(runner.contains("cargo machete apps/scorchkit-console"));
    assert!(gitleaks.contains("^apps/scorchkit-console/target/"));
    assert!(runner.contains("git ls-files --cached --others --exclude-standard -- '*.toml'"));
    assert!(ci.contains("bash bin/feature-states.sh"));
    assert!(ci.contains("bash bin/pipeline.sh check"));
    assert!(ci.contains("just check"));
    assert!(!ci.contains("rust-toolchain@stable"));
    assert!(!ci.contains("psql \"$DATABASE_URL\""), "SQLx owns the migration ledger");

    assert!(manifest.contains("unsafe_code = \"forbid\""));
}

#[test]
fn ci_executes_the_workspace_and_process_owner_suite_on_windows() {
    let ci = read(".github/workflows/ci.yml");
    let windows = ci
        .split("  windows:\n")
        .nth(1)
        .and_then(|tail| tail.split("\n  docs:\n").next())
        .expect("dedicated Windows CI job");

    assert!(windows.contains("runs-on: windows-latest"));
    assert!(
        windows.contains("cargo clippy --workspace --all-targets --all-features -- -D warnings")
    );
    assert!(windows.contains("just integration"));
}

#[test]
fn dependency_policy_keeps_retired_paths_and_audit_exceptions_absent() {
    let manifest_text = read("Cargo.toml");
    let manifest: toml::Value =
        toml::from_str(&manifest_text).expect("root Cargo manifest must parse");
    let storage_manifest_text = read("crates/scorchkit-storage/Cargo.toml");
    let storage_manifest: toml::Value =
        toml::from_str(&storage_manifest_text).expect("storage Cargo manifest must parse");

    assert_eq!(manifest["dependencies"]["scraper"].as_str(), Some("0.27"));
    assert_eq!(manifest["dependencies"]["indicatif"].as_str(), Some("0.18"));
    let whoami = &manifest["dependencies"]["whoami"];
    assert_eq!(whoami["version"].as_str(), Some("2"));
    assert_eq!(whoami["default-features"].as_bool(), Some(false));
    assert_eq!(whoami["optional"].as_bool(), Some(true));
    assert!(whoami["features"]
        .as_array()
        .expect("whoami features must be explicit")
        .iter()
        .any(|feature| feature.as_str() == Some("std")));
    assert!(manifest["features"]["storage"]
        .as_array()
        .expect("storage feature must be explicit")
        .iter()
        .any(|feature| feature.as_str() == Some("dep:whoami")));
    for sqlx in [
        &manifest["dependencies"]["sqlx"],
        &manifest["dev-dependencies"]["sqlx"],
        &storage_manifest["dependencies"]["sqlx"],
    ] {
        assert_eq!(sqlx["version"].as_str(), Some("0.9"));
        assert_eq!(sqlx["default-features"].as_bool(), Some(false));
        let features = sqlx["features"].as_array().expect("SQLx features must be explicit");
        assert!(features.iter().any(|feature| feature.as_str() == Some("postgres")));
        assert!(!features.iter().any(|feature| {
            matches!(feature.as_str(), Some("mysql" | "mysql-rsa" | "sqlite" | "any"))
        }));
    }

    let lockfile = read("Cargo.lock");
    for retired in ["fxhash", "number_prefix", "rsa"] {
        assert!(
            !lockfile_has_package(&lockfile, retired),
            "retired package {retired} must stay out of Cargo.lock"
        );
    }

    let deny = read("deny.toml");
    assert!(!deny.contains("RUSTSEC-2025-0057"));
    assert!(!deny.contains("RUSTSEC-2025-0119"));
    for automation in [read("bin/gate.sh"), read(".github/workflows/ci.yml")] {
        assert!(automation.contains("cargo audit"));
        assert!(!automation.contains("cargo audit --ignore"));
        assert!(!automation.contains("RUSTSEC-2023-0071"));
    }
}

//! Check operator setup in a clean home, with a private search path and no outbound services.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use scorchkit::config::AppConfig;
use scorchkit::{Capability, EffectClass, PolicyTarget};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn invoke(root: &Path, args: &[&str], success: bool) -> TestResult<String> {
    let output = Command::new(env!("CARGO_BIN_EXE_scorchkit"))
        .current_dir(root)
        .env_clear()
        // Keep the caller's instrumentation destination when running in a temporary home.
        .envs(std::env::vars_os().filter(|(name, _)| name == "LLVM_PROFILE_FILE"))
        .env("HOME", root)
        .env("PATH", root)
        .env("NO_COLOR", "1")
        .args(args)
        .output()?;
    let text =
        format!("{}{}", String::from_utf8(output.stdout)?, String::from_utf8(output.stderr)?);
    assert_eq!(output.status.success(), success, "{args:?}: {text}");
    Ok(text)
}

#[test]
fn default_and_bound_initialization_preserve_existing_files_and_pin_only_loopback() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let default = root.join("config.toml");
    let bound = root.join("scorchkit.toml");
    assert!(invoke(root, &["init"], true)?.contains("config.toml created"));
    let unbound: AppConfig = toml::from_str(&fs::read_to_string(&default)?)?;
    assert!(unbound.engagement.is_none());
    let edited = format!("# Operator preference\n{}", fs::read_to_string(&default)?);
    fs::write(&default, &edited)?;
    assert!(invoke(root, &["init"], true)?.contains("already exists"));
    assert_eq!(fs::read_to_string(&default)?, edited);
    invoke(root, &["init", "file:///unavailable"], false)?;
    assert!(!bound.exists());

    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let url = format!("http://{}/review", listener.local_addr()?);
    let text = invoke(root, &["init", &url], true)?;
    assert!(text.contains("scorchkit.toml created"));
    assert!(
        matches!(listener.accept(),Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    let original = fs::read_to_string(&bound)?;
    let config: AppConfig = toml::from_str(&original)?;
    assert_eq!(config.scan.profile, "quick");
    assert_eq!(config.scan.scope_include, ["127.0.0.1"]);
    let engagement = config.engagement.ok_or("no bound policy")?;
    assert_eq!(engagement.policy.effects, [EffectClass::Passive, EffectClass::ActiveSafe].into());
    assert_eq!(
        engagement.policy.capabilities,
        [Capability::DastScan, Capability::ExternalTool].into()
    );
    for (target, allowed) in [(url.as_str(), true), ("http://127.0.0.2/", false)] {
        let decision = engagement.authorize(
            PolicyTarget::web(target)?,
            Capability::DastScan,
            EffectClass::ActiveSafe,
        );
        assert_eq!(decision.allowed, allowed);
    }
    assert!(invoke(root, &["init", "http://127.0.0.2/"], true)?.contains("already exists"));
    assert_eq!(fs::read_to_string(bound)?, original);
    assert_eq!(fs::read_to_string(default)?, edited);
    Ok(())
}

#[test]
fn doctor_distinguishes_presence_exact_versions_and_minimum_versions() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let empty = invoke(&root, &["doctor", "--deep"], true)?;
    assert!(empty.contains("0/") && !empty.contains("version checks passed"));
    // These stubs implement only the version flag. Supply both stdout and stderr cases.
    for (name, version, stream) in [
        ("syft", "1.50.0", 1),
        ("grype", "0.116.2", 2),
        ("osv-scanner", "unavailable", 1),
        ("semgrep", "1.2.0", 2),
    ] {
        let path = root.join(name);
        fs::write(&path, format!(
            "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> \"${{0%/*}}/calls\"\n[ \"$1\" = '--version' ]\nprintf 'version {version}\\n' >&{stream}\n"
        ))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    let basic = invoke(&root, &["doctor"], true)?;
    assert!(basic.contains("4/") && !basic.contains("version checks passed"));
    assert!(!root.join("calls").exists());
    let deep = invoke(&root, &["doctor", "--deep"], true)?;
    for (name, details) in
        [("Syft", "(= 1.50.0)"), ("Grype", "(need = 0.116.1)"), ("Semgrep", "(>= 1.0.0)")]
    {
        assert!(
            deep.lines().any(|line| line.contains(name) && line.contains(details)),
            "missing {name} {details}"
        );
    }
    assert!(deep.contains("2/3 version checks passed"));
    assert!(deep.contains("1 version(s) below minimum"));
    let calls = fs::read_to_string(root.join("calls"))?;
    assert_eq!(calls.lines().collect::<Vec<_>>(), ["--version"; 4]);
    Ok(())
}

#[test]
fn a_version_line_alone_does_not_establish_report_template_availability() -> TestResult {
    let home = tempfile::tempdir()?;
    let root = home.path().canonicalize()?;
    let path = root.join("zap.sh");
    fs::write(
        &path,
        r#"#!/bin/sh
set -eu
test "$*" = "-host 127.0.0.1 -port 0 -version"
printf 'runtime 21.0.0\n2.17.0\n'
"#,
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    let check = || invoke(&root, &["doctor", "--deep"], true);
    let first = check()?;
    assert!(first.contains("plugin directory is unavailable"));
    assert!(first.contains("2.17.0"));
    let folder = root.join("plugin");
    fs::create_dir(&folder)?;
    assert!(check()?.contains("missing required add-ons"));
    for name in [
        "authhelper",
        "automation",
        "client",
        "graphql",
        "openapi",
        "reports",
        "selenium",
        "spider",
        "webdriverlinux",
    ] {
        fs::write(folder.join(format!("{name}-fixture.zap")), b"fixture")?;
    }
    assert!(check()?.contains("missing the required auth-report-json"));
    for (name, template) in
        [("authhelper", "auth-report-json"), ("reports", "traditional-json-plus")]
    {
        let path = folder.join(format!("{name}-fixture.zap"));
        let mut archive = zip::ZipWriter::new(fs::File::create(path)?);
        archive.start_file(
            format!("reports/{template}/template.yaml"),
            zip::write::SimpleFileOptions::default(),
        )?;
        archive.finish()?;
    }
    let complete = check()?;
    assert!(complete.contains("add-ons and report templates are installed"));
    fs::remove_file(folder.join("reports-fixture.zap"))?;
    assert!(check()?.contains("missing required add-ons"));
    Ok(())
}

#[test]
fn catalog_inventory_never_executes_a_discovered_program() -> TestResult {
    let home = tempfile::tempdir()?;
    let root = home.path().canonicalize()?;
    let normal = invoke(&root, &["modules"], true)?;
    let expanded = invoke(&root, &["modules", "--include-compatibility"], true)?;
    assert!(normal.contains("Available Modules"));
    assert!(normal.contains("[built-in]"));
    assert!(expanded.lines().count() > normal.lines().count());
    let program = root.join("nmap");
    fs::write(&program, "#!/bin/sh\nprintf 'started' > ran\nexit 1\n")?;
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700))?;
    let checked = invoke(&root, &["modules", "--include-compatibility", "--check-tools"], true)?;
    assert!(checked.contains("not found"));
    assert!(checked.contains("[nmap]"));
    assert!(!root.join("ran").exists());
    Ok(())
}

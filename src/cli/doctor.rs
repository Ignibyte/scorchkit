//! Doctor command — validates external tool installation and health.
//!
//! Basic mode (`doctor`) checks binary presence via `which`.
//! Deep mode (`doctor --deep`) additionally validates versions,
//! checks minimum version requirements, and runs tool-specific
//! tool-specific runtime health checks.

use std::{fmt::Write, time::Duration};

use colored::Colorize;

use crate::engine::error::Result;
use crate::runner::subprocess::{
    resolve_tool_path, SystemToolExecutor, ToolExecutor, ToolInvocation,
};

/// Declarative specification for an external tool.
struct ToolSpec {
    binary: &'static str,
    name: &'static str,
    category: &'static str,
    version_flag: Option<&'static str>,
    min_version: Option<&'static str>,
    remediation: &'static str,
}

/// Result of checking a single tool.
#[derive(Debug)]
struct ToolCheckResult {
    name: &'static str,
    category: &'static str,
    installed: bool,
    path: Option<String>,
    version: Option<String>,
    version_ok: Option<bool>,
    min_version: Option<&'static str>,
    exact_version: bool,
    remediation: &'static str,
    deep_notes: Vec<DeepNote>,
}

/// A note from a deep check — warn or info level.
#[derive(Debug, PartialEq, Eq)]
enum DeepNote {
    Warn(String),
    Info(String),
}

#[derive(Debug, Default, PartialEq, Eq)]
struct DeepCheckPlan {
    version_flag: Option<&'static str>,
    check_nuclei_templates: bool,
    check_zap_runtime: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct DoctorSummary {
    installed: usize,
    missing: usize,
    version_pass: usize,
    version_fail: usize,
    warnings: usize,
}

impl DoctorSummary {
    fn from_results(results: &[ToolCheckResult]) -> Self {
        Self {
            installed: results.iter().filter(|result| result.installed).count(),
            missing: results.iter().filter(|result| !result.installed).count(),
            version_pass: results.iter().filter(|result| result.version_ok == Some(true)).count(),
            version_fail: results.iter().filter(|result| result.version_ok == Some(false)).count(),
            warnings: results
                .iter()
                .flat_map(|result| &result.deep_notes)
                .filter(|note| matches!(note, DeepNote::Warn(_)))
                .count(),
        }
    }

    const fn total(&self) -> usize {
        self.installed + self.missing
    }

    const fn version_checked(&self) -> usize {
        self.version_pass + self.version_fail
    }
}

/// Parsed version for numeric comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Version(Vec<u32>);

impl Version {
    /// Parse a version string like "7.94.1" into numeric segments.
    /// Returns `None` if the string contains no numeric segments.
    fn parse(s: &str) -> Option<Self> {
        let segments: Vec<u32> = s.split('.').filter_map(|seg| seg.parse().ok()).collect();
        if segments.is_empty() {
            None
        } else {
            Some(Self(segments))
        }
    }

    /// Compare two versions numerically. Missing segments are treated as 0.
    /// Returns true if `self >= other`.
    fn is_at_least(&self, other: &Self) -> bool {
        let max_len = self.0.len().max(other.0.len());
        for i in 0..max_len {
            let a = self.0.get(i).copied().unwrap_or(0);
            let b = other.0.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                std::cmp::Ordering::Greater => return true,
                std::cmp::Ordering::Less => return false,
                std::cmp::Ordering::Equal => {}
            }
        }
        true // equal
    }
}

fn requires_exact_version(binary: &str) -> bool {
    matches!(binary, "nuclei" | "zap.sh" | "syft" | "osv-scanner" | "grype" | "trivy")
}

fn version_satisfies(binary: &str, detected: &Version, required: &Version) -> bool {
    if requires_exact_version(binary) {
        detected == required
    } else {
        detected.is_at_least(required)
    }
}

/// Extract the first version-like string (digits separated by dots) from text.
///
/// Scans for patterns like "7.94", "3.2.0", "1.7". Returns the first match
/// with at least one dot separator.
fn extract_version(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        // Find start of a digit sequence
        if chars[i].is_ascii_digit() {
            let start = i;
            let mut has_dot = false;

            // Consume digits and dots
            while i < len && (chars[i].is_ascii_digit() || chars[i] == '.') {
                if chars[i] == '.' {
                    has_dot = true;
                }
                i += 1;
            }

            if has_dot {
                let candidate: String = chars[start..i].iter().collect();
                // Trim trailing dots
                let trimmed = candidate.trim_end_matches('.');
                if trimmed.contains('.') {
                    return Some(trimmed.to_string());
                }
            }
        } else {
            i += 1;
        }
    }

    None
}

/// Check if a tool binary is available in PATH.
#[must_use]
pub fn is_tool_available(tool: &str) -> bool {
    crate::runner::subprocess::is_tool_available(tool)
}

/// Get the full path of a tool binary.
fn which_path(tool: &str) -> Option<String> {
    resolve_tool_path(tool).ok().map(|path| path.display().to_string())
}

/// Run a tool with a version flag and extract the version string.
async fn get_tool_version(binary: &str, version_flag: &str) -> Option<String> {
    let args = if binary == "zap.sh" {
        vec!["-host", "127.0.0.1", "-port", "0", version_flag]
    } else {
        vec![version_flag]
    };
    let output = SystemToolExecutor
        .execute(ToolInvocation::lenient(binary, &args, Duration::from_secs(15)))
        .await
        .ok()?;

    // Try stdout first, then stderr (some tools print version to stderr)
    if binary == "zap.sh" {
        standalone_zap_version(&format!("{}\n{}", output.stdout, output.stderr))
    } else {
        extract_version(&output.stdout).or_else(|| extract_version(&output.stderr))
    }
}

fn standalone_zap_version(output: &str) -> Option<String> {
    let mut versions = output.lines().map(str::trim).filter(|line| {
        let mut components = line.split('.');
        let valid = (0..3).all(|_| {
            components.next().is_some_and(|component| {
                !component.is_empty() && component.bytes().all(|byte| byte.is_ascii_digit())
            })
        });
        valid && components.next().is_none()
    });
    let version = versions.next()?.to_string();
    versions.next().is_none().then_some(version)
}

/// Explain the trusted Nuclei input boundary without inspecting ambient templates.
fn check_nuclei_templates() -> DeepNote {
    DeepNote::Info(
        "Ambient Nuclei templates are disabled; scans require an explicit trusted collection manifest"
            .to_string(),
    )
}

fn deep_check_plan(spec: &ToolSpec, deep: bool, installed: bool) -> DeepCheckPlan {
    if deep && installed {
        DeepCheckPlan {
            version_flag: spec.version_flag,
            check_nuclei_templates: spec.binary == "nuclei",
            check_zap_runtime: spec.binary == "zap.sh",
        }
    } else {
        DeepCheckPlan::default()
    }
}

fn check_zap_runtime() -> Vec<DeepNote> {
    let Ok(executable) = resolve_tool_path("zap.sh") else {
        return vec![DeepNote::Warn("Cannot resolve the ZAP executable".to_string())];
    };
    let Some(root) = executable.parent() else {
        return vec![DeepNote::Warn("Cannot resolve the ZAP install root".to_string())];
    };
    let plugin_dir = root.join("plugin");
    let Ok(entries) = std::fs::read_dir(&plugin_dir) else {
        return vec![DeepNote::Warn(format!(
            "ZAP plugin directory is unavailable: {}",
            plugin_dir.display()
        ))];
    };
    let files: Vec<_> = entries
        .filter_map(std::result::Result::ok)
        .filter_map(|entry| {
            entry
                .file_type()
                .ok()
                .filter(std::fs::FileType::is_file)
                .and_then(|_| entry.file_name().into_string().ok())
        })
        .collect();
    let required = [
        "authhelper-",
        "automation-",
        "client-",
        "graphql-",
        "openapi-",
        "reports-",
        "selenium-",
        "spider-",
        "webdriverlinux-",
    ];
    let missing: Vec<_> = required
        .into_iter()
        .filter(|prefix| {
            !files.iter().any(|name| {
                name.starts_with(prefix)
                    && std::path::Path::new(name)
                        .extension()
                        .is_some_and(|extension| extension.eq_ignore_ascii_case("zap"))
            })
        })
        .collect();
    if !missing.is_empty() {
        return vec![DeepNote::Warn(format!(
            "ZAP runtime is missing required add-ons: {}",
            missing.join(", ")
        ))];
    }
    let auth_archive =
        files.iter().find(|name| name.starts_with("authhelper-")).map(|name| plugin_dir.join(name));
    let reports_archive =
        files.iter().find(|name| name.starts_with("reports-")).map(|name| plugin_dir.join(name));
    let templates_present = auth_archive
        .is_some_and(|path| zip_contains(&path, "reports/auth-report-json/template.yaml"))
        && reports_archive
            .is_some_and(|path| zip_contains(&path, "reports/traditional-json-plus/template.yaml"));
    if !templates_present {
        return vec![DeepNote::Warn(
            "ZAP runtime is missing the required auth-report-json or traditional-json-plus template"
                .to_string(),
        )];
    }
    vec![DeepNote::Info(
        "Required application DAST add-ons and report templates are installed".to_string(),
    )]
}

fn zip_contains(path: &std::path::Path, entry: &str) -> bool {
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return false;
    };
    let contains_entry = archive.by_name(entry).is_ok();
    contains_entry
}

/// All external tools that `ScorchKit` can use.
#[allow(clippy::too_many_lines)] // JUSTIFICATION: declarative table; splitting reduces readability.
fn tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            binary: "nmap",
            name: "Nmap",
            category: "Network",
            version_flag: Some("--version"),
            min_version: Some("7.80"),
            remediation: "Install: apt install nmap",
        },
        ToolSpec {
            binary: "nikto",
            name: "Nikto",
            category: "Web Scanner",
            version_flag: Some("-Version"),
            min_version: Some("2.1.6"),
            remediation: "Install: apt install nikto",
        },
        ToolSpec {
            binary: "nuclei",
            name: "Nuclei",
            category: "Web Scanner",
            version_flag: Some("-version"),
            min_version: Some("3.11.1"),
            remediation: "Install the checksum-verified official Nuclei 3.11.1 release",
        },
        ToolSpec {
            binary: "zap.sh",
            name: "OWASP ZAP",
            category: "Web Scanner",
            version_flag: Some("-version"),
            min_version: Some("2.17.0"),
            remediation: "Install the checksum-verified official ZAP 2.17.0 Linux archive",
        },
        ToolSpec {
            binary: "wpscan",
            name: "WPScan",
            category: "CMS Scanner",
            version_flag: Some("--version"),
            min_version: Some("3.8.0"),
            remediation: "Install: gem install wpscan",
        },
        ToolSpec {
            binary: "droopescan",
            name: "Droopescan",
            category: "CMS Scanner",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pip install droopescan",
        },
        ToolSpec {
            binary: "sqlmap",
            name: "SQLMap",
            category: "Injection",
            version_flag: Some("--version"),
            min_version: Some("1.7"),
            remediation: "Install: apt install sqlmap",
        },
        ToolSpec {
            binary: "dalfox",
            name: "Dalfox",
            category: "XSS",
            version_flag: Some("version"),
            min_version: Some("2.8.0"),
            remediation: "Install: go install github.com/hahwul/dalfox/v2@latest",
        },
        ToolSpec {
            binary: "feroxbuster",
            name: "Feroxbuster",
            category: "Discovery",
            version_flag: Some("--version"),
            min_version: Some("2.0.0"),
            remediation: "Install: cargo install feroxbuster",
        },
        ToolSpec {
            binary: "ffuf",
            name: "ffuf",
            category: "Fuzzer",
            version_flag: Some("-V"),
            min_version: Some("2.0.0"),
            remediation: "Install: go install github.com/ffuf/ffuf/v2@latest",
        },
        ToolSpec {
            binary: "arjun",
            name: "Arjun",
            category: "Param Discovery",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pip install arjun",
        },
        ToolSpec {
            binary: "cewl",
            name: "CeWL",
            category: "Wordlist",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: gem install cewl",
        },
        ToolSpec {
            binary: "sslyze",
            name: "SSLyze",
            category: "TLS/SSL",
            version_flag: Some("--version"),
            min_version: Some("5.0.0"),
            remediation: "Install: pip install sslyze",
        },
        ToolSpec {
            binary: "testssl.sh",
            name: "testssl.sh",
            category: "TLS/SSL",
            version_flag: Some("--version"),
            min_version: Some("3.0"),
            remediation: "Install: git clone https://github.com/drwetter/testssl.sh",
        },
        ToolSpec {
            binary: "amass",
            name: "Amass",
            category: "Subdomain",
            version_flag: Some("-version"),
            min_version: Some("4.0.0"),
            remediation: "Install: go install github.com/owasp-amass/amass/v4/...@master",
        },
        ToolSpec {
            binary: "subfinder",
            name: "Subfinder",
            category: "Subdomain",
            version_flag: Some("-version"),
            min_version: Some("2.6.0"),
            remediation: "Install: go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        },
        ToolSpec {
            binary: "httpx",
            name: "httpx",
            category: "HTTP Probe",
            version_flag: Some("-version"),
            min_version: Some("1.3.0"),
            remediation: "Install: go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
        },
        ToolSpec {
            binary: "theHarvester",
            name: "theHarvester",
            category: "OSINT",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pip install theHarvester",
        },
        ToolSpec {
            binary: "wafw00f",
            name: "wafw00f",
            category: "WAF Detection",
            version_flag: Some("--version"),
            min_version: Some("2.0.0"),
            remediation: "Install: pip install wafw00f",
        },
        ToolSpec {
            binary: "hydra",
            name: "Hydra",
            category: "Credentials",
            version_flag: Some("-V"),
            min_version: Some("9.0"),
            remediation: "Install: apt install hydra",
        },
        ToolSpec {
            binary: "msfconsole",
            name: "Metasploit",
            category: "Exploit",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: see https://docs.metasploit.com/docs/using-metasploit/getting-started/nightly-installers.html",
        },
        ToolSpec {
            binary: "codex",
            name: "Codex CLI",
            category: "AI Analysis (preferred)",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: npm install -g @openai/codex",
        },
        ToolSpec {
            binary: "claude",
            name: "Claude CLI",
            category: "AI Analysis (compatibility)",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: npm install -g @anthropic-ai/claude-code",
        },
        ToolSpec {
            binary: "interactsh-client",
            name: "Interactsh",
            category: "OOB Callbacks",
            version_flag: Some("-version"),
            min_version: Some("1.1.0"),
            remediation: "Install: go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest",
        },
        ToolSpec {
            binary: "katana",
            name: "Katana",
            category: "Crawling",
            version_flag: Some("-version"),
            min_version: Some("1.0.0"),
            remediation: "Install: go install github.com/projectdiscovery/katana/cmd/katana@latest",
        },
        ToolSpec {
            binary: "gau",
            name: "gau",
            category: "URL Discovery",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: go install github.com/lc/gau/v2/cmd/gau@latest",
        },
        ToolSpec {
            binary: "paramspider",
            name: "ParamSpider",
            category: "Param Discovery",
            version_flag: None,
            min_version: None,
            remediation: "Install: pip install paramspider",
        },
        ToolSpec {
            binary: "trufflehog",
            name: "TruffleHog",
            category: "Secrets",
            version_flag: Some("--version"),
            min_version: Some("3.0.0"),
            remediation: "Install: go install github.com/trufflesecurity/trufflehog/v3@latest",
        },
        ToolSpec {
            binary: "prowler",
            name: "Prowler",
            category: "Cloud Security",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pip install prowler",
        },
        ToolSpec {
            binary: "trivy",
            name: "Trivy",
            category: "Application Supply Chain",
            version_flag: Some("--version"),
            min_version: Some("0.74.0"),
            remediation: "Install the pinned native Trivy 0.74.0 release asset; do not use a Docker socket wrapper",
        },
        ToolSpec {
            binary: "dnsx",
            name: "dnsx",
            category: "DNS",
            version_flag: Some("-version"),
            min_version: Some("1.1.0"),
            remediation: "Install: go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
        },
        ToolSpec {
            binary: "gobuster",
            name: "Gobuster",
            category: "Discovery",
            version_flag: Some("version"),
            min_version: Some("3.0.0"),
            remediation: "Install: go install github.com/OJ/gobuster/v3@latest",
        },
        ToolSpec {
            binary: "dnsrecon",
            name: "DNSRecon",
            category: "DNS",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pip install dnsrecon",
        },
        ToolSpec {
            binary: "enum4linux",
            name: "enum4linux",
            category: "SMB Enum",
            version_flag: None,
            min_version: None,
            remediation: "Install: apt install enum4linux",
        },
        ToolSpec {
            binary: "semgrep",
            name: "Semgrep",
            category: "SAST",
            version_flag: Some("--version"),
            min_version: Some("1.0.0"),
            remediation: "Install: pip install semgrep",
        },
        ToolSpec {
            binary: "codeql",
            name: "CodeQL CLI bundle",
            category: "Deep SAST",
            version_flag: Some("version"),
            min_version: None,
            remediation: "Install the complete CodeQL CLI bundle from GitHub and review its license",
        },
        ToolSpec {
            binary: "psalm",
            name: "Psalm",
            category: "PHP Taint Analysis",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: composer require --dev vimeo/psalm",
        },
        ToolSpec {
            binary: "phpstan",
            name: "PHPStan",
            category: "PHP Correctness",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: composer require --dev phpstan/phpstan",
        },
        ToolSpec {
            binary: "osv-scanner",
            name: "OSV-Scanner",
            category: "Application Supply Chain",
            version_flag: Some("--version"),
            min_version: Some("2.3.8"),
            remediation: "Install the pinned OSV-Scanner 2.3.8 release asset",
        },
        ToolSpec {
            binary: "syft",
            name: "Syft",
            category: "Application Supply Chain",
            version_flag: Some("--version"),
            min_version: Some("1.50.0"),
            remediation: "Install the pinned Syft 1.50.0 release asset",
        },
        ToolSpec {
            binary: "grype",
            name: "Grype",
            category: "Application Supply Chain",
            version_flag: Some("--version"),
            min_version: Some("0.116.1"),
            remediation: "Install the pinned Grype 0.116.1 release asset",
        },
        ToolSpec {
            binary: "gitleaks",
            name: "Gitleaks",
            category: "Secrets",
            version_flag: Some("version"),
            min_version: Some("8.0.0"),
            remediation: "Install: go install github.com/gitleaks/gitleaks/v8@latest",
        },
        // WORK-111: network/infra tool batch
        ToolSpec {
            binary: "masscan",
            name: "masscan",
            category: "Network",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: apt install masscan (Debian/Ubuntu) or build from \
                          https://github.com/robertdavidgraham/masscan",
        },
        ToolSpec {
            binary: "naabu",
            name: "naabu",
            category: "Network",
            version_flag: Some("-version"),
            min_version: None,
            remediation: "Install: go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
        },
        ToolSpec {
            binary: "smbmap",
            name: "smbmap",
            category: "Network",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pipx install smbmap (or pip install smbmap)",
        },
        ToolSpec {
            binary: "nxc",
            name: "NetExec (nxc)",
            category: "Network",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pipx install git+https://github.com/Pennyw0rth/NetExec",
        },
        ToolSpec {
            binary: "kerbrute",
            name: "kerbrute",
            category: "Network",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: go install github.com/ropnop/kerbrute@latest",
        },
        ToolSpec {
            binary: "ssh-audit",
            name: "ssh-audit",
            category: "Network",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pipx install ssh-audit (or pip install ssh-audit)",
        },
        ToolSpec {
            binary: "onesixtyone",
            name: "onesixtyone",
            category: "Network",
            version_flag: None,
            min_version: None,
            remediation: "Install: apt install onesixtyone (Debian/Ubuntu) or build from \
                          https://github.com/trailofbits/onesixtyone",
        },
        // WORK-107: Vespasian API endpoint discovery
        ToolSpec {
            binary: "vespasian",
            name: "Vespasian",
            category: "API Discovery",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: go install github.com/praetorian-inc/vespasian/cmd/vespasian@latest",
        },
        // WORK-113: SAST expansion batch
        ToolSpec {
            binary: "cargo-audit",
            name: "cargo-audit",
            category: "SCA",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: cargo install cargo-audit",
        },
        ToolSpec {
            binary: "cargo-deny",
            name: "cargo-deny",
            category: "SCA",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: cargo install cargo-deny",
        },
        ToolSpec {
            binary: "tflint",
            name: "tflint",
            category: "IaC",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: brew install tflint or curl-pipe-bash from \
                          https://github.com/terraform-linters/tflint",
        },
        ToolSpec {
            binary: "kics",
            name: "KICS",
            category: "IaC",
            version_flag: Some("version"),
            min_version: None,
            remediation: "Install: brew install kics or download from \
                          https://github.com/Checkmarx/kics/releases",
        },
        ToolSpec {
            binary: "slither",
            name: "slither",
            category: "SAST",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pipx install slither-analyzer",
        },
        ToolSpec {
            binary: "brakeman",
            name: "brakeman",
            category: "SAST",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: gem install brakeman",
        },
        // WORK-112: DAST polish tool batch
        ToolSpec {
            binary: "commix",
            name: "commix",
            category: "Web",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pipx install commix or git clone \
                          https://github.com/commixproject/commix",
        },
        ToolSpec {
            binary: "xsstrike",
            name: "XSStrike",
            category: "Web",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pipx install xsstrike or git clone \
                          https://github.com/s0md3v/XSStrike",
        },
        ToolSpec {
            binary: "whatweb",
            name: "WhatWeb",
            category: "Recon",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: apt install whatweb (Debian/Ubuntu) or git clone \
                          https://github.com/urbanadventurer/WhatWeb",
        },
        ToolSpec {
            binary: "wapiti",
            name: "Wapiti",
            category: "Web",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pipx install wapiti3",
        },
        ToolSpec {
            binary: "linkfinder",
            name: "LinkFinder",
            category: "Recon",
            version_flag: Some("--help"),
            min_version: None,
            remediation: "Install: pipx install linkfinder or git clone \
                          https://github.com/GerbenJavado/LinkFinder",
        },
        ToolSpec {
            binary: "eyewitness",
            name: "EyeWitness",
            category: "Recon",
            version_flag: Some("--help"),
            min_version: None,
            remediation: "Install: apt install eyewitness or git clone \
                          https://github.com/RedSiege/EyeWitness",
        },
        // WORK-114: container/cloud tool batch
        ToolSpec {
            binary: "dockle",
            name: "dockle",
            category: "Container",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: brew install goodwithtech/r/dockle or download from \
                          https://github.com/goodwithtech/dockle/releases",
        },
        ToolSpec {
            binary: "kubescape",
            name: "kubescape",
            category: "Cloud",
            version_flag: Some("version"),
            min_version: None,
            remediation: "Install: curl -s https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | /bin/bash",
        },
        ToolSpec {
            binary: "scout",
            name: "Scout Suite",
            category: "Cloud",
            version_flag: Some("--version"),
            min_version: None,
            remediation: "Install: pipx install scoutsuite",
        },
    ]
}

/// Check a single tool and return the result.
async fn check_tool(spec: &ToolSpec, deep: bool) -> ToolCheckResult {
    let installed = is_tool_available(spec.binary);
    let path = if installed { which_path(spec.binary) } else { None };
    let plan = deep_check_plan(spec, deep, installed);

    let mut version = None;
    let mut version_ok = None;
    let mut deep_notes = Vec::new();

    if let Some(flag) = plan.version_flag {
        version = get_tool_version(spec.binary, flag).await;

        if let (Some(ref ver_str), Some(min_str)) = (&version, spec.min_version) {
            if let (Some(ver), Some(min)) = (Version::parse(ver_str), Version::parse(min_str)) {
                version_ok = Some(version_satisfies(spec.binary, &ver, &min));
            }
        }
    }

    if plan.check_nuclei_templates {
        deep_notes.push(check_nuclei_templates());
    }
    if plan.check_zap_runtime {
        deep_notes.extend(check_zap_runtime());
    }

    ToolCheckResult {
        name: spec.name,
        category: spec.category,
        installed,
        path,
        version,
        version_ok,
        min_version: spec.min_version,
        exact_version: requires_exact_version(spec.binary),
        remediation: spec.remediation,
        deep_notes,
    }
}

/// Run the doctor command.
///
/// In basic mode, checks binary presence for all known tools.
/// In deep mode, additionally validates versions and runs health checks.
///
/// # Errors
///
/// Returns an error if terminal output fails.
pub async fn run_doctor(deep: bool) -> Result<()> {
    println!();
    if deep {
        println!("{}", "ScorchKit Doctor (deep)".bold().underline());
    } else {
        println!("{}", "ScorchKit Doctor".bold().underline());
    }
    println!();

    let specs = tool_specs();
    let mut results = Vec::with_capacity(specs.len());
    for spec in &specs {
        results.push(check_tool(spec, deep).await);
    }

    for result in &results {
        print!("{}", render_tool_result(result, deep));
    }

    print!("{}", render_doctor_summary(&DoctorSummary::from_results(&results), deep));
    Ok(())
}

fn render_tool_result(result: &ToolCheckResult, deep: bool) -> String {
    let mut output = String::new();
    let path = crate::report::terminal::escape_terminal_text(result.path.as_deref().unwrap_or(""));

    if result.installed {
        if deep {
            let version = crate::report::terminal::escape_terminal_text(
                result.version.as_deref().unwrap_or("-"),
            );
            let version_note = match (result.version_ok, result.min_version, result.exact_version) {
                (Some(true), Some(required), true) => format!("(= {required})").green().to_string(),
                (Some(false), Some(required), true) => {
                    format!("(need = {required})").red().to_string()
                }
                (Some(true), Some(required), false) => {
                    format!("(>= {required})").green().to_string()
                }
                (Some(false), Some(required), false) => {
                    format!("(need >= {required})").red().to_string()
                }
                _ => String::new(),
            };
            let status = match result.version_ok {
                Some(false) => "FAIL".red().bold().to_string(),
                _ => "OK".green().bold().to_string(),
            };
            let _ = writeln!(
                output,
                "  {status:<4} {:<20} {:<18} {version:<8} {version_note:<16} {}",
                result.name,
                result.category.dimmed(),
                path.dimmed()
            );
        } else {
            let _ = writeln!(
                output,
                "  {} {:<20} {:<16} {}",
                "OK".green().bold(),
                result.name,
                result.category.dimmed(),
                path.dimmed()
            );
        }
    } else if deep {
        let _ = writeln!(
            output,
            "  {:<4} {:<20} {}",
            "--".red(),
            result.name,
            result.category.dimmed()
        );
        let _ = writeln!(output, "     {} {}", "hint".dimmed(), result.remediation.dimmed());
    } else {
        let _ =
            writeln!(output, "  {} {:<20} {}", "--".red(), result.name, result.category.dimmed());
    }

    for note in &result.deep_notes {
        match note {
            DeepNote::Warn(message) => {
                let message = crate::report::terminal::escape_terminal_text(message);
                let _ = writeln!(output, "     {} {message}", "WARN".yellow().bold());
            }
            DeepNote::Info(message) => {
                let message = crate::report::terminal::escape_terminal_text(message);
                let _ = writeln!(output, "     {} {}", "info".dimmed(), message.dimmed());
            }
        }
    }

    output
}

fn render_doctor_summary(summary: &DoctorSummary, deep: bool) -> String {
    let mut output = String::from("\n");
    let installed =
        format!("{}/{} tools installed", summary.installed, summary.total()).green().bold();
    let _ = writeln!(output, "  {installed}");

    if deep {
        let checked = summary.version_checked();
        if checked > 0 {
            let passed = format!("{}/{} version checks passed", summary.version_pass, checked)
                .green()
                .bold();
            let _ = writeln!(output, "  {passed}");
        }
        if summary.version_fail > 0 {
            let below = format!("{} version(s) below minimum", summary.version_fail).red().bold();
            let _ = writeln!(output, "  {below}");
        }
        if summary.warnings > 0 {
            let warnings = format!("{} warning(s)", summary.warnings).yellow().bold();
            let _ = writeln!(output, "  {warnings}");
        }
    }

    if summary.missing > 0 {
        let _ =
            writeln!(output, "  See {} for install instructions", "docs/tools-checklist.md".cyan());
    }
    output.push('\n');
    output
}

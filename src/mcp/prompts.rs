//! MCP prompt templates for investigation intake and evidence review.
//!
//! Provides structured prompt templates that give MCP-capable agent hosts starting points
//! for common security assessment workflows. Exposed via the MCP prompts
//! capability (`list_prompts`, `get_prompt`).

use rmcp::model::{GetPromptResult, Prompt, PromptArgument};

use scorchkit_mcp::review_prompts::{
    build_compare_prompt, build_executive_prompt, build_full_assessment_prompt,
    build_investigate_prompt, build_remediation_prompt,
};

use super::server::ScorchKitServer;

/// All available prompt template definitions.
const PROMPTS: &[PromptDef] = &[
    PromptDef {
        name: "full-web-assessment",
        description:
            "Define a web assessment objective and review the evidence available for its target",
        args: &[ArgDef {
            name: "target",
            description: "Target URL to assess (e.g., https://example.com)",
            required: true,
        }],
    },
    PromptDef {
        name: "investigate-finding",
        description: "Review the evidence, remediation and open questions for a recorded finding",
        args: &[ArgDef {
            name: "finding_id",
            description: "Finding UUID to investigate (from project_findings)",
            required: true,
        }],
    },
    PromptDef {
        name: "remediation-plan",
        description: "Generate a prioritized remediation plan for a project's findings",
        args: &[ArgDef {
            name: "project",
            description: "Project name or UUID to generate remediation plan for",
            required: true,
        }],
    },
    PromptDef {
        name: "compare-scans",
        description: "Analyze what changed between two scans of the same target",
        args: &[ArgDef {
            name: "project",
            description: "Project name or UUID containing the scans",
            required: true,
        }],
    },
    PromptDef {
        name: "executive-summary",
        description: "Generate a client-ready executive summary of a project's security posture",
        args: &[ArgDef {
            name: "project",
            description: "Project name or UUID to summarize",
            required: true,
        }],
    },
];

/// Internal prompt template definition (compile-time constant).
struct PromptDef {
    name: &'static str,
    description: &'static str,
    args: &'static [ArgDef],
}

/// Internal argument definition (compile-time constant).
struct ArgDef {
    name: &'static str,
    description: &'static str,
    required: bool,
}

impl ScorchKitServer {
    /// List all available prompt templates.
    #[must_use]
    pub fn do_list_prompts() -> Vec<Prompt> {
        PROMPTS
            .iter()
            .map(|p| {
                let arguments: Vec<PromptArgument> = p
                    .args
                    .iter()
                    .map(|a| {
                        PromptArgument::new(a.name)
                            .with_description(a.description)
                            .with_required(a.required)
                    })
                    .collect();

                Prompt::new(
                    p.name,
                    Some(p.description),
                    if arguments.is_empty() { None } else { Some(arguments) },
                )
            })
            .collect()
    }

    /// Get a specific prompt by name, substituting arguments into messages.
    ///
    /// # Errors
    ///
    /// Returns an error if the prompt name is unknown or a required argument
    /// is missing.
    pub fn do_get_prompt(
        name: &str,
        arguments: &std::collections::HashMap<String, String>,
    ) -> Result<GetPromptResult, String> {
        match name {
            "full-web-assessment" => {
                let target = arguments.get("target").ok_or("Missing required argument: target")?;
                Ok(build_full_assessment_prompt(target))
            }
            "investigate-finding" => {
                let finding_id =
                    arguments.get("finding_id").ok_or("Missing required argument: finding_id")?;
                Ok(build_investigate_prompt(finding_id))
            }
            "remediation-plan" => {
                let project =
                    arguments.get("project").ok_or("Missing required argument: project")?;
                Ok(build_remediation_prompt(project))
            }
            "compare-scans" => {
                let project =
                    arguments.get("project").ok_or("Missing required argument: project")?;
                Ok(build_compare_prompt(project))
            }
            "executive-summary" => {
                let project =
                    arguments.get("project").ok_or("Missing required argument: project")?;
                Ok(build_executive_prompt(project))
            }
            _ => Err(format!("Unknown prompt: {name}")),
        }
    }
}

/// Correlate findings into legacy, unverified attack chains using title/module heuristics.
///
/// This compatibility helper never creates or promotes a canonical attack path. New callers use
/// the typed finding-v2 correlator in `scorchkit-core`.
#[must_use]
pub fn correlate_attack_chains(findings: &[CorrelationFinding]) -> Vec<AttackChain> {
    let rules = correlation_rules();
    rules
        .into_iter()
        .filter(|rule| (rule.trigger)(findings))
        .map(|rule| AttackChain {
            name: rule.name.to_string(),
            severity: rule.severity.to_string(),
            narrative: rule.narrative.to_string(),
            findings: findings
                .iter()
                .filter(|f| (rule.member_filter)(f))
                .map(|f| f.id.clone())
                .collect(),
            remediation_priority: rule.priority.to_string(),
        })
        .collect()
}

/// A correlation rule definition.
struct CorrelationRule {
    name: &'static str,
    severity: &'static str,
    narrative: &'static str,
    priority: &'static str,
    trigger: fn(&[CorrelationFinding]) -> bool,
    member_filter: fn(&CorrelationFinding) -> bool,
}

/// Return all correlation rules.
// JUSTIFICATION: This is a data function containing 6 rule struct definitions
// with trigger/filter closures — splitting would scatter cohesive rule definitions.
#[allow(clippy::too_many_lines)]
fn correlation_rules() -> Vec<CorrelationRule> {
    vec![
        CorrelationRule {
            name: "Session Hijacking via XSS",
            severity: "high",
            narrative: "Cross-site scripting combined with missing or weak Content Security \
                        Policy enables session token theft via injected JavaScript.",
            priority: "immediate",
            trigger: |fs| {
                let has_xss = fs.iter().any(|f| {
                    f.module_id == "xss" || f.module_id == "dalfox" || title_has(f, "xss")
                });
                let has_csp = fs
                    .iter()
                    .any(|f| title_has(f, "csp") || title_has(f, "content-security-policy"));
                has_xss && has_csp
            },
            member_filter: |f| {
                f.module_id == "xss"
                    || f.module_id == "dalfox"
                    || title_has(f, "xss")
                    || title_has(f, "csp")
                    || title_has(f, "httponly")
                    || title_has(f, "cookie")
            },
        },
        CorrelationRule {
            name: "Database Compromise via SQL Injection",
            severity: "critical",
            narrative: "SQL injection combined with exposed database ports creates a direct \
                        path to database compromise, data theft, and potential RCE.",
            priority: "immediate",
            trigger: |fs| {
                let has_sqli = fs.iter().any(|f| {
                    f.module_id == "injection"
                        || f.module_id == "sqlmap"
                        || title_has(f, "sql injection")
                });
                let has_port = fs.iter().any(|f| title_has(f, "open port"));
                has_sqli && has_port
            },
            member_filter: |f| {
                f.module_id == "injection"
                    || f.module_id == "sqlmap"
                    || title_has(f, "sql")
                    || (title_has(f, "open port")
                        && (f.title.contains("3306")
                            || f.title.contains("5432")
                            || f.title.contains("1433")))
            },
        },
        CorrelationRule {
            name: "Cloud Credential Theft via SSRF",
            severity: "critical",
            narrative: "SSRF combined with accessible cloud metadata endpoints enables theft \
                        of IAM credentials and pivot to cloud infrastructure.",
            priority: "immediate",
            trigger: |fs| {
                let has_ssrf = fs.iter().any(|f| f.module_id == "ssrf" || title_has(f, "ssrf"));
                let has_cloud =
                    fs.iter().any(|f| title_has(f, "metadata") || title_has(f, "cloud"));
                has_ssrf && has_cloud
            },
            member_filter: |f| {
                title_has(f, "ssrf")
                    || title_has(f, "metadata")
                    || title_has(f, "cloud")
                    || title_has(f, "169.254")
            },
        },
        CorrelationRule {
            name: "Data Breach via IDOR",
            severity: "high",
            narrative: "IDOR combined with sensitive data exposure enables unauthorized access \
                        to other users' data via enumerable object references.",
            priority: "high",
            trigger: |fs| {
                let has_idor = fs.iter().any(|f| title_has(f, "idor"));
                let has_data =
                    fs.iter().any(|f| title_has(f, "sensitive") || title_has(f, "data exposure"));
                has_idor && has_data
            },
            member_filter: |f| {
                title_has(f, "idor")
                    || title_has(f, "sensitive")
                    || title_has(f, "data exposure")
                    || title_has(f, "authorization")
            },
        },
        CorrelationRule {
            name: "Phishing Platform via Subdomain Takeover",
            severity: "high",
            narrative: "Dangling DNS records enable subdomain takeover, allowing attackers to \
                        host malicious content on a trusted subdomain.",
            priority: "high",
            trigger: |fs| {
                fs.iter().any(|f| title_has(f, "subdomain takeover") || title_has(f, "dangling"))
            },
            member_filter: |f| {
                title_has(f, "subdomain")
                    || title_has(f, "dangling")
                    || title_has(f, "takeover")
                    || title_has(f, "cname")
            },
        },
        CorrelationRule {
            name: "Credential Compromise via Exposed Secrets",
            severity: "critical",
            narrative: "Exposed secrets in source code or config files enable unauthorized \
                        access to services and lateral movement.",
            priority: "immediate",
            trigger: |fs| {
                fs.iter().any(|f| {
                    f.module_id == "trufflehog"
                        || title_has(f, "secret")
                        || title_has(f, "api key")
                        || title_has(f, "credential")
                })
            },
            member_filter: |f| {
                f.module_id == "trufflehog"
                    || title_has(f, "secret")
                    || title_has(f, "api key")
                    || title_has(f, "credential")
                    || title_has(f, "token")
            },
        },
        // === Cross-domain DAST+SAST correlation rules ===
        CorrelationRule {
            name: "Confirmed SQL Injection: Code + Runtime",
            severity: "critical",
            narrative: "SQL injection patterns detected in source code AND exploitable SQL \
                        injection confirmed at runtime. The code-level finding proves the \
                        vulnerability is real, not a scanner false positive.",
            priority: "immediate",
            trigger: |fs| {
                let has_runtime_sqli = fs.iter().any(|f| {
                    f.module_id == "injection" || f.module_id == "sqlmap" || f.module_id == "nosql"
                });
                let has_static_sqli = fs.iter().any(|f| {
                    is_sast_module(&f.module_id)
                        && (title_has(f, "sql")
                            || title_has(f, "injection")
                            || title_has(f, "G201"))
                });
                has_runtime_sqli && has_static_sqli
            },
            member_filter: |f| {
                title_has(f, "sql")
                    || title_has(f, "injection")
                    || f.module_id == "injection"
                    || f.module_id == "sqlmap"
                    || f.module_id == "nosql"
            },
        },
        CorrelationRule {
            name: "Hardcoded Secrets + Runtime Exposure",
            severity: "critical",
            narrative: "Secrets detected in source code by SAST AND sensitive data exposure \
                        detected at runtime. The application is leaking credentials that are \
                        visible in the codebase — both the source and the leak are confirmed.",
            priority: "immediate",
            trigger: |fs| {
                let has_sast_secrets = fs.iter().any(|f| {
                    f.module_id == "gitleaks"
                        || (is_sast_module(&f.module_id)
                            && (title_has(f, "secret")
                                || title_has(f, "hardcoded")
                                || title_has(f, "password")
                                || title_has(f, "api key")))
                });
                let has_dast_exposure = fs.iter().any(|f| {
                    f.module_id == "sensitive"
                        || f.module_id == "js_analysis"
                        || (!is_sast_module(&f.module_id)
                            && (title_has(f, "secret") || title_has(f, "exposed")))
                });
                has_sast_secrets && has_dast_exposure
            },
            member_filter: |f| {
                f.module_id == "gitleaks"
                    || f.module_id == "sensitive"
                    || f.module_id == "js_analysis"
                    || title_has(f, "secret")
                    || title_has(f, "hardcoded")
                    || title_has(f, "credential")
                    || title_has(f, "exposed")
            },
        },
        CorrelationRule {
            name: "Vulnerable Dependency + Exploitable Endpoint",
            severity: "high",
            narrative: "A known-vulnerable dependency was detected by SAST AND the runtime \
                        scan found an exploitable endpoint. The vulnerable library may be \
                        reachable through the web interface.",
            priority: "high",
            trigger: |fs| {
                let has_vuln_dep = fs.iter().any(|f| {
                    f.module_id == "osv-scanner"
                        || f.module_id == "grype"
                        || f.module_id == "dep-audit"
                        || (is_sast_module(&f.module_id) && title_has(f, "vulnerable"))
                });
                let has_dast_exploit = fs.iter().any(|f| {
                    !is_sast_module(&f.module_id)
                        && (f.module_id == "injection"
                            || f.module_id == "xss"
                            || f.module_id == "ssrf"
                            || f.module_id == "path_traversal"
                            || f.module_id == "ssti")
                });
                has_vuln_dep && has_dast_exploit
            },
            member_filter: |f| {
                f.module_id == "osv-scanner"
                    || f.module_id == "grype"
                    || f.module_id == "dep-audit"
                    || title_has(f, "vulnerable")
                    || title_has(f, "CVE")
                    || f.module_id == "injection"
                    || f.module_id == "xss"
                    || f.module_id == "ssrf"
            },
        },
        CorrelationRule {
            name: "IaC Misconfiguration + Runtime Misconfig",
            severity: "high",
            narrative: "Infrastructure as Code misconfiguration detected by Checkov AND \
                        runtime security misconfiguration detected by DAST. The infrastructure \
                        deficiency is provable from both code review and live testing.",
            priority: "high",
            trigger: |fs| {
                let has_iac =
                    fs.iter().any(|f| f.module_id == "checkov" || f.module_id == "hadolint");
                let has_runtime_misconfig = fs.iter().any(|f| {
                    f.module_id == "misconfig" || f.module_id == "headers" || f.module_id == "ssl"
                });
                has_iac && has_runtime_misconfig
            },
            member_filter: |f| {
                f.module_id == "checkov"
                    || f.module_id == "hadolint"
                    || f.module_id == "misconfig"
                    || f.module_id == "headers"
                    || f.module_id == "ssl"
                    || title_has(f, "misconfiguration")
            },
        },
        CorrelationRule {
            name: "Auth Bypass: Code Weakness + Runtime Exploit",
            severity: "critical",
            narrative: "Authentication or authorization weaknesses found in source code AND \
                        auth bypass or session issues detected at runtime. The code proves the \
                        runtime vulnerability is not a false positive.",
            priority: "immediate",
            trigger: |fs| {
                let has_static_auth = fs.iter().any(|f| {
                    is_sast_module(&f.module_id)
                        && (title_has(f, "auth")
                            || title_has(f, "password")
                            || title_has(f, "session")
                            || title_has(f, "jwt")
                            || title_has(f, "token"))
                });
                let has_runtime_auth = fs.iter().any(|f| {
                    f.module_id == "auth"
                        || f.module_id == "jwt"
                        || f.module_id == "idor"
                        || (!is_sast_module(&f.module_id) && title_has(f, "auth"))
                });
                has_static_auth && has_runtime_auth
            },
            member_filter: |f| {
                title_has(f, "auth")
                    || title_has(f, "session")
                    || title_has(f, "jwt")
                    || title_has(f, "password")
                    || f.module_id == "auth"
                    || f.module_id == "jwt"
                    || f.module_id == "idor"
            },
        },
        CorrelationRule {
            name: "Supply Chain Risk: Risky Package + Missing Security Headers",
            severity: "high",
            narrative: "A known-risky or compromised package detected in the dependency tree \
                        AND the web application lacks Content Security Policy. Malicious code \
                        in the dependency could exfiltrate data without CSP restrictions.",
            priority: "high",
            trigger: |fs| {
                let has_risky_dep =
                    fs.iter().any(|f| f.module_id == "dep-audit" && title_has(f, "risky"));
                let has_missing_csp = fs
                    .iter()
                    .any(|f| title_has(f, "csp") || title_has(f, "content-security-policy"));
                has_risky_dep && has_missing_csp
            },
            member_filter: |f| {
                (f.module_id == "dep-audit" && title_has(f, "risky"))
                    || title_has(f, "csp")
                    || title_has(f, "content-security-policy")
            },
        },
    ]
}

/// Check if a module ID belongs to a SAST module (code scanner, not web scanner).
fn is_sast_module(module_id: &str) -> bool {
    matches!(
        module_id,
        "semgrep"
            | "osv-scanner"
            | "gitleaks"
            | "bandit"
            | "gosec"
            | "checkov"
            | "grype"
            | "hadolint"
            | "eslint-security"
            | "phpstan"
            | "dep-audit"
            | "snyk-test"
            | "snyk-code"
    )
}

/// Check if a finding's title contains a case-insensitive pattern.
fn title_has(finding: &CorrelationFinding, pattern: &str) -> bool {
    finding.title.to_lowercase().contains(pattern)
}

/// Simplified finding representation for correlation analysis.
#[derive(Debug, Clone)]
pub struct CorrelationFinding {
    /// Finding identifier.
    pub id: String,
    /// Module that produced the finding.
    pub module_id: String,
    /// Finding title.
    pub title: String,
    /// Finding severity.
    pub severity: String,
}

/// A compatibility-only, unverified heuristic chain.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AttackChain {
    /// Descriptive name for the attack chain.
    pub name: String,
    /// Escalated severity for the chain (may be higher than individual findings).
    pub severity: String,
    /// Human-readable narrative explaining the attack path.
    pub narrative: String,
    /// Finding IDs that contribute to this chain.
    pub findings: Vec<String>,
    /// Remediation urgency: "immediate", "high", "medium", "low".
    pub remediation_priority: String,
}

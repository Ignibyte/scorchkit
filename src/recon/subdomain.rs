use async_trait::async_trait;
use std::time::Duration;

use crate::engine::error::{Result, ScorchError};
use crate::engine::finding::Finding;
use crate::engine::module_trait::{ModuleCategory, ScanModule};
use crate::engine::scan_context::ScanContext;
use crate::engine::severity::Severity;

const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

fn resolved_subdomain_entry(
    subdomain: &str,
    addresses: Vec<std::net::SocketAddr>,
) -> Option<String> {
    let mut unique_ips: Vec<String> =
        addresses.into_iter().map(|address| address.ip().to_string()).collect();
    unique_ips.sort();
    unique_ips.dedup();
    (!unique_ips.is_empty()).then(|| format!("{subdomain} -> {}", unique_ips.join(", ")))
}

/// Enumerates subdomains of the target domain.
#[derive(Debug)]
pub struct SubdomainModule;

#[async_trait]
impl ScanModule for SubdomainModule {
    fn name(&self) -> &'static str {
        "Subdomain Enumeration"
    }

    fn id(&self) -> &'static str {
        "subdomain"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::Recon
    }

    fn description(&self) -> &'static str {
        "Enumerate subdomains via DNS brute-force with common wordlist"
    }

    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>> {
        let domain = ctx.target.domain.as_deref().ok_or_else(|| ScorchError::InvalidTarget {
            target: ctx.target.raw.clone(),
            reason: "no domain for subdomain enumeration".to_string(),
        })?;

        let url = ctx.target.url.as_str();
        let mut findings = Vec::new();
        let mut discovered: Vec<String> = Vec::new();

        // Use custom wordlist from config, or fall back to built-in
        let custom_words = ctx
            .config
            .wordlists
            .subdomain
            .as_deref()
            .and_then(|p| crate::config::load_wordlist(p).ok());
        let default_words: Vec<String> =
            SUBDOMAIN_WORDLIST.iter().map(|&s| String::from(s)).collect();
        let words = custom_words.as_ref().unwrap_or(&default_words);

        for prefix in words {
            let subdomain = format!("{prefix}.{domain}");

            match ctx.resolve_network_target(&subdomain, 80, DNS_LOOKUP_TIMEOUT).await {
                Ok(addrs) => {
                    if let Some(entry) = resolved_subdomain_entry(&subdomain, addrs) {
                        discovered.push(entry);
                    }
                }
                Err(error @ ScorchError::Policy(_)) => return Err(error),
                Err(_) => {
                    // NXDOMAIN, timeout, or resolver failure means this candidate was not found.
                }
            }
        }

        if !discovered.is_empty() {
            let count = discovered.len();
            let list = discovered.join("\n    ");

            findings.push(
                Finding::new(
                    "subdomain",
                    Severity::Info,
                    format!("{count} Subdomains Discovered"),
                    format!(
                        "Subdomain enumeration found {count} active subdomain(s) for {domain}."
                    ),
                    url,
                )
                .with_evidence(format!("Discovered subdomains:\n    {list}"))
                .with_confidence(0.8),
            );

            // Check for potentially interesting subdomains
            for sub in &discovered {
                let sub_lower = sub.to_lowercase();
                for &(pattern, desc, severity) in INTERESTING_SUBDOMAINS {
                    if sub_lower.starts_with(pattern)
                        || sub_lower.starts_with(&format!("{pattern}."))
                    {
                        findings.push(
                            Finding::new(
                                "subdomain",
                                severity,
                                format!(
                                    "Interesting Subdomain: {}",
                                    sub.split(" ->").next().unwrap_or(sub)
                                ),
                                format!("{desc}: {sub}"),
                                url,
                            )
                            .with_evidence(sub.clone())
                            .with_confidence(0.8),
                        );
                        break;
                    }
                }
            }
        }

        // Publish discovered subdomains for downstream modules
        if !discovered.is_empty() {
            let subdomain_names: Vec<String> =
                discovered.iter().filter_map(|s| s.split(" ->").next().map(String::from)).collect();
            ctx.shared_data.publish(crate::engine::shared_data::keys::SUBDOMAINS, subdomain_names);
        }

        Ok(findings)
    }
}

const SUBDOMAIN_WORDLIST: &[&str] = &[
    "www",
    "mail",
    "remote",
    "blog",
    "webmail",
    "server",
    "ns1",
    "ns2",
    "smtp",
    "secure",
    "vpn",
    "m",
    "shop",
    "ftp",
    "mail2",
    "test",
    "portal",
    "ns",
    "host",
    "support",
    "dev",
    "web",
    "mx",
    "email",
    "cloud",
    "admin",
    "api",
    "stage",
    "staging",
    "app",
    "git",
    "gitlab",
    "jenkins",
    "ci",
    "jira",
    "confluence",
    "wiki",
    "docs",
    "status",
    "monitor",
    "grafana",
    "kibana",
    "db",
    "cdn",
    "media",
    "static",
    "assets",
    "images",
    "internal",
    "intranet",
    "corp",
    "uat",
    "qa",
    "sandbox",
    "demo",
    "beta",
    "old",
    "legacy",
    "backup",
    "sso",
    "auth",
    "login",
    "id",
    "oauth",
];

const INTERESTING_SUBDOMAINS: &[(&str, &str, Severity)] = &[
    ("admin", "Administrative panel subdomain", Severity::Medium),
    ("staging", "Staging environment exposed", Severity::Medium),
    ("stage", "Staging environment exposed", Severity::Medium),
    ("dev", "Development environment exposed", Severity::Medium),
    ("test", "Test environment exposed", Severity::Medium),
    ("uat", "UAT environment exposed", Severity::Medium),
    ("internal", "Internal subdomain publicly resolvable", Severity::High),
    ("intranet", "Intranet subdomain publicly resolvable", Severity::High),
    ("jenkins", "CI/CD tool subdomain found", Severity::Medium),
    ("gitlab", "Source code platform subdomain", Severity::Medium),
    ("git", "Git server subdomain", Severity::Medium),
    ("jira", "Project management tool exposed", Severity::Low),
    ("grafana", "Monitoring dashboard exposed", Severity::Medium),
    ("kibana", "Log analysis dashboard exposed", Severity::Medium),
    ("db", "Database subdomain found", Severity::High),
    ("backup", "Backup system subdomain", Severity::Medium),
    ("vpn", "VPN endpoint found", Severity::Info),
    ("sso", "SSO endpoint found", Severity::Info),
];

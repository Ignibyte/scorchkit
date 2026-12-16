//! Project initialization with a fail-closed engagement bootstrap.
//!
//! `init` (no args) writes a default `config.toml`.
//! `init <url>` validates the target, resolves and pins its current addresses,
//! checks available tools, and generates a quick-profile `scorchkit.toml`.
//! It does not send an HTTP request to the target.

use colored::Colorize;

use crate::config::AppConfig;
use crate::engine::error::{Result, ScorchError};
use crate::engine::policy::{Capability, EffectClass, Engagement, EngagementPolicy, PolicyTarget};
use crate::engine::scope::ScopeRule;
use crate::engine::target::Target;
use crate::report::terminal::escape_terminal_text;

/// Fingerprint extracted from probing a target URL.
#[derive(Debug, Default)]
struct TargetFingerprint {
    server: Option<String>,
    technologies: Vec<String>,
    cms: Option<String>,
    waf: Option<String>,
}

/// Profile recommendation based on fingerprint and available tools.
#[derive(Debug, Default)]
struct InitRecommendation {
    profile: String,
    suggested_modules: Vec<String>,
    notes: Vec<String>,
    available_tool_count: usize,
    total_tool_count: usize,
}

// ---------------------------------------------------------------------------
// Detection patterns (lightweight subset of recon/tech.rs)
// ---------------------------------------------------------------------------

/// Tools to check for availability (binary names).
const TOOL_BINARIES: &[&str] = &[
    "nmap",
    "nuclei",
    "nikto",
    "sqlmap",
    "feroxbuster",
    "ffuf",
    "sslyze",
    "testssl.sh",
    "wpscan",
    "dalfox",
    "httpx",
    "subfinder",
    "amass",
    "wafw00f",
    "hydra",
    "gobuster",
    "katana",
    "trufflehog",
    "dnsx",
];

// ---------------------------------------------------------------------------
// Fingerprinting
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Profile recommendation
// ---------------------------------------------------------------------------

fn recommend_profile_with(
    fingerprint: &TargetFingerprint,
    is_available: impl Fn(&str) -> bool,
) -> InitRecommendation {
    let available = TOOL_BINARIES.iter().filter(|binary| is_available(binary)).count();
    let total = TOOL_BINARIES.len();

    let profile = if available >= 15 {
        "thorough"
    } else if available >= 5 {
        "standard"
    } else {
        "quick"
    };

    let mut suggested = Vec::new();
    let mut notes = Vec::new();

    // CMS-specific recommendations
    if let Some(ref cms) = fingerprint.cms {
        match cms.as_str() {
            "WordPress" => {
                suggested.push("wpscan".to_string());
                notes.push(
                    "WordPress detected — wpscan recommended for plugin/theme enumeration"
                        .to_string(),
                );
            }
            "Drupal" => {
                suggested.push("droopescan".to_string());
                notes.push(
                    "Drupal detected — droopescan recommended for module enumeration".to_string(),
                );
            }
            "Joomla" => {
                notes.push("Joomla detected — nuclei Joomla templates recommended".to_string());
            }
            _ => {}
        }
    }

    // WAF detection notes
    if let Some(ref waf) = fingerprint.waf {
        notes.push(format!("{waf} WAF detected — rate limiting recommended"));
    }

    // Tool availability summary
    notes.push(format!(
        "{available}/{total} external tools available — \"{profile}\" profile recommended"
    ));

    InitRecommendation {
        profile: profile.to_string(),
        suggested_modules: suggested,
        notes,
        available_tool_count: available,
        total_tool_count: total,
    }
}

fn bootstrap_recommendation(fingerprint: &TargetFingerprint) -> InitRecommendation {
    let mut recommendation = recommend_profile_with(fingerprint, super::doctor::is_tool_available);
    recommendation.profile = "quick".to_string();
    recommendation.notes.retain(|note| !note.contains("profile recommended"));
    recommendation.notes.push(format!(
        "{}/{} external tools available; broader profiles require explicit effect grants",
        recommendation.available_tool_count, recommendation.total_tool_count
    ));
    recommendation.notes.push("Bootstrap grants only passive and active-safe effects".to_string());
    recommendation
}

// ---------------------------------------------------------------------------
// Config generation
// ---------------------------------------------------------------------------

/// Generate a tailored TOML config string.
fn generate_config(
    target: &str,
    fingerprint: &TargetFingerprint,
    recommendation: &InitRecommendation,
    resolved_addresses: &[std::net::IpAddr],
) -> Result<String> {
    use std::fmt::Write;

    let mut config = AppConfig::default();

    // Set recommended profile
    config.scan.profile.clone_from(&recommendation.profile);

    // Bind the generated configuration to the exact host and DNS answers
    // reviewed during bootstrap. Later DNS changes fail closed until the
    // operator regenerates or explicitly edits the engagement.
    if let Ok(url) = url::Url::parse(target) {
        if let Some(host) = url.host_str() {
            config.scan.scope_include = vec![host.to_string()];
            let mut policy = EngagementPolicy::default()
                .allow_scope(ScopeRule::parse(host).ok_or_else(|| {
                    ScorchError::Config(format!("cannot build scope rule for '{host}'"))
                })?)
                .allow_capability(Capability::DastScan)
                .allow_capability(Capability::ExternalTool)
                .allow_effect(EffectClass::Passive)
                .allow_effect(EffectClass::ActiveSafe);
            for address in resolved_addresses {
                policy = policy.allow_scope(ScopeRule::parse(&address.to_string()).ok_or_else(
                    || ScorchError::Config(format!("cannot build scope rule for '{address}'")),
                )?);
            }
            config.engagement = Some(Engagement::new(format!("quick scan: {host}"), policy));
        }
    }

    // Rate limit if WAF detected
    if fingerprint.waf.is_some() {
        config.scan.rate_limit = 10;
    }

    let mut toml_str = toml::to_string_pretty(&config)
        .map_err(|e| ScorchError::Config(format!("failed to serialize config: {e}")))?;

    // Prepend a human-readable bootstrap summary.
    let mut header = String::from("# ScorchKit configuration — generated by `scorchkit init`\n");
    let _ = writeln!(header, "# Target: {target}");
    if let Some(ref server) = fingerprint.server {
        let _ = writeln!(header, "# Server: {server}");
    }
    if let Some(ref cms) = fingerprint.cms {
        let _ = writeln!(header, "# CMS: {cms}");
    }
    if !fingerprint.technologies.is_empty() {
        let _ = writeln!(header, "# Technologies: {}", fingerprint.technologies.join(", "));
    }
    if let Some(ref waf) = fingerprint.waf {
        let _ = writeln!(header, "# WAF: {waf}");
    }
    let _ = writeln!(header, "# Profile: {}", recommendation.profile);
    header.push('\n');

    toml_str.insert_str(0, &header);

    Ok(toml_str)
}

// ---------------------------------------------------------------------------
// CLI entry point
// ---------------------------------------------------------------------------

/// Render a profile recommendation for the terminal.
fn render_recommendation(recommendation: &InitRecommendation) -> String {
    use std::fmt::Write;

    let mut output = String::new();
    let tools =
        format!("{}/{}", recommendation.available_tool_count, recommendation.total_tool_count)
            .green();
    let _ = writeln!(output);
    let _ = writeln!(output, "  {}", "Recommendation:".bold());
    let _ = writeln!(output, "    {} {}", "Profile:".dimmed(), recommendation.profile.cyan());
    let _ = writeln!(output, "    {} {tools}", "Tools:".dimmed());
    for note in &recommendation.notes {
        let _ = writeln!(output, "    {} {}", ">>".dimmed(), note.dimmed());
    }
    if !recommendation.suggested_modules.is_empty() {
        let _ = writeln!(
            output,
            "    {} {}",
            "Suggested:".dimmed(),
            recommendation.suggested_modules.join(", ").cyan()
        );
    }
    output
}

/// Run the init command.
///
/// # Errors
///
/// Returns an error if target resolution, config writing, or database setup fails.
pub async fn run_init(
    target: Option<&str>,
    project: Option<&str>,
    database_url: Option<&str>,
) -> Result<()> {
    let path = std::path::Path::new("scorchkit.toml");

    // No target — write default config (backward compat)
    let Some(target_url) = target else {
        let default_path = std::path::Path::new("config.toml");
        if default_path.exists() {
            println!("{} config.toml already exists", "warning:".yellow().bold());
            return Ok(());
        }
        let content = AppConfig::default_toml()?;
        std::fs::write(default_path, content)?;
        println!("{} config.toml created", "success:".green().bold());
        return Ok(());
    };

    if path.exists() {
        println!("{} scorchkit.toml already exists", "warning:".yellow().bold());
        return Ok(());
    }

    // Parse target to validate URL
    let parsed_target = Target::parse(target_url)?;
    let url = parsed_target.url.as_str();

    println!();
    println!("{}", "ScorchKit Init".bold().underline());
    println!();
    println!("  {} {}", "Target:".bold(), escape_terminal_text(url));
    println!("  {} Resolving and pinning authorized addresses...", ">>".dimmed());

    let resolved_addresses = resolve_target_addresses(&parsed_target).await?;
    let fingerprint = TargetFingerprint::default();

    // Bootstrap never grants intrusive, credential, or exploit effects.
    let recommendation = bootstrap_recommendation(&fingerprint);
    print!("{}", render_recommendation(&recommendation));

    // Generate and write config
    let config_content = generate_config(url, &fingerprint, &recommendation, &resolved_addresses)?;
    std::fs::write(path, &config_content)?;

    println!();
    println!("  {} scorchkit.toml created", "success:".green().bold());

    // Storage: create project if requested
    #[cfg(feature = "storage")]
    if let (Some(project_name), Some(db_url)) = (project, database_url) {
        create_project_from_init(project_name, url, &fingerprint, db_url).await?;
    }

    #[cfg(not(feature = "storage"))]
    if project.is_some() {
        let _ = database_url; // suppress unused warning
        println!(
            "  {} --project requires the 'storage' feature. Rebuild with: cargo build --features storage",
            "warning:".yellow().bold()
        );
    }

    println!();
    println!(
        "  Next: {} {} {}",
        "scorchkit run".cyan(),
        escape_terminal_text(url),
        "--profile quick".dimmed()
    );
    println!();

    Ok(())
}

async fn resolve_target_addresses(target: &Target) -> Result<Vec<std::net::IpAddr>> {
    let host = target
        .domain
        .as_deref()
        .ok_or_else(|| ScorchError::Config("target has no resolvable host".to_string()))?;
    let bootstrap = Engagement::new(
        "scorchkit init bootstrap",
        EngagementPolicy::default()
            .allow_scope(ScopeRule::parse(host).ok_or_else(|| {
                ScorchError::Config(format!("cannot build bootstrap scope for '{host}'"))
            })?)
            .allow_capability(Capability::DastScan)
            .allow_effect(EffectClass::ActiveSafe),
    );
    bootstrap
        .authorize(
            PolicyTarget::Web(target.url.clone()),
            Capability::DastScan,
            EffectClass::ActiveSafe,
        )
        .require()?;

    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![address]);
    }

    let lookup = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host, target.port)),
    )
    .await
    .map_err(|_| ScorchError::Config(format!("DNS resolution timed out for '{host}'")))?
    .map_err(|error| ScorchError::Config(format!("DNS resolution failed for '{host}': {error}")))?;
    let addresses: std::collections::BTreeSet<_> = lookup.map(|socket| socket.ip()).collect();
    if addresses.is_empty() {
        return Err(ScorchError::Config(format!("DNS returned no addresses for '{host}'")));
    }
    Ok(addresses.into_iter().collect())
}

/// Create a project and target in the database from init fingerprint.
#[cfg(feature = "storage")]
async fn create_project_from_init(
    name: &str,
    url: &str,
    fingerprint: &TargetFingerprint,
    database_url: &str,
) -> Result<()> {
    let pool = crate::storage::connect_with_max(database_url, 2).await?;

    let description = build_fingerprint_summary(fingerprint);
    let project = crate::storage::projects::create_project(&pool, name, &description).await?;

    let label = fingerprint.cms.as_deref().or(fingerprint.server.as_deref()).unwrap_or("target");
    crate::storage::projects::add_target(&pool, project.id, url, label).await?;

    println!(
        "  {} Project '{}' created with target {}",
        "success:".green().bold(),
        escape_terminal_text(name).cyan(),
        escape_terminal_text(url)
    );

    Ok(())
}

/// Build a human-readable summary of the fingerprint.
#[cfg(feature = "storage")]
fn build_fingerprint_summary(fingerprint: &TargetFingerprint) -> String {
    let mut parts = Vec::new();
    if let Some(ref server) = fingerprint.server {
        parts.push(format!("Server: {server}"));
    }
    if let Some(ref cms) = fingerprint.cms {
        parts.push(format!("CMS: {cms}"));
    }
    if !fingerprint.technologies.is_empty() {
        parts.push(format!("Tech: {}", fingerprint.technologies.join(", ")));
    }
    if let Some(ref waf) = fingerprint.waf {
        parts.push(format!("WAF: {waf}"));
    }
    if parts.is_empty() {
        "Target added via scorchkit init".to_string()
    } else {
        parts.join(" | ")
    }
}

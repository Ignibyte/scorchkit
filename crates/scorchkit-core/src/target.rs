use std::fmt::Write;

use serde::{Deserialize, Serialize};
use url::Url;

use super::error::{Result, ScorchError};

/// Target specification parsed from user input.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    /// The original input string from the user.
    pub raw: String,
    /// Parsed URL.
    pub url: Url,
    /// Domain name extracted from the URL.
    pub domain: Option<String>,
    /// Port (from URL or default 443/80).
    pub port: u16,
    /// Whether the target uses HTTPS.
    pub is_https: bool,
}

impl Target {
    /// Parse a target string into a structured `Target`.
    ///
    /// Accepts full URLs (`https://example.com`) or bare domains (`example.com`).
    /// Bare domains default to HTTPS on port 443.
    ///
    /// # Errors
    ///
    /// Returns an error if the input cannot be parsed as a valid URL or has no host.
    pub fn parse(input: &str) -> Result<Self> {
        let raw = input.to_string();

        // If no scheme, prepend https://
        let url_str = if input.starts_with("http://") || input.starts_with("https://") {
            input.to_string()
        } else {
            format!("https://{input}")
        };

        let url = Url::parse(&url_str).map_err(|e| ScorchError::InvalidTarget {
            target: raw.clone(),
            reason: e.to_string(),
        })?;

        let domain = url.host_str().map(String::from);
        let is_https = url.scheme() == "https";
        let port = url.port().unwrap_or(if is_https { 443 } else { 80 });

        if domain.is_none() {
            return Err(ScorchError::InvalidTarget {
                target: raw,
                reason: "no host found in URL".to_string(),
            });
        }

        Ok(Self { raw, url, domain, port, is_https })
    }

    /// Create a target from a filesystem path (for SAST code scanning).
    ///
    /// Uses the `file://` URL scheme. Domain is `None`, port is 0.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be converted to a `file://` URL.
    pub fn from_path(path: &std::path::Path) -> Result<Self> {
        let url = url::Url::from_file_path(path).map_err(|()| ScorchError::InvalidTarget {
            target: path.display().to_string(),
            reason: "cannot convert path to file:// URL".to_string(),
        })?;
        let raw = path.display().to_string();
        Ok(Self { raw, url, domain: None, port: 0, is_https: false })
    }

    /// Create a target for an infra scan using a synthetic `infra://` URL.
    ///
    /// `raw` is percent-encoded into the URL path so arbitrary infra target
    /// forms (CIDR ranges, host:port endpoints, IPv6 literals) round-trip
    /// cleanly. This mirrors [`Target::from_path`] for SAST — it exists so
    /// the infra orchestrator can reuse [`crate::scan_result::ScanResult`] without forcing the
    /// reporting, storage, and AI layers to accept a union target type.
    ///
    /// Domain is `None`, port is `0`, `is_https` is `false`. The `raw` field
    /// holds the original user input.
    ///
    /// # Errors
    ///
    /// Returns `ScorchError::InvalidTarget` if `raw` is empty or cannot be
    /// percent-encoded into a valid URL.
    pub fn from_infra(raw: &str) -> Result<Self> {
        if raw.trim().is_empty() {
            return Err(ScorchError::InvalidTarget {
                target: raw.to_string(),
                reason: "empty infra target".to_string(),
            });
        }
        let encoded: String = raw
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '/' | ':') {
                    c.to_string()
                } else {
                    format!("%{:02X}", c as u32)
                }
            })
            .collect();
        let url_str = format!("infra:///{encoded}");
        let url = Url::parse(&url_str).map_err(|e| ScorchError::InvalidTarget {
            target: raw.to_string(),
            reason: format!("cannot build infra:// URL: {e}"),
        })?;
        Ok(Self { raw: raw.to_string(), url, domain: None, port: 0, is_https: false })
    }

    /// Create a target for a cloud-posture scan using a synthetic
    /// `cloud://` URL.
    ///
    /// `raw` is percent-encoded into the URL path so cloud-target
    /// strings like `aws:123456789012` / `gcp:my-project` / `all`
    /// round-trip cleanly. Mirrors [`Target::from_infra`] for the
    /// cloud family (WORK-150) — exists so the cloud orchestrator can
    /// reuse [`crate::scan_result::ScanResult`] without
    /// forcing reporting / storage / AI layers to accept a union
    /// target type.
    ///
    /// Domain is `None`, port is `0`, `is_https` is `false`.
    ///
    /// # Errors
    ///
    /// Returns [`ScorchError::InvalidTarget`] if `raw` is empty or
    /// cannot be percent-encoded into a valid URL.
    pub fn from_cloud(raw: &str) -> Result<Self> {
        if raw.trim().is_empty() {
            return Err(ScorchError::InvalidTarget {
                target: raw.to_string(),
                reason: "empty cloud target".to_string(),
            });
        }
        let encoded: String = raw
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '/' | ':') {
                    c.to_string()
                } else {
                    format!("%{:02X}", c as u32)
                }
            })
            .collect();
        let url_str = format!("cloud:///{encoded}");
        let url = Url::parse(&url_str).map_err(|e| ScorchError::InvalidTarget {
            target: raw.to_string(),
            reason: format!("cannot build cloud:// URL: {e}"),
        })?;
        Ok(Self { raw: raw.to_string(), url, domain: None, port: 0, is_https: false })
    }

    /// Return the base URL (scheme + host + port if non-default).
    #[must_use]
    pub fn base_url(&self) -> String {
        let mut base = format!("{}://{}", self.url.scheme(), self.domain.as_deref().unwrap_or(""));
        let default_port = if self.is_https { 443 } else { 80 };
        if self.port != default_port {
            let _ = write!(base, ":{}", self.port);
        }
        base
    }
}

/// Parse a targets file into a list of target strings.
///
/// Each non-empty, non-comment line is treated as a target URL or domain.
/// Lines starting with `#` are comments. Leading/trailing whitespace is trimmed.
///
/// # Errors
///
/// Returns an error if the file cannot be read.
pub fn parse_targets_file(path: &std::path::Path) -> Result<Vec<String>> {
    let content = std::fs::read_to_string(path).map_err(|e| {
        ScorchError::Config(format!("failed to read targets file {}: {e}", path.display()))
    })?;
    let targets: Vec<String> = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(String::from)
        .collect();
    if targets.is_empty() {
        return Err(ScorchError::Config(format!(
            "targets file {} contains no valid targets",
            path.display()
        )));
    }
    Ok(targets)
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.url)
    }
}

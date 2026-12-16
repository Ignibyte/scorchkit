//! Structured evidence builder and compliance enrichment for cloud findings.
//!
//! Provides [`CloudEvidence`] as a typed alternative to the freeform
//! pipe-delimited evidence strings previously used by cloud modules, and
//! [`enrich_cloud_finding`] to auto-populate OWASP / CWE / compliance
//! fields based on the cloud service that produced the finding.
//!
//! ## Backward compatibility
//!
//! [`CloudEvidence`] implements [`std::fmt::Display`] to produce the same
//! pipe-delimited format that downstream consumers already parse
//! (`"provider:aws | service:s3 | ..."`). Cloud modules call
//! `finding.with_evidence(evidence.to_string())` — the [`Finding`]
//! struct is unchanged.
//!
//! ## Usage
//!
//! ```
//! use scorchkit::engine::cloud_evidence::{CloudEvidence, enrich_cloud_finding};
//! use scorchkit::engine::cloud_module::CloudProvider;
//! use scorchkit::engine::finding::Finding;
//! use scorchkit::engine::severity::Severity;
//!
//! let evidence = CloudEvidence::new(CloudProvider::Aws, "s3")
//!     .with_check_id("s3-bucket-public-access")
//!     .with_detail("severity", "critical");
//!
//! let finding = Finding::new(
//!     "prowler-cloud",
//!     Severity::Critical,
//!     "S3 Bucket Public Access",
//!     "Bucket allows public read",
//!     "cloud://aws:123456789012",
//! )
//! .with_evidence(evidence.to_string())
//! .with_confidence(0.8);
//!
//! let finding = enrich_cloud_finding(finding, "s3");
//! assert!(finding.compliance.is_some());
//! ```

use std::collections::BTreeMap;
use std::fmt;

use super::cloud_module::CloudProvider;
use super::compliance::{compliance_for_cwe, compliance_for_owasp};
use super::finding::Finding;

/// Structured evidence for cloud-posture findings.
///
/// Replaces the freeform pipe-delimited evidence strings previously
/// assembled by cloud modules. All fields are accessible for
/// programmatic consumption; [`std::fmt::Display`] serializes to the legacy
/// pipe-delimited format for backward compatibility.
#[derive(Debug, Clone)]
pub struct CloudEvidence {
    /// Cloud provider that produced this evidence.
    pub provider: CloudProvider,
    /// Cloud service name (e.g. `"s3"`, `"iam"`, `"ec2"`).
    pub service: String,
    /// Tool-specific check identifier (e.g. Prowler check code,
    /// Scout rule ID, Kubescape control ID).
    pub check_id: Option<String>,
    /// Affected cloud resource identifier.
    pub resource: Option<String>,
    /// Additional key-value pairs (e.g. `"severity" → "critical"`,
    /// `"flagged" → "3"`). [`BTreeMap`] for deterministic display order.
    pub detail: BTreeMap<String, String>,
}

impl CloudEvidence {
    /// Create a new cloud evidence builder with required fields.
    #[must_use]
    pub fn new(provider: CloudProvider, service: impl Into<String>) -> Self {
        Self {
            provider,
            service: service.into(),
            check_id: None,
            resource: None,
            detail: BTreeMap::new(),
        }
    }

    /// Set the tool-specific check identifier.
    #[must_use]
    pub fn with_check_id(mut self, check_id: impl Into<String>) -> Self {
        self.check_id = Some(check_id.into());
        self
    }

    /// Set the affected cloud resource identifier.
    #[must_use]
    pub fn with_resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    /// Add a key-value detail pair.
    #[must_use]
    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.detail.insert(key.into(), value.into());
        self
    }
}

impl fmt::Display for CloudEvidence {
    /// Serialize to the pipe-delimited format consumed by downstream
    /// parsers: `"provider:aws | service:s3 | check_id:... | ..."`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "provider:{} | service:{}", self.provider, self.service)?;
        if let Some(ref id) = self.check_id {
            write!(f, " | check_id:{id}")?;
        }
        if let Some(ref res) = self.resource {
            write!(f, " | resource:{res}")?;
        }
        for (k, v) in &self.detail {
            write!(f, " | {k}:{v}")?;
        }
        Ok(())
    }
}

/// OWASP category and CWE ID pair for a cloud service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwaspCwe {
    /// OWASP Top 10 category string (e.g. `"A01:2021 Broken Access Control"`).
    pub owasp: &'static str,
    /// CWE identifier.
    pub cwe: u32,
}

/// Map a cloud service name to the most appropriate OWASP / CWE pair.
///
/// Service names are lowercased before matching. Unknown services fall
/// back to A05 (Security Misconfiguration) / CWE-1188 (Insecure
/// Default Initialization), preserving backward compatibility with the
/// pre-WORK-154 blanket mapping.
#[must_use]
pub fn cloud_service_owasp_cwe(service: &str) -> OwaspCwe {
    match service.to_lowercase().as_str() {
        // Identity & access management (incl. K8s RBAC) → Broken Access Control
        "iam" | "identitymanagement" | "identity" | "accessanalyzer" | "sso" | "organizations"
        | "rbac" | "clusterrole" | "rolebinding" => {
            OwaspCwe { owasp: "A01:2021 Broken Access Control", cwe: 287 }
        }

        // Storage → Broken Access Control (data exposure)
        "s3" | "storage" | "gcs" | "blob" | "efs" | "fsx" => {
            OwaspCwe { owasp: "A01:2021 Broken Access Control", cwe: 200 }
        }

        // Compute (incl. K8s workloads) + Database → Security Misconfiguration
        "ec2" | "compute" | "vm" | "lightsail" | "lambda" | "ecs" | "eks" | "batch"
        | "apprunner" | "rds" | "database" | "dynamodb" | "redshift" | "elasticache"
        | "neptune" | "documentdb" | "sql" | "bigtable" | "spanner" | "cloudsql" | "pod"
        | "container" | "workload" | "deployment" | "daemonset" | "statefulset" => {
            OwaspCwe { owasp: "A05:2021 Security Misconfiguration", cwe: 16 }
        }

        // Network (incl. K8s network policies) → Security Misconfiguration (access control)
        "vpc" | "network" | "firewall" | "securitygroup" | "elb" | "elbv2" | "cloudfront"
        | "route53" | "apigateway" | "waf" | "shield" | "networkfirewall" | "networkpolicy"
        | "ingress" | "service" => {
            OwaspCwe { owasp: "A05:2021 Security Misconfiguration", cwe: 284 }
        }

        // Logging & monitoring → Security Logging Failures
        "cloudtrail" | "logging" | "monitoring" | "cloudwatch" | "config" | "guardduty"
        | "securityhub" | "inspector" | "detective" | "auditmanager" => {
            OwaspCwe { owasp: "A09:2021 Security Logging and Monitoring Failures", cwe: 778 }
        }

        // Encryption & key management → Cryptographic Failures
        "kms" | "encryption" | "crypto" | "acm" | "secretsmanager" | "ssm" => {
            OwaspCwe { owasp: "A02:2021 Cryptographic Failures", cwe: 311 }
        }

        // Default fallback — preserves pre-WORK-154 behavior
        _ => OwaspCwe { owasp: "A05:2021 Security Misconfiguration", cwe: 1188 },
    }
}

/// Enrich a cloud finding with per-service OWASP / CWE / compliance.
///
/// Replaces the blanket `A05:2021 / CWE-1188` that all cloud modules
/// previously applied. Looks up the service name via
/// [`cloud_service_owasp_cwe`], sets the OWASP and CWE fields, then
/// auto-populates the compliance field from
/// [`compliance_for_owasp`] and [`compliance_for_cwe`].
///
/// Designed as a builder-chain function: consumes and returns `Finding`.
#[must_use]
pub fn enrich_cloud_finding(finding: Finding, service: &str) -> Finding {
    let mapping = cloud_service_owasp_cwe(service);

    let mut controls: Vec<String> =
        compliance_for_owasp(mapping.owasp).into_iter().map(String::from).collect();

    for ctrl in compliance_for_cwe(mapping.cwe) {
        let s = String::from(ctrl);
        if !controls.contains(&s) {
            controls.push(s);
        }
    }

    let mut finding = finding.with_owasp(mapping.owasp).with_cwe(mapping.cwe);

    if !controls.is_empty() {
        finding = finding.with_compliance(controls);
    }

    finding
}

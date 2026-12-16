//! [`InfraModule`] that correlates service fingerprints against a
//! [`CveLookup`] backend and emits one finding per matched CVE.
//!
//! Reads `Vec<ServiceFingerprint>` from `ctx.shared_data` via
//! [`crate::engine::service_fingerprint::read_fingerprints`], iterates
//! fingerprints that carry a `cpe`, queries the injected lookup
//! sequentially, and builds findings tagged with the CVE identifier and
//! CVSS score. Per-fingerprint query errors are logged at `warn` and
//! skipped — a single backend hiccup should not abort the scan.
//!
//! The module is NOT registered in
//! [`crate::infra::register_modules`] because it requires a
//! construction-time lookup injection. Users who want CVE matching build
//! the orchestrator manually today; WORK-105's unified `assess` command
//! will wire the right lookup from config.

use async_trait::async_trait;
use tracing::warn;

use crate::engine::cve::CveLookup;
use crate::engine::error::Result;
use crate::engine::finding::Finding;
use crate::engine::infra_context::InfraContext;
use crate::engine::infra_module::{InfraCategory, InfraModule};
use crate::engine::service_fingerprint::{read_fingerprints, ServiceFingerprint};

/// `InfraModule` that correlates fingerprints to CVEs.
pub struct CveMatchModule {
    lookup: Box<dyn CveLookup>,
}

impl std::fmt::Debug for CveMatchModule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CveMatchModule").finish_non_exhaustive()
    }
}

impl CveMatchModule {
    /// Build a new matcher with the given lookup backend.
    #[must_use]
    pub const fn new(lookup: Box<dyn CveLookup>) -> Self {
        Self { lookup }
    }
}

#[async_trait]
impl InfraModule for CveMatchModule {
    fn name(&self) -> &'static str {
        "CVE Match"
    }

    fn id(&self) -> &'static str {
        "cve_match"
    }

    fn category(&self) -> InfraCategory {
        InfraCategory::CveMatch
    }

    fn description(&self) -> &'static str {
        "Correlate service fingerprints against a CveLookup backend"
    }

    async fn run(&self, ctx: &InfraContext) -> Result<Vec<Finding>> {
        let fingerprints = read_fingerprints(&ctx.shared_data);
        let mut findings = Vec::new();

        for fp in fingerprints {
            let Some(cpe) = fp.cpe.as_ref() else {
                continue;
            };
            match self.lookup.query(cpe).await {
                Ok(records) => {
                    for rec in records {
                        findings.push(build_finding(&fp, &rec));
                    }
                }
                Err(e) => {
                    warn!("cve_match: query failed for {cpe}: {e}");
                }
            }
        }

        Ok(findings)
    }
}

fn build_finding(fp: &ServiceFingerprint, rec: &crate::engine::cve::CveRecord) -> Finding {
    let product_version = match (fp.product.as_deref(), fp.version.as_deref()) {
        (Some(p), Some(v)) => format!("{p} {v}"),
        (Some(p), None) => p.to_string(),
        _ => fp.service_name.clone(),
    };
    let title = format!("{}: {} ({})", rec.id, product_version, fp.port);
    let affected = format!("{}:{}", fp.service_name, fp.port);
    let mut f = Finding::new("cve_match", rec.severity, title, rec.description.clone(), affected)
        .with_evidence(format!(
            "CVE: {} | CPE: {} | CVSS: {}",
            rec.id,
            rec.cpe,
            rec.cvss_score.map_or_else(|| "n/a".to_string(), |s| format!("{s:.1}")),
        ))
        .with_confidence(rec.cvss_score.map_or(0.6, |_| 0.9));
    if !rec.references.is_empty() {
        f = f.with_remediation(format!(
            "See references: {}",
            rec.references.iter().take(3).cloned().collect::<Vec<_>>().join(", "),
        ));
    }
    f
}

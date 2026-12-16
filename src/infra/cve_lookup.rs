//! Backend factory for [`CveLookup`].
//!
//! [`build_cve_lookup`] reads [`crate::config::cve::CveConfig`] and
//! returns a boxed [`CveLookup`] (or `None` when the backend is
//! `Disabled`). This is the single entry point the orchestrator uses
//! to decide whether to attach a [`crate::infra::cve_match::CveMatchModule`].
//!
//! Keeping construction in one place means new backends (e.g. an
//! `OsvCveLookup` later) only require extending this factory and
//! [`crate::config::cve::CveBackendKind`] — no plumbing changes
//! ripple through the orchestrator or the assess command.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::AppConfig;
use crate::config::{CompositeSource, CveBackendKind};
use crate::engine::cve::CveLookup;
use crate::engine::error::{Result, ScorchError};
use crate::engine::policy::{Capability, EffectClass, Engagement, PolicyTarget};

use crate::infra::cve_mock::MockCveLookup;
use crate::infra::cve_multi::MultiCveLookup;
use crate::infra::cve_nvd::NvdCveLookup;
use crate::infra::cve_osv::OsvCveLookup;

/// Build the configured CVE lookup, or `None` when CVE correlation is
/// disabled.
///
/// `Disabled` → `None`. `Mock` → an empty [`MockCveLookup`] (callers
/// can `.with_fixture` on the mock if they need seeded data, but that
/// belongs in tests, not in this factory). `Nvd` → an
/// [`NvdCveLookup`] built from [`crate::config::cve::NvdConfig`].
///
/// # Errors
///
/// Returns whatever error the underlying backend constructor returns —
/// typically [`crate::engine::error::ScorchError::Config`] when the
/// HTTP client cannot be built.
pub fn build_cve_lookup(
    config: &AppConfig,
    engagement: Arc<Engagement>,
) -> Result<Option<Box<dyn CveLookup>>> {
    match config.cve.backend {
        CveBackendKind::Disabled => Ok(None),
        CveBackendKind::Mock => Ok(Some(Box::new(MockCveLookup::new()))),
        CveBackendKind::Nvd => {
            let lookup = NvdCveLookup::from_config(&config.cve.nvd, engagement)?;
            Ok(Some(Box::new(lookup)))
        }
        CveBackendKind::Osv => {
            let lookup = OsvCveLookup::from_config(&config.cve.osv, engagement)?;
            Ok(Some(Box::new(lookup)))
        }
        CveBackendKind::Composite => {
            let sources = &config.cve.composite.sources;
            if sources.is_empty() {
                return Err(ScorchError::Config(
                    "cve.composite.sources must not be empty when backend = \"composite\""
                        .to_string(),
                ));
            }
            let mut built: Vec<Box<dyn CveLookup>> = Vec::with_capacity(sources.len());
            for source in sources {
                built.push(build_composite_source(*source, config, Arc::clone(&engagement))?);
            }
            Ok(Some(Box::new(MultiCveLookup::new(built))))
        }
    }
}

/// Build one sub-backend for inclusion in a [`MultiCveLookup`].
///
/// The flat shape of [`CompositeSource`] (Nvd / Osv / Mock) means
/// nested Composite construction is structurally impossible — there's
/// no branch here that recurses.
fn build_composite_source(
    source: CompositeSource,
    config: &AppConfig,
    engagement: Arc<Engagement>,
) -> Result<Box<dyn CveLookup>> {
    match source {
        CompositeSource::Nvd => {
            let lookup = NvdCveLookup::from_config(&config.cve.nvd, engagement)?;
            Ok(Box::new(lookup))
        }
        CompositeSource::Osv => {
            let lookup = OsvCveLookup::from_config(&config.cve.osv, engagement)?;
            Ok(Box::new(lookup))
        }
        CompositeSource::Mock => Ok(Box::new(MockCveLookup::new())),
    }
}

/// Authorize a CVE provider endpoint and its cache directory without
/// creating either network or filesystem resources.
pub(crate) fn authorize_cve_resources(
    engagement: &Engagement,
    base_url: &str,
    cache_dir: &Path,
) -> Result<(url::Url, PathBuf)> {
    let PolicyTarget::Web(endpoint) = PolicyTarget::web(base_url).map_err(|error| {
        ScorchError::Config(format!("invalid CVE backend URL '{base_url}': {error}"))
    })?
    else {
        unreachable!("PolicyTarget::web always returns a web target");
    };
    engagement
        .authorize(PolicyTarget::Web(endpoint.clone()), Capability::InfraScan, EffectClass::Passive)
        .require()?;

    let canonical_cache = cache_dir.canonicalize().map_err(|error| {
        ScorchError::Config(format!(
            "CVE cache directory '{}' must exist before it can be authorized: {error}",
            cache_dir.display()
        ))
    })?;
    engagement
        .authorize(
            PolicyTarget::Code(canonical_cache.clone()),
            Capability::InfraScan,
            EffectClass::Passive,
        )
        .require()?;
    Ok((endpoint, canonical_cache))
}

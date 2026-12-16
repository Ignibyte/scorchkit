//! Cloud-posture scanning family — `CloudModule` implementations.
//!
//! Parallel to [`crate::scanner`] (DAST), [`crate::sast_tools`] (SAST),
//! and [`crate::infra`] (infra). Modules implement
//! [`crate::engine::cloud_module::CloudModule`] and are registered via
//! [`register_modules`].
//!
//! ## Registry
//!
//! **Tool wrappers** (always available with `feature = "cloud"`):
//! - [`kubescape::KubescapeCloudModule`] — Kubescape live cluster posture
//! - [`prowler::ProwlerCloudModule`] — Prowler AWS posture audit
//! - [`scoutsuite::ScoutsuiteCloudModule`] — Scout Suite multi-cloud audit
//!
//! Native AWS, GCP, and Azure checks still compile behind their provider
//! features, but they are private and absent from the production registry.
//! Their SDK transports do not yet use `ScorchKit`'s engagement-bound resolver,
//! so exposing them would bypass per-address authorization.
//!
//! ## Finding normalization (WORK-154)
//!
//! All cloud modules use [`crate::engine::cloud_evidence::CloudEvidence`]
//! for structured evidence and [`crate::engine::cloud_evidence::enrich_cloud_finding`]
//! for per-service OWASP / CWE / compliance mapping instead of blanket
//! `A05:2021 / CWE-1188`.

pub mod cloudsplaining;
pub mod cnspec;
pub mod kubescape;
pub mod pacu;
pub mod prowler;
pub mod scoutsuite;

use crate::engine::cloud_module::CloudModule;

/// Returns every built-in cloud module.
///
/// Order is lexicographic by module id so default scans have a stable
/// module sequence across builds. Provider-native feature flags compile their
/// implementation and pure checks, but do not add modules until their HTTP
/// transports enforce the same resolver policy as native `ScorchKit` clients.
#[must_use]
pub fn register_modules() -> Vec<Box<dyn CloudModule>> {
    // Safe posture wrappers. Pacu remains available as a module type but is
    // excluded until an explicit exploit-authorized cloud profile exists.
    vec![
        Box::new(cloudsplaining::CloudsplainingCloudModule),
        Box::new(cnspec::CnspecCloudModule),
        Box::new(kubescape::KubescapeCloudModule),
        Box::new(prowler::ProwlerCloudModule),
        Box::new(scoutsuite::ScoutsuiteCloudModule),
    ]
}

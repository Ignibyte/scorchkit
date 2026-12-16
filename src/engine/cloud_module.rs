//! Module trait and category/provider enums for cloud-posture scanning.
//!
//! [`CloudModule`] is the fourth module family in `ScorchKit`, parallel to
//! [`super::module_trait::ScanModule`] (DAST, URL-targeted),
//! [`super::code_module::CodeModule`] (SAST, path-targeted), and
//! [`super::infra_module::InfraModule`] (host/network, IP-targeted). Cloud
//! modules run against cloud accounts, projects, subscriptions, and
//! Kubernetes contexts via [`super::cloud_target::CloudTarget`].
//!
//! ## Two-axis classification
//!
//! Unlike the infra family, cloud posture scope and provider coverage
//! are independent. A single module lives under exactly one
//! [`CloudCategory`] (what kind of posture check) but may target
//! multiple [`CloudProvider`]s (which clouds it touches). Example: a
//! cross-cloud "publicly-readable object storage" module is
//! `CloudCategory::Storage` and `providers() == &[CloudProvider::Aws,
//! CloudProvider::Gcp, CloudProvider::Azure]`.
//!
//! ## Empty registry in WORK-150
//!
//! The load-bearing type surface ships in WORK-150 without any concrete
//! modules. [`crate::cloud::register_modules`] returns the policy-supported
//! external-tool adapters; provider SDK modules remain quarantined.
//! Concrete modules land in WORK-151 (Prowler-as-CloudModule),
//! WORK-152 (Scoutsuite), WORK-153 (Kubescape), and WORK-154
//! (finding-shape normalization).

use super::cloud_context::CloudContext;
use super::error::Result;
use super::finding::Finding;
use async_trait::async_trait;

pub use scorchkit_cloud::{CloudCategory, CloudModuleDescriptor, CloudProvider};

/// Core abstraction for cloud-posture scanning modules.
///
/// Parallel to [`super::module_trait::ScanModule`],
/// [`super::code_module::CodeModule`], and
/// [`super::infra_module::InfraModule`], but operates on cloud accounts
/// / projects / subscriptions / Kubernetes contexts via
/// [`CloudContext`].
#[async_trait]
pub trait CloudModule: Send + Sync {
    /// Return package-owned immutable module metadata.
    fn descriptor(&self) -> CloudModuleDescriptor<'_> {
        CloudModuleDescriptor {
            adapter: crate::adapter_catalog::cloud_adapter_contract(
                self.id(),
                self.category(),
                self.requires_external_tool(),
            ),
            name: self.name(),
            id: self.id(),
            category: self.category(),
            description: self.description(),
            providers: self.providers(),
            requires_external_tool: self.requires_external_tool(),
            required_tool: self.required_tool(),
        }
    }

    /// Human-readable name for display and reporting.
    fn name(&self) -> &str;

    /// Short identifier used in CLI flags and config keys.
    fn id(&self) -> &str;

    /// Category this module belongs to.
    fn category(&self) -> CloudCategory;

    /// Brief description of what this module checks.
    fn description(&self) -> &str;

    /// Run the posture check against the target in `ctx`.
    ///
    /// Returns findings. An empty vector means no issues detected.
    /// Errors represent orchestration failures, not absence of findings.
    ///
    /// # Errors
    ///
    /// Implementations may return any [`crate::engine::error::ScorchError`]
    /// variant; the orchestrator emits a `ModuleError` event and
    /// continues with other modules.
    async fn run(&self, ctx: &CloudContext) -> Result<Vec<Finding>>;

    /// Whether this module requires an external tool to be installed.
    fn requires_external_tool(&self) -> bool {
        false
    }

    /// The external tool binary name this module needs, if any.
    fn required_tool(&self) -> Option<&str> {
        None
    }

    /// Cloud providers this module targets. Empty slice means
    /// provider-agnostic (rare — compliance modules that introspect
    /// pre-scanned findings are one example).
    fn providers(&self) -> &[CloudProvider] {
        &[]
    }
}

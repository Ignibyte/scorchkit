//! Shared context passed to every infra module.
//!
//! Parallel to [`super::scan_context::ScanContext`] (DAST) and
//! [`super::code_context::CodeContext`] (SAST). Carries the target, app
//! configuration, inter-module
//! shared data, and the event bus.
//!
//! Network credentials live on [`InfraContext::credentials`] (WORK-146);
//! tool wrappers and native infra probes read them from the config via
//! [`crate::engine::network_credentials::NetworkCredentials::from_config_with_env`].

use std::sync::Arc;
use std::time::Duration;

use crate::config::AppConfig;
use crate::runner::subprocess::{SystemToolExecutor, ToolExecutor, ToolInvocation, ToolOutput};

use super::error::Result;
use super::events::EventBus;
use super::infra_target::InfraTarget;
use super::network_credentials::NetworkCredentials;
use super::policy::{AuthorizationDecision, Capability, EffectClass, PolicyTarget};
use super::policy_network::PolicyNetwork;
use super::shared_data::SharedData;

/// Shared context passed to every [`super::infra_module::InfraModule`].
#[derive(Clone, Debug)]
pub struct InfraContext {
    /// The target of the infra scan.
    pub target: InfraTarget,
    /// Application configuration.
    pub config: Arc<AppConfig>,
    /// Shared data store for inter-module communication.
    ///
    /// Example: a future port-scan module publishes
    /// `Vec<ServiceFingerprint>`; a downstream CVE matcher reads it.
    pub shared_data: Arc<SharedData>,
    /// In-process event bus for scan lifecycle events.
    pub events: EventBus,
    /// Authenticated-scanning credentials, resolved from config + env
    /// at context-construction time. `None` when no credentials have
    /// been configured. Future native infra-family modules read this
    /// field; existing tool wrappers (which also see `ScanContext`)
    /// reach the raw config via [`AppConfig::network_credentials`].
    pub credentials: Option<Arc<NetworkCredentials>>,
    /// External-process boundary used by tool-backed infrastructure modules.
    tool_executor: Arc<dyn ToolExecutor>,
    /// Opaque proof that the context was created by the policy-gated engine.
    authorization: Vec<AuthorizationDecision>,
    /// Engagement-bound resolver and connector for native network probes.
    network_policy: PolicyNetwork,
}

impl InfraContext {
    /// Create a new infra context with an empty shared data store, a
    /// default-capacity event bus, and credentials resolved from
    /// `config.network_credentials` + env-var overrides.
    ///
    /// Returns `credentials: None` when the resolved credentials are
    /// fully empty (no field set in config and no env override
    /// present) so downstream code can short-circuit with a single
    /// `is_none()` check.
    #[must_use]
    pub(crate) fn authorized(
        target: InfraTarget,
        config: Arc<AppConfig>,
        authorization: Vec<AuthorizationDecision>,
        network_policy: PolicyNetwork,
    ) -> Self {
        let resolved = NetworkCredentials::from_config_with_env(&config.network_credentials);
        let credentials = if resolved.is_empty() { None } else { Some(Arc::new(resolved)) };
        Self {
            target,
            config,
            shared_data: Arc::new(SharedData::new()),
            events: EventBus::default(),
            credentials,
            tool_executor: Arc::new(SystemToolExecutor),
            authorization,
            network_policy,
        }
    }

    /// Authorize a native hostname or address without creating a resource.
    pub(crate) fn authorize_network_target(&self, target: &str) -> Result<()> {
        self.network_policy.authorize(target)
    }

    /// Return the policy owner used by shared native resolver and TLS helpers.
    pub(crate) const fn network_policy(&self) -> &PolicyNetwork {
        &self.network_policy
    }

    /// Replace the production process executor, primarily for contract tests.
    #[must_use]
    pub fn with_tool_executor(mut self, tool_executor: Arc<dyn ToolExecutor>) -> Self {
        self.tool_executor = tool_executor;
        self
    }

    /// Execute an external tool and require a successful exit status.
    ///
    /// # Errors
    ///
    /// Returns a policy, resolution, spawn, timeout, output-limit, or exit-status error.
    pub async fn run_tool(
        &self,
        tool_name: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<ToolOutput> {
        self.require_tool_authorization()?;
        self.tool_executor.execute(ToolInvocation::strict(tool_name, args, timeout)).await
    }

    /// Execute an external tool while accepting normal non-zero finding exits.
    ///
    /// # Errors
    ///
    /// Returns a policy, resolution, spawn, timeout, or output-limit error.
    pub async fn run_tool_lenient(
        &self,
        tool_name: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<ToolOutput> {
        self.require_tool_authorization()?;
        self.tool_executor.execute(ToolInvocation::lenient(tool_name, args, timeout)).await
    }

    fn require_tool_authorization(&self) -> Result<()> {
        let target = PolicyTarget::network(self.target.display_raw());
        if self.authorization.iter().any(|decision| {
            super::policy::decision_grants_exactly(
                decision,
                &target,
                Capability::ExternalTool,
                EffectClass::ActiveSafe,
            )
        }) {
            return Ok(());
        }
        Err(crate::engine::error::ScorchError::Config(format!(
            "infrastructure tool denied: context has no ExternalTool/ActiveSafe grant for {target}"
        )))
    }
}

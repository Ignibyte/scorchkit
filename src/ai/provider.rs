//! Provider-neutral typed AI task boundary.
//!
//! The built-in adapter favors Codex in non-interactive, read-only mode. A
//! Claude CLI adapter remains available for compatibility. Callers consume
//! typed responses and do not need to understand either CLI's response format.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::ai::contracts::{
    decode_contract, render_contract, validate_analysis_payload, AiProviderError,
    AiProviderMetadata, AiProviderResponse, AiTask, AnalysisRequest, CorrelationRequest,
    PlanRequest, RemediationRequest, RenderedContract, AI_CONTRACT_SCHEMA,
};
use crate::ai::types::{RemediationAnalysis, ScanPlan, StructuredAnalysis};
use crate::config::{AiConfig, AiProviderKind};
use crate::engine::correlation::AttackChain;
use crate::runner::subprocess::{
    EnvironmentPolicy, ExitPolicy, SystemToolExecutor, ToolExecutor, ToolInvocation,
    DEFAULT_TOOL_OUTPUT_LIMIT_BYTES,
};

const AI_PROCESS_TIMEOUT: Duration = Duration::from_mins(5);

/// An AI provider that implements `ScorchKit`'s four typed reasoning tasks.
#[async_trait]
pub trait AiProvider: Debug + Send + Sync {
    /// Stable provider identifier.
    fn id(&self) -> &'static str;

    /// Human-readable provider name.
    fn name(&self) -> &'static str;

    /// Whether this provider's configured host executable is available.
    fn is_available(&self) -> bool;

    /// Build a typed scan plan.
    async fn plan(
        &self,
        request: &PlanRequest,
    ) -> Result<AiProviderResponse<ScanPlan>, AiProviderError>;

    /// Analyze findings in a non-remediation focus mode.
    async fn analyze(
        &self,
        request: &AnalysisRequest,
    ) -> Result<AiProviderResponse<StructuredAnalysis>, AiProviderError>;

    /// Correlate findings into compound attack paths.
    async fn correlate(
        &self,
        request: &CorrelationRequest,
    ) -> Result<AiProviderResponse<Vec<AttackChain>>, AiProviderError>;

    /// Produce detailed remediation guidance.
    async fn remediate(
        &self,
        request: &RemediationRequest,
    ) -> Result<AiProviderResponse<RemediationAnalysis>, AiProviderError>;
}

/// Built-in, policy-constrained CLI adapter.
#[derive(Debug)]
pub(crate) struct CliAiProvider {
    kind: AiProviderKind,
    binary: String,
    model: Option<String>,
    max_budget_usd: Option<f64>,
    executor: Arc<dyn ToolExecutor>,
}

impl CliAiProvider {
    fn from_config(config: &AiConfig) -> Self {
        Self::with_executor(config, Arc::new(SystemToolExecutor))
    }

    fn with_executor(config: &AiConfig, executor: Arc<dyn ToolExecutor>) -> Self {
        Self {
            kind: config.provider,
            binary: config.resolved_binary().to_string(),
            model: config.model.clone().filter(|model| !model.trim().is_empty()),
            max_budget_usd: config.max_budget_usd,
            executor,
        }
    }

    fn invocation(&self, contract: &RenderedContract) -> ToolInvocation {
        match self.kind {
            AiProviderKind::Codex => self.codex_invocation(&contract.system, &contract.user),
            AiProviderKind::Claude => self.claude_invocation(&contract.system, &contract.user),
        }
    }

    fn codex_invocation(&self, system: &str, user: &str) -> ToolInvocation {
        let mut args = vec![
            "--ask-for-approval".to_string(),
            "never".to_string(),
            "exec".to_string(),
            "--sandbox".to_string(),
            "read-only".to_string(),
            "--ephemeral".to_string(),
            "--ignore-user-config".to_string(),
            "--ignore-rules".to_string(),
            "--color".to_string(),
            "never".to_string(),
        ];
        if let Some(model) = &self.model {
            args.extend(["--model".to_string(), model.clone()]);
        }
        args.push("-".to_string());

        ToolInvocation {
            program: self.binary.clone(),
            args,
            timeout: AI_PROCESS_TIMEOUT,
            exit_policy: ExitPolicy::RequireSuccess,
            output_limit_bytes: DEFAULT_TOOL_OUTPUT_LIMIT_BYTES,
            stdin: Some(combine_prompts(system, user).into_bytes()),
            environment_policy: EnvironmentPolicy::Inherit,
            environment: BTreeMap::default(),
            working_directory: None,
            artifact_budget: None,
        }
    }

    fn claude_invocation(&self, system: &str, user: &str) -> ToolInvocation {
        let mut args = vec![
            "-p".to_string(),
            user.to_string(),
            "--system-prompt".to_string(),
            system.to_string(),
            "--output-format".to_string(),
            "json".to_string(),
            "--max-turns".to_string(),
            "1".to_string(),
        ];
        if let Some(model) = &self.model {
            args.extend(["--model".to_string(), model.clone()]);
        }
        if let Some(budget) = self.max_budget_usd.filter(|budget| *budget > 0.0) {
            args.extend(["--max-budget-usd".to_string(), budget.to_string()]);
        }

        ToolInvocation {
            program: self.binary.clone(),
            args,
            timeout: AI_PROCESS_TIMEOUT,
            exit_policy: ExitPolicy::RequireSuccess,
            output_limit_bytes: DEFAULT_TOOL_OUTPUT_LIMIT_BYTES,
            stdin: None,
            environment_policy: EnvironmentPolicy::Inherit,
            environment: BTreeMap::default(),
            working_directory: None,
            artifact_budget: None,
        }
    }

    fn normalize_response(&self, stdout: &str) -> NormalizedProviderOutput {
        if self.kind == AiProviderKind::Claude {
            if let Ok(envelope) = serde_json::from_str::<serde_json::Value>(stdout) {
                let content = envelope["result"]
                    .as_str()
                    .or_else(|| envelope["content"].as_str())
                    .unwrap_or(stdout)
                    .to_string();
                return NormalizedProviderOutput {
                    content,
                    metadata: AiProviderMetadata {
                        model: envelope["model"]
                            .as_str()
                            .map(String::from)
                            .or_else(|| self.model.clone()),
                        cost_usd: envelope["cost_usd"].as_f64(),
                    },
                };
            }
        }

        NormalizedProviderOutput {
            content: stdout.to_string(),
            metadata: AiProviderMetadata { model: self.model.clone(), cost_usd: None },
        }
    }

    async fn execute_task<I, O>(
        &self,
        task: AiTask,
        request: &I,
    ) -> Result<AiProviderResponse<O>, AiProviderError>
    where
        I: Clone + Serialize + Sync,
        O: DeserializeOwned,
    {
        if !self.is_available() {
            return Err(AiProviderError::Unavailable { provider: self.name().to_string() });
        }
        let contract = render_contract(task, request)?;
        let output = self.executor.execute(self.invocation(&contract)).await.map_err(|error| {
            AiProviderError::Execution {
                provider: self.name().to_string(),
                detail: error.to_string(),
            }
        })?;
        let normalized = self.normalize_response(&output.stdout);
        let payload = decode_contract(task, &normalized.content)?;
        Ok(AiProviderResponse {
            schema: AI_CONTRACT_SCHEMA,
            task,
            payload,
            metadata: normalized.metadata,
            raw_response: normalized.content,
        })
    }
}

#[derive(Debug)]
struct NormalizedProviderOutput {
    content: String,
    metadata: AiProviderMetadata,
}

#[async_trait]
impl AiProvider for CliAiProvider {
    fn id(&self) -> &'static str {
        match self.kind {
            AiProviderKind::Codex => "codex-cli",
            AiProviderKind::Claude => "claude-cli",
        }
    }

    fn name(&self) -> &'static str {
        match self.kind {
            AiProviderKind::Codex => "Codex CLI",
            AiProviderKind::Claude => "Claude CLI",
        }
    }

    fn is_available(&self) -> bool {
        crate::runner::subprocess::is_tool_available(&self.binary)
    }

    async fn plan(
        &self,
        request: &PlanRequest,
    ) -> Result<AiProviderResponse<ScanPlan>, AiProviderError> {
        let response: AiProviderResponse<ScanPlan> =
            self.execute_task(AiTask::Plan, request).await?;
        if response.payload.target != request.target {
            return Err(AiProviderError::InvalidPayload {
                task: AiTask::Plan,
                detail: "response target does not match request target".to_string(),
            });
        }
        Ok(response)
    }

    async fn analyze(
        &self,
        request: &AnalysisRequest,
    ) -> Result<AiProviderResponse<StructuredAnalysis>, AiProviderError> {
        let response: AiProviderResponse<StructuredAnalysis> =
            self.execute_task(AiTask::Analyze, request).await?;
        validate_analysis_payload(request.focus, &response.payload)?;
        Ok(response)
    }

    async fn correlate(
        &self,
        request: &CorrelationRequest,
    ) -> Result<AiProviderResponse<Vec<AttackChain>>, AiProviderError> {
        self.execute_task(AiTask::Correlate, request).await
    }

    async fn remediate(
        &self,
        request: &RemediationRequest,
    ) -> Result<AiProviderResponse<RemediationAnalysis>, AiProviderError> {
        self.execute_task(AiTask::Remediate, request).await
    }
}

/// A no-op provider for disabled AI operation.
#[derive(Debug, Default)]
pub struct NoOpProvider;

#[async_trait]
impl AiProvider for NoOpProvider {
    fn id(&self) -> &'static str {
        "none"
    }

    fn name(&self) -> &'static str {
        "No AI provider"
    }

    fn is_available(&self) -> bool {
        false
    }

    async fn plan(
        &self,
        _request: &PlanRequest,
    ) -> Result<AiProviderResponse<ScanPlan>, AiProviderError> {
        Err(AiProviderError::Disabled)
    }

    async fn analyze(
        &self,
        _request: &AnalysisRequest,
    ) -> Result<AiProviderResponse<StructuredAnalysis>, AiProviderError> {
        Err(AiProviderError::Disabled)
    }

    async fn correlate(
        &self,
        _request: &CorrelationRequest,
    ) -> Result<AiProviderResponse<Vec<AttackChain>>, AiProviderError> {
        Err(AiProviderError::Disabled)
    }

    async fn remediate(
        &self,
        _request: &RemediationRequest,
    ) -> Result<AiProviderResponse<RemediationAnalysis>, AiProviderError> {
        Err(AiProviderError::Disabled)
    }
}

pub(crate) fn provider_from_config(config: &AiConfig) -> Arc<dyn AiProvider> {
    if config.enabled {
        Arc::new(CliAiProvider::from_config(config))
    } else {
        Arc::new(NoOpProvider)
    }
}

fn combine_prompts(system: &str, user: &str) -> String {
    format!("SYSTEM INSTRUCTIONS:\n{system}\n\nUSER REQUEST:\n{user}")
}

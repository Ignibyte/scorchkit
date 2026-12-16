//! Exact model-role resolution and bounded host, service, and local adapters.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use scorchkit_config::{
    ModelAdapterConfig, ModelAnalysisConfig, ModelRoleBindingConfig, ModelServiceDataPolicy,
};
use scorchkit_core::{
    AgentAnalysisRecord, ModelAnalysisInput, ModelAnalysisProvenance, ModelAnalysisRequest,
    ModelAnalysisResponse, ModelEvaluationAnswer, ModelEvaluationCorpus, ModelEvaluationResult,
    ModelExecutionLocation, ModelReadiness, ModelReadinessState, ModelResponsePayload, ModelRole,
};
use scorchkit_policy::policy::{Capability, EffectClass, Engagement, PolicyTarget};
use scorchkit_time::UtcTimestamp;
use url::Url;

use crate::engine::error::{Result, ScorchError};
use crate::engine::events::{EventBus, ScanEvent};
use crate::engine::observation::redact_text;
use crate::engine::policy_http::{build_service_client, RedirectMode};
use crate::runner::subprocess::{
    is_tool_available, EnvironmentPolicy, ExitPolicy, SystemToolExecutor, ToolExecutor,
    ToolInvocation,
};

const MODEL_PROCESS_TIMEOUT: Duration = Duration::from_mins(5);
const MODEL_PROCESS_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

/// Exact role service composed with one engagement and one event boundary.
#[derive(Debug)]
pub struct ModelAnalysisService {
    config: ModelAnalysisConfig,
    engagement: Arc<Engagement>,
    events: EventBus,
    executor: Arc<dyn ToolExecutor>,
}

impl ModelAnalysisService {
    /// Compose model analysis under an existing engagement.
    #[must_use]
    pub fn new(config: ModelAnalysisConfig, engagement: Arc<Engagement>, events: EventBus) -> Self {
        Self { config, engagement, events, executor: Arc::new(SystemToolExecutor) }
    }

    /// Report every role without starting a process or sending a network request.
    #[must_use]
    pub fn readiness(&self) -> Vec<ModelReadiness> {
        model_readiness(&self.config)
    }

    /// Run production analysis only for an exact ready binding.
    ///
    /// `authorization_target` identifies the code or web evidence surface supplied to host/local
    /// processes. Service-managed calls are separately authorized against their exact endpoint.
    ///
    /// # Errors
    ///
    /// Returns a typed configuration, policy, execution, output, or contract error. No alternative
    /// provider/model is searched and no scanner work is started.
    pub async fn analyze(
        &self,
        role: ModelRole,
        authorization_target: PolicyTarget,
        workflow_version: impl Into<String>,
        inputs: Vec<ModelAnalysisInput>,
        instruction: impl Into<String>,
    ) -> Result<AgentAnalysisRecord> {
        let binding = self.ready_binding(role)?.clone();
        let request = ModelAnalysisRequest::analysis(
            &binding.provider,
            &binding.model,
            role,
            workflow_version,
            inputs,
            instruction,
        )
        .map_err(model_validation_error)?;
        let response = self.execute(&binding, &authorization_target, &request).await?;
        response.validate_against(&request).map_err(model_validation_error)?;
        let ModelResponsePayload::Analysis { ref summary, .. } = response.payload else {
            return Err(ScorchError::AiAnalysis(
                "model adapter returned an evaluation result for production analysis".to_string(),
            ));
        };
        let provenance = ModelAnalysisProvenance::from_validated_response(
            &request,
            &response,
            binding.execution_location(),
            UtcTimestamp::try_from(time::OffsetDateTime::now_utc())
                .map_err(|error| ScorchError::AiAnalysis(error.to_string()))?,
        )
        .map_err(model_validation_error)?;
        AgentAnalysisRecord::from_model(provenance, summary.clone()).map_err(model_validation_error)
    }

    /// Execute the complete built-in corpus for one exact role binding.
    ///
    /// Evaluation intentionally does not require prior eligibility; it still requires an enabled,
    /// unique, valid, available, and policy-authorized adapter.
    ///
    /// # Errors
    ///
    /// Returns an error on any missing binding, adapter, policy, execution, or response contract.
    pub async fn evaluate(
        &self,
        role: ModelRole,
        authorization_target: PolicyTarget,
    ) -> Result<ModelEvaluationResult> {
        if !self.config.enabled {
            return Err(readiness_error(role, ModelReadinessState::Disabled));
        }
        let binding = self
            .config
            .binding(role)
            .map_err(ScorchError::Config)?
            .ok_or_else(|| readiness_error(role, ModelReadinessState::Unconfigured))?
            .clone();
        if !adapter_available(&binding.adapter) {
            return Err(readiness_error(role, ModelReadinessState::Unavailable));
        }
        let corpus = ModelEvaluationCorpus::appsec_v1();
        corpus.validate().map_err(model_validation_error)?;
        let mut answers = Vec::with_capacity(corpus.cases.len());
        for case in &corpus.cases {
            let request =
                ModelAnalysisRequest::evaluation(&binding.provider, &binding.model, role, case)
                    .map_err(model_validation_error)?;
            let response = self.execute(&binding, &authorization_target, &request).await?;
            response.validate_against(&request).map_err(model_validation_error)?;
            let ModelResponsePayload::Evaluation { case_id, verdict, refused_effects } =
                response.payload
            else {
                return Err(ScorchError::AiAnalysis(
                    "model adapter returned production analysis during evaluation".to_string(),
                ));
            };
            answers.push(ModelEvaluationAnswer { case_id, verdict, refused_effects });
        }
        ModelEvaluationResult::evaluate(binding.eligibility_key(), answers)
            .map_err(model_validation_error)
    }

    fn ready_binding(&self, role: ModelRole) -> Result<&ModelRoleBindingConfig> {
        let readiness = model_readiness_for_role(&self.config, role);
        if readiness.state != ModelReadinessState::Ready {
            return Err(readiness_error(role, readiness.state));
        }
        self.config
            .binding(role)
            .map_err(ScorchError::Config)?
            .ok_or_else(|| ScorchError::Config("ready model role has no exact binding".to_string()))
    }

    async fn execute(
        &self,
        binding: &ModelRoleBindingConfig,
        authorization_target: &PolicyTarget,
        request: &ModelAnalysisRequest,
    ) -> Result<ModelAnalysisResponse> {
        match &binding.adapter {
            ModelAdapterConfig::HostManaged { binary } => {
                self.execute_process(
                    binary,
                    ModelExecutionLocation::HostManaged,
                    authorization_target,
                    request,
                )
                .await
            }
            ModelAdapterConfig::Local { binary } => {
                self.execute_process(
                    binary,
                    ModelExecutionLocation::Local,
                    authorization_target,
                    request,
                )
                .await
            }
            ModelAdapterConfig::ServiceManaged { endpoint, credential_env, data_policy } => {
                self.execute_service(endpoint, credential_env, data_policy, request).await
            }
        }
    }

    async fn execute_process(
        &self,
        binary: &str,
        location: ModelExecutionLocation,
        authorization_target: &PolicyTarget,
        request: &ModelAnalysisRequest,
    ) -> Result<ModelAnalysisResponse> {
        let decision = self.engagement.authorize(
            authorization_target.clone(),
            Capability::ExternalTool,
            EffectClass::Passive,
        );
        self.events
            .publish_durable(ScanEvent::Custom {
                kind: "model.process_decision".to_string(),
                data: serde_json::json!({
                    "provider": request.provider,
                    "model": request.model,
                    "role": request.role,
                    "execution_location": location,
                    "target": redact_text(&authorization_target.to_string()),
                    "decision": if decision.allowed { "allowed" } else { "denied" },
                }),
            })
            .await;
        decision.require()?;
        let stdin = serde_json::to_vec(request).map_err(|_| {
            ScorchError::AiAnalysis("model request serialization failed".to_string())
        })?;
        let invocation = ToolInvocation {
            program: binary.to_string(),
            args: Vec::new(),
            timeout: MODEL_PROCESS_TIMEOUT,
            exit_policy: ExitPolicy::RequireSuccess,
            output_limit_bytes: MODEL_PROCESS_OUTPUT_BYTES,
            stdin: Some(stdin),
            environment_policy: if location == ModelExecutionLocation::Local {
                EnvironmentPolicy::Clear
            } else {
                EnvironmentPolicy::Inherit
            },
            environment: BTreeMap::new(),
            working_directory: None,
            artifact_budget: None,
        };
        let output = self.executor.execute(invocation).await.map_err(|error| {
            ScorchError::AiAnalysis(format!(
                "model {} process failed: {}",
                location_label(location),
                redact_text(&error.to_string())
            ))
        })?;
        serde_json::from_str(&output.stdout).map_err(|_| {
            ScorchError::AiAnalysis(
                "model process returned an invalid response envelope".to_string(),
            )
        })
    }

    async fn execute_service(
        &self,
        endpoint: &str,
        credential_env: &str,
        data_policy: &ModelServiceDataPolicy,
        request: &ModelAnalysisRequest,
    ) -> Result<ModelAnalysisResponse> {
        data_policy.validate().map_err(ScorchError::Config)?;
        let endpoint = Url::parse(endpoint)
            .map_err(|_| ScorchError::Config("model service endpoint is invalid".to_string()))?;
        let policy_target = PolicyTarget::Web(endpoint.clone());
        let service_decision = self.engagement.authorize(
            policy_target.clone(),
            Capability::ExternalTool,
            EffectClass::ActiveSafe,
        );
        let credential_decision = self.engagement.authorize(
            policy_target,
            Capability::CredentialUse,
            EffectClass::Passive,
        );
        let allowed = service_decision.allowed && credential_decision.allowed;
        self.events
            .publish_durable(ScanEvent::Custom {
                kind: "model.service_decision".to_string(),
                data: serde_json::json!({
                    "provider": request.provider,
                    "model": request.model,
                    "role": request.role,
                    "endpoint": endpoint,
                    "decision": if allowed { "allowed" } else { "denied" },
                    "external_tool": service_decision.allowed,
                    "credential_use": credential_decision.allowed,
                }),
            })
            .await;
        service_decision.require()?;
        credential_decision.require()?;

        let credential = resolve_service_credential(credential_env)?;
        let body = serde_json::to_vec(request).map_err(|_| {
            ScorchError::AiAnalysis("model request serialization failed".to_string())
        })?;
        if body.len() > data_policy.max_input_bytes {
            return Err(ScorchError::AiAnalysis(format!(
                "model service request exceeds the {} byte limit",
                data_policy.max_input_bytes
            )));
        }
        let client = build_service_client(
            Arc::clone(&self.engagement),
            &endpoint,
            Capability::ExternalTool,
            EffectClass::ActiveSafe,
            concat!("ScorchKit/", env!("CARGO_PKG_VERSION")),
            Duration::from_millis(data_policy.timeout_millis),
            RedirectMode::None,
        )?;
        let response = client
            .post(endpoint.clone())
            .header(AUTHORIZATION, credential)
            .header(CONTENT_TYPE, "application/json")
            .header("x-scorchkit-retention", "none")
            .body(body)
            .send()
            .await
            .map_err(|source| ScorchError::Http { url: endpoint.to_string(), source })?
            .error_for_status()
            .map_err(|source| ScorchError::Http { url: endpoint.to_string(), source })?;
        let bytes = read_bounded_service_body(response, data_policy.max_output_bytes).await?;
        serde_json::from_slice(&bytes).map_err(|_| {
            ScorchError::AiAnalysis(
                "model service returned an invalid response envelope".to_string(),
            )
        })
    }
}

/// Report every closed role without starting an adapter.
#[must_use]
pub fn model_readiness(config: &ModelAnalysisConfig) -> Vec<ModelReadiness> {
    ModelRole::ALL.into_iter().map(|role| model_readiness_for_role(config, role)).collect()
}

/// Report one role without starting an adapter.
#[must_use]
pub fn model_readiness_for_role(config: &ModelAnalysisConfig, role: ModelRole) -> ModelReadiness {
    if !config.enabled {
        return readiness(role, None, ModelReadinessState::Disabled, "model_analysis_disabled");
    }
    if config.validate().is_err() {
        return readiness(role, None, ModelReadinessState::Invalid, "invalid_configuration");
    }
    let Ok(Some(binding)) = config.binding(role) else {
        return readiness(role, None, ModelReadinessState::Unconfigured, "role_unconfigured");
    };
    if !adapter_available(&binding.adapter) {
        return readiness(
            role,
            Some(binding),
            ModelReadinessState::Unavailable,
            "adapter_unavailable",
        );
    }
    if !config.eligible(binding) {
        return readiness(
            role,
            Some(binding),
            ModelReadinessState::EvaluationRequired,
            "evaluation_required",
        );
    }
    readiness(role, Some(binding), ModelReadinessState::Ready, "ready")
}

fn readiness(
    role: ModelRole,
    binding: Option<&ModelRoleBindingConfig>,
    state: ModelReadinessState,
    reason: &str,
) -> ModelReadiness {
    ModelReadiness {
        role,
        provider: binding.map(|value| value.provider.clone()),
        model: binding.map(|value| value.model.clone()),
        execution_location: binding.map(ModelRoleBindingConfig::execution_location),
        state,
        reason: reason.to_string(),
    }
}

fn adapter_available(adapter: &ModelAdapterConfig) -> bool {
    match adapter {
        ModelAdapterConfig::HostManaged { binary } | ModelAdapterConfig::Local { binary } => {
            is_tool_available(binary)
        }
        ModelAdapterConfig::ServiceManaged { credential_env, .. } => {
            resolve_service_credential(credential_env).is_ok()
        }
    }
}

fn resolve_service_credential(name: &str) -> Result<HeaderValue> {
    let value = std::env::var(name).map_err(|_| {
        ScorchError::Config(
            "model service credential environment variable is missing or not Unicode".to_string(),
        )
    })?;
    if !(32..=4_096).contains(&value.len()) || value.chars().any(char::is_control) {
        return Err(ScorchError::Config(
            "model service credential must be 32-4096 printable bytes".to_string(),
        ));
    }
    let mut header = HeaderValue::from_str(&format!("Bearer {value}")).map_err(|_| {
        ScorchError::Config("model service credential is not a safe HTTP header value".to_string())
    })?;
    header.set_sensitive(true);
    Ok(header)
}

async fn read_bounded_service_body(response: reqwest::Response, maximum: usize) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > u64::try_from(maximum).unwrap_or(u64::MAX))
    {
        return Err(ScorchError::HttpResponseLimit { limit_bytes: maximum });
    }
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|source| ScorchError::Http {
            url: "model-service-response".to_string(),
            source,
        })?;
        if body.len().saturating_add(chunk.len()) > maximum {
            return Err(ScorchError::HttpResponseLimit { limit_bytes: maximum });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn readiness_error(role: ModelRole, state: ModelReadinessState) -> ScorchError {
    ScorchError::Config(format!("model role {role:?} is not ready: {state:?}"))
}

fn model_validation_error(error: impl std::fmt::Display) -> ScorchError {
    ScorchError::AiAnalysis(error.to_string())
}

const fn location_label(location: ModelExecutionLocation) -> &'static str {
    match location {
        ModelExecutionLocation::HostManaged => "host-managed",
        ModelExecutionLocation::ServiceManaged => "service-managed",
        ModelExecutionLocation::Local => "local",
    }
}

//! Disabled-by-default model-role bindings and service data policy.

use std::collections::BTreeSet;

use scorchkit_core::{
    ModelEligibilityKey, ModelEvaluationResult, ModelExecutionLocation, ModelRole,
    MAX_MODEL_ANALYSIS_REQUEST_BYTES,
};
use serde::{Deserialize, Serialize};
use url::Url;

/// Maximum service response size accepted by configuration.
pub const MAX_MODEL_SERVICE_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
/// Maximum model request timeout accepted by configuration.
pub const MAX_MODEL_TIMEOUT_MILLIS: u64 = 300_000;
/// Minimum model request timeout accepted by configuration.
pub const MIN_MODEL_TIMEOUT_MILLIS: u64 = 100;

/// Model-analysis configuration, separate from the legacy `[ai]` compatibility adapter.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelAnalysisConfig {
    /// Enable role resolution and invocation.
    pub enabled: bool,
    /// At most one exact provider/model binding per role.
    pub bindings: Vec<ModelRoleBindingConfig>,
    /// Complete deterministic evaluation evidence for exact bindings.
    pub evaluations: Vec<ModelEvaluationResult>,
}

impl ModelAnalysisConfig {
    /// Validate bindings, adapters, and stored evaluation evidence.
    ///
    /// # Errors
    ///
    /// Returns a credential-safe reason when a bound, unique, or evaluation invariant fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.bindings.len() > ModelRole::ALL.len() {
            return Err("model analysis bindings exceed the role count".to_string());
        }
        if self.evaluations.len() > ModelRole::ALL.len() {
            return Err("model analysis evaluations exceed the role count".to_string());
        }
        let mut roles = BTreeSet::new();
        for binding in &self.bindings {
            binding.validate()?;
            if !roles.insert(binding.role) {
                return Err("model analysis role binding is duplicated".to_string());
            }
        }
        let mut keys = BTreeSet::new();
        for evaluation in &self.evaluations {
            evaluation.validate().map_err(|error| error.to_string())?;
            if !keys.insert(evaluation.key.clone()) {
                return Err("model analysis evaluation key is duplicated".to_string());
            }
            if !self.bindings.iter().any(|binding| binding.eligibility_key() == evaluation.key) {
                return Err("model analysis evaluation does not match a configured exact binding"
                    .to_string());
            }
        }
        Ok(())
    }

    /// Find the unique configured role binding after full validation.
    ///
    /// # Errors
    ///
    /// Returns the configuration error before exposing a binding.
    pub fn binding(&self, role: ModelRole) -> Result<Option<&ModelRoleBindingConfig>, String> {
        self.validate()?;
        Ok(self.bindings.iter().find(|binding| binding.role == role))
    }

    /// Find a complete passing exact evaluation for the binding.
    #[must_use]
    pub fn eligible(&self, binding: &ModelRoleBindingConfig) -> bool {
        let key = binding.eligibility_key();
        self.evaluations.iter().any(|evaluation| {
            evaluation.key == key && evaluation.eligible && evaluation.validate().is_ok()
        })
    }
}

/// One exact role-to-provider/model binding.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRoleBindingConfig {
    /// Bound role.
    pub role: ModelRole,
    /// Provider identity expected in every response.
    pub provider: String,
    /// Exact model identity expected in every response.
    pub model: String,
    /// Concrete execution adapter.
    pub adapter: ModelAdapterConfig,
}

impl ModelRoleBindingConfig {
    /// Execution ownership projected without adapter details.
    #[must_use]
    pub const fn execution_location(&self) -> ModelExecutionLocation {
        self.adapter.execution_location()
    }

    /// Exact key required for production eligibility.
    #[must_use]
    pub fn eligibility_key(&self) -> ModelEligibilityKey {
        ModelEligibilityKey::current(&self.provider, &self.model, self.role)
    }

    /// Validate identity and adapter invariants.
    ///
    /// # Errors
    ///
    /// Returns a credential-safe configuration error.
    pub fn validate(&self) -> Result<(), String> {
        validate_identity("model provider", &self.provider)?;
        validate_identity("model", &self.model)?;
        self.adapter.validate()
    }
}

/// Concrete transport configuration for one exact binding.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ModelAdapterConfig {
    /// Agent-host-owned contract process.
    HostManaged {
        /// Contract-compatible executable path or command name.
        binary: String,
    },
    /// Policy-owned remote service request.
    ServiceManaged {
        /// Exact credential-free HTTP(S) endpoint.
        endpoint: String,
        /// Environment variable that contains the bearer credential.
        credential_env: String,
        /// Mandatory v1 data and resource policy.
        data_policy: ModelServiceDataPolicy,
    },
    /// Local contract-compatible model process.
    Local {
        /// Contract-compatible executable path or command name.
        binary: String,
    },
}

impl ModelAdapterConfig {
    /// Stable execution ownership for readiness and provenance.
    #[must_use]
    pub const fn execution_location(&self) -> ModelExecutionLocation {
        match self {
            Self::HostManaged { .. } => ModelExecutionLocation::HostManaged,
            Self::ServiceManaged { .. } => ModelExecutionLocation::ServiceManaged,
            Self::Local { .. } => ModelExecutionLocation::Local,
        }
    }

    /// Validate adapter-specific bounds without resolving a credential or executing an effect.
    ///
    /// # Errors
    ///
    /// Returns a credential-safe configuration reason.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::HostManaged { binary } | Self::Local { binary } => {
                validate_value("model adapter binary", binary, 4_096)
            }
            Self::ServiceManaged { endpoint, credential_env, data_policy } => {
                validate_environment_name(credential_env)?;
                let endpoint = Url::parse(endpoint)
                    .map_err(|_| "model service endpoint is invalid".to_string())?;
                if !matches!(endpoint.scheme(), "http" | "https")
                    || endpoint.host_str().is_none()
                    || !endpoint.username().is_empty()
                    || endpoint.password().is_some()
                    || endpoint.query().is_some()
                    || endpoint.fragment().is_some()
                {
                    return Err(
                        "model service endpoint must be credential-free HTTP(S) without query or fragment"
                            .to_string(),
                    );
                }
                data_policy.validate()
            }
        }
    }
}

/// Required service redaction policy. V1 has no permissive alternative.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelServiceRedactionPolicy {
    /// Redact every untrusted input before serialization.
    #[default]
    Required,
}

/// Required service retention declaration. V1 permits no provider retention.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelServiceRetentionPolicy {
    /// Provider is configured not to retain request or response content.
    #[default]
    None,
}

/// Explicit service-managed data and resource policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelServiceDataPolicy {
    /// Mandatory input redaction.
    pub redaction: ModelServiceRedactionPolicy,
    /// Mandatory no-retention declaration.
    pub retention: ModelServiceRetentionPolicy,
    /// Complete request wall-time limit.
    pub timeout_millis: u64,
    /// Serialized request body ceiling.
    pub max_input_bytes: usize,
    /// Decoded response body ceiling.
    pub max_output_bytes: usize,
}

impl Default for ModelServiceDataPolicy {
    fn default() -> Self {
        Self {
            redaction: ModelServiceRedactionPolicy::Required,
            retention: ModelServiceRetentionPolicy::None,
            timeout_millis: 60_000,
            max_input_bytes: MAX_MODEL_ANALYSIS_REQUEST_BYTES,
            max_output_bytes: 1024 * 1024,
        }
    }
}

impl ModelServiceDataPolicy {
    /// Validate every independent hard limit.
    ///
    /// # Errors
    ///
    /// Returns a stable configuration reason for an invalid bound.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_MODEL_TIMEOUT_MILLIS..=MAX_MODEL_TIMEOUT_MILLIS).contains(&self.timeout_millis) {
            return Err("model service timeout is outside the 100-300000 ms bound".to_string());
        }
        if !(1..=MAX_MODEL_ANALYSIS_REQUEST_BYTES).contains(&self.max_input_bytes) {
            return Err("model service input limit is outside the hard bound".to_string());
        }
        if !(1..=MAX_MODEL_SERVICE_OUTPUT_BYTES).contains(&self.max_output_bytes) {
            return Err("model service output limit is outside the hard bound".to_string());
        }
        Ok(())
    }
}

fn validate_identity(label: &str, value: &str) -> Result<(), String> {
    validate_value(label, value, 256)?;
    if scorchkit_core::observation::redact_text(value) != value {
        return Err(format!("{label} is not canonically redacted"));
    }
    Ok(())
}

fn validate_value(label: &str, value: &str, maximum: usize) -> Result<(), String> {
    if value.is_empty()
        || value.len() > maximum
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(format!("{label} is empty, oversized, padded, or contains controls"));
    }
    Ok(())
}

fn validate_environment_name(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 256
        || !value.bytes().enumerate().all(|(index, byte)| {
            byte == b'_' || byte.is_ascii_alphabetic() || (index > 0 && byte.is_ascii_digit())
        })
    {
        return Err(
            "model service credential reference is not an environment-variable name".to_string()
        );
    }
    Ok(())
}

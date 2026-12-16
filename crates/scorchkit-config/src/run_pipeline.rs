//! Explicit local processor configuration for the typed run pipeline.

use std::path::PathBuf;

use scorchkit_core::run_pipeline::{
    ProcessorBudget, ProcessorFailureMode, RunPhase, RunProcessorContract,
    PROCESSOR_CONTRACT_SCHEMA_V1,
};
use scorchkit_policy::policy::Capability;
use serde::{Deserialize, Serialize};

/// One explicitly configured local lifecycle processor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunProcessorConfig {
    pub schema: String,
    pub id: String,
    pub path: PathBuf,
    pub phase: RunPhase,
    pub input_schema: String,
    pub output_schema: String,
    pub capabilities: Vec<Capability>,
    pub failure_mode: ProcessorFailureMode,
    pub order: u16,
    pub budget: ProcessorBudget,
}

impl RunProcessorConfig {
    /// Compile and validate this serialized declaration as a core processor contract.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty path, reserved identity, duplicate capability, invalid order,
    /// or any invalid core contract field.
    pub fn contract(&self) -> Result<RunProcessorContract, String> {
        if self.path.as_os_str().is_empty() {
            return Err("run processor path must not be empty".into());
        }
        if self.id.starts_with("legacy.") {
            return Err("run processor ids beginning with 'legacy.' are reserved".into());
        }
        if self.order >= 50_000 {
            return Err("run processor order must be less than 50000".into());
        }
        let capabilities: std::collections::BTreeSet<_> =
            self.capabilities.iter().copied().collect();
        if capabilities.len() != self.capabilities.len() {
            return Err("run processor capabilities must be unique".into());
        }
        let contract = RunProcessorContract {
            schema: self.schema.clone(),
            id: self.id.clone(),
            phase: self.phase,
            input_schema: self.input_schema.clone(),
            output_schema: self.output_schema.clone(),
            capabilities,
            failure_mode: self.failure_mode,
            order: self.order,
            budget: self.budget,
        };
        contract.validate().map_err(|error| error.to_string())?;
        Ok(contract)
    }

    #[must_use]
    pub fn uses_current_contract(&self) -> bool {
        self.schema == PROCESSOR_CONTRACT_SCHEMA_V1
    }
}

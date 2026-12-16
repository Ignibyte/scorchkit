//! Bind a saved review to the task it was opened to perform.

use serde::{Deserialize, Serialize};

use super::{normalized_id, normalized_text, ExplorationLedger, ExplorationValidationError};
use crate::observation::canonical_json_sha256;

const SCHEMA: &str = "scorchkit.investigation-run/v1";
// The two bounded text fields can each expand sixfold when JSON escapes a character.
// IDs use an ASCII token alphabet. The ledger itself is referenced by digest.
const MAX_DOCUMENT_BYTES: usize = 16 * 1024;

/// Kind of defensive review and the input it requires.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InvestigationPurpose {
    /// Inspect a named source revision.
    SourceReview {
        /// Revision identifier resolved by the host before creating the run.
        revision: String,
    },
    /// Evaluate previously recorded runtime observations.
    RuntimeEvidenceReview,
    /// Reconcile records from an existing inventory.
    InventoryReview,
    /// Evaluate the evidence for a finding or remediation claim.
    FindingReview,
}

/// Host-supplied task definition. Target IDs refer to records in the engagement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvestigationTask {
    /// Stable run identity.
    pub run_id: String,
    /// Owning engagement.
    pub engagement_id: String,
    /// Target record selected for this task.
    pub target_id: String,
    /// Ledger goal whose objective defines this task.
    pub primary_goal_id: String,
    /// Evidence needed to finish.
    pub completion_criteria: String,
    /// The declared purpose grants no permissions.
    pub purpose: InvestigationPurpose,
}

impl InvestigationTask {
    fn normalize(&mut self) -> Result<(), ExplorationValidationError> {
        self.run_id = normalized_id(&self.run_id)?;
        self.engagement_id = normalized_id(&self.engagement_id)?;
        self.target_id = normalized_id(&self.target_id)?;
        self.primary_goal_id = normalized_id(&self.primary_goal_id)?;
        self.completion_criteria = normalized_text(&self.completion_criteria)?;
        if let InvestigationPurpose::SourceReview { revision } = &mut self.purpose {
            *revision = normalized_id(revision)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunDocument {
    schema: String,
    task: InvestigationTask,
    objective: String,
    ledger_id: String,
}

/// A verified binding between one task and its current ledger snapshot.
///
/// The host stores the document digest independently and checks record ownership on access.
/// A valid document conveys no permission to execute a tool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct InvestigationRun(RunDocument);

impl InvestigationRun {
    /// Create a run whose primary goal exists in the supplied canonical ledger.
    ///
    /// # Errors
    ///
    /// Rejects an invalid ledger, malformed task, or a primary ID that does not name a goal.
    pub fn start(
        mut task: InvestigationTask,
        ledger: &ExplorationLedger,
    ) -> Result<Self, ExplorationValidationError> {
        task.normalize()?;
        ledger.validate()?;
        let objective = ledger.goal_statement(&task.primary_goal_id)?.to_owned();
        Ok(Self(RunDocument {
            schema: SCHEMA.into(),
            task,
            objective,
            ledger_id: ledger.identity.clone(),
        }))
    }

    /// Return the normalized task definition.
    #[must_use]
    pub const fn task(&self) -> &InvestigationTask {
        &self.0.task
    }

    /// Goal statement verified against the ledger when this run was bound.
    #[must_use]
    pub fn objective(&self) -> &str {
        &self.0.objective
    }

    /// Digest of the full run document, including the current snapshot ID.
    ///
    /// # Errors
    ///
    /// Returns a serialization error if the canonical document cannot be encoded.
    pub fn identity(&self) -> Result<String, ExplorationValidationError> {
        let value =
            serde_json::to_value(self).map_err(|_| ExplorationValidationError::Serialization)?;
        Ok(canonical_json_sha256(&value))
    }

    /// Restore original bytes against the separately stored digest and referenced ledger.
    ///
    /// # Errors
    ///
    /// Rejects malformed, noncanonical, substituted, or mismatched records.
    pub fn from_json_bytes(
        bytes: &[u8],
        expected_identity: &str,
        ledger: &ExplorationLedger,
    ) -> Result<Self, ExplorationValidationError> {
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(ExplorationValidationError::Limit);
        }
        let raw: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| ExplorationValidationError::NonCanonical)?;
        if raw.get("schema").and_then(serde_json::Value::as_str) != Some(SCHEMA) {
            return Err(ExplorationValidationError::Schema);
        }
        if canonical_json_sha256(&raw) != expected_identity {
            return Err(ExplorationValidationError::Identity);
        }
        // Typed decoding of the original bytes also checks repeated field names.
        let document: RunDocument =
            serde_json::from_slice(bytes).map_err(|_| ExplorationValidationError::NonCanonical)?;
        if document.ledger_id != ledger.identity {
            return Err(ExplorationValidationError::Identity);
        }
        let verified = Self::start(document.task, ledger)?;
        let canonical = serde_json::to_value(&verified)
            .map_err(|_| ExplorationValidationError::Serialization)?;
        if canonical != raw {
            return Err(ExplorationValidationError::NonCanonical);
        }
        Ok(verified)
    }

    /// Advance to a verified revision of this run's current ledger.
    ///
    /// # Errors
    ///
    /// Rejects a substituted parent or an invalid revision history.
    pub fn advance(
        &self,
        previous: &ExplorationLedger,
        next: &ExplorationLedger,
    ) -> Result<Self, ExplorationValidationError> {
        if previous.identity != self.0.ledger_id {
            return Err(ExplorationValidationError::Identity);
        }
        next.validate_history_since(previous)?;
        let mut updated = self.clone();
        updated.0.ledger_id.clone_from(&next.identity);
        Ok(updated)
    }
}

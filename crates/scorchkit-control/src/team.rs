//! Provider-neutral team-service wire, RBAC, object, audit, and recovery contracts.

use crate::ControlTimestampV1;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{ControlCommandV1, ControlOperationV1, ControlQueryV1, ControlResponseOutcomeV1};

/// Exact team-service schema version.
pub const TEAM_API_SCHEMA_V1: &str = "scorchkit.team.v1";
/// Exact encrypted-object envelope version.
pub const TEAM_OBJECT_SCHEMA_V1: &str = "scorchkit.team.object.v1";
/// Exact recovery-manifest version.
pub const TEAM_RECOVERY_SCHEMA_V1: &str = "scorchkit.team.recovery.v1";

/// One deployment role. Roles are a pre-dispatch narrowing layer, not an engagement grant.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, JsonSchema, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TeamRoleV1 {
    /// Read canonical control data, events, and team objects.
    Reader,
    /// Reader plus finding triage, suppression, and correlation.
    Analyst,
    /// Analyst plus registered-target and job lifecycle operations and object writes.
    Operator,
    /// Operator plus team audit, retention, key-rotation, and recovery administration.
    Administrator,
}

/// Team-only operations outside the existing control contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamPermissionV1 {
    /// Read an encrypted team object as authenticated plaintext.
    ReadObject,
    /// Write one encrypted team object.
    WriteObject,
    /// Read the cell audit stream.
    ReadAudit,
    /// Expire retained objects.
    ApplyRetention,
    /// Re-encrypt an object with the configured write key.
    RotateObjectKey,
    /// Inspect or verify recovery evidence.
    VerifyRecovery,
}

impl TeamRoleV1 {
    /// Decide whether this role may submit one control operation.
    ///
    /// Project lifecycle is deliberately unavailable through the team transport because the
    /// deployment cell binds one pre-provisioned project identity.
    #[must_use]
    pub const fn allows_control(self, operation: &ControlOperationV1) -> bool {
        match operation {
            ControlOperationV1::Query(query) => Self::allows_query(query),
            ControlOperationV1::Command(command) => self.allows_command(command),
        }
    }

    const fn allows_query(query: &ControlQueryV1) -> bool {
        match query {
            ControlQueryV1::Describe
            | ControlQueryV1::ResolveConfiguration(_)
            | ControlQueryV1::GetEngagement
            | ControlQueryV1::GetModelReadiness
            | ControlQueryV1::ListProjects { .. }
            | ControlQueryV1::GetProject { .. }
            | ControlQueryV1::ListTargets { .. }
            | ControlQueryV1::ListJobs { .. }
            | ControlQueryV1::GetJob { .. }
            | ControlQueryV1::ListFindings { .. }
            | ControlQueryV1::GetFinding { .. }
            | ControlQueryV1::ListEvidence { .. }
            | ControlQueryV1::ListModules { .. }
            | ControlQueryV1::GetProjectReport { .. }
            | ControlQueryV1::ReadEvents { .. } => true,
        }
    }

    const fn allows_command(self, command: &ControlCommandV1) -> bool {
        match command {
            ControlCommandV1::CreateProject { .. } | ControlCommandV1::DeleteProject { .. } => {
                false
            }
            ControlCommandV1::TransitionFinding { .. }
            | ControlCommandV1::CreateFindingSuppression { .. }
            | ControlCommandV1::RecordFindingCorrelation { .. } => {
                matches!(self, Self::Analyst | Self::Operator | Self::Administrator)
            }
            ControlCommandV1::AddTarget { .. }
            | ControlCommandV1::RemoveTarget { .. }
            | ControlCommandV1::StartJob { .. }
            | ControlCommandV1::CancelJob { .. }
            | ControlCommandV1::ResumeJob { .. }
            | ControlCommandV1::RecoverJobs => {
                matches!(self, Self::Operator | Self::Administrator)
            }
        }
    }

    /// Decide whether this role may perform one team-only operation.
    #[must_use]
    pub const fn allows_team(self, permission: TeamPermissionV1) -> bool {
        match permission {
            TeamPermissionV1::ReadObject => true,
            TeamPermissionV1::WriteObject => {
                matches!(self, Self::Operator | Self::Administrator)
            }
            TeamPermissionV1::ReadAudit
            | TeamPermissionV1::ApplyRetention
            | TeamPermissionV1::RotateObjectKey
            | TeamPermissionV1::VerifyRecovery => matches!(self, Self::Administrator),
        }
    }
}

/// Safe authenticated team-principal projection.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamPrincipalV1 {
    /// Transport-established stable subject.
    pub subject: String,
    /// Server-configured organization identifier.
    pub organization_id: String,
    /// Server-configured deployment project UUID.
    pub project_id: Uuid,
    /// Server-configured cell identifier.
    pub cell_id: String,
    /// Server-configured role.
    pub role: TeamRoleV1,
    /// Exact engagement selected with the cell.
    pub engagement_id: Uuid,
}

/// Team wrapper around an existing control outcome.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamControlResponseV1 {
    /// Exact team API schema.
    pub schema_version: String,
    /// Correlated control request identity.
    pub request_id: Uuid,
    /// Transport-established team principal.
    pub principal: TeamPrincipalV1,
    /// Existing control application-service outcome.
    pub result: ControlResponseOutcomeV1,
}

/// Stored object categories with distinct retention meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeamObjectKindV1 {
    /// Immutable scanner or imported evidence bytes.
    Evidence,
    /// Generated report bytes.
    Report,
    /// Digest-bound extension or extension-produced artifact bytes.
    ExtensionArtifact,
}

/// Credential-safe encrypted-object projection.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamObjectViewV1 {
    /// Lowercase SHA-256 identity of the plaintext.
    pub object_id: String,
    /// Object category.
    pub kind: TeamObjectKindV1,
    /// Plaintext byte count.
    pub plaintext_bytes: u64,
    /// Identifier of the encryption key, never its value.
    pub key_id: String,
    /// Creation time.
    pub created_at: ControlTimestampV1,
    /// Mandatory expiry time.
    pub expires_at: ControlTimestampV1,
}

/// Durable audit outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeamAuditOutcomeV1 {
    /// Mutation intent persisted before dispatch.
    Pending,
    /// Operation completed successfully.
    Succeeded,
    /// Operation was denied before the protected effect.
    Denied,
    /// Operation failed or its integrity could not be established.
    Failed,
    /// A pending intent survived without a terminal record.
    OutcomeUnknown,
}

/// Credential-safe team audit projection.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamAuditEventV1 {
    /// Cell-local monotonic sequence.
    pub sequence: u64,
    /// Request or administrative operation identity.
    pub request_id: Uuid,
    /// Server-configured cell identity at admission.
    pub cell_id: String,
    /// Server-configured organization identity at admission.
    pub organization_id: String,
    /// Server-configured project identity at admission.
    pub project_id: Uuid,
    /// Exact engagement identity at admission.
    pub engagement_id: Uuid,
    /// Transport-established subject.
    pub subject: String,
    /// Bound role.
    pub role: TeamRoleV1,
    /// Stable bounded action identifier.
    pub action: String,
    /// Terminal or pending outcome.
    pub outcome: TeamAuditOutcomeV1,
    /// Event time.
    pub occurred_at: ControlTimestampV1,
}

/// One encrypted object included in a recovery manifest.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamRecoveryObjectV1 {
    /// Plaintext content identity.
    pub object_id: String,
    /// Digest of the exact stored ciphertext envelope.
    pub ciphertext_sha256: String,
    /// Stored ciphertext-envelope byte count.
    pub stored_bytes: u64,
    /// Non-secret key identifier needed for recovery.
    pub key_id: String,
}

/// Versioned recovery evidence. It contains no database URL, bearer, key, or plaintext object.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamRecoveryManifestV1 {
    /// Exact recovery schema.
    pub schema_version: String,
    /// Cell identity.
    pub cell_id: String,
    /// Organization identity.
    pub organization_id: String,
    /// Project identity.
    pub project_id: Uuid,
    /// Engagement identity.
    pub engagement_id: Uuid,
    /// Credential-safe source database identity digest.
    pub database_identity_sha256: String,
    /// Exact migration versions present at snapshot time.
    pub migration_versions: Vec<i64>,
    /// Digest of the database snapshot bytes.
    pub database_snapshot_sha256: String,
    /// Database snapshot byte count.
    pub database_snapshot_bytes: u64,
    /// Sorted encrypted object inventory.
    pub objects: Vec<TeamRecoveryObjectV1>,
    /// Sorted key identifiers required by the inventory.
    pub required_key_ids: Vec<String>,
    /// Snapshot creation time.
    pub created_at: ControlTimestampV1,
}

//! Pure, bounded recovery-manifest construction and verification.

use std::collections::BTreeSet;

use base64::Engine as _;
use scorchkit_control::{
    ControlTimestampV1, TeamObjectKindV1, TeamRecoveryManifestV1, TeamRecoveryObjectV1,
    TEAM_OBJECT_SCHEMA_V1, TEAM_RECOVERY_SCHEMA_V1,
};
use scorchkit_core::sha256_hex;
use serde::Deserialize;
use uuid::Uuid;

use crate::engine::error::{Result, ScorchError};

const MAX_RECOVERY_OBJECTS: usize = 1_000_000;
const MAX_MIGRATION_VERSIONS: usize = 1_024;
const MAX_RECOVERY_SNAPSHOT_BYTES: u64 = 1_099_511_627_776;
const MAX_RECOVERY_CIPHERTEXT_BYTES: u64 = 134_234_112;
const MAX_RECOVERY_TOTAL_CIPHERTEXT_BYTES: u64 = 1_099_511_627_776;

/// Exact bytes and identities used to create or verify one backup manifest.
#[derive(Debug, Clone)]
pub struct RecoveryInput {
    pub cell_id: String,
    pub organization_id: String,
    pub project_id: Uuid,
    pub engagement_id: Uuid,
    pub database_identity_sha256: String,
    pub migration_versions: Vec<i64>,
    pub database_snapshot: Vec<u8>,
    /// Each pair contains public metadata and exact encrypted-envelope bytes.
    pub objects: Vec<(TeamRecoveryObjectV1, Vec<u8>)>,
    /// Exact operator-selected snapshot creation time bound into the manifest.
    pub created_at: ControlTimestampV1,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecoveryEnvelopeHeader {
    schema_version: String,
    cell_id: String,
    object_id: String,
    kind: TeamObjectKindV1,
    plaintext_bytes: u64,
    key_id: String,
    created_at: ControlTimestampV1,
    expires_at: ControlTimestampV1,
    nonce: String,
    ciphertext: String,
}

/// Build a canonical manifest after validating every supplied snapshot and ciphertext digest.
///
/// # Errors
///
/// Returns an error for malformed identities, unsorted inventories, digest drift, or unbounded
/// inputs.
pub fn create_recovery_manifest(input: &RecoveryInput) -> Result<TeamRecoveryManifestV1> {
    validate_input(input, time::OffsetDateTime::now_utc())?;
    let objects = verified_objects(input)?;
    let required_key_ids = objects
        .iter()
        .map(|object| object.key_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(TeamRecoveryManifestV1 {
        schema_version: TEAM_RECOVERY_SCHEMA_V1.to_string(),
        cell_id: input.cell_id.clone(),
        organization_id: input.organization_id.clone(),
        project_id: input.project_id,
        engagement_id: input.engagement_id,
        database_identity_sha256: input.database_identity_sha256.clone(),
        migration_versions: input.migration_versions.clone(),
        database_snapshot_sha256: sha256_hex(&input.database_snapshot),
        database_snapshot_bytes: u64::try_from(input.database_snapshot.len()).map_err(|_| {
            ScorchError::Config("team recovery snapshot size is unsupported".to_string())
        })?,
        objects,
        required_key_ids,
        created_at: input.created_at,
    })
}

/// Reverify one manifest immediately before or after consuming its backup bytes.
///
/// A destination identity is mandatory and must differ from the source database identity.
///
/// # Errors
///
/// Returns an error for a same-database destination or any manifest, snapshot, migration, object,
/// key-identifier, or digest mismatch.
pub fn verify_recovery_manifest(
    manifest: &TeamRecoveryManifestV1,
    input: &RecoveryInput,
    destination_database_identity_sha256: &str,
) -> Result<()> {
    validate_input(input, time::OffsetDateTime::now_utc())?;
    validate_digest(destination_database_identity_sha256)?;
    if destination_database_identity_sha256 == input.database_identity_sha256 {
        return Err(ScorchError::Config(
            "team recovery destination must be distinct from its source".to_string(),
        ));
    }
    let objects = verified_objects(input)?;
    let required_key_ids: Vec<_> = objects
        .iter()
        .map(|object| object.key_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let snapshot_bytes = u64::try_from(input.database_snapshot.len()).map_err(|_| {
        ScorchError::Config("team recovery snapshot size is unsupported".to_string())
    })?;
    if manifest.schema_version != TEAM_RECOVERY_SCHEMA_V1
        || manifest.cell_id != input.cell_id
        || manifest.organization_id != input.organization_id
        || manifest.project_id != input.project_id
        || manifest.engagement_id != input.engagement_id
        || manifest.database_identity_sha256 != input.database_identity_sha256
        || manifest.migration_versions != input.migration_versions
        || manifest.database_snapshot_sha256 != sha256_hex(&input.database_snapshot)
        || manifest.database_snapshot_bytes != snapshot_bytes
        || manifest.objects != objects
        || manifest.required_key_ids != required_key_ids
        || manifest.created_at != input.created_at
    {
        return Err(ScorchError::Config("team recovery manifest verification failed".to_string()));
    }
    Ok(())
}

fn validate_input(input: &RecoveryInput, now: time::OffsetDateTime) -> Result<()> {
    let created = input.created_at.unix_parts();
    let latest = (now.unix_timestamp() + 5 * 60, now.nanosecond());
    let snapshot_bytes = u64::try_from(input.database_snapshot.len()).unwrap_or(u64::MAX);
    if !valid_identifier(&input.cell_id)
        || !valid_identifier(&input.organization_id)
        || input.project_id.is_nil()
        || input.engagement_id.is_nil()
        || !valid_migration_count(input.migration_versions.len())
        || input.migration_versions.iter().any(|version| *version <= 0)
        || input.migration_versions.windows(2).any(|pair| pair[0] >= pair[1])
        || !valid_snapshot_size(snapshot_bytes)
        || !valid_object_count(input.objects.len())
        || created.0 <= 0
        || created > latest
    {
        return Err(ScorchError::Config(
            "team recovery input is empty, oversized, or non-canonical".to_string(),
        ));
    }
    validate_digest(&input.database_identity_sha256)
}

fn verified_objects(input: &RecoveryInput) -> Result<Vec<TeamRecoveryObjectV1>> {
    let mut objects = Vec::with_capacity(input.objects.len());
    let mut previous = None;
    let mut total_bytes = 0_u64;
    for (object, ciphertext) in &input.objects {
        validate_digest(&object.object_id)?;
        validate_digest(&object.ciphertext_sha256)?;
        let stored_bytes = u64::try_from(ciphertext.len()).map_err(|_| {
            ScorchError::Config("team recovery object size is unsupported".to_string())
        })?;
        total_bytes = total_bytes.checked_add(stored_bytes).ok_or_else(|| {
            ScorchError::Config("team recovery object inventory is oversized".to_string())
        })?;
        if !valid_identifier(&object.key_id)
            || !valid_ciphertext_sizes(stored_bytes, total_bytes)
            || object.stored_bytes != stored_bytes
            || object.ciphertext_sha256 != sha256_hex(ciphertext)
            || previous.as_ref().is_some_and(|value: &String| value >= &object.object_id)
        {
            return Err(ScorchError::Config(
                "team recovery object inventory verification failed".to_string(),
            ));
        }
        verify_envelope_header(input, object, ciphertext)?;
        previous = Some(object.object_id.clone());
        objects.push(object.clone());
    }
    Ok(objects)
}

fn verify_envelope_header(
    input: &RecoveryInput,
    object: &TeamRecoveryObjectV1,
    bytes: &[u8],
) -> Result<()> {
    let envelope: RecoveryEnvelopeHeader =
        serde_json::from_slice(bytes).map_err(|_| recovery_object_error())?;
    let nonce = base64::engine::general_purpose::STANDARD
        .decode(envelope.nonce.as_bytes())
        .map_err(|_| recovery_object_error())?;
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(envelope.ciphertext.as_bytes())
        .map_err(|_| recovery_object_error())?;
    let expected_ciphertext = envelope.plaintext_bytes.checked_add(16);
    if envelope.schema_version != TEAM_OBJECT_SCHEMA_V1
        || envelope.cell_id != input.cell_id
        || envelope.object_id != object.object_id
        || envelope.plaintext_bytes == 0
        || envelope.key_id != object.key_id
        || envelope.created_at.unix_parts().0 <= 0
        || envelope.expires_at <= envelope.created_at
        || nonce.len() != 12
        || u64::try_from(ciphertext.len()).ok() != expected_ciphertext
    {
        return Err(recovery_object_error());
    }
    let _ = envelope.kind;
    Ok(())
}

fn recovery_object_error() -> ScorchError {
    ScorchError::Config("team recovery object inventory verification failed".to_string())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'@' | b'/')
        })
}

const fn valid_migration_count(count: usize) -> bool {
    count >= 1 && count <= MAX_MIGRATION_VERSIONS
}

const fn valid_snapshot_size(bytes: u64) -> bool {
    bytes >= 1 && bytes <= MAX_RECOVERY_SNAPSHOT_BYTES
}

const fn valid_object_count(count: usize) -> bool {
    count <= MAX_RECOVERY_OBJECTS
}

const fn valid_ciphertext_sizes(stored_bytes: u64, total_bytes: u64) -> bool {
    stored_bytes >= 1
        && stored_bytes <= MAX_RECOVERY_CIPHERTEXT_BYTES
        && total_bytes <= MAX_RECOVERY_TOTAL_CIPHERTEXT_BYTES
}

fn validate_digest(value: &str) -> Result<()> {
    if value.len() != 64
        || value.bytes().any(|byte| !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase())
    {
        return Err(ScorchError::Config(
            "team recovery digest is not lowercase SHA-256".to_string(),
        ));
    }
    Ok(())
}

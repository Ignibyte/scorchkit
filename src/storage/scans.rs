//! Scan record persistence.
//!
//! Stores and retrieves scan execution records linked to projects.
//! Each scan record captures what was scanned, which modules ran,
//! and summary statistics.

use scorchkit_time::UtcTimestamp;
use sqlx::PgPool;
use uuid::Uuid;

use super::models::ScanRecord;
use crate::engine::error::{Result, ScorchError};

/// Save a new scan record for a project.
///
/// # Errors
///
/// Returns an error if the database query fails.
// JUSTIFICATION: save_scan maps directly to the scan_records table columns;
// bundling into a struct would add unnecessary indirection for an internal API.
#[allow(clippy::too_many_arguments)]
pub async fn save_scan(
    pool: &PgPool,
    project_id: Uuid,
    target_url: &str,
    profile: &str,
    started_at: UtcTimestamp,
    completed_at: Option<UtcTimestamp>,
    modules_run: &[String],
    modules_skipped: &[String],
    summary: &serde_json::Value,
) -> Result<ScanRecord> {
    save_scan_with_evidence(
        pool,
        project_id,
        target_url,
        profile,
        started_at,
        completed_at,
        modules_run,
        modules_skipped,
        summary,
        &serde_json::json!({}),
    )
    .await
}

/// Save a scan together with the versioned execution and coverage evidence projection.
///
/// # Errors
///
/// Returns a database error when the immutable scan record cannot be inserted.
// JUSTIFICATION: The parameters map one-for-one to the immutable scan record and its versioned
// evidence projection; grouping them would duplicate the storage schema as a transport type.
#[allow(clippy::too_many_arguments)]
pub async fn save_scan_with_evidence(
    pool: &PgPool,
    project_id: Uuid,
    target_url: &str,
    profile: &str,
    started_at: UtcTimestamp,
    completed_at: Option<UtcTimestamp>,
    modules_run: &[String],
    modules_skipped: &[String],
    summary: &serde_json::Value,
    execution_evidence: &serde_json::Value,
) -> Result<ScanRecord> {
    sqlx::query_as::<_, ScanRecord>(
        "INSERT INTO scan_records \
         (project_id, target_url, profile, started_at, completed_at, \
          modules_run, modules_skipped, summary, execution_evidence) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *",
    )
    .bind(project_id)
    .bind(target_url)
    .bind(profile)
    .bind(super::postgres_record_timestamp(started_at)?)
    .bind(completed_at.map(super::postgres_record_timestamp).transpose()?)
    .bind(modules_run)
    .bind(modules_skipped)
    .bind(summary)
    .bind(execution_evidence)
    .fetch_one(pool)
    .await
    .map_err(|e| ScorchError::Database(format!("save scan: {e}")))
}

/// Build the stable storage projection for typed scan execution and supply-chain evidence.
#[must_use]
pub fn execution_evidence(result: &crate::engine::scan_result::ScanResult) -> serde_json::Value {
    serde_json::json!({
        "schema": "scorchkit.scan-execution-evidence.v1",
        "execution_status": result.execution_status,
        "module_outcomes": result.module_outcomes,
        "supply_chain": result.supply_chain,
        "application_dast": result.application_dast,
        "application_pentest": result.application_pentest,
        "adapter_executions": result.adapter_executions,
    })
}

/// Get a scan record by ID.
///
/// # Errors
///
/// Returns an error if the database query fails.
pub async fn get_scan(pool: &PgPool, id: Uuid) -> Result<Option<ScanRecord>> {
    sqlx::query_as::<_, ScanRecord>("SELECT * FROM scan_records WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| ScorchError::Database(format!("get scan: {e}")))
}

/// Read one scan under its owning project.
///
/// # Errors
///
/// Returns an error if the database query fails.
pub async fn get_project_scan(
    pool: &PgPool,
    project_id: Uuid,
    id: Uuid,
) -> Result<Option<ScanRecord>> {
    sqlx::query_as::<_, ScanRecord>("SELECT * FROM scan_records WHERE project_id = $1 AND id = $2")
        .bind(project_id)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| ScorchError::Database(format!("get project scan: {e}")))
}

/// List all scans for a project, newest first.
///
/// # Errors
///
/// Returns an error if the database query fails.
pub async fn list_scans(pool: &PgPool, project_id: Uuid) -> Result<Vec<ScanRecord>> {
    sqlx::query_as::<_, ScanRecord>(
        "SELECT * FROM scan_records WHERE project_id = $1 \
         ORDER BY started_at DESC",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await
    .map_err(|e| ScorchError::Database(format!("list scans: {e}")))
}

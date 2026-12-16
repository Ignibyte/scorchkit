//! Scan checkpoint system for resume-on-interrupt.
//!
//! After each module completes, the orchestrator saves a checkpoint file
//! containing the scan state (completed modules, accumulated findings,
//! config hash). If a scan is interrupted, `--resume <file>` reloads the
//! checkpoint and skips already-completed modules.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::engine::error::{Result, ScorchError};
use crate::engine::finding::Finding;
use crate::engine::scan_result::ModuleOutcome;
use scorchkit_core::AdapterExecutionAssessment;

/// Persistent scan state for resume-on-interrupt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanCheckpoint {
    /// Unique scan identifier (preserved across resume).
    pub scan_id: String,
    /// The target being scanned.
    pub target: String,
    /// Scan profile used.
    pub profile: String,
    /// Hash of the scan configuration (detects config changes).
    pub config_hash: u64,
    /// Module IDs that have completed successfully.
    pub completed_modules: Vec<String>,
    /// Findings accumulated from completed modules.
    pub findings: Vec<Finding>,
    /// Typed outcomes accumulated from completed modules.
    #[serde(default)]
    pub module_outcomes: Vec<ModuleOutcome>,
    /// External-adapter evidence needed to preserve resume integrity.
    #[serde(default)]
    pub adapter_executions: Vec<AdapterExecutionAssessment>,
    /// When the scan was originally started.
    pub started_at: UtcTimestamp,
    /// When this checkpoint was last updated.
    pub updated_at: UtcTimestamp,
}

impl ScanCheckpoint {
    /// Create a new checkpoint for a fresh scan.
    #[must_use]
    pub fn new(scan_id: &str, target: &str, profile: &str, config_hash: u64) -> Self {
        let now = UtcTimestamp::now();
        Self {
            scan_id: scan_id.to_string(),
            target: target.to_string(),
            profile: profile.to_string(),
            config_hash,
            completed_modules: Vec::new(),
            findings: Vec::new(),
            module_outcomes: Vec::new(),
            adapter_executions: Vec::new(),
            started_at: now,
            updated_at: now,
        }
    }

    /// Record a module as completed with its findings.
    pub fn record_module(&mut self, module_id: &str, findings: &[Finding]) {
        self.completed_modules.push(module_id.to_string());
        self.findings.extend_from_slice(findings);
        self.module_outcomes.push(ModuleOutcome::ran(module_id, findings.len()));
        self.updated_at = UtcTimestamp::now();
    }

    /// Preserve the exact external-adapter assessment for one completed module.
    pub fn record_adapter_assessment(&mut self, assessment: AdapterExecutionAssessment) {
        self.adapter_executions.retain(|current| current.adapter_id != assessment.adapter_id);
        self.adapter_executions.push(assessment);
        self.adapter_executions.sort_by(|left, right| left.adapter_id.cmp(&right.adapter_id));
        self.updated_at = UtcTimestamp::now();
    }

    /// Remove a previously completed module so a security-sensitive adapter is rerun safely.
    pub fn rerun_module(&mut self, module_id: &str) {
        self.completed_modules.retain(|id| id != module_id);
        self.findings.retain(|finding| finding.module_id != module_id);
        self.module_outcomes.retain(|outcome| outcome.module_id != module_id);
        self.adapter_executions.retain(|assessment| assessment.adapter_id != module_id);
        self.updated_at = UtcTimestamp::now();
    }

    /// Check if a module has already been completed.
    #[must_use]
    pub fn is_completed(&self, module_id: &str) -> bool {
        self.completed_modules.iter().any(|id| id == module_id)
    }
}

/// Compute a deterministic hash of the scan configuration for change detection.
#[must_use]
pub fn hash_config(profile: &str, modules: &[String], target: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    profile.hash(&mut hasher);
    target.hash(&mut hasher);
    for m in modules {
        m.hash(&mut hasher);
    }
    hasher.finish()
}

/// Build the checkpoint file path for a given scan ID and output directory.
#[must_use]
pub fn checkpoint_path(output_dir: &Path, scan_id: &str) -> PathBuf {
    output_dir.join(format!(".scorchkit-checkpoint-{scan_id}.json"))
}

/// Save a checkpoint to disk.
///
/// # Errors
///
/// Returns an error if the file cannot be written or serialization fails.
pub fn save_checkpoint(checkpoint: &ScanCheckpoint, path: &Path) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let json = serde_json::to_string_pretty(checkpoint)
        .map_err(|e| ScorchError::Report(format!("serialize checkpoint: {e}")))?;
    std::fs::write(path, json)?;
    Ok(())
}

/// Load a checkpoint from disk.
///
/// # Errors
///
/// Returns an error if the file cannot be read or deserialization fails.
pub fn load_checkpoint(path: &Path) -> Result<ScanCheckpoint> {
    let content = std::fs::read_to_string(path).map_err(|e| {
        ScorchError::Config(format!("failed to read checkpoint {}: {e}", path.display()))
    })?;
    serde_json::from_str(&content)
        .map_err(|e| ScorchError::Config(format!("invalid checkpoint {}: {e}", path.display())))
}

/// Delete a checkpoint file (called on successful scan completion).
pub fn remove_checkpoint(path: &Path) {
    let _ = std::fs::remove_file(path);
}

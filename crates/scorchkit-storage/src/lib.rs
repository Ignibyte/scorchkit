//! Data models for persistent storage.
//!
//! These types map directly to database tables and are used by the
//! storage CRUD modules. They are separate from the engine types
//! to maintain a clean abstraction boundary between the scan engine
//! and the persistence layer.

mod timestamp;

use std::fmt;

use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

/// A security assessment project — a named scope containing targets,
/// scans, and tracked findings.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Project {
    /// Unique project identifier.
    pub id: Uuid,
    /// Human-readable project name (unique).
    pub name: String,
    /// Optional description of the project scope.
    pub description: String,
    /// Arbitrary settings stored as JSON (scan profiles, auth, etc.).
    pub settings: serde_json::Value,
    /// When the project was created.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub created_at: UtcTimestamp,
    /// When the project was last updated.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub updated_at: UtcTimestamp,
}

/// A target URL associated with a project.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ProjectTarget {
    /// Unique target identifier.
    pub id: Uuid,
    /// The owning project.
    pub project_id: Uuid,
    /// Target URL.
    pub url: String,
    /// Optional human-readable label.
    pub label: String,
    /// When this target was added.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub created_at: UtcTimestamp,
}

/// A record of a single scan execution.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ScanRecord {
    /// Unique scan identifier.
    pub id: Uuid,
    /// The project this scan belongs to.
    pub project_id: Uuid,
    /// The URL that was scanned.
    pub target_url: String,
    /// Scan profile used (quick, standard, thorough).
    pub profile: String,
    /// When the scan started.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub started_at: UtcTimestamp,
    /// When the scan completed (None if still running).
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub completed_at: Option<UtcTimestamp>,
    /// Module IDs that were executed.
    pub modules_run: Vec<String>,
    /// Module IDs that were skipped.
    pub modules_skipped: Vec<String>,
    /// Summary statistics as JSON.
    pub summary: serde_json::Value,
    /// Versioned typed execution, coverage, and provider evidence.
    pub execution_evidence: serde_json::Value,
    /// When this record was created.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub created_at: UtcTimestamp,
}

/// A tracked vulnerability finding with lifecycle management.
///
/// Findings are deduplicated across scans using a fingerprint hash.
/// The same vulnerability found in multiple scans increments `seen_count`
/// and updates `last_seen` rather than creating duplicates.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TrackedFinding {
    /// Unique finding identifier.
    pub id: Uuid,
    /// The scan that last detected this finding.
    pub scan_id: Uuid,
    /// The project this finding belongs to.
    pub project_id: Uuid,
    /// Compatibility fingerprint retained for legacy row migration.
    pub fingerprint: String,
    /// Versioned identity schema.
    pub identity_schema: String,
    /// Stable application-security identity used for deduplication.
    pub stable_identity: String,
    /// Explicit cross-scanner correlation keys.
    pub correlation_keys: serde_json::Value,
    /// Which module produced this finding.
    pub module_id: String,
    /// Severity level as string (critical, high, medium, low, info).
    pub severity: String,
    /// Short title of the finding.
    pub title: String,
    /// Detailed description.
    pub description: String,
    /// The affected URL, parameter, or resource.
    pub affected_target: String,
    /// Raw evidence from the scan.
    pub evidence: Option<String>,
    /// Suggested remediation.
    pub remediation: Option<String>,
    /// OWASP category (e.g., "A01:2021").
    pub owasp_category: Option<String>,
    /// CWE identifier.
    pub cwe_id: Option<i32>,
    /// Full original finding as JSON for lossless round-tripping.
    pub raw_finding: serde_json::Value,
    /// Confidence score (0.0–1.0) indicating false-positive likelihood.
    pub confidence: f64,
    /// When this finding was first detected.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub first_seen: UtcTimestamp,
    /// When this finding was most recently detected.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub last_seen: UtcTimestamp,
    /// How many scans have detected this finding.
    pub seen_count: i32,
    /// Current lifecycle status.
    pub status: String,
    /// Indexed canonical triage state; ordered transition history remains authoritative.
    pub triage_state: String,
    /// Rationale for the current status (e.g., why it's `false_positive` or `wont_fix`).
    pub status_note: Option<String>,
    /// Timestamp of initial detection.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub found_at: UtcTimestamp,
}

/// Append-preserved scanner evidence associated with a tracked finding.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct FindingEvidence {
    /// Unique storage identifier.
    pub id: Uuid,
    /// Parent tracked finding.
    pub tracked_finding_id: Uuid,
    /// Scan that supplied this evidence.
    pub scan_id: Uuid,
    /// Deterministic evidence identity.
    pub evidence_identity: String,
    /// Versioned evidence schema.
    pub evidence_schema: String,
    /// Full typed, redacted evidence record.
    pub raw_evidence: serde_json::Value,
    /// Scanner collection time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub collected_at: UtcTimestamp,
    /// Storage insertion time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub created_at: UtcTimestamp,
}

/// Append-preserved, explicitly labeled agent analysis.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct StoredAgentAnalysis {
    /// Unique storage identifier.
    pub id: Uuid,
    /// Parent tracked finding.
    pub tracked_finding_id: Uuid,
    /// Deterministic analysis identity.
    pub analysis_identity: String,
    /// Versioned analysis schema.
    pub analysis_schema: String,
    /// Full labeled analysis record.
    pub raw_analysis: serde_json::Value,
    /// Analysis production time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub created_at: UtcTimestamp,
    /// Storage insertion time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub stored_at: UtcTimestamp,
}

/// Append-preserved canonical finding-triage transition.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct StoredFindingTriageTransition {
    /// Storage row identity.
    pub id: Uuid,
    /// Parent tracked finding.
    pub tracked_finding_id: Uuid,
    /// Deterministic transition identity.
    pub transition_identity: String,
    /// Versioned transition schema.
    pub transition_schema: String,
    /// One-based causal position.
    pub sequence: i32,
    /// Previous state, absent only for sequence one.
    pub from_state: Option<String>,
    /// State after the transition.
    pub to_state: String,
    /// Human or system actor class.
    pub actor_kind: String,
    /// Redacted actor identity.
    pub actor_identity: String,
    /// Complete canonical transition.
    pub raw_transition: serde_json::Value,
    /// Trusted transition observation time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub observed_at: UtcTimestamp,
    /// Storage insertion time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub stored_at: UtcTimestamp,
}

/// Append-preserved canonical correlation decision.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct StoredFindingCorrelationDecision {
    /// Storage row identity.
    pub id: Uuid,
    /// Parent tracked finding.
    pub tracked_finding_id: Uuid,
    /// Deterministic decision identity.
    pub decision_identity: String,
    /// Versioned decision schema.
    pub decision_schema: String,
    /// Human or system actor class.
    pub actor_kind: String,
    /// Redacted actor identity.
    pub actor_identity: String,
    /// Complete canonical decision.
    pub raw_decision: serde_json::Value,
    /// Trusted decision time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub created_at: UtcTimestamp,
    /// Storage insertion time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub stored_at: UtcTimestamp,
}

/// Append-preserved project-scoped finding suppression.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct StoredFindingSuppression {
    /// Storage row identity.
    pub id: Uuid,
    /// Owning project.
    pub project_id: Uuid,
    /// Finding from which this exact scope was created.
    pub origin_finding_id: Uuid,
    /// Deterministic suppression identity.
    pub suppression_identity: String,
    /// Versioned suppression schema.
    pub suppression_schema: String,
    /// Closed scope shape.
    pub scope_kind: String,
    /// Stable finding identity for finding scope.
    pub finding_identity: Option<String>,
    /// Exact scanner/rule/config identity for rule scopes.
    pub rule_identity: Option<String>,
    /// Exact canonical affected-location identity for target scopes.
    pub target_identity: Option<String>,
    /// Human or system actor class.
    pub actor_kind: String,
    /// Redacted actor identity.
    pub actor_identity: String,
    /// Complete canonical suppression.
    pub raw_suppression: serde_json::Value,
    /// Trusted creation time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub created_at: UtcTimestamp,
    /// Optional hard expiry.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub expires_at: Option<UtcTimestamp>,
    /// Optional mandatory review boundary.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub review_at: Option<UtcTimestamp>,
    /// Storage insertion time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub stored_at: UtcTimestamp,
}

/// Project-scoped canonical attack-path snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct StoredAttackPath {
    /// Storage row identifier.
    pub id: Uuid,
    /// Owning project.
    pub project_id: Uuid,
    /// Stable attack-path identity.
    pub path_identity: String,
    /// Versioned path record schema.
    pub path_schema: String,
    /// Versioned path identity schema.
    pub identity_schema: String,
    /// Current evidence-supported state.
    pub current_state: String,
    /// Lossless canonical path snapshot.
    pub raw_path: serde_json::Value,
    /// First storage time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub created_at: UtcTimestamp,
    /// Most recent snapshot update.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub updated_at: UtcTimestamp,
}

/// Append-preserved attack-path transition.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct StoredAttackPathTransition {
    /// Storage row identifier.
    pub id: Uuid,
    /// Parent attack-path row.
    pub attack_path_id: Uuid,
    /// Deterministic transition identity.
    pub transition_identity: String,
    /// Versioned transition schema.
    pub transition_schema: String,
    /// Lossless transition record.
    pub raw_transition: serde_json::Value,
    /// Scanner or verification observation time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub observed_at: UtcTimestamp,
    /// Storage insertion time.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub stored_at: UtcTimestamp,
}

/// Vulnerability lifecycle status.
///
/// Tracks the progression of a finding from initial detection
/// through acknowledgement, resolution, and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VulnStatus {
    /// Newly detected, not yet reviewed.
    New,
    /// Reviewed and acknowledged as a real issue.
    Acknowledged,
    /// Determined to be a false positive.
    FalsePositive,
    /// Known issue, deliberately not fixing (with rationale).
    WontFix,
    /// Risk accepted — real issue but mitigated by other controls.
    AcceptedRisk,
    /// Fix has been applied.
    Remediated,
    /// Fix verified by a subsequent scan.
    Verified,
}

impl VulnStatus {
    /// Convert from a database string value.
    ///
    /// Returns `None` for unrecognized values.
    #[must_use]
    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "new" => Some(Self::New),
            "acknowledged" => Some(Self::Acknowledged),
            "false_positive" => Some(Self::FalsePositive),
            "wont_fix" => Some(Self::WontFix),
            "accepted_risk" => Some(Self::AcceptedRisk),
            "remediated" => Some(Self::Remediated),
            "verified" => Some(Self::Verified),
            _ => None,
        }
    }

    /// Convert to the database string representation.
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Acknowledged => "acknowledged",
            Self::FalsePositive => "false_positive",
            Self::WontFix => "wont_fix",
            Self::AcceptedRisk => "accepted_risk",
            Self::Remediated => "remediated",
            Self::Verified => "verified",
        }
    }
}

impl fmt::Display for VulnStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_db_str())
    }
}

/// A recurring scan schedule for a project.
///
/// Defines a target URL, scan profile, and cron expression for
/// automated recurring scans. Schedules are triggered explicitly
/// via `schedule run-due` CLI or `run-due-scans` MCP tool.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ScanSchedule {
    /// Unique schedule identifier.
    pub id: Uuid,
    /// The project this schedule belongs to.
    pub project_id: Uuid,
    /// Target URL to scan.
    pub target_url: String,
    /// Scan profile (quick, standard, thorough).
    pub profile: String,
    /// Cron expression defining the recurrence pattern.
    pub cron_expression: String,
    /// Exact engagement that authorized schedule creation.
    ///
    /// Legacy rows created before the authorization boundary was introduced
    /// contain `None` and are denied at execution until recreated.
    pub engagement_snapshot: Option<serde_json::Value>,
    /// Whether this schedule is active.
    pub enabled: bool,
    /// When this schedule was last executed.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub last_run: Option<UtcTimestamp>,
    /// When this schedule should next execute.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub next_run: UtcTimestamp,
    /// When this schedule was created.
    #[sqlx(try_from = "timestamp::PgTimestamp")]
    pub created_at: UtcTimestamp,
}

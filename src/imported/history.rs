//! Reconcile a bounded, host-supplied Daybreak history with the saved finding page.
//! Repository-wide run counts are separate from the exact revision under review.
use super::{hex, ReviewResult, Scope};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collection {
    repository: String,
    revision: String,
    repository_id_sha256: String,
    history_sha256: String,
    findings_sha256: String,
    findings_total: usize,
    outside_revision: usize,
    #[serde(deserialize_with = "super::projection::nullable")]
    next_cursor: Option<String>,
    repository_scans: Vec<Run>,
    commit_scans: Vec<Run>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    id_sha256: String,
    revision: String,
    status: Status,
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Completed,
    Queued,
    Running,
    Failed,
    Canceled,
    Unknown,
}

#[derive(Serialize)]
struct Entry {
    kind: &'static str,
    revision: String,
    status: Status,
}

#[derive(Serialize)]
pub struct RunSummary {
    repository_id_sha256: String,
    history_sha256: String,
    findings_sha256: String,
    findings_total: usize,
    outside_revision: usize,
    runs: BTreeMap<String, Entry>,
    matching: usize,
    completed: usize,
    pub state: &'static str,
}

impl Collection {
    pub fn reconcile(self, scope: &Scope, cases: usize) -> ReviewResult<RunSummary> {
        if self.repository != scope.repository || self.revision != scope.revision {
            return Err("history outside review scope");
        }
        if self.next_cursor.is_some()
            || self.repository_scans.len() + self.commit_scans.len() > 256
            || self.findings_total.checked_sub(self.outside_revision) != Some(cases)
            || [&self.repository_id_sha256, &self.history_sha256, &self.findings_sha256]
                .iter()
                .any(|s| !hex(s, 64))
        {
            return Err("incomplete history or findings reconciliation");
        }
        let mut matching = 0;
        let mut completed = 0;
        let mut pending = false;
        let mut runs = BTreeMap::new();
        for (kind, rows) in
            [("repository_scan", self.repository_scans), ("commit_scan", self.commit_scans)]
        {
            for Run { id_sha256, revision, status } in rows {
                if !hex(&id_sha256, 64) || !hex(&revision, 40) || runs.contains_key(&id_sha256) {
                    return Err("invalid or duplicate history record");
                }
                if revision == scope.revision {
                    matching += 1;
                    completed += usize::from(status == Status::Completed);
                    pending |= matches!(status, Status::Running | Status::Queued | Status::Unknown);
                }
                runs.insert(id_sha256, Entry { kind, revision, status });
            }
        }
        let state = if runs.is_empty() {
            "no_visible_runs"
        } else if matching == 0 {
            "no_matching_revision"
        } else if pending {
            "pending_or_unknown"
        } else if completed == 0 {
            "no_completed_run"
        } else if completed < matching {
            "mixed_results"
        } else {
            "completed_runs"
        };
        Ok(RunSummary {
            repository_id_sha256: self.repository_id_sha256,
            history_sha256: self.history_sha256,
            findings_sha256: self.findings_sha256,
            findings_total: self.findings_total,
            outside_revision: self.outside_revision,
            runs,
            matching,
            completed,
            state,
        })
    }
}

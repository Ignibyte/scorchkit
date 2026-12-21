//! Authenticated, named review revisions over encrypted cell inputs.
mod guidance;
mod history;
mod inventory;
mod render;

use super::{denied, internal, TeamSession};
use crate::engine::policy::{Capability, EffectClass};
use crate::review::{Decision, Inventory, Outcome, Review, Stage};
use crate::UtcTimestamp;
use scorchkit_control::{ControlErrorCodeV1, ControlErrorV1, TeamAuditOutcomeV1, TeamPermissionV1};
use scorchkit_core::{observation::redact_text, sha256_hex};
use serde::{Deserialize, Serialize};
use toml::from_str as parse_toml;
use uuid::Uuid;

type Result<T> = std::result::Result<T, ControlErrorV1>;
const SCHEMA: &str = "scorchkit.managed-review/v1";

fn invalid() -> ControlErrorV1 {
    ControlErrorV1::new(ControlErrorCodeV1::InvalidRequest, "invalid review request")
}
fn missing() -> ControlErrorV1 {
    ControlErrorV1::new(ControlErrorCodeV1::NotFound, "review or retained input unavailable")
}
fn corrupt() -> ControlErrorV1 {
    ControlErrorV1::new(
        ControlErrorCodeV1::CanonicalProjectionMismatch,
        "review history could not be verified",
    )
}
fn conflict() -> ControlErrorV1 {
    ControlErrorV1::new(ControlErrorCodeV1::Conflict, "read the current review before editing")
}

fn clean(value: &str) -> Result<String> {
    let text = redact_text(value);
    let text: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let text = redact_text(&text.split_whitespace().collect::<Vec<_>>().join(" "));
    if text.is_empty() || text.len() > 512 || redact_text(&text) != text {
        return Err(invalid());
    }
    Ok(text)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}
fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Requests carry no caller-supplied principal or grants.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequest {
    /// Lowercase project-local name.
    pub name: String,
    /// Exact run identity on edits. Optional on reads.
    pub run_id: Option<String>,
    /// Accepted parent on edits or requested revision on reads.
    pub revision: Option<u32>,
    /// Public request. Observations and internal events are never accepted here.
    pub action: ReviewAction,
}

/// Only the original encrypted report or evidence object can supply a review input.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReviewAction {
    /// Read a named or pinned snapshot.
    Show,
    /// Bind the purpose to one artifact. A follow-up needs its own authorization.
    Open {
        /// Human question, independently labeled from the completion criterion.
        objective: String,
        /// Cell-owned SHA-256 object ID.
        artifact: String,
        /// Single permitted module.
        module: Inventory,
        /// Optional prior run with a recorded follow-up.
        linked_run: Option<String>,
    },
    /// Request one module. The service checks the current stage and exact identifier.
    Select {
        /// Stable module ID.
        module: String,
    },
    /// Collect the selected inventory. The artifact never comes from the caller here.
    Collect {
        /// Expected immutable revision.
        revision: String,
    },
    /// Record that the selected step could not be performed.
    Gap {
        /// Explanation of missing evidence.
        reason: String,
    },
    /// Agent interpretation, separate from host-observed results.
    Evaluate {
        /// Exact citation or absent for a gap.
        citation: Option<String>,
        /// Explanation of the conclusion.
        assessment: String,
    },
    /// Try a different approach within the same limits.
    Detour {
        /// Why the previous result was insufficient.
        reason: String,
    },
    /// Record a request requiring a new run.
    FollowUp {
        /// Why the current review cannot handle this request.
        reason: String,
    },
    /// Resolve the goal or record interruption.
    Close {
        /// Final disposition.
        outcome: Outcome,
        /// Justification.
        reason: String,
    },
    /// Reopen a proven question with a previously unused observation.
    Reopen {
        /// Reason to reconsider.
        reason: String,
        /// Exact finding parent.
        finding: Uuid,
        /// Source scan.
        scan: Uuid,
        /// Individual observation.
        observation: Uuid,
        /// Canonical evidence digest.
        identity: String,
    },
}

impl ReviewAction {
    fn normalize(&mut self) -> Result<()> {
        match self {
            Self::Open { objective, artifact, linked_run, .. } => {
                if !digest(artifact) || linked_run.as_deref().is_some_and(|s| !digest(s)) {
                    return Err(invalid());
                }
                *objective = clean(objective)?;
            }
            Self::Select { module } if !valid_name(module) => return Err(invalid()),
            Self::Collect { revision } if !digest(revision) => return Err(invalid()),
            Self::Evaluate { assessment, citation } => {
                if citation.as_deref().is_some_and(|s| !digest(s)) {
                    return Err(invalid());
                }
                *assessment = clean(assessment)?;
            }
            Self::Reopen { identity, .. } if !digest(identity) => return Err(invalid()),
            Self::Gap { reason }
            | Self::Detour { reason }
            | Self::Close { reason, .. }
            | Self::FollowUp { reason }
            | Self::Reopen { reason, .. } => *reason = clean(reason)?,
            _ => {}
        }
        Ok(())
    }

    const fn label(&self) -> &'static str {
        match self {
            Self::Show => "show",
            Self::Open { .. } => "open",
            Self::Select { .. } => "select",
            Self::Collect { .. } => "collect",
            Self::Gap { .. } => "gap",
            Self::Evaluate { .. } => "evaluate",
            Self::Detour { .. } => "detour",
            Self::FollowUp { .. } => "follow_up",
            Self::Close { .. } => "close",
            Self::Reopen { .. } => "reopen",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Event {
    schema: String,
    name: String,
    project: Uuid,
    engagement: Uuid,
    run_id: String,
    actor: String,
    at: UtcTimestamp,
    expires: UtcTimestamp,
    sequence: u32,
    parent: u32,
    revision: u32,
    previous: String,
    before: Option<Stage>,
    after: Stage,
    request: String,
    action: Option<ReviewAction>,
    observed: Option<inventory::Count>,
    denial: Option<String>,
    binding: String,
}

/// A checked snapshot plus an ordered, redacted timeline.
#[derive(Debug, Serialize)]
pub struct ReviewResponse {
    schema: &'static str,
    /// Immutable name within the project.
    pub name: String,
    /// Pass this revision and run ID back with the next edit.
    pub revision: u32,
    /// Current ledger and task binding.
    pub review: Review,
    events: Vec<Event>,
    /// Requests available under the current grants and state.
    pub eligible: Vec<&'static str>,
    /// Valid values for the close action. An unresolved attempt cannot establish success.
    pub close_outcomes: Vec<Outcome>,
    /// Formats and installation hints. No execution is granted by discovery.
    pub modules: serde_json::Value,
}

impl ReviewResponse {
    fn new(name: String, review: Review, events: Vec<Event>, can_edit: bool) -> Result<Self> {
        let revision = events.last().ok_or_else(corrupt)?.revision;
        let mut eligible = vec!["show"];
        let mut close_outcomes = vec![];
        if can_edit {
            match review.stage {
                Stage::Select => eligible.push("select"),
                Stage::Collect => eligible.extend(["collect", "gap"]),
                Stage::Evaluate => eligible.extend(["evaluate", "detour"]),
                Stage::Decide => {
                    eligible.push("detour");
                    close_outcomes.push(Outcome::Unmet);
                    if review.citation.is_some() {
                        close_outcomes.push(Outcome::Achieved);
                    }
                }
                Stage::Closed if review.outcome == Some(Outcome::Achieved) => {
                    eligible.push("reopen");
                }
                Stage::Closed => {}
            }
            if review.stage != Stage::Closed {
                eligible.extend(["follow_up", "close"]);
                close_outcomes.push(Outcome::Interrupted);
            }
        }
        Ok(Self {
            schema: SCHEMA,
            name,
            revision,
            review,
            events,
            eligible,
            close_outcomes,
            modules: guidance::guidance(),
        })
    }
}

impl TeamSession {
    /// Read or advance a review in this authenticated cell.
    ///
    /// # Errors
    /// Rejects unavailable, foreign, denied, conflicting or unverifiable records.
    pub async fn review(&self, request_id: Uuid, request: ReviewRequest) -> Result<ReviewResponse> {
        self.bound_review(request_id, request, None).await
    }

    pub(crate) async fn bound_review(
        &self,
        request_id: Uuid,
        mut request: ReviewRequest,
        bound: Option<(&str, Option<Inventory>)>,
    ) -> Result<ReviewResponse> {
        self.cell.admit_request(request_id).await?;
        self.cell.verify_identity().await?;
        let read = matches!(request.action, ReviewAction::Show);
        let permission =
            if read { TeamPermissionV1::ReadObject } else { TeamPermissionV1::WriteObject };
        let effect = if read { EffectClass::Passive } else { EffectClass::ActiveSafe };
        let action = if read { "review.read" } else { "review.edit" };
        if !self.principal.role.allows_team(permission)
            || !self.cell.objects.permits_review(Capability::LocalState, effect)
        {
            self.audit(request_id, action, TeamAuditOutcomeV1::Denied).await?;
            return Err(denied("review access is unavailable"));
        }
        if !read {
            self.audit(request_id, action, TeamAuditOutcomeV1::Pending).await?;
        }
        let mut result = self.process_review(&mut request, bound).await;
        if let Ok(report) = &mut result {
            if report.events.len() >= self.cell.objects.event_limit() {
                report.eligible.retain(|action| *action == "show");
                report.close_outcomes.clear();
            }
        }
        let outcome = match &result {
            Ok(_) => TeamAuditOutcomeV1::Succeeded,
            Err(e)
                if matches!(
                    e.code,
                    ControlErrorCodeV1::Internal
                        | ControlErrorCodeV1::StorageUnavailable
                        | ControlErrorCodeV1::CanonicalProjectionMismatch
                ) =>
            {
                TeamAuditOutcomeV1::Failed
            }
            Err(_) => TeamAuditOutcomeV1::Denied,
        };
        self.audit(request_id, action, outcome).await?;
        result
    }

    async fn process_review(
        &self,
        request: &mut ReviewRequest,
        bound: Option<(&str, Option<Inventory>)>,
    ) -> Result<ReviewResponse> {
        if !valid_name(&request.name) || request.run_id.as_deref().is_some_and(|id| !digest(id)) {
            return Err(invalid());
        }
        request.action.normalize()?;
        // One hard cell has one leased service. Serialize competing connections before
        // reading the parent, then publish a single immutable SQL row atomically.
        let _guard = self.cell.reviews.lock().await;
        let events = self.load_events(&request.name).await?;
        if let Some((expected, pin)) = bound {
            let opening = events.first().and_then(|e| e.action.as_ref()).unwrap_or(&request.action);
            if !matches!(opening, ReviewAction::Open{artifact,module,..}
                if artifact == expected && pin.is_none_or(|allowed| allowed == *module))
            {
                return Err(denied("input or module differs from the managed session"));
            }
        }
        if events.is_empty() {
            return self.open_review(request).await;
        }
        self.resume_review(request, events).await
    }

    /// Describe the fixed, passive inventory modules without starting any tool.
    ///
    /// # Errors
    /// Fails if admission, authorization or the audit journal is unavailable.
    pub async fn review_catalog(&self) -> Result<serde_json::Value> {
        self.bound_catalog(None).await
    }

    pub(crate) async fn bound_catalog(&self, pin: Option<Inventory>) -> Result<serde_json::Value> {
        self.team_effect(Uuid::new_v4(), "review.catalog", TeamPermissionV1::ReadObject, async {
            if !self.cell.objects.permits_review(Capability::LocalState, EffectClass::Passive) {
                return Err(crate::engine::error::ScorchError::Config("review unavailable".into()));
            }
            let allowed = Inventory::ALL
                .into_iter()
                .filter(|module| {
                    pin.is_none_or(|required| required == *module) && self.can_edit(*module)
                })
                .map(Inventory::id)
                .collect::<Vec<_>>();
            Ok(serde_json::json!({
                "schema":SCHEMA,
                "available":allowed,
                "pinned_module":pin,
                "modules":guidance::guidance()
            }))
        })
        .await
    }

    fn can_edit(&self, module: Inventory) -> bool {
        self.principal.role.allows_team(TeamPermissionV1::WriteObject)
            && self.cell.objects.permits_review(Capability::LocalState, EffectClass::ActiveSafe)
            && self.permits(module)
    }

    fn permits(&self, module: Inventory) -> bool {
        self.cell.objects.permits_review(module.capability(), EffectClass::Passive)
    }
}

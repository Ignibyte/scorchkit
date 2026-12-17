//! Review decisions over a single immutable input. No stored grant or executable handle.

use super::{
    compile_exploration_ledger, normalized_text, ExplorationCoverageEntry,
    ExplorationCoverageOutcome, ExplorationCoverageRequirement, ExplorationEdge, ExplorationGoal,
    ExplorationGoalState, ExplorationHint, ExplorationHintSource, ExplorationHypothesis,
    ExplorationHypothesisState as Question, ExplorationHypothesisTransition as Change,
    ExplorationLedger, ExplorationLedgerInput, ExplorationNode as Node,
    ExplorationReference as Reference, ExplorationReferenceKind as Kind, ExplorationRelation,
    ExplorationRunState, ExplorationValidationError as Invalid, InvestigationPurpose,
    InvestigationRun, InvestigationTask,
};
use scorchkit_policy::policy::{Capability, EffectClass};
use serde::{Deserialize, Serialize};

/// Built-in review modules. An installed executable never adds an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Inventory {
    /// Read package rows from an immutable lockfile.
    CargoLock,
    /// Count entries in a supplied bill of materials.
    CycloneDx,
    /// Count installation paths in a retained npm lockfile.
    NpmLock,
    /// Count package records in an imported SPDX JSON document.
    Spdx,
}

impl Inventory {
    /// Stable citation for a saved inventory count. This digest alone cannot prove an observation.
    #[must_use]
    pub fn citation(self, artifact: &str, packages: usize) -> String {
        crate::sha256_hex(format!("inventory/v1:{}:{artifact}:{packages}", self.id()).as_bytes())
    }
    /// Ordered list for discovery. Every member still requires a current grant.
    pub const ALL: [Self; 4] = [Self::CargoLock, Self::CycloneDx, Self::NpmLock, Self::Spdx];

    /// The criterion is also part of the persisted run binding.
    #[must_use]
    pub const fn objective(self) -> &'static str {
        match self {
            Self::CargoLock => "Count package entries in the retained Cargo.lock",
            Self::CycloneDx => "Count top-level components in the imported bill of materials",
            Self::NpmLock => "Count installation paths in the retained npm lockfile",
            Self::Spdx => "Count package records in the imported SPDX document",
        }
    }

    /// Exact module identifier used in work selection.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::CargoLock => "cargo_lock",
            Self::CycloneDx => "cyclone_dx",
            Self::NpmLock => "npm_lock",
            Self::Spdx => "spdx",
        }
    }

    /// Additional grant for inspecting the input, independent of local storage.
    #[must_use]
    pub const fn capability(self) -> Capability {
        match self {
            Self::CargoLock | Self::NpmLock => Capability::CodeScan,
            Self::CycloneDx | Self::Spdx => Capability::LocalState,
        }
    }
}

/// A stable point in a managed review.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Choose work for the declared purpose.
    Select,
    /// Read the selected input or record the gap.
    Collect,
    /// Attribute an assessment to the current result.
    Evaluate,
    /// Resolve the goal or explain a detour.
    Decide,
    /// Only newly supported questions can reopen.
    Closed,
}

/// How this review ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The exact inventory was read and cited.
    Achieved,
    /// The available material was insufficient.
    Unmet,
    /// Work stopped before a decision.
    Interrupted,
}

/// Current review projection. Construction and transitions go through the ledger.
#[derive(Clone, Debug, Serialize)]
pub struct Review {
    /// Verified binding for this revision.
    pub run: InvestigationRun,
    /// Canonical questions and decision evidence.
    pub ledger: ExplorationLedger,
    /// Immutable work limit.
    pub module: Inventory,
    /// Strongest supported effect against the input.
    pub effect: EffectClass,
    /// Current stage.
    pub stage: Stage,
    /// Identity of the latest in-scope result.
    pub citation: Option<String>,
    /// Unresolved attempt for the current question.
    pub gap: Option<String>,
    /// Outcome when closed.
    pub outcome: Option<Outcome>,
}

/// Decisions made by the trusted service after checking the actor, input and grants.
#[derive(Debug)]
pub enum Decision<'a> {
    /// Choose one explicitly supported operation.
    Select(&'a str),
    /// Cite a result observed by the host.
    Observed(&'a str),
    /// Retain a failed or skipped attempt.
    Gap(&'a str),
    /// Assess the current result or acknowledge the recorded gap.
    Evaluate(Option<&'a str>),
    /// Return to selection without changing purpose.
    Detour(&'a str),
    /// Resolve the current question.
    Close(Outcome, &'a str),
    /// Reopen with a fresh, ownership-checked observation.
    Reopen(&'a str, &'a str),
}

impl Review {
    /// Bind one review to the content digest of a local snapshot.
    ///
    /// # Errors
    /// Rejects malformed identities, an invalid digest or an empty objective.
    pub fn open(
        run_id: String,
        engagement_id: String,
        artifact: &str,
        objective: &str,
        module: Inventory,
    ) -> Result<Self, Invalid> {
        if artifact.len() != 64
            || !artifact.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(Invalid::Value);
        }
        let criterion = format!("Verify the package count in {} revision {artifact}", module.id());
        let ledger = compile_exploration_ledger(ExplorationLedgerInput {
            run_state: ExplorationRunState::Running,
            nodes: vec![
                Node::Goal(ExplorationGoal {
                    id: "goal".into(),
                    // Only the narrow, machine-verifiable objective can be proven.
                    statement: module.objective().into(),
                    state: ExplorationGoalState::Open,
                    proof: vec![],
                }),
                Node::Hint(ExplorationHint {
                    id: "request".into(),
                    goal_id: "goal".into(),
                    text: normalized_text(objective)?,
                    source: ExplorationHintSource::HostAnalysis,
                    references: vec![],
                }),
                Node::Hypothesis(ExplorationHypothesis {
                    id: "question".into(),
                    goal_id: "goal".into(),
                    statement: criterion.clone(),
                    state: Question::Open,
                    transitions: vec![Change {
                        sequence: 0,
                        from: None,
                        to: Question::Open,
                        reason: "Review opened".into(),
                        references: vec![],
                    }],
                }),
            ],
            edges: vec![
                ExplorationEdge {
                    from: "request".into(),
                    relation: ExplorationRelation::Suggests,
                    to: "goal".into(),
                },
                ExplorationEdge {
                    from: "goal".into(),
                    relation: ExplorationRelation::Spawns,
                    to: "question".into(),
                },
            ],
            coverage_requirements: vec![ExplorationCoverageRequirement {
                surface: artifact.into(),
                risk_area: "package inventory".into(),
            }],
            coverage_entries: vec![],
        })?;
        let run = InvestigationRun::start(
            InvestigationTask {
                run_id,
                engagement_id,
                target_id: artifact.into(),
                primary_goal_id: "goal".into(),
                completion_criteria: criterion,
                purpose: match module {
                    Inventory::CargoLock | Inventory::NpmLock => {
                        InvestigationPurpose::SourceReview { revision: artifact.into() }
                    }
                    Inventory::CycloneDx | Inventory::Spdx => InvestigationPurpose::InventoryReview,
                },
            },
            &ledger,
        )?;
        Ok(Self {
            run,
            ledger,
            module,
            effect: EffectClass::Passive,
            stage: Stage::Select,
            citation: None,
            gap: None,
            outcome: None,
        })
    }

    /// Apply a transition atomically. The service must check authorization independently.
    ///
    /// # Errors
    /// Rejects skipped stages, reused citations, missing proof and unsupported work.
    pub fn apply(&mut self, step: Decision<'_>) -> Result<(), Invalid> {
        self.stage = match (self.stage, step) {
            (Stage::Select, Decision::Select(id)) if id == self.module.id() => Stage::Collect,
            (Stage::Collect, Decision::Observed(id)) => {
                self.citation = Some(super::normalized_id(id)?);
                self.gap = None;
                Stage::Evaluate
            }
            (Stage::Collect, Decision::Gap(reason)) => {
                self.gap = Some(normalized_text(reason)?);
                self.citation = None;
                Stage::Evaluate
            }
            (Stage::Evaluate, Decision::Evaluate(id)) if id == self.citation.as_deref() => {
                Stage::Decide
            }
            (Stage::Decide | Stage::Evaluate, Decision::Detour(reason)) => {
                normalized_text(reason)?;
                self.citation = None;
                Stage::Select
            }
            (stage, Decision::Close(outcome, reason))
                if stage != Stage::Closed
                    && (outcome == Outcome::Interrupted || stage == Stage::Decide) =>
            {
                let reason = normalized_text(reason)?;
                if outcome == Outcome::Achieved {
                    let identity = self.citation.clone().ok_or(Invalid::History)?;
                    self.update_question(
                        Question::Closed,
                        &Reference { kind: Kind::ModuleOutcome, identity },
                        &reason,
                    )?;
                } else {
                    let mut edit = self.ledger.begin_revision()?;
                    edit.input.run_state = if outcome == Outcome::Interrupted {
                        ExplorationRunState::Cancelled
                    } else {
                        ExplorationRunState::Failed
                    };
                    edit.input.coverage_entries = vec![ExplorationCoverageEntry {
                        surface: self.run.task().target_id.clone(),
                        risk_area: "package inventory".into(),
                        outcome: ExplorationCoverageOutcome::NeedsFollowUp,
                        references: vec![],
                        reason: Some(reason.clone()),
                    }];
                    let next = edit.finish()?;
                    self.run = self.run.advance(&self.ledger, &next)?;
                    self.ledger = next;
                    self.gap = Some(reason);
                }
                self.outcome = Some(outcome);
                Stage::Closed
            }
            (Stage::Closed, Decision::Reopen(id, reason)) => {
                self.update_question(
                    Question::Open,
                    &Reference { kind: Kind::Evidence, identity: super::normalized_id(id)? },
                    &normalized_text(reason)?,
                )?;
                self.outcome = None;
                self.citation = None;
                self.gap = None;
                Stage::Select
            }
            _ => return Err(Invalid::History),
        };
        Ok(())
    }

    fn update_question(
        &mut self,
        to: Question,
        proof: &Reference,
        reason: &str,
    ) -> Result<(), Invalid> {
        let mut edit = self.ledger.begin_revision()?;
        edit.input.coverage_entries.clear();
        edit.input.run_state = if to == Question::Closed {
            edit.input.coverage_entries.push(ExplorationCoverageEntry {
                surface: self.run.task().target_id.clone(),
                risk_area: "package inventory".into(),
                outcome: ExplorationCoverageOutcome::Reported,
                references: vec![proof.clone()],
                reason: Some(reason.to_owned()),
            });
            ExplorationRunState::Succeeded
        } else {
            ExplorationRunState::Running
        };
        for node in &mut edit.input.nodes {
            if let Node::Hypothesis(question) = node {
                question.transitions.push(Change {
                    sequence: u32::try_from(question.transitions.len())
                        .map_err(|_| Invalid::Limit)?,
                    from: Some(question.state),
                    to,
                    reason: reason.to_owned(),
                    references: vec![proof.clone()],
                });
                question.state = to;
            }
            if let Node::Goal(goal) = node {
                if to == Question::Closed {
                    goal.state = ExplorationGoalState::Proven;
                    goal.proof = vec![proof.clone()];
                } else {
                    goal.state = ExplorationGoalState::Open;
                    goal.proof.clear();
                }
            }
        }
        let next = edit.finish()?;
        self.run = self.run.advance(&self.ledger, &next)?;
        self.ledger = next;
        Ok(())
    }
}

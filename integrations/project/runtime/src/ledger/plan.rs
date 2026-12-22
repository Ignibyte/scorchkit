//! Inert release questions. Planning cannot start a process or grant a capability.
use super::{hex, Result};
use scorchkit_core::{exploration::review::Inventory, observation::redact_text};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    schema: String,
    pub project: String,
    pub revision: String,
    pub policy: String,
    pub subject: String,
    pub goal: String,
    pub limit: u32,
    pub seconds: i64,
    pub questions: Vec<Question>,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Question {
    pub id: String,
    pub criterion: Criterion,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Criterion {
    Sbom(super::examine::sbom::Pins),
    Provenance(super::examine::provenance::Pins),
    Reports(super::examine::reports::Pins),
    Configuration(super::examine::configuration::Pins),
    Certificates(super::examine::certificates::Pins),
    Controls(super::examine::controls::Pins),
    Recheck(super::examine::recheck::Pins),
    Build(super::examine::build::Pins),
    InventoryCount { format: Inventory, sha256: Option<String> },
    Tenant {},
    Session {},
    Audit {},
}

impl Criterion {
    pub fn input(&self) -> Option<(Inventory, &str)> {
        if let Self::InventoryCount { format, sha256: Some(sha) } = self {
            Some((*format, sha))
        } else {
            None
        }
    }
    pub fn gap(&self) -> Option<&'static str> {
        match self {
            Self::InventoryCount { sha256: None, .. } => Some("missing_inventory"),
            Self::InventoryCount { .. }
            | Self::Sbom(_)
            | Self::Provenance(_)
            | Self::Reports(_)
            | Self::Configuration(_)
            | Self::Certificates(_)
            | Self::Controls(_)
            | Self::Recheck(_)
            | Self::Build(_) => None,
            Self::Tenant {} => Some("missing_tenant_control"),
            Self::Session {} => Some("missing_session_control"),
            Self::Audit {} => Some("missing_audit_control"),
        }
    }
}

fn label(value: &str) -> bool {
    (1..=48).contains(&value.len())
        && value.split('-').all(|part| {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
        && redact_text(value) == value
}

impl Plan {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 16384 {
            return Err("plan too large".into());
        }
        let raw: serde_json::Value = serde_json::from_slice(bytes)?;
        if !raw.is_object()
            || !raw["questions"]
                .as_array()
                .is_some_and(|qs| qs.iter().all(|q| q.is_object() && q["criterion"].is_object()))
        {
            return Err("expected plan object".into());
        }
        let mut plan: Self = serde_json::from_slice(bytes)?;
        plan.questions.sort_by(|a, b| a.id.cmp(&b.id));
        for question in &mut plan.questions {
            question.depends_on.sort();
        }
        plan.validate()?;
        Ok(plan)
    }
    pub fn validate(&self) -> Result<()> {
        if self.schema != "scorchkit.release-review/v1"
            || !hex(&self.project, 32)
            || !hex(&self.revision, 64)
            || !label(&self.goal)
            || !(1..=32).contains(&self.limit)
            || !(1..=86400).contains(&self.seconds)
            || !(1..=32).contains(&self.questions.len())
        {
            return Err("invalid plan".into());
        }
        for (i, q) in self.questions.iter().enumerate() {
            if !label(&q.id)
                || self.questions[..i]
                    .iter()
                    .any(|prior| prior.id >= q.id || prior.criterion == q.criterion
                    || matches!((&prior.criterion,&q.criterion), (Criterion::Recheck(a),Criterion::Recheck(b)) if a.case_id==b.case_id)
                    || matches!((&prior.criterion,&q.criterion), (Criterion::Controls(a),Criterion::Controls(b)) if !a.compatible(b)))
                || matches!(&q.criterion,Criterion::Sbom(pins) if !pins.valid())
                || matches!(&q.criterion,Criterion::Provenance(pins) if !pins.valid())
                || matches!(&q.criterion,Criterion::Reports(pins) if !pins.valid())
                || matches!(&q.criterion,Criterion::Configuration(pins) if !pins.valid())
                || matches!(&q.criterion,Criterion::Certificates(pins) if !pins.valid())
                || matches!(&q.criterion,Criterion::Controls(pins) if !pins.valid())
                || matches!(&q.criterion,Criterion::Recheck(pins) if !pins.valid())
                || matches!(&q.criterion,Criterion::Build(pins) if !pins.valid())
                || q.criterion.input().is_some_and(|(_, sha)| !hex(sha, 64))
                || q.depends_on.len() > 16
                || q.depends_on.windows(2).any(|pair| pair[0] >= pair[1])
            {
                return Err("invalid question".into());
            }
        }
        let mut reached = BTreeSet::new();
        while reached.len() < self.questions.len() {
            let previous = reached.len();
            for q in &self.questions {
                if q.depends_on.iter().all(|d| reached.contains(d)) {
                    reached.insert(q.id.clone());
                }
            }
            if reached.len() == previous {
                return Err("cyclic or missing dependency".into());
            }
        }
        Ok(())
    }
    pub fn find(&self, id: &str) -> Result<&Question> {
        self.questions.iter().find(|q| q.id == id).ok_or_else(|| "unknown question".into())
    }
}

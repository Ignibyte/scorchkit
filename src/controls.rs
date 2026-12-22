//! Deterministic offline review of declared requirements. Inputs never authorize effects.

mod advisory;
mod coordinator;
mod evidence;
mod inputs;
pub mod issuer;
mod lineage;
mod notes;
mod panel;
mod privacy;
mod provenance;
mod remediation;
pub mod session;
pub mod status;

use super::signature;
use scorchkit_core::canonical_json_sha256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

use crate::imported::hex;
pub type Checked<T> = Result<T, &'static str>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Control {
    Tenant,
    Session,
    Audit,
    Build,
}

impl Control {
    const fn criterion(self) -> (&'static str, &'static str) {
        match self {
            Self::Tenant => (
                "Only policy-permitted tenant records are visible.",
                "Both allowed and denied cases at the reviewed revision.",
            ),
            Self::Session => (
                "Signed-out sessions cannot authorize protected actions.",
                "A session lifecycle check after sign-out.",
            ),
            Self::Audit => (
                "Each designated change produces an attributable event without secrets.",
                "Completeness, attribution and redaction checks.",
            ),
            Self::Build => (
                "The inventory belongs to the approved release.",
                "Build provenance binding inventory and release digests.",
            ),
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Exclusion {
    SingleTenant,
    Stateless,
    NoAdminChanges,
    NoRelease,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: Control,
    exclude: Option<Exclusion>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Purpose {
    ReleaseReview,
    ControlReview,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    CargoLock,
    NpmLock,
    Spdx,
    CycloneDx,
    EmptyFindings,
    Source,
    ControlTest,
    BuildProvenance,
    Other,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    kind: Kind,
    name: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    schema: Option<String>,
    project: Option<String>,
    policy_version: Option<u32>,
    engagement_id: Option<Uuid>,
    revision: Option<String>,
    purpose: Option<Purpose>,
    fixture: Option<bool>,
    url: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    controls: Vec<Rule>,
    #[serde(default)]
    artifacts: Vec<Artifact>,
    release_sha256: Option<String>,
    #[serde(default)]
    approved_producers: Vec<provenance::Producer>,
    #[serde(default)]
    checks: Vec<evidence::Check>,
    #[serde(default)]
    notes: Vec<notes::Note>,
    #[serde(default)]
    stops: Vec<session::Notice>,
    panel: Option<panel::Input>,
    remediation: Option<remediation::Input>,
    retention: Option<privacy::Inventory>,
    advisory_context: Option<advisory::Input>,
    #[serde(default)]
    counts: Vec<lineage::Count>,
    #[serde(default)]
    replacements: Vec<lineage::Replacement>,
}

#[derive(Serialize)]
struct Criterion {
    expected: &'static str,
    proof: &'static str,
    exclude: Option<Exclusion>,
}

#[derive(Serialize)]
struct Plan {
    schema: &'static str,
    project: String,
    engagement_id: Uuid,
    revision: String,
    fixture: bool,
    purpose: Purpose,
    policy_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    release_sha256: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    approved_producers: BTreeMap<String, provenance::Producer>,
    controls: BTreeMap<Control, Criterion>,
}

#[derive(Serialize)]
pub struct Report {
    #[serde(flatten)]
    snapshot: Snapshot,
    observations: provenance::Observations,
    #[serde(skip_serializing_if = "Option::is_none")]
    handoff: Option<panel::Handoff>,
    session: session::Status,
    workflow: coordinator::Workflow,
    #[serde(skip_serializing_if = "Option::is_none")]
    retention: Option<privacy::Preview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    advisory_context: Option<advisory::Context>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<HostReceipt>,
}

#[derive(Serialize)]
struct Snapshot {
    schema: &'static str,
    plan: Plan,
    plan_id: String,
    inputs: inputs::Matches,
    coverage: BTreeMap<Control, &'static str>,
    checks: BTreeMap<String, evidence::Assessment>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    revoked_producers: BTreeMap<String, Vec<String>>,
    commentary: notes::Commentary,
    #[serde(skip_serializing_if = "Option::is_none")]
    panel: Option<panel::Panel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remediation: Option<remediation::Review>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    counts: BTreeMap<String, lineage::Count>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    replacements: BTreeMap<String, lineage::Impact>,
}

fn label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && !matches!(value, "." | "..")
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn digest(value: &impl Serialize) -> Checked<String> {
    let document = serde_json::to_value(value).map_err(|_| "cannot encode control review")?;
    Ok(canonical_json_sha256(&document))
}

fn criteria(rules: Vec<Rule>) -> Checked<BTreeMap<Control, Criterion>> {
    if rules.is_empty() || rules.len() > 4 {
        return Err("expected one to four distinct controls");
    }
    let mut controls = BTreeMap::new();
    for rule in rules {
        if let Some(reason) = rule.exclude {
            if !matches!(
                (rule.id, reason),
                (Control::Tenant, Exclusion::SingleTenant)
                    | (Control::Session, Exclusion::Stateless)
                    | (Control::Audit, Exclusion::NoAdminChanges)
                    | (Control::Build, Exclusion::NoRelease)
            ) {
                return Err("invalid policy exclusion");
            }
        }
        let (expected, proof) = rule.id.criterion();
        if controls.insert(rule.id, Criterion { expected, proof, exclude: rule.exclude }).is_some()
        {
            return Err("duplicate control");
        }
    }
    Ok(controls)
}

pub fn review(
    req: Request,
    fixture: bool,
    expected: Option<&str>,
    issuer: Option<&str>,
    revoked: &[String],
) -> Checked<Report> {
    let project = req
        .project
        .filter(|p| p.split_once('/').is_some_and(|(a, b)| label(a) && label(b)))
        .ok_or("missing context: project (owner/name)")?;
    let policy_version =
        req.policy_version.filter(|v| *v > 0).ok_or("missing context: policy version")?;
    let engagement_id =
        req.engagement_id.filter(|id| !id.is_nil()).ok_or("missing context: engagement")?;
    let revision = req.revision.filter(|s| hex(s, 40)).ok_or("missing context: revision")?;
    let purpose = req.purpose.ok_or("missing context: purpose")?;
    if req.schema.as_deref() != Some("scorchkit.controls/v1")
        || req.fixture != Some(fixture)
        || req.url.is_some()
    {
        return Err("invalid control review schema, fixture or URL");
    }
    if req.artifacts.len() > 128
        || req.artifacts.iter().any(|a| !hex(&a.sha256, 64) || !label(&a.name))
    {
        return Err("invalid inventory descriptors");
    }
    if req.release_sha256.as_ref().is_some_and(|hash| !hex(hash, 64)) {
        return Err("invalid release digest");
    }
    let plan = Plan {
        release_sha256: req.release_sha256,
        approved_producers: provenance::approve(req.approved_producers)?,
        schema: "scorchkit.control-plan/v1",
        project,
        engagement_id,
        revision,
        fixture,
        purpose,
        policy_version,
        controls: criteria(req.controls)?,
    };
    let plan_id = digest(&plan)?;
    if expected.is_some_and(|pin| pin != plan_id) {
        return Err("review plan mismatch");
    }
    if !plan.approved_producers.is_empty() && !req.checks.is_empty() && expected.is_none() {
        return Err("producer checks require a pinned plan");
    }
    let mut coverage = plan
        .controls
        .iter()
        .map(|(id, c)| (*id, if c.exclude.is_some() { "excluded" } else { "unexamined" }))
        .collect();
    let inputs = inputs::match_records(&plan, req.artifacts)?;
    let checks = evidence::evaluate(&plan, &plan_id, &inputs, req.checks, issuer, &mut coverage)?;
    let revoked_producers = provenance::revocations(&plan, revoked, &checks, &mut coverage)?;
    let commentary = notes::collect(&plan, &plan_id, &inputs, req.notes)?;
    if expected.is_none() && req.remediation.as_ref().is_some_and(remediation::Input::needs_pin) {
        return Err("scoped repairs require a pinned plan");
    }
    let remediation = req
        .remediation
        .map(|input| remediation::replay(input, &plan, &plan_id, issuer))
        .transpose()?;
    let counts = lineage::counts(&inputs, req.counts)?;
    let replacements =
        lineage::changes(&inputs, req.replacements, &checks, &commentary, &mut coverage)?;
    let mut snapshot = Snapshot {
        panel: None,
        counts,
        replacements,
        remediation,
        schema: "scorchkit.control-report/v1",
        plan,
        plan_id,
        inputs,
        coverage,
        checks,
        revoked_producers,
        commentary,
    };
    if let Some(input) = req.panel {
        if !fixture && expected.is_none() {
            return Err("specialist review requires a pinned plan");
        }
        snapshot.panel = Some(panel::coordinate(&mut snapshot, input)?);
    }
    finish(snapshot, req.stops, req.advisory_context, req.retention)
}

// Host annotations can explain a priority or a hold. Neither participates in
// the signed case, evidence snapshot or deterministic scheduling decision.
fn finish(
    snapshot: Snapshot,
    stops: Vec<session::Notice>,
    context: Option<advisory::Input>,
    inventory: Option<privacy::Inventory>,
) -> Checked<Report> {
    let session = session::record(&snapshot, stops)?;
    let workflow = coordinator::coordinate(&snapshot, &session);
    let observations = provenance::observations(&snapshot);
    let handoff =
        snapshot.panel.as_ref().map(|p| p.handoff(&snapshot, observations.verified_controls));
    let advisory_context = context.map(|input| input.describe(&snapshot)).transpose()?;
    let mut retention = inventory.map(|input| input.preview(&snapshot)).transpose()?;
    if let Some(preview) = &mut retention {
        preview.refresh(&session, &workflow);
    }
    Ok(Report {
        snapshot,
        observations,
        handoff,
        session,
        workflow,
        retention,
        advisory_context,
        host: None,
    })
}

/// Local audit metadata is separate from the evidence snapshot.
#[derive(Serialize)]
pub struct HostReceipt {
    pub session_sha256: String,
    pub expires_at: u64,
    pub child_observed: bool,
    pub terminal: bool,
}

#[cfg(unix)]
impl Report {
    pub fn open_revision(&self) -> Checked<&str> {
        if self.session.state != "unfinished" {
            return Err("cannot combine explicit stops with a host binding");
        }
        Ok(&self.session.revision)
    }

    pub fn with_stop(mut self, notice: session::Notice) -> Checked<Self> {
        self.session = session::record(&self.snapshot, vec![notice])?;
        self.workflow = coordinator::coordinate(&self.snapshot, &self.session);
        if let Some(preview) = &mut self.retention {
            preview.refresh(&self.session, &self.workflow);
        }
        Ok(self)
    }
}

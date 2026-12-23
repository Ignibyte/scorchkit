//! Pure project readiness rules. A report is never an execution grant.
use scorchkit_core::{canonical_json_sha256, exploration::review::Inventory};
use scorchkit_policy::{Capability, EffectClass, Engagement, EngagementPolicy, PolicyTarget, ScopeRule};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Effect-class label for an operation. Serializes snake_case for the catalog
/// and maps onto the authoritative `scorchkit_policy::EffectClass` (R2 bridge).
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Effect {
    Passive,
    ActiveSafe,
    Intrusive,
    CredentialTest,
    Exploit,
}

impl Effect {
    /// Bind the catalog label to the engagement effect kernel's class.
    fn class(self) -> EffectClass {
        match self {
            Self::Passive => EffectClass::Passive,
            Self::ActiveSafe => EffectClass::ActiveSafe,
            Self::Intrusive => EffectClass::Intrusive,
            Self::CredentialTest => EffectClass::CredentialTest,
            Self::Exploit => EffectClass::Exploit,
        }
    }
}

/// Re-derive authorization for one offensive operation before it is recorded in
/// the offensive-run ledger. The engine is the authority: it never trusts a host
/// claim of authorization, it recomputes it from the engagement and the live
/// footprint. On success it returns the authorized `{operation, capability,
/// effect, target, engagement}` fact block for the attested record; otherwise it
/// fails closed with the blocking gap.
pub(super) fn authorize_offensive(
    spec: &EngagementSpec,
    operation: &str,
    revision: Option<&str>,
    policy: Option<&str>,
) -> std::result::Result<Value, &'static str> {
    if revision.is_none() || policy.is_none() {
        return Err("missing_footprint");
    }
    let op = match operation {
        "recon_surface" => Operation::ReconSurface,
        "service_fingerprint" => Operation::ServiceFingerprint,
        "validate_candidate" => Operation::ValidateCandidate,
        "exploit_attempt" => Operation::ExploitAttempt,
        _ => return Err("unknown_operation"),
    };
    if !op.executable() {
        return Err("not_recordable");
    }
    let capability = op.capability().ok_or("no_capability")?;
    let effect = op.effect().class();
    // R7: gated effects are allowed iff the engagement explicitly grants them.
    if !spec.authorizes(capability, effect) {
        return Err("missing_engagement");
    }
    if op.gated() {
        eprintln!("offensive gated-effect authorized operation={operation} engagement={}", spec.name);
    }
    let target = spec.target.as_deref().ok_or("missing_target")?;
    Ok(json!({
        "operation": operation,
        "capability": capability,
        "effect": effect,
        "target": target,
        "engagement": spec.name,
    }))
}

/// An operator-defined engagement scope, supplied with a capability request. It
/// is inert planning data: it authorizes nothing by itself and carries no
/// payload, command or credential. The runtime builds a fail-closed
/// `scorchkit_policy::Engagement` from it and asks that kernel for every
/// offensive-operation decision.
#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct EngagementSpec {
    pub(super) name: String,
    pub(super) enabled: bool,
    /// Allowed scope rules (host, IP, CIDR or wildcard), e.g. `127.0.0.1`.
    #[serde(default)]
    pub(super) allow: Vec<String>,
    /// Deny rules that override any allow rule.
    #[serde(default)]
    pub(super) deny: Vec<String>,
    #[serde(default)]
    pub(super) capabilities: Vec<Capability>,
    #[serde(default)]
    pub(super) effects: Vec<EffectClass>,
    /// Optional concrete target the session proposes, so the catalog reflects a
    /// real `authorize` decision for that exact target rather than only an
    /// in-principle grant.
    #[serde(default)]
    pub(super) target: Option<String>,
}

impl EngagementSpec {
    /// Build the authoritative engagement, or `None` if any rule is malformed
    /// (fail closed: a malformed engagement authorizes nothing).
    fn engagement(&self) -> Option<Engagement> {
        let mut policy = EngagementPolicy::default();
        for rule in &self.allow {
            policy = policy.allow_scope(ScopeRule::parse(rule)?);
        }
        for rule in &self.deny {
            policy = policy.deny_scope(ScopeRule::parse(rule)?);
        }
        for capability in &self.capabilities {
            policy = policy.allow_capability(*capability);
        }
        for effect in &self.effects {
            policy = policy.allow_effect(*effect);
        }
        let mut engagement = Engagement::new(self.name.clone(), policy);
        engagement.enabled = self.enabled;
        Some(engagement)
    }

    /// Parse the proposed concrete target: an `http(s)` value is a web target,
    /// anything else is a network host or range.
    fn proposed(&self) -> Option<PolicyTarget> {
        let value = self.target.as_deref()?;
        if value.starts_with("http://") || value.starts_with("https://") {
            PolicyTarget::web(value).ok()
        } else {
            Some(PolicyTarget::network(value))
        }
    }

    /// Ask the kernel whether this engagement authorizes the given capability
    /// and effect. With a proposed target, the exact `authorize` decision is
    /// used; without one, an in-principle grant (capability + effect + at least
    /// one allowed scope, enabled and unexpired) is required. Fail closed.
    fn authorizes(&self, capability: Capability, effect: EffectClass) -> bool {
        let Some(engagement) = self.engagement() else {
            return false;
        };
        if let Some(target) = self.proposed() {
            return engagement.authorize(target, capability, effect).allowed;
        }
        engagement.enabled
            && !engagement.is_expired()
            && engagement.policy.capabilities.contains(&capability)
            && engagement.policy.effects.contains(&effect)
            && !engagement.policy.allowed_scope.is_empty()
    }
}

/// Closed catalog for the pinned 093 inventory image and the Red Team roles.
/// Offensive operations are discovery entries only: they always carry a gap, so
/// they are never `callable` and the worker's `begin` records them `not_ready`.
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(super) enum Operation {
    InventoryScan,
    InventoryReview,
    ReportVerify,
    WorkerInventory,
    ReconSurface,
    ServiceFingerprint,
    ValidateCandidate,
    CredentialProbe,
    ExploitAttempt,
}

const OPERATIONS: [Operation; 9] = [
    Operation::InventoryScan,
    Operation::InventoryReview,
    Operation::ReportVerify,
    Operation::WorkerInventory,
    Operation::ReconSurface,
    Operation::ServiceFingerprint,
    Operation::ValidateCandidate,
    Operation::CredentialProbe,
    Operation::ExploitAttempt,
];

impl Operation {
    /// The effect class this operation would require if dispatched.
    fn effect(self) -> Effect {
        match self {
            Self::InventoryScan
            | Self::InventoryReview
            | Self::ReportVerify
            | Self::WorkerInventory => Effect::Passive,
            Self::ReconSurface | Self::ServiceFingerprint => Effect::ActiveSafe,
            Self::ValidateCandidate => Effect::Intrusive,
            Self::CredentialProbe => Effect::CredentialTest,
            Self::ExploitAttempt => Effect::Exploit,
        }
    }

    /// Offensive operations are the Red Team catalog entries.
    fn offensive(self) -> bool {
        matches!(
            self,
            Self::ReconSurface
                | Self::ServiceFingerprint
                | Self::ValidateCandidate
                | Self::CredentialProbe
                | Self::ExploitAttempt
        )
    }

    /// Gated effect classes stay denied until the separate authorization
    /// milestone (R7). Non-gated offensive operations await the R2 bridge.
    fn gated(self) -> bool {
        matches!(self.effect(), Effect::CredentialTest | Effect::Exploit)
    }

    /// Offensive operations the worker can actually carry out. Recon is an
    /// unprivileged connect sweep (R3); validation and exploitation drive the
    /// bounded HTTP executor (R4). A class with no executor keeps
    /// `missing_worker_operation` and stays non-callable. Being executable does
    /// not relax gating: `exploit_attempt` is executable yet still gated until
    /// the engagement grants the exploit effect (R7).
    fn executable(self) -> bool {
        matches!(
            self,
            Self::ReconSurface
                | Self::ServiceFingerprint
                | Self::ValidateCandidate
                | Self::ExploitAttempt
        )
    }

    /// The engagement capability an offensive operation would consume. `None`
    /// for the passive inventory operations, which never touch the kernel.
    fn capability(self) -> Option<Capability> {
        Some(match self {
            Self::ReconSurface | Self::ServiceFingerprint => Capability::InfraScan,
            // Web validation and web exploitation both consume the dynamic
            // application-scanning capability; they differ only by effect class.
            Self::ValidateCandidate | Self::ExploitAttempt => Capability::DastScan,
            Self::CredentialProbe => Capability::CredentialUse,
            _ => return None,
        })
    }
}
pub(super) const WORKER: &str = include_str!("worker.id");

/// Private launcher facts. No values here are accepted as parameters on an MCP tool.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Context {
    pub(super) session: String,
    pub(super) image: String,
    pub(super) present: bool,
    pub(super) grants: Vec<Operation>,
    pub(super) format: Option<Inventory>,
    pub(super) inventory: Option<String>,
    pub(super) report: Option<String>,
    #[serde(default)]
    pub(super) engagement: Option<Box<EngagementSpec>>,
}

impl Context {
    pub(super) fn resolve(
        &self,
        project: &str,
        revision: Option<&str>,
        policy: Option<&str>,
    ) -> super::Result<Value> {
        if !super::hex(&self.session, 32)
            || self.grants.len() > OPERATIONS.len()
            || self.grants.iter().collect::<BTreeSet<_>>().len() != self.grants.len()
            || !self.image.strip_prefix("sha256:").is_some_and(|id| super::hex(id, 64))
            || [&self.inventory, &self.report].into_iter().flatten().any(|id| !super::hex(id, 64))
        {
            return Err("invalid capability context".into());
        }
        let pinned = self.image == WORKER.trim();
        let installed = pinned && self.present;
        let mut callable = Vec::new();
        let mut operations = Vec::new();
        for op in OPERATIONS {
            let offensive = op.offensive();
            let needs_report = op == Operation::ReportVerify;
            let application = !offensive && op != Operation::WorkerInventory;
            let granted = self.grants.contains(&op);
            // R2 bridge: a non-gated offensive op's engagement gap clears only
            // when the supplied engagement authorizes its capability and effect
            // through the fail-closed policy kernel.
            // R7: every offensive op — gated classes included — is authorized the
            // same way, by the engagement granting its capability and effect for
            // an in-scope target. Gated effects (credential/exploit) are not
            // specially blocked; they are simply denied by default because an
            // ordinary engagement does not list them, and allowed only when the
            // operator writes that effect class into the engagement.
            let engagement_ok = op.offensive()
                && op.capability().is_some_and(|capability| {
                    self.engagement
                        .as_ref()
                        .is_some_and(|spec| spec.authorizes(capability, op.effect().class()))
                });
            let mut gaps = Vec::new();
            if offensive {
                // Once footprint, grant and engagement are satisfied and a worker
                // executor exists, the op is callable. The engagement alone draws
                // the line between active_safe recon and exploit.
                for (missing, reason) in [
                    (revision.is_none() || policy.is_none(), "missing_footprint"),
                    (!granted, "missing_grant"),
                    (!engagement_ok, "missing_engagement"),
                    (!op.executable(), "missing_worker_operation"),
                ] {
                    if missing {
                        gaps.push(reason);
                    }
                }
            } else {
                for (missing, reason) in [
                    (revision.is_none() || policy.is_none(), "missing_footprint"),
                    (!pinned, "unqualified_worker"),
                    (!self.present, "worker_unavailable"),
                    (application && self.inventory.is_none(), "missing_inventory"),
                    (application && self.format.is_none(), "missing_format"),
                    (needs_report && self.report.is_none(), "missing_report"),
                    (!granted, "missing_grant"),
                ] {
                    if missing {
                        gaps.push(reason);
                    }
                }
            }
            // `callable` drives the inventory MCP tool surface, so it stays
            // inventory-only. An authorized offensive op shows `allowed` on its
            // own row; it is dispatched by the recon command, never advertised
            // as an MCP tool.
            if gaps.is_empty() && !offensive {
                callable.push(op);
            }
            operations.push(json!({
                "name":op, "in_source":true, "registered":true,
                "packaged":installed && !offensive,
                "offensive":offensive, "effect":op.effect(), "gated":op.gated(),
                "engagement_authorized":engagement_ok,
                "granted":granted, "allowed":gaps.is_empty(), "gaps":gaps,
                "requires_report":needs_report, "requires_inventory":application, "provider_required":false,
                "formats":if application { json!(Inventory::ALL.map(Inventory::id)) } else { json!([]) }
            }));
        }
        let binding = canonical_json_sha256(&json!([project, revision, policy, self]));
        Ok(json!({
            "schema":"scorchkit.capabilities/v1", "project":project, "session":self.session,
            "binding":binding, "revision":revision, "policy":policy, "image":self.image,
            "worker":"scorchkit-worker", "worker_available":installed,
            "format":self.format, "operations":operations, "callable":callable,
            "utilities":[
                {"name":"sqv", "packaged":installed, "registered":false},
                {"name":"dpkg-query", "packaged":installed, "registered":true, "operation":"worker_inventory"},
                {"name":"jq", "packaged":false, "registered":false}
            ]
        }))
    }
}

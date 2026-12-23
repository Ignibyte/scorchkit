//! Assignment decisions depend only on verified state, project time and typed actions.
use super::{hex, Authority, Rule};
use scorchkit_core::{canonical_json_sha256, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Manager,
    Build,
    Evidence,
    Config,
    Tenant,
    Session,
    Audit,
    Close,
    Recon,
    Mapping,
    Validation,
    Access,
    Credential,
    Exploit,
    Lateral,
}

impl Role {
    pub fn examines(self, criterion: &Value) -> bool {
        let Some(kind) = criterion["kind"].as_str() else { return false };
        if kind == "controls" {
            return self == Self::Manager
                || matches!(
                    (self, criterion["control"].as_str()),
                    (Self::Build, Some("BUILD"))
                        | (Self::Tenant, Some("TENANT"))
                        | (Self::Session, Some("SESSION"))
                        | (Self::Audit, Some("AUDIT"))
                );
        }
        match self {
            Self::Manager => true,
            Self::Build => matches!(kind, "build" | "sbom" | "provenance"),
            Self::Evidence => matches!(kind, "reports" | "recheck"),
            Self::Config => matches!(kind, "configuration" | "certificates"),
            // Red Team roles examine only their own criterion kinds and never a
            // blue control or criterion.
            Self::Recon => kind == "recon",
            Self::Mapping => matches!(kind, "mapping" | "surface"),
            Self::Validation => kind == "validation",
            Self::Access => kind == "access",
            Self::Credential => kind == "credential",
            Self::Exploit => kind == "exploit",
            Self::Lateral => kind == "lateral",
            _ => false,
        }
    }

    /// The strongest effect class this role may propose, as a label. The runtime
    /// does not bind to the policy effect kernel yet; that is the R2 bridge.
    pub fn ceiling(self) -> &'static str {
        match self {
            Self::Recon | Self::Mapping => "active_safe",
            Self::Validation => "intrusive",
            Self::Credential => "credential_test",
            Self::Access | Self::Exploit | Self::Lateral => "exploit",
            // Blue roles perform passive reads only.
            _ => "passive",
        }
    }

    /// Gated roles stay denied until the separate authorization milestone (R7).
    pub fn gated(self) -> bool {
        matches!(self, Self::Access | Self::Credential | Self::Exploit | Self::Lateral)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Assignment {
    pub parent: Option<String>,
    pub role: Role,
    pub question: Option<String>,
    principal: String,
    pub limit: u32,
    pub used: u32,
    pub expires: i64,
    pub check: bool,
    pub delegate: bool,
    pub revoked: bool,
    pub paused: bool,
    pub reply: Option<Value>,
    pub notices: BTreeMap<String, String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Guard {
    pub project: String,
    pub review: String,
    pub plan: String,
    pub root: String,
    pub revision: String,
    pub policy: String,
    pub status: String,
    pub seats: BTreeMap<String, Assignment>,
    pub accepted: BTreeMap<String, String>,
    #[serde(default)]
    pub readings: Vec<super::brief::Reviewer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel: Option<super::panel::Round>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exceptions: BTreeMap<String, super::followup::Exception>,
    pub returned: BTreeMap<String, String>,
    replies: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub role: Role,
    pub question: Option<String>,
    pub limit: u32,
    pub seconds: i64,
    pub check: bool,
    pub delegate: bool,
    pub principal: String,
}

pub(super) fn question<'a>(view: &'a Value, name: &str) -> Rule<&'a Value> {
    view["questions"]
        .as_array()
        .and_then(|qs| qs.iter().find(|q| q["id"] == name))
        .ok_or("wrong_question")
}

impl Guard {
    pub fn new(auth: &Authority, principal: String, view: &Value) -> Rule<Self> {
        if !hex(&principal, 64)
            || view["identity"] != auth.plan
            || view["stop"] == "release_changed"
            || !view["pending"].is_null()
            || view["expired"] == true
            || !view["history"].as_array().is_some_and(Vec::is_empty)
        {
            return Err("plan_not_current");
        }
        let manager = Assignment {
            parent: None,
            role: Role::Manager,
            question: None,
            principal,
            limit: view["limit"].as_u64().ok_or("invalid_plan")? as u32,
            used: 0,
            expires: view["deadline"].as_i64().ok_or("invalid_plan")?,
            check: true,
            delegate: true,
            revoked: false,
            paused: false,
            reply: None,
            notices: BTreeMap::new(),
        };
        Ok(Self {
            project: auth.project.clone(),
            review: auth.review.clone(),
            plan: auth.plan.clone(),
            root: auth.assignment.clone(),
            revision: view["revision"].as_str().ok_or("invalid_plan")?.into(),
            policy: view["policy"].as_str().ok_or("invalid_plan")?.into(),
            status: "active".into(),
            seats: BTreeMap::from([(auth.assignment.clone(), manager)]),
            accepted: BTreeMap::new(),
            readings: vec![],
            panel: None,
            exceptions: BTreeMap::new(),
            returned: BTreeMap::new(),
            replies: BTreeMap::new(),
        })
    }

    pub fn authenticate(&self, auth: &Authority) -> Rule<()> {
        let slot = self.seats.get(&auth.assignment).ok_or("assignment_required")?;
        if slot.principal != sha256_hex(auth.key.as_bytes())
            || auth.project != self.project
            || auth.review != self.review
        {
            return Err("wrong_principal");
        }
        if auth.plan != self.plan {
            return Err("old_plan");
        }
        Ok(())
    }

    pub fn chain(&self, actor: &str) -> Rule<Vec<String>> {
        let mut ids = vec![];
        let mut id = actor;
        loop {
            let grant = self.seats.get(id).ok_or("unknown_assignment")?;
            if ids.len() >= 3 {
                return Err("depth_limit");
            }
            ids.push(id.to_owned());
            if let Some(parent) = grant.parent.as_deref() {
                id = parent;
            } else if id == self.root {
                return Ok(ids);
            } else {
                return Err("missing_parent");
            }
        }
    }

    pub fn live(&self, actor: &str, now: i64, read: bool, resume: bool) -> Rule<()> {
        for id in self.chain(actor)? {
            let seat = &self.seats[&id];
            if seat.revoked {
                return Err("revoked");
            }
            if now >= seat.expires && !(read && actor == self.root) {
                return Err("expired");
            }
            if !read {
                if self.status != "active" {
                    return Err("review_ended");
                }
                if seat.paused && !(actor == id && resume) {
                    return Err("paused");
                }
                if seat.reply.is_some() {
                    return Err("already_submitted");
                }
            }
        }
        Ok(())
    }

    pub(super) fn below(&self, child: &str, parent: &str) -> bool {
        self.chain(child).is_ok_and(|ids| ids.iter().any(|id| id == parent))
    }

    pub fn revoke(&mut self, actor: &str, target: &str) -> Rule<()> {
        if actor == target || !self.below(target, actor) {
            return Err("outside_assignment");
        }
        if self.seats[target].revoked {
            return Err("revoked");
        }
        let ids: Vec<_> = self.seats.keys().filter(|id| self.below(id, target)).cloned().collect();
        for id in ids {
            self.seats.get_mut(&id).ok_or("unknown_assignment")?.revoked = true;
        }
        Ok(())
    }

    pub fn grant(&mut self, actor: &str, id: &str, g: Grant, view: &Value, now: i64) -> Rule<()> {
        let parent = &self.seats[actor];
        if !parent.delegate || self.chain(actor)?.len() >= 3 {
            return Err("delegation_denied");
        }
        if self.seats.len() >= 32
            || self.seats.contains_key(id)
            || !hex(&g.principal, 64)
            || self.seats.values().any(|s| s.principal == g.principal)
        {
            return Err("invalid_recipient");
        }
        if g.limit > parent.limit - parent.used
            || !(1..=86400).contains(&g.seconds)
            || now + g.seconds > parent.expires
            || (g.check && (!parent.check || g.limit == 0))
            || (g.delegate && self.chain(actor)?.len() >= 2)
        {
            return Err("grant_expansion");
        }
        if g.role == Role::Manager || parent.question.is_some() && parent.question != g.question {
            return Err("outside_assignment");
        }
        if g.role == Role::Close {
            if !self.root.eq(actor) || g.question.is_some() || g.delegate || g.check || g.limit != 0
            {
                return Err("invalid_closer");
            }
        } else {
            let q = question(view, g.question.as_deref().ok_or("wrong_question")?)?;
            if !q["proof"].is_null() {
                return Err("already_measured");
            }
            let kind = q["criterion"]["kind"].as_str().ok_or("wrong_question")?;
            let allowed = g.role.examines(&q["criterion"])
                || (kind == "inventory_count" && matches!(g.role, Role::Build | Role::Evidence))
                || (!g.check
                    && matches!(
                        (g.role, kind),
                        (Role::Tenant, "tenant")
                            | (Role::Session, "session")
                            | (Role::Audit, "audit")
                    ));
            if !allowed || (actor != self.root && g.role != parent.role && g.role != Role::Evidence)
            {
                return Err("role_not_permitted");
            }
        }
        self.seats.insert(
            id.into(),
            Assignment {
                parent: Some(actor.into()),
                role: g.role,
                question: g.question,
                principal: g.principal,
                limit: g.limit,
                used: 0,
                expires: now + g.seconds,
                check: g.check,
                delegate: g.delegate,
                revoked: false,
                paused: false,
                reply: None,
                notices: BTreeMap::new(),
            },
        );
        Ok(())
    }

    pub fn spend(&mut self, actor: &str) -> Rule<()> {
        for id in self.chain(actor)? {
            let slot = self.seats.get_mut(&id).ok_or("unknown_assignment")?;
            if !slot.check || slot.used >= slot.limit {
                return Err("attempt_limit");
            }
            slot.used += 1;
        }
        Ok(())
    }

    pub fn authorized_proof(&self, actor: &str, q: &Value) -> bool {
        // A completed measurement remains evidence for its original ancestors after revocation.
        q["proof"]["assignment"].as_str().is_some_and(|source| self.below(source, actor))
    }

    pub fn submit(
        &mut self,
        actor: &str,
        view: &Value,
        name: &str,
        request: &str,
        citation: &str,
    ) -> Rule<()> {
        let grant = &self.seats[actor];
        if grant.role == Role::Close || grant.question.as_ref().is_some_and(|id| id != name) {
            return Err("outside_assignment");
        }
        let q = question(view, name)?;
        if !self.authorized_proof(actor, q)
            || q["proof"]["request"] != request
            || q["proof"]["citation"] != citation
        {
            return Err("proof_required");
        }
        if self.seats.values().any(|s| {
            s.parent.as_deref() == Some(actor)
                && !s.revoked
                && s.role != Role::Close
                && s.reply.is_none()
        }) {
            return Err("child_reply_required");
        }
        let reply = json!({"question":name,"request":request,"citation":citation});
        if actor == self.root {
            if self.replies.contains_key(name) {
                return Err("already_submitted");
            }
            self.replies.insert(name.into(), reply);
            return Ok(());
        }
        self.seats.get_mut(actor).ok_or("unknown_assignment")?.reply = Some(reply);
        Ok(())
    }

    pub fn digest(&self, view: &Value) -> String {
        let replies: BTreeMap<_, _> = self
            .seats
            .iter()
            .filter(|(_, s)| s.role != Role::Close && !s.revoked)
            .map(|(id, s)| (id, &s.reply))
            .collect();
        let mut values = json!([self.plan, view["identity"], self.replies, replies]);
        if let Some(panel) = &self.panel {
            values.as_array_mut().expect("array").push(json!(panel));
        }
        if !self.exceptions.is_empty() {
            values.as_array_mut().expect("array").push(json!(self.exceptions));
        }
        canonical_json_sha256(&values)
    }

    pub fn gaps(&self, view: &Value, closing: bool) -> Vec<Value> {
        let mut gaps = vec![];
        let mut answered: BTreeSet<_> = self.replies.keys().map(String::as_str).collect();
        let mut attested = false;
        for (id, seat) in &self.seats {
            if seat.revoked {
                continue;
            }
            if seat.role == Role::Close {
                if seat.reply.as_ref().is_some_and(|r| r["digest"] == self.digest(view)) {
                    attested = true;
                } else if closing {
                    gaps.push(json!({"assignment":id,"reason":"closing_reply_required"}));
                }
            } else if let Some(reply) = &seat.reply {
                if let Some(q) = reply["question"].as_str() {
                    answered.insert(q);
                }
            } else if id != &self.root {
                gaps.push(json!({"assignment":id,"reason":"reply_required"}));
            }
        }
        if let Some(qs) = view["questions"].as_array() {
            for q in qs {
                if !self.authorized_proof(&self.root, q) {
                    gaps.push(json!({"question":q["id"],"reason":"proof_required"}));
                }
                if !q["id"].as_str().is_some_and(|id| answered.contains(id)) {
                    gaps.push(json!({"question":q["id"],"reason":"deliverable_required"}));
                }
            }
        }
        if view["stop"] == "confirm_applicable_controls" {
            gaps.push(json!({"reason":"confirm_applicable_controls"}));
        }
        self.panel_gaps(view, &mut gaps);
        if closing && !attested {
            gaps.push(json!({"reason":"independent_close_required"}));
        }
        gaps
    }

    pub fn describe(&self, actor: &str, view: &Value, now: i64) -> Value {
        let slot = &self.seats[actor];
        let global = actor == self.root || slot.role == Role::Close;
        let mut questions = vec![];
        if let Some(qs) = view["questions"].as_array() {
            for q in qs {
                if !global && slot.question.as_deref() != q["id"].as_str() {
                    continue;
                }
                let mut item = json!({"id":q["id"],"criterion":q["criterion"],
                    "depends_on":q["depends_on"],"blocked_by":q["blocked_by"],
                    "current_retest":global.then_some(&q["current_retest"]),"reassessment":global.then_some(&q["reassessment"]),"reason":q["reason"],"proof":q["proof"],"assessment":q["assessment"]});
                if !global && !self.authorized_proof(actor, q) {
                    item["proof"] = Value::Null;
                    if !q["assessment"]["assignment"]
                        .as_str()
                        .is_some_and(|source| self.below(source, actor))
                    {
                        item["assessment"] = Value::Null;
                    }
                }
                questions.push(item);
            }
        }
        let children: BTreeMap<_, _> = self
            .seats
            .iter()
            .filter(|(id, _)| *id != actor && self.below(id, actor))
            .map(|(id, s)| {
                (
                    id,
                    json!({"role":s.role,"ceiling":s.role.ceiling(),"gated":s.role.gated(),
                "parent":s.parent,"question":s.question,
                "revoked":s.revoked,"submitted":s.reply.is_some(),"expires":s.expires}),
                )
            })
            .collect();
        let active = view["reassessment"].is_null()
            && !self.panel_held(actor).unwrap_or(true)
            && self.live(actor, now, false, false).is_ok();
        let can_check = active
            && slot.check
            && questions.iter().any(|q| {
                q["reason"] == "ready"
                    && (actor != self.root
                        || q["criterion"]["kind"] != "controls"
                        || self.panel.as_ref().is_none_or(|p| {
                            q["id"].as_str().is_some_and(|id| p.excluded.contains(id))
                        }))
            })
            && view["stop"].is_null()
            && self
                .chain(actor)
                .is_ok_and(|ids| ids.iter().all(|id| self.seats[id].used < self.seats[id].limit));
        json!({"project":self.project,"review":self.review,"assignment":actor,"role":slot.role,
            "ceiling":slot.role.ceiling(),"gated":slot.role.gated(),
            "parent":slot.parent,"plan":self.plan,"revision":self.revision,"policy":self.policy,
            "head":view["identity"],"status":self.status,"stop":view["stop"],"deadline":slot.expires,
            "remaining":slot.limit-slot.used,"shared_remaining":view["remaining"],"questions":questions,
            "children":children,"paused":slot.paused,"reply":slot.reply,"can_check":can_check,
            "manager_replies":global.then_some(&self.replies),
            "current_status":view["reassessment"].as_str().unwrap_or(&self.status),
            "exceptions":global.then(||self.exceptions_at(now)),
            "panel":self.panel.as_ref().map(|p|p.describe(actor,global)),
            "can_delegate":slot.delegate && active,
            "closing_digest":global.then(||self.digest(view)),
            "requirements":global.then(||self.gaps(view,true)),"notices":slot.notices,
            "enforcement":"service","trusted_hook":false})
    }
}
